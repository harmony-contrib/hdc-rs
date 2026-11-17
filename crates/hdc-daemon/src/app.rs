//! Daemon application management (`HdcDaemonApp` in `src/daemon/daemon_app.cpp`):
//! `CMD_APP_CHECK`, `CMD_APP_BEGIN`, `CMD_APP_DATA`, `CMD_APP_UNINSTALL`, `CMD_APP_SIDELOAD`.

use crate::providers::BmExecutor;
use hdc_core::tasks::{split_command_to_args, TaskContext};
use hdc_proto::constants::MAX_SIZE_IOBUF;
use hdc_proto::enums::{AppModType, CompressType, HdcCommand, MessageLevel};
use hdc_proto::error_codes::check_path_traversal;
use hdc_proto::headers::FeatureFlagsUnion;
use hdc_proto::lz4::decompress_chunk;
use hdc_proto::serial_struct::{SerialStruct, TransferConfig, TransferPayload};
use hdc_proto::tar::decompress_tar_to_dir;
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::Arc;

pub struct DaemonAppTask {
    ctx: TaskContext,
    bm: Arc<dyn BmExecutor>,
    tmp_dir: PathBuf,
    config: TransferConfig,
    local_path: PathBuf,
    open_file: Option<File>,
    file_size: u64,
    index_io: u64,
}

impl DaemonAppTask {
    pub fn new(ctx: TaskContext, bm: Arc<dyn BmExecutor>, tmp_dir: PathBuf) -> Self {
        Self {
            ctx,
            bm,
            tmp_dir,
            config: TransferConfig::default(),
            local_path: PathBuf::new(),
            open_file: None,
            file_size: 0,
            index_io: 0,
        }
    }

    pub async fn command_dispatch(&mut self, command: u16, payload: &[u8]) -> bool {
        match HdcCommand::try_from_u16(command) {
            Some(HdcCommand::AppCheck) => self.handle_app_check(payload),
            Some(HdcCommand::AppData) => self.handle_app_data(payload).await,
            Some(HdcCommand::AppUninstall) => self.handle_app_uninstall(payload).await,
            _ => false,
        }
    }

    fn handle_app_check(&mut self, payload: &[u8]) -> bool {
        let Ok(cfg) = TransferConfig::decode_from(payload) else {
            self.ctx.finish();
            return false;
        };
        if !check_path_traversal(&cfg.optional_name) {
            self.ctx
                .echo(MessageLevel::Fail, "Rejected unsafe app optionalName");
            self.ctx.finish();
            return false;
        }
        let _ = fs::create_dir_all(&self.tmp_dir);
        let dst = self.tmp_dir.join(&cfg.optional_name);
        let Ok(file) = File::create(&dst) else {
            self.ctx
                .echo(MessageLevel::Fail, format!("Create app staging file failed: {}", dst.display()));
            self.ctx.finish();
            return false;
        };
        self.file_size = cfg.file_size;
        self.index_io = 0;
        self.config = cfg;
        self.local_path = dst;
        self.open_file = Some(file);

        let flags = FeatureFlagsUnion::default();
        self.ctx
            .send_peer(HdcCommand::AppBegin as u16, flags.encode().to_vec());
        true
    }

    async fn handle_app_data(&mut self, payload: &[u8]) -> bool {
        let Ok(pld) = TransferPayload::decode_64byte_prefix(payload) else {
            return false;
        };
        let rest = &payload[hdc_proto::constants::PAYLOAD_PREFIX_RESERVE..];
        let comp_len = pld.compress_size as usize;
        if comp_len > rest.len() || (pld.uncompress_size as usize) > MAX_SIZE_IOBUF {
            return false;
        }
        let clear: std::borrow::Cow<'_, [u8]> = if comp_len == 0 {
            std::borrow::Cow::Borrowed(&[])
        } else if pld.compress_type == CompressType::Lz4 as u8 {
            let Ok(v) = decompress_chunk(
                CompressType::from(pld.compress_type),
                &rest[..comp_len],
                pld.uncompress_size as usize,
            ) else {
                return false;
            };
            std::borrow::Cow::Owned(v)
        } else {
            std::borrow::Cow::Borrowed(&rest[..comp_len])
        };

        if let Some(ref mut f) = self.open_file {
            if !clear.is_empty()
                && f.seek(SeekFrom::Start(pld.index))
                    .and_then(|_| f.write_all(&clear))
                    .is_err()
            {
                return false;
            }
        } else {
            return false;
        }
        self.index_io += clear.len() as u64;

        if self.index_io >= self.file_size || pld.uncompress_size == 0 {
            self.open_file.take();
            if self.config.function_name == hdc_proto::constants::CMDSTR_APP_SIDELOAD {
                let path_str = self.local_path.to_string_lossy().into_owned();
                self.ctx
                    .echo(MessageLevel::Ok, format!("[placeholders] sideload {path_str}"));
                let _ = fs::remove_file(&self.local_path);
                self.ctx.finish();
                return false;
            }

            let pkg_arg = if self.local_path.extension().and_then(|s| s.to_str()) == Some("tar") {
                let extract_dir = self.local_path.with_extension("");
                let _ = decompress_tar_to_dir(&self.local_path, &extract_dir);
                extract_dir.to_string_lossy().into_owned()
            } else {
                self.local_path.to_string_lossy().into_owned()
            };

            self.run_package_shell(true, &self.config.options.clone(), &pkg_arg)
                .await;
            let _ = fs::remove_file(&self.local_path);
            if self.local_path.extension().and_then(|s| s.to_str()) == Some("tar") {
                let _ = fs::remove_dir_all(self.local_path.with_extension(""));
            }
            return false;
        }
        true
    }

    async fn handle_app_uninstall(&mut self, payload: &[u8]) -> bool {
        let s = String::from_utf8_lossy(payload).trim_end_matches('\0').to_string();
        let args = split_command_to_args(&s);
        let mut opts = Vec::new();
        let mut pkgs = Vec::new();
        for a in args {
            if a.starts_with('-') {
                opts.push(a);
            } else {
                pkgs.push(a);
            }
        }
        self.run_package_shell(false, &opts.join(" "), &pkgs.join(" "))
            .await;
        false
    }

    async fn run_package_shell(&self, install: bool, options: &str, target: &str) {
        let mode = if install {
            AppModType::Install as u8
        } else {
            AppModType::Uninstall as u8
        };
        if has_command_injection(options) || has_command_injection(target) {
            self.send_app_finish(mode, false, "Incorrect package name or option");
            return;
        }
        let (exit_code, msg) = if install {
            self.bm.install(options, target).await
        } else {
            self.bm.uninstall(options, target).await
        };
        let sanitized = msg.replace('\n', " ");
        self.send_app_finish(mode, exit_code == 0, &sanitized);
    }

    fn send_app_finish(&self, mode: u8, ok: bool, msg: &str) {
        let mut out = Vec::with_capacity(2 + msg.len());
        out.push(mode);
        out.push(u8::from(ok));
        out.extend_from_slice(msg.as_bytes());
        self.ctx.send_peer(HdcCommand::AppFinish as u16, out);
    }
}

/// Checks for shell injection metacharacters matching `FindCommandInject` (`daemon_app.cpp:219`).
pub fn has_command_injection(input: &str) -> bool {
    input
        .chars()
        .any(|c| matches!(c, ';' | '|' | '&' | '$' | '`' | '>' | '<' | '\n' | '\r'))
}
