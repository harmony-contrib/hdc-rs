//! Daemon application management (`HdcDaemonApp` in `src/daemon/daemon_app.cpp`):
//! `CMD_APP_CHECK`, `CMD_APP_BEGIN`, `CMD_APP_DATA`, `CMD_APP_UNINSTALL`, `CMD_APP_SIDELOAD`.

use crate::providers::{
    is_device_profile, stage_device_ota_package, BmExecutor, MemoryPropertyStore,
    SystemPropertyProvider,
};
use hdc_core::tasks::{split_command_to_args, TaskContext};
use hdc_proto::constants::MAX_SIZE_IOBUF;
use hdc_proto::enums::{AppModType, CompressType, HdcCommand, MessageLevel};
use hdc_proto::error_codes::check_path_traversal;
use hdc_proto::headers::FeatureFlagsUnion;
use hdc_proto::lz4::decompress_chunk;
use hdc_proto::serial_struct::{SerialStruct, TransferConfig, TransferPayload};
use hdc_proto::tar::decompress_tar_to_dir;
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Device-side application staging directory (`daemon_app.cpp:70-78`).
pub const DEVICE_APP_STAGING_DIR: &str = "/data/local/tmp";

/// Maximum accepted application/OTA payload (`4 GiB`, supporting large `.app`/`.hap` bundles and OTA archives).
pub const MAX_APP_PAYLOAD_SIZE: u64 = 4 * 1024 * 1024 * 1024;

pub struct DaemonAppTask {
    ctx: TaskContext,
    bm: Arc<dyn BmExecutor>,
    props: Option<Arc<dyn SystemPropertyProvider>>,
    tmp_dir: PathBuf,
    config: TransferConfig,
    local_path: PathBuf,
    open_file: Option<std::fs::File>,
    file_size: u64,
    index_io: u64,
}

impl DaemonAppTask {
    pub fn new(ctx: TaskContext, bm: Arc<dyn BmExecutor>, tmp_dir: PathBuf) -> Self {
        Self {
            ctx,
            bm,
            props: None,
            tmp_dir,
            config: TransferConfig::default(),
            local_path: PathBuf::new(),
            open_file: None,
            file_size: 0,
            index_io: 0,
        }
    }

    pub fn with_properties(mut self, props: Arc<dyn SystemPropertyProvider>) -> Self {
        self.props = Some(props);
        self
    }

    /// `--tmp-dir` wins; otherwise device builds stage in `/data/local/tmp`
    /// while hosts keep the platform temp directory.
    fn staging_dir(&self) -> PathBuf {
        if self.tmp_dir != std::env::temp_dir() {
            return self.tmp_dir.clone();
        }
        #[cfg(target_os = "linux")]
        if Path::new(DEVICE_APP_STAGING_DIR).is_dir() {
            return PathBuf::from(DEVICE_APP_STAGING_DIR);
        }
        self.tmp_dir.clone()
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
        if cfg.file_size > MAX_APP_PAYLOAD_SIZE {
            self.ctx
                .echo(MessageLevel::Fail, "App package exceeds the 4 GiB limit");
            self.ctx.finish();
            return false;
        }
        let base = self.staging_dir();
        let _ = fs::create_dir_all(&base);
        let dst = base.join(&cfg.optional_name);
        let Ok(file) = open_staging_file(&dst) else {
            self.ctx.echo(
                MessageLevel::Fail,
                format!("Create app staging file failed: {}", dst.display()),
            );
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

        if self.index_io.saturating_add(clear.len() as u64) > MAX_APP_PAYLOAD_SIZE {
            self.ctx
                .echo(MessageLevel::Fail, "App package exceeds the 4 GiB limit");
            self.ctx.finish();
            return false;
        }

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
            if let Some(f) = self.open_file.take() {
                let _ = f.sync_data();
            }
            if self.config.function_name == hdc_proto::constants::CMDSTR_APP_SIDELOAD {
                self.finish_sideload();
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

    fn finish_sideload(&mut self) {
        let mode = AppModType::Sideload as u8;
        if is_device_profile() {
            let fallback_props: Arc<dyn SystemPropertyProvider> =
                Arc::new(MemoryPropertyStore::new());
            let props = self.props.as_deref().unwrap_or(fallback_props.as_ref());
            let res = stage_device_ota_package(
                props,
                Some(&self.local_path),
                None,
                "updater.zip",
            );
            let _ = fs::remove_file(&self.local_path);
            match res {
                Ok(()) => self.send_app_finish(mode, true, "sideload finish"),
                Err(e) => self.send_app_finish(mode, false, &e),
            }
        } else {
            let _ = fs::remove_file(&self.local_path);
            self.send_app_finish(mode, true, "sideload finish");
        }
        self.ctx.finish();
    }

    async fn handle_app_uninstall(&mut self, payload: &[u8]) -> bool {
        let s = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();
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
        let command = build_bm_command(install, options, target);
        if has_command_injection(&command) {
            self.send_app_finish(mode, false, "Incorrect package name or option");
            return;
        }
        #[cfg(unix)]
        if install {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o755));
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

/// Checks for shell injection metacharacters matching `FindCommandInject`
/// (`daemon_app.cpp:21-25`): `|;&$<>` backtick, backslash, `!`, newline.
pub fn has_command_injection(input: &str) -> bool {
    input.chars().any(|c| {
        matches!(
            c,
            ';' | '|' | '&' | '$' | '`' | '>' | '<' | '!' | '\n' | '\r'
        ) || (c == '\\' && !cfg!(windows))
    })
}

/// Builds the `bm install|uninstall ...` command string exactly like
/// `HdcDaemonApp::PackageShell` (`daemon_app.cpp:187-218`).
pub fn build_bm_command(install: bool, options: &str, target: &str) -> String {
    if install {
        if !options.contains("-p") && !options.contains("-s") {
            format!("bm install {options} -p {target}")
        } else {
            format!("bm install {options} {target}")
        }
    } else if !options.contains("-n") {
        format!("bm uninstall {options} -n {target}")
    } else {
        format!("bm uninstall {options} {target}")
    }
}

/// Opens the staging file with `O_NOFOLLOW` and mode 0644
/// (`daemon_app.cpp:135-138`).
fn open_staging_file(dst: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW).mode(0o644);
    }
    opts.open(dst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn injection_filter_covers_upstream_metacharacters() {
        for bad in [
            "a;b", "a|b", "a&b", "a$b", "a`b", "a>b", "a<b", "a!b", "a\nb", "a\rb",
        ] {
            assert!(has_command_injection(bad), "expected rejection: {bad:?}");
        }
        if cfg!(windows) {
            assert!(!has_command_injection(r"a\b"));
            assert!(!has_command_injection(r"C:\data\a.hap"));
        } else {
            assert!(has_command_injection(r"a\b"));
        }
        for ok in ["com.example.app", "-r", "/data/local/tmp/a.hap", "a b"] {
            assert!(!has_command_injection(ok), "unexpected rejection: {ok:?}");
        }
    }

    #[test]
    fn bm_command_string_matches_upstream() {
        assert_eq!(
            build_bm_command(true, "", "/tmp/a.hap"),
            "bm install  -p /tmp/a.hap"
        );
        assert_eq!(
            build_bm_command(true, "-r", "/tmp/a.hap"),
            "bm install -r -p /tmp/a.hap"
        );
        assert_eq!(
            build_bm_command(true, "-s 1", "/tmp/a.hap"),
            "bm install -s 1 /tmp/a.hap"
        );
        assert_eq!(
            build_bm_command(false, "", "com.example.app"),
            "bm uninstall  -n com.example.app"
        );
        assert_eq!(
            build_bm_command(false, "-s 1", "com.example.app"),
            "bm uninstall -s 1 -n com.example.app"
        );
    }

    #[test]
    fn staging_file_refuses_symlink() {
        let tmp = tempfile::TempDir::new().unwrap();
        let target = tmp.path().join("real.hap");
        std::fs::write(&target, b"x").unwrap();
        let _link = tmp.path().join("link.hap");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &_link).unwrap();
        #[cfg(unix)]
        assert!(open_staging_file(&_link).is_err());
        assert!(open_staging_file(&tmp.path().join("new.hap")).is_ok());
    }
}
