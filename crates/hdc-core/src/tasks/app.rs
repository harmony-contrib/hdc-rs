//! Host application install / uninstall / sideload task (`src/host/host_app.cpp`).

use super::transfer::{build_data_packet, resolve_relative};
use super::{split_command_to_args, TaskContext};
use hdc_proto::constants::{
    BUF_SIZE_DEFAULT, MAX_SIZE_IOBUF, MAX_SIZE_IOBUF_STABLE, MAX_TRANSFER_BUF_FACTOR,
};
use hdc_proto::enums::{AppModType, CompressType, HdcCommand, MessageLevel};
use hdc_proto::headers::FeatureFlagsUnion;
use hdc_proto::serial_struct::{SerialStruct, TransferConfig};
use hdc_proto::tar::compress_dir_to_tar;
use rand::Rng;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

const MAX_REMOTE_QUEUED_PACKAGES: usize = 64;

/// Host `HdcHostApp` engine (`CMD_APP_INIT` / `CMD_APP_UNINSTALL` / `CMD_APP_SIDELOAD`).
pub struct AppTask {
    ctx: TaskContext,
    task_queue: Vec<String>,
    origin_local_dir: String,
    current_local_path: String,
    printed_msg_len: usize,
    config: TransferConfig,
    is_stable_buf_size: bool,
    stopped: bool,
}

impl AppTask {
    pub fn new(ctx: TaskContext) -> Self {
        let is_stable = ctx.is_stable_buf;
        Self {
            ctx,
            task_queue: Vec::new(),
            origin_local_dir: String::new(),
            current_local_path: String::new(),
            printed_msg_len: 0,
            config: TransferConfig::default(),
            is_stable_buf_size: is_stable,
            stopped: false,
        }
    }

    pub fn stop(&mut self) {
        self.stopped = true;
    }

    pub async fn command_dispatch(&mut self, command: u16, payload: &[u8]) -> bool {
        let Some(cmd) = HdcCommand::try_from_u16(command) else {
            return false;
        };
        match cmd {
            HdcCommand::AppInit => {
                let s = String::from_utf8_lossy(payload).trim_end_matches('\0').to_string();
                self.begin_install(&s)
            }
            HdcCommand::AppUninstall => {
                self.ctx.send_peer(HdcCommand::AppUninstall as u16, payload.to_vec());
                let s = String::from_utf8_lossy(payload).trim_end_matches('\0').to_string();
                self.current_local_path = s.clone();
                self.task_queue.push(s);
                true
            }
            HdcCommand::AppSideload => {
                let s = String::from_utf8_lossy(payload).trim_end_matches('\0').to_string();
                self.begin_sideload(&s)
            }
            HdcCommand::AppBegin => self.handle_app_begin(payload).await,
            HdcCommand::AppFinish => self.handle_app_finish(payload),
            _ => false,
        }
    }

    fn begin_install(&mut self, command: &str) -> bool {
        let args = split_command_to_args(command);
        let mut options = String::new();
        let mut cwd = String::new();
        let mut paths = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            if arg == "-cwd" && i + 1 < args.len() {
                cwd = args[i + 1].clone();
                i += 2;
                continue;
            }
            if arg == "install" || arg == "remote" {
                i += 1;
                continue;
            }
            if arg.starts_with('-') {
                if !options.is_empty() {
                    options.push(' ');
                }
                options.push_str(arg);
            } else {
                paths.push(arg.clone());
            }
            i += 1;
        }

        self.config.client_cwd = cwd.clone();
        self.task_queue.clear();
        for p in paths {
            let resolved = resolve_relative(&cwd, &p);
            if resolved.ends_with(".hap") || resolved.ends_with(".hsp") || resolved.ends_with(".app")
            {
                self.task_queue.push(resolved);
            } else if Path::new(&resolved).is_dir() {
                let tar_path = std::env::temp_dir().join(format!("{}.tar", random_ascii_16()));
                if compress_dir_to_tar(Path::new(&resolved), &tar_path).is_ok() {
                    self.task_queue
                        .push(tar_path.to_string_lossy().into_owned());
                    self.origin_local_dir = resolved;
                }
            }
        }

        if self.task_queue.is_empty() {
            self.ctx.echo(
                MessageLevel::Fail,
                "[E006001] Not any installation package was found",
            );
            self.ctx.finish();
            return false;
        }

        self.task_queue.sort();
        self.task_queue.dedup();
        self.config.options = options;
        self.config.function_name = hdc_proto::constants::CMDSTR_APP_INSTALL.to_string();
        self.run_queue_next()
    }

    fn begin_sideload(&mut self, local_path: &str) -> bool {
        self.config.function_name = hdc_proto::constants::CMDSTR_APP_SIDELOAD.to_string();
        self.task_queue.push(local_path.trim().to_string());
        self.run_queue_next()
    }

    fn run_queue_next(&mut self) -> bool {
        let Some(path_str) = self.task_queue.last().cloned() else {
            return false;
        };
        let path = Path::new(&path_str);
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) => {
                self.ctx.echo(
                    MessageLevel::Fail,
                    format!("Error opening file: {e}, path:{path_str}"),
                );
                self.ctx.finish();
                return false;
            }
        };
        self.current_local_path = path_str.clone();
        self.config.file_size = meta.len();
        let ext = if path_str.contains(".hap") {
            ".hap"
        } else if path_str.contains(".hsp") {
            ".hsp"
        } else if path_str.contains(".tar") {
            ".tar"
        } else if path_str.contains(".app") {
            ".app"
        } else {
            ".bundle"
        };
        self.config.optional_name = format!("{}{}", random_ascii_16(), ext);
        self.ctx
            .send_peer(HdcCommand::AppCheck as u16, self.config.encode_to_vec());
        true
    }

    async fn handle_app_begin(&mut self, payload: &[u8]) -> bool {
        if payload.len() == 8 {
            let flags = FeatureFlagsUnion::decode(payload);
            self.is_stable_buf_size = if self.ctx.is_stable_buf {
                true
            } else {
                !flags.huge_buf
            };
        }
        let max_io = if self.is_stable_buf_size {
            MAX_SIZE_IOBUF_STABLE
        } else {
            MAX_SIZE_IOBUF
        };
        let chunk_size = (((max_io as f64) * MAX_TRANSFER_BUF_FACTOR) as usize).max(BUF_SIZE_DEFAULT);
        let Ok(mut file) = File::open(&self.current_local_path) else {
            self.ctx.echo(
                MessageLevel::Fail,
                format!("Error opening file: {}", self.current_local_path),
            );
            self.ctx.finish();
            return false;
        };

        let mut buf = vec![0u8; chunk_size];
        let mut offset = 0u64;
        loop {
            if self.stopped {
                return false;
            }
            if let Some(ref queued) = self.ctx.queued_packages {
                while queued.load(Ordering::Relaxed) >= MAX_REMOTE_QUEUED_PACKAGES {
                    tokio::time::sleep(Duration::from_millis(64)).await;
                }
                queued.fetch_add(1, Ordering::Relaxed);
            }
            let n = match file.read(&mut buf) {
                Ok(n) => n,
                Err(_) => return false,
            };
            let pkt = build_data_packet(offset, CompressType::None as u8, &buf[..n]);
            self.ctx.send_peer(HdcCommand::AppData as u16, pkt);
            offset += n as u64;
            if n == 0 || offset >= self.config.file_size {
                break;
            }
            tokio::task::yield_now().await;
        }
        true
    }

    fn handle_app_finish(&mut self, payload: &[u8]) -> bool {
        if payload.len() < 2 {
            return false;
        }
        let mode = payload[0];
        let mode_desc = match mode {
            x if x == AppModType::Install as u8 => "App install",
            x if x == AppModType::Uninstall as u8 => "App uninstall",
            x if x == AppModType::Sideload as u8 => "Side load",
            _ => "Unknown",
        };
        let msg = String::from_utf8_lossy(&payload[2..]).into_owned();

        if let Some(popped) = self.task_queue.pop() {
            if mode == AppModType::Install as u8 && popped.ends_with(".tar") {
                let _ = fs::remove_file(&popped);
            }
        }
        let display_path = if !self.origin_local_dir.is_empty() {
            self.origin_local_dir.as_str()
        } else {
            self.current_local_path.as_str()
        };
        let to_print = if self.printed_msg_len < msg.len() {
            &msg[self.printed_msg_len..]
        } else {
            msg.as_str()
        };
        self.ctx.echo(
            MessageLevel::Info,
            format!("{mode_desc} path:{display_path} msg:{to_print}"),
        );
        self.printed_msg_len = msg.len();

        if self.stopped || self.task_queue.is_empty() {
            self.ctx.echo(MessageLevel::Ok, "AppMod finish");
            self.ctx.finish();
            return false;
        }
        self.run_queue_next()
    }
}

fn random_ascii_16() -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut rng = rand::thread_rng();
    (0..16)
        .map(|_| HEX[rng.gen_range(0..16)] as char)
        .collect()
}
