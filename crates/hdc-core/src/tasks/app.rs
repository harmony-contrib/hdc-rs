//! Host application install / uninstall / sideload task (`src/host/host_app.cpp`).

use super::transfer::{build_data_packet, io_error_text, resolve_relative};
use super::{release_packet_slot, split_command_to_args, TaskContext};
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

/// Options documented for `hdc install` (`host_app` forwards them verbatim to `bm install`).
pub const INSTALL_OPTIONS: &[&str] = &["-r", "-s", "-w", "-u", "-p", "-h", "-g"];
/// Options documented for `hdc uninstall`.
pub const UNINSTALL_OPTIONS: &[&str] = &["-k", "-s", "-n", "-m", "-v", "-u", "-h"];

/// Returns options that are not part of the documented install/uninstall surface.
/// Unknown options are still forwarded (upstream passes them through to `bm`); this helper
/// exists so callers/tests can validate assembled command lines without changing behaviour.
pub fn unknown_options(options: &str, allowed: &[&str], takes_value: &[&str]) -> Vec<String> {
    let args = split_command_to_args(options);
    let mut unknown = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if arg.starts_with('-') {
            if !allowed.contains(&arg.as_str()) {
                unknown.push(arg.clone());
            }
            if takes_value.contains(&arg.as_str()) {
                i += 1;
            }
        }
        i += 1;
    }
    unknown
}

fn strip_leading_word<'a>(args: &'a [String], word: &str) -> &'a [String] {
    if args.first().is_some_and(|a| a == word) {
        &args[1..]
    } else {
        args
    }
}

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
                let s = String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string();
                self.begin_install(&s)
            }
            HdcCommand::AppUninstall => {
                self.ctx
                    .send_peer(HdcCommand::AppUninstall as u16, payload.to_vec());
                let s = String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string();
                // C++ never sets `localPath` for uninstall (`host_app.cpp:230-233`), so the
                // finish line prints an empty path.
                self.task_queue.push(s);
                true
            }
            HdcCommand::AppSideload => {
                let s = String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string();
                self.begin_sideload(&s)
            }
            HdcCommand::AppBegin => self.handle_app_begin(payload).await,
            HdcCommand::AppFinish => self.handle_app_finish(payload),
            _ => false,
        }
    }

    fn begin_install(&mut self, command: &str) -> bool {
        let args = split_command_to_args(command);
        // The server strips the leading "install" token before dispatching; tolerate direct
        // callers that still include it.
        let args = strip_leading_word(&args, "install");
        let mut options = String::new();
        let mut cwd = String::new();
        let mut paths = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let arg = &args[i];
            if arg == "-cwd" {
                // `host_app.cpp:67-71`: consume the operand only when present; a trailing
                // `-cwd` is ignored rather than rejected.
                if i + 1 < args.len() {
                    cwd = args[i + 1].clone();
                    i += 1;
                }
            } else if arg.starts_with('-') {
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
            if resolved.ends_with(".hap")
                || resolved.ends_with(".hsp")
                || resolved.ends_with(".app")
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
        // `server_for_client.cpp` strips the "sideload " prefix before dispatch; accept both
        // stripped and raw forms.
        let trimmed = local_path.trim_end_matches('\0').trim();
        let path = trimmed.strip_prefix("sideload ").unwrap_or(trimmed);
        self.config.function_name = hdc_proto::constants::CMDSTR_APP_SIDELOAD.to_string();
        self.task_queue.push(path.to_string());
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
                    format!("Error opening file: {}, path:{path_str}", io_error_text(&e)),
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
        // `CheckFeatures` accepts exactly 0 or 8 bytes (`transfer.cpp:1055-1075`).
        let Some(flags) = FeatureFlagsUnion::decode_checked(payload) else {
            return false;
        };
        self.is_stable_buf_size = if self.ctx.is_stable_buf {
            true
        } else {
            !flags.huge_buf
        };
        let max_io = if self.is_stable_buf_size {
            MAX_SIZE_IOBUF_STABLE
        } else {
            MAX_SIZE_IOBUF
        };
        let chunk_size =
            (((max_io as f64) * MAX_TRANSFER_BUF_FACTOR) as usize).max(BUF_SIZE_DEFAULT);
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
            if self.stopped || self.ctx.is_cancelled() {
                return false;
            }
            if let Some(ref queued) = self.ctx.queued_packages {
                while queued.load(Ordering::Relaxed) >= MAX_REMOTE_QUEUED_PACKAGES {
                    if self.stopped || self.ctx.is_cancelled() {
                        return false;
                    }
                    tokio::time::sleep(Duration::from_millis(64)).await;
                }
                queued.fetch_add(1, Ordering::Relaxed);
            }
            let n = match file.read(&mut buf) {
                Ok(n) => n,
                Err(_) => {
                    release_packet_slot(&self.ctx);
                    return false;
                }
            };
            let pkt = build_data_packet(offset, CompressType::None as u8, &buf[..n]);
            self.ctx.send_peer(HdcCommand::AppData as u16, pkt);
            // See `release_packet_slot`: without this the 64th packet blocks forever.
            release_packet_slot(&self.ctx);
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
        let path = if !self.origin_local_dir.is_empty() {
            self.origin_local_dir.as_str()
        } else {
            self.current_local_path.as_str()
        };
        // Never slice at a non-char boundary (adversarial UTF-8 from the peer).
        let to_print = msg.get(self.printed_msg_len..).unwrap_or(msg.as_str());
        self.ctx.echo(
            MessageLevel::Info,
            format!("{mode_desc} path:{path} msg:{to_print}"),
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
    (0..16).map(|_| HEX[rng.gen_range(0..16)] as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::TaskEvent;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn ctx() -> (TaskContext, mpsc::UnboundedReceiver<TaskEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (TaskContext::host_default(3, 4, true, tx), rx)
    }

    #[test]
    fn install_options_paths_and_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let hap = dir.path().join("a.hap");
        let hsp = dir.path().join("b.hsp");
        let app = dir.path().join("c.app");
        for p in [&hap, &hsp, &app] {
            std::fs::write(p, b"pkg").unwrap();
        }
        let (c, _rx) = ctx();
        let mut task = AppTask::new(c);
        assert!(task.begin_install(&format!(
            "install -r -s -cwd {} {} {} {}",
            dir.path().display(),
            hap.display(),
            hsp.display(),
            app.display()
        )));
        assert_eq!(task.config.options, "-r -s");
        assert_eq!(task.config.client_cwd, dir.path().to_string_lossy());
        assert_eq!(task.task_queue.len(), 3);
        assert!(unknown_options("-r -s", INSTALL_OPTIONS, &["-w"]).is_empty());
        assert_eq!(unknown_options("-q", INSTALL_OPTIONS, &[]), vec!["-q"]);
    }

    #[test]
    fn directory_source_is_tarred_and_invalid_sources_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("bundle_dir");
        std::fs::create_dir_all(src.join("nested")).unwrap();
        std::fs::write(src.join("nested/x.hap"), b"x").unwrap();
        let (c, _rx) = ctx();
        let mut task = AppTask::new(c);
        assert!(task.begin_install(&format!("install {}", src.display())));
        assert_eq!(task.task_queue.len(), 1);
        assert!(task.task_queue[0].ends_with(".tar"));
        assert_eq!(task.origin_local_dir, src.to_string_lossy());
        let _ = std::fs::remove_file(&task.task_queue[0]);
    }

    #[test]
    fn sideload_prefix_is_stripped_and_empty_install_reports_e006001() {
        let dir = tempfile::tempdir().unwrap();
        let hap = dir.path().join("a.hap");
        std::fs::write(&hap, b"x").unwrap();
        let (c, _rx) = ctx();
        let mut task = AppTask::new(c);
        assert!(task.begin_sideload(&format!("sideload {}", hap.display())));
        assert_eq!(task.task_queue.last().unwrap(), &hap.to_string_lossy());

        let (c, mut rx) = ctx();
        let mut task = AppTask::new(c);
        assert!(!task.begin_install("install"));
        let mut failed = false;
        while let Ok(ev) = rx.try_recv() {
            if let TaskEvent::Echo { msg, .. } = ev {
                failed |= msg.contains("[E006001]");
            }
        }
        assert!(failed);
    }

    #[tokio::test]
    async fn app_stream_releases_all_packet_slots() {
        let dir = tempfile::tempdir().unwrap();
        let hap = dir.path().join("large.hap");
        std::fs::write(&hap, vec![0x33u8; 10 * 1024 * 1024]).unwrap();
        let (mut c, mut rx) = ctx();
        let counter = Arc::new(AtomicUsize::new(0));
        c.queued_packages = Some(Arc::clone(&counter));
        let mut task = AppTask::new(c);
        assert!(task.begin_install(&format!("install {}", hap.display())));
        let done = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            task.handle_app_begin(&[]),
        )
        .await
        .expect("app stream stalled on queued_packages");
        assert!(done);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
        let mut packets = 0usize;
        while let Ok(ev) = rx.try_recv() {
            if let TaskEvent::SendPeer { command, .. } = ev {
                if command == HdcCommand::AppData as u16 {
                    packets += 1;
                }
            }
        }
        assert!(packets > 200, "packets={packets}");
    }

    #[tokio::test]
    async fn cancellation_stops_stream_promptly() {
        let dir = tempfile::tempdir().unwrap();
        let hap = dir.path().join("cancel.hap");
        std::fs::write(&hap, vec![0u8; 4 * 1024 * 1024]).unwrap();
        let (mut c, _rx) = ctx();
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        c.cancel_rx = Some(cancel_rx);
        let mut task = AppTask::new(c);
        assert!(task.begin_install(&format!("install {}", hap.display())));
        cancel_tx.send(true).unwrap();
        let done = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            task.handle_app_begin(&[]),
        )
        .await
        .expect("cancellation was ignored");
        assert!(!done);
    }

    #[tokio::test]
    async fn uninstall_display_path_is_empty_and_utf8_delta_is_safe() {
        let (c, mut rx) = ctx();
        let mut task = AppTask::new(c);
        assert!(
            task.command_dispatch(HdcCommand::AppUninstall as u16, b"uninstall -n com.x\0")
                .await
        );
        // `…` is multi-byte; slicing from the middle must not panic.
        task.printed_msg_len = 1;
        let payload = [AppModType::Uninstall as u8, 0, 0xe2, 0x80, 0xa6];
        assert!(
            !task
                .command_dispatch(HdcCommand::AppFinish as u16, &payload)
                .await
        );
        let mut saw_info = false;
        while let Ok(ev) = rx.try_recv() {
            if let TaskEvent::Echo { level, msg } = ev {
                if level == MessageLevel::Info {
                    assert!(msg.starts_with("App uninstall path: msg:"), "{msg}");
                    saw_info = true;
                }
            }
        }
        assert!(saw_info);
    }
}
