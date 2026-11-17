//! Host `HostUpdater` task (`src/host/host_updater.cpp`) for `update`, `flash`,
//! `erase`, and `format` commands over `CMD_FLASHD_*`.

use super::{split_command_to_args, TaskContext};
use hdc_proto::constants::{
    BUF_SIZE_DEFAULT, MAX_SIZE_IOBUF, MAX_SIZE_IOBUF_STABLE, MAX_TRANSFER_BUF_FACTOR,
    PAYLOAD_PREFIX_RESERVE,
};
use hdc_proto::enums::{CompressType, HdcCommand, MessageLevel};
use hdc_proto::error_codes::check_path_traversal;
use hdc_proto::headers::FeatureFlagsUnion;
use hdc_proto::serial_struct::{SerialStruct, TransferConfig, TransferPayload};
use std::io::Read;
use std::path::PathBuf;

const PERCENT_FINISH: u8 = 100;
const PERCENT_CLEAR: u8 = u8::MAX;

/// Host updater/flasher state machine (`CMD_FLASHD_*`).
pub struct UpdaterTask {
    ctx: TaskContext,
    local_path: Option<PathBuf>,
    config: TransferConfig,
    task_queue: Vec<String>,
    send_progress: bool,
    stopped: bool,
}

impl UpdaterTask {
    pub fn new(ctx: TaskContext) -> Self {
        Self {
            ctx,
            local_path: None,
            config: TransferConfig::default(),
            task_queue: Vec::new(),
            send_progress: false,
            stopped: false,
        }
    }

    pub fn command_dispatch(&mut self, command: u16, payload: &[u8]) -> bool {
        let Some(cmd) = HdcCommand::try_from_u16(command) else {
            return false;
        };
        match cmd {
            HdcCommand::FlashdUpdateInit => self.begin_transfer("update", payload, 1, 0),
            HdcCommand::FlashdFlashInit => self.begin_transfer("flash", payload, 2, 1),
            HdcCommand::FlashdErase => self.check_cmd(HdcCommand::FlashdErase as u16, payload, 2, 2),
            HdcCommand::FlashdFormat => self.check_cmd(HdcCommand::FlashdFormat as u16, payload, 2, 3),
            HdcCommand::FlashdBegin => self.handle_begin(payload),
            HdcCommand::FlashdProgress => {
                if let Some(&pct) = payload.first() {
                    self.process_progress(pct);
                }
                true
            }
            HdcCommand::FlashdFinish => self.handle_finish(payload),
            _ => false,
        }
    }

    fn begin_transfer(
        &mut self,
        function: &str,
        payload: &[u8],
        min_param: usize,
        file_index: usize,
    ) -> bool {
        let param_str = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();
        let params = split_command_to_args(&param_str);
        let has_force = params.iter().any(|p| p == "-f");
        let expected_count = if has_force { min_param + 1 } else { min_param };
        let actual_index = if has_force { file_index + 1 } else { file_index };

        if params.len() != expected_count || params.len() <= actual_index {
            self.ctx
                .echo(MessageLevel::Fail, "Invalid updater parameters");
            self.ctx.finish();
            return false;
        }
        let path_str = &params[actual_index];
        if !check_path_traversal(path_str) {
            self.ctx
                .echo(MessageLevel::Fail, "Path traversal detected in updater path");
            self.ctx.finish();
            return false;
        }
        let path = PathBuf::from(path_str);
        if !path.is_file() {
            self.ctx
                .echo(MessageLevel::Fail, format!("Updater file not found: {path_str}"));
            self.ctx.finish();
            return false;
        }
        let ext_matches = |ext: &str| path_str.ends_with(ext);
        if !(ext_matches(".img")
            || ext_matches(".bin")
            || ext_matches(".fd")
            || ext_matches(".cpio")
            || ext_matches(".zip"))
        {
            self.ctx
                .echo(MessageLevel::Fail, "Updater file extension invalid");
            self.ctx.finish();
            return false;
        }

        self.config = TransferConfig {
            function_name: function.to_string(),
            options: param_str,
            compress_type: CompressType::None as u8,
            ..Default::default()
        };
        self.local_path = Some(path.clone());
        self.task_queue.push(path_str.clone());
        self.send_check(&path)
    }

    fn send_check(&mut self, path: &PathBuf) -> bool {
        let Ok(meta) = std::fs::metadata(path) else {
            return false;
        };
        self.config.file_size = meta.len();
        self.config.optional_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let serialized = self.config.encode_to_vec();
        // `HostUpdater::CheckMaster` prepends 8 zero bytes before serialized `TransferConfig`.
        let mut buf = vec![0u8; 8];
        buf.extend_from_slice(&serialized);
        self.ctx.send_peer(HdcCommand::FlashdCheck as u16, buf);
        true
    }

    fn check_cmd(&mut self, cmd: u16, payload: &[u8], min_param: usize, max_param: usize) -> bool {
        let param_str = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();
        let params = split_command_to_args(&param_str);
        let has_force = params.iter().any(|p| p == "-f");
        let lo = if has_force { min_param + 1 } else { min_param };
        let hi = if has_force { max_param + 1 } else { max_param };
        if params.len() < lo || params.len() > hi {
            self.ctx
                .echo(MessageLevel::Fail, "Invalid updater command parameters");
            self.ctx.finish();
            return false;
        }
        let mut with_nul = param_str.clone().into_bytes();
        with_nul.push(0);
        self.ctx.send_peer(cmd, with_nul);
        self.task_queue.push(param_str);
        true
    }

    fn handle_begin(&mut self, payload: &[u8]) -> bool {
        let huge_buf = if payload.len() == 8 {
            FeatureFlagsUnion::decode(payload).huge_buf
        } else {
            false
        };
        let is_stable = self.ctx.is_stable_buf || !huge_buf;
        let max_io = if is_stable {
            MAX_SIZE_IOBUF_STABLE
        } else {
            MAX_SIZE_IOBUF
        };
        let chunk_size = ((max_io as f64) * MAX_TRANSFER_BUF_FACTOR) as usize;

        let Some(path) = self.local_path.clone() else {
            return false;
        };
        let Ok(mut file) = std::fs::File::open(&path) else {
            return false;
        };

        self.send_progress = true;
        self.ctx.echo_raw(b"Processing:    0%".to_vec());

        let mut buf = vec![0u8; chunk_size.max(BUF_SIZE_DEFAULT)];
        let mut offset = 0u64;
        loop {
            let n = match file.read(&mut buf) {
                Ok(n) => n,
                Err(_) => return false,
            };
            let pld = TransferPayload {
                index: offset,
                compress_type: CompressType::None as u8,
                compress_size: n as u32,
                uncompress_size: n as u32,
            };
            let prefix = pld
                .encode_64byte_prefix()
                .unwrap_or([0u8; PAYLOAD_PREFIX_RESERVE]);
            let mut pkt = Vec::with_capacity(PAYLOAD_PREFIX_RESERVE + n);
            pkt.extend_from_slice(&prefix);
            pkt.extend_from_slice(&buf[..n]);
            self.ctx.send_peer(HdcCommand::FlashdData as u16, pkt);
            offset += n as u64;
            if n == 0 || offset >= self.config.file_size {
                break;
            }
        }
        true
    }

    fn process_progress(&mut self, percentage: u8) {
        if !self.send_progress {
            return;
        }
        if percentage == PERCENT_CLEAR {
            self.ctx.echo_raw(b"\n".to_vec());
            self.send_progress = false;
            return;
        }
        self.ctx
            .echo_raw(format!("\rProcessing:    {percentage}%").into_bytes());
        if percentage == PERCENT_FINISH {
            self.ctx.echo_raw(b"\n".to_vec());
            self.send_progress = false;
        }
    }

    fn handle_finish(&mut self, payload: &[u8]) -> bool {
        if payload.len() < 2 {
            return false;
        }
        let level = MessageLevel::try_from(payload[1]).unwrap_or(MessageLevel::Ok);
        if level == MessageLevel::Ok && self.send_progress {
            self.process_progress(PERCENT_FINISH);
        }
        let info = if payload.len() > 2 {
            String::from_utf8_lossy(&payload[2..]).into_owned()
        } else {
            String::new()
        };
        if !info.is_empty() {
            self.ctx.echo(level, info);
        }
        self.task_queue.pop();
        if self.stopped || self.task_queue.is_empty() {
            self.ctx.finish();
            return false;
        }
        true
    }
}

/// Interactive confirmation prompt matching `HostUpdater::ConfirmCommand`
/// (`src/host/host_updater.cpp:289-340`).
pub fn command_requires_raw_tty(command: &str) -> bool {
    command.starts_with("update ") || command.starts_with("flash ")
}

pub fn confirm_prompt_for_command(command: &str) -> Option<&'static str> {
    if command.contains(" -f") {
        return None;
    }
    if command.starts_with("flash ") {
        Some("Confirm flash partition ? (Yes/No) ")
    } else if command.starts_with("erase ") {
        Some("Confirm erase partition ? (Yes/No) ")
    } else if command.starts_with("format ") {
        Some("Confirm format partition ? (Yes/No) ")
    } else {
        None
    }
}

pub fn is_affirmative_answer(answer: &str) -> Option<bool> {
    let norm = answer.trim().to_ascii_lowercase();
    match norm.as_str() {
        "y" | "yes" => Some(true),
        "n" | "no" => Some(false),
        _ => None,
    }
}
