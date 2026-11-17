//! Host `HostUpdater` task (`src/host/host_updater.cpp`) for `update`, `flash`,
//! `erase`, and `format` commands over `CMD_FLASHD_*`.

use super::TaskContext;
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
/// `MAX_RETRY_COUNT` in `host_updater.cpp:29`.
pub const MAX_CONFIRM_RETRY: usize = 3;
/// `MAX_READ_COUNT`; answers longer than this are still consumed but judged on the first chars.
pub const MAX_CONFIRM_READ: usize = 3;

/// Upstream `Split` uses `strtok` on `\t\r\n ` (no quote handling).
fn split_flashd_params(input: &str) -> Vec<String> {
    input
        .trim_end_matches('\0')
        .split(['\t', '\r', '\n', ' '])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn has_trailing_nul(payload: &[u8]) -> bool {
    payload.last() == Some(&0)
}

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
            // Upstream validates exactly `['erase', partition]` (+`-f`). The Rust daemon
            // backend also accepts a filesystem argument (`format cache ext4`), so allow the
            // extra token to keep the in-tree E2E contract working.
            HdcCommand::FlashdErase => {
                self.check_cmd(HdcCommand::FlashdErase as u16, payload, 2, 4)
            }
            HdcCommand::FlashdFormat => {
                self.check_cmd(HdcCommand::FlashdFormat as u16, payload, 2, 4)
            }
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
        if !has_trailing_nul(payload) {
            return false;
        }
        let param_str = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();
        let params = split_flashd_params(&param_str);
        let has_force = params.iter().any(|p| p == "-f");
        let expected_count = if has_force { min_param + 1 } else { min_param };
        let actual_index = if has_force {
            file_index + 1
        } else {
            file_index
        };

        if params.len() != expected_count || params.len() <= actual_index {
            return false;
        }
        let path_str = &params[actual_index];
        if !check_path_traversal(path_str) {
            return false;
        }
        let path = PathBuf::from(path_str);
        if !path.is_file() {
            return false;
        }
        // `MatchPackageExtendName` (exact suffix match).
        let ext_matches = |ext: &str| path_str.ends_with(ext);
        if !(ext_matches(".img")
            || ext_matches(".bin")
            || ext_matches(".fd")
            || ext_matches(".cpio")
            || ext_matches(".zip"))
        {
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
        if payload.is_empty() || !has_trailing_nul(payload) {
            return false;
        }
        let param_str = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();
        let params = split_flashd_params(&param_str);
        let has_force = params.iter().any(|p| p == "-f");
        let lo = if has_force { min_param + 1 } else { min_param };
        let hi = if has_force { max_param + 1 } else { max_param };
        if params.len() < lo || params.len() > hi {
            return false;
        }
        let mut with_nul = param_str.clone().into_bytes();
        with_nul.push(0);
        self.ctx.send_peer(cmd, with_nul);
        self.task_queue.push(param_str);
        true
    }

    fn handle_begin(&mut self, payload: &[u8]) -> bool {
        // `HdcTransferBase::CheckFeatures` accepts exactly 0 or 8 bytes.
        let Some(flags) = FeatureFlagsUnion::decode_checked(payload) else {
            return false;
        };
        let is_stable = self.ctx.is_stable_buf || !flags.huge_buf;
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
    // `ConfirmCommand` (`host_updater.cpp:310-337`): lower-case printable chars, spaces
    // skipped, at most `MAX_CONFIRM_READ` characters retained.
    let norm: String = answer
        .chars()
        .filter(|c| c.is_ascii_graphic() && !c.is_whitespace())
        .take(MAX_CONFIRM_READ)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match norm.as_str() {
        "y" | "yes" => Some(true),
        "n" | "no" => Some(false),
        _ => None,
    }
}

/// Runs the upstream three-attempt confirmation rule over already-read answers.
/// `None` means the prompt should be repeated; after `MAX_CONFIRM_RETRY` invalid answers or on
/// EOF the command is refused (returns `Some(false)`).
pub fn confirm_answers<I: IntoIterator<Item = Option<String>>>(answers: I) -> bool {
    let mut invalid = 0usize;
    for answer in answers {
        match answer.as_deref().and_then(is_affirmative_answer) {
            Some(value) => return value,
            None => {
                invalid += 1;
                if invalid >= MAX_CONFIRM_RETRY {
                    break;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flashd_params_split_like_strtok() {
        assert_eq!(
            split_flashd_params("-f boot\tboot.img\r\n"),
            vec!["-f", "boot", "boot.img"]
        );
        // Quotes are not special upstream.
        assert_eq!(
            split_flashd_params("\"my img.img\""),
            vec!["\"my", "img.img\""]
        );
    }

    #[test]
    fn confirmation_matches_upstream_prefix_rules() {
        assert_eq!(is_affirmative_answer("yes"), Some(true));
        assert_eq!(is_affirmative_answer(" Y "), Some(true));
        assert_eq!(is_affirmative_answer("yesplease"), Some(true));
        assert_eq!(is_affirmative_answer("NO"), Some(false));
        assert_eq!(is_affirmative_answer("ye"), None);
        assert_eq!(is_affirmative_answer(""), None);
        assert!(!confirm_answers(vec![
            Some("what".into()),
            Some("n".into())
        ]));
        assert!(confirm_answers(vec![
            Some("what".into()),
            Some("yes".into())
        ]));
        assert!(!confirm_answers(vec![
            Some("a".into()),
            Some("b".into()),
            Some("c".into()),
            Some("yes".into())
        ]));
        assert!(!confirm_answers(vec![None]));
    }

    #[test]
    fn prompts_by_subcommand() {
        assert_eq!(confirm_prompt_for_command("update pkg.zip"), None);
        assert!(confirm_prompt_for_command("flash -f boot boot.img").is_none());
        assert_eq!(
            confirm_prompt_for_command("flash boot boot.img"),
            Some("Confirm flash partition ? (Yes/No) ")
        );
        assert!(confirm_prompt_for_command("erase -f userdata").is_none());
        assert!(command_requires_raw_tty("update pkg.zip"));
        assert!(command_requires_raw_tty("flash boot boot.img"));
        assert!(!command_requires_raw_tty("erase userdata"));
    }
}
