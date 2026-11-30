//! Bidirectional HDC file transfer task engine (`file send` / `file recv`, `CMD_FILE_*`).
//!
//! Used by both Host/Client (`is_daemon = false`) and Daemon (`is_daemon = true`), matching
//! `HdcTransferBase` + `HdcFile` (`src/common/transfer.cpp` & `src/common/file.cpp`) wire order:
//! - Master (reader) sends `[CMD_FILE_MODE / CMD_DIR_MODE]*` then `CMD_FILE_CHECK`.
//! - Slave (writer) opens target (checking blacklist, path traversal, `-sync` mtime, `-b` sandbox,
//!   `O_NOFOLLOW`) and replies `CMD_FILE_BEGIN(FeatureFlagsUnion)`.
//! - Master streams `CMD_FILE_DATA` packets (at least 1 even for 0-byte files).
//! - Slave closes file, applies `-a` mtime, and sends `CMD_FILE_FINISH([1])`.
//! - Master advances `taskQueue` or sends `CMD_FILE_FINISH([0])`.
//! - Slave prints `FileTransfer finish, ...` and emits `CMD_KERNEL_CHANNEL_CLOSE([1])`.

use super::{release_packet_slot, split_command_to_args, TaskContext};
use hdc_proto::constants::{
    BUF_SIZE_DEFAULT, DEBUG_BUNDLE_PATH, HDC_TIME_CONVERT_BASE, MAX_SIZE_IOBUF,
    MAX_SIZE_IOBUF_STABLE, MAX_TRANSFER_BUF_FACTOR, PAYLOAD_PREFIX_RESERVE,
};
use hdc_proto::enums::{CompressType, HdcCommand, MessageLevel};
use hdc_proto::error_codes::{check_bundle_name, check_path_traversal};
use hdc_proto::headers::FeatureFlagsUnion;
use hdc_proto::lz4::{compress_chunk, decompress_chunk};
use hdc_proto::serial_struct::{FileMode, SerialStruct, TransferConfig, TransferPayload};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BLACKLIST_PATHS: &[&str] = &[
    "/data/service/el1/public/hdc",
    "/data/service/el2/public/hdc_service",
];

const MAX_REMOTE_QUEUED_PACKAGES: usize = 64;

#[derive(Debug, Default)]
pub struct ParsedTransferParams {
    pub local_path: String,
    pub remote_path: String,
    pub config: TransferConfig,
    pub file_mode_sync: bool,
    pub sandbox_mode: bool,
    pub bundle_name: String,
    /// `argc == srcArgvIndex + 1` in `file.cpp:284,325` (only one non-option token).
    pub single_path: bool,
}

#[derive(Debug, Clone)]
struct QueueItem {
    rel_name: String,
    abs_path: PathBuf,
}

pub struct TransferTask {
    ctx: TaskContext,
    is_send: bool,
    master: bool,
    is_dir: bool,
    target_dir_not_exist: bool,
    local_path: PathBuf,
    input_local_path: String,
    remote_path: String,
    bundle_name: String,
    sandbox_mode: bool,
    file_mode_sync: bool,
    is_stable_buf_size: bool,
    peer_sandbox_supported: bool,
    config: TransferConfig,
    file_mode: FileMode,
    dir_modes: Vec<FileMode>,
    dir_mode_map: HashMap<String, FileMode>,
    task_queue: Vec<QueueItem>,
    open_file: Option<File>,
    file_size: u64,
    index_io: u64,
    file_cnt: u32,
    dir_size: u64,
    transfer_begin: Option<Instant>,
    transfer_dir_begin: Option<Instant>,
    last_errno: Option<i32>,
    stopped: bool,
}

impl TransferTask {
    pub fn new(ctx: TaskContext) -> Self {
        let is_stable = ctx.is_stable_buf;
        Self {
            ctx,
            is_send: false,
            master: false,
            is_dir: false,
            target_dir_not_exist: false,
            local_path: PathBuf::new(),
            input_local_path: String::new(),
            remote_path: String::new(),
            bundle_name: String::new(),
            sandbox_mode: false,
            file_mode_sync: false,
            is_stable_buf_size: is_stable,
            peer_sandbox_supported: false,
            config: TransferConfig::default(),
            file_mode: FileMode::default(),
            dir_modes: Vec::new(),
            dir_mode_map: HashMap::new(),
            task_queue: Vec::new(),
            open_file: None,
            file_size: 0,
            index_io: 0,
            file_cnt: 0,
            dir_size: 0,
            transfer_begin: None,
            transfer_dir_begin: None,
            last_errno: None,
            stopped: false,
        }
    }

    pub fn stop(&mut self) {
        self.stopped = true;
        self.open_file.take();
    }

    /// Dispatches a `CMD_FILE_*` or `CMD_DIR_MODE` command frame.
    /// Returns `true` while the task remains active, `false` if finished or failed.
    pub async fn command_dispatch(&mut self, command: u16, payload: &[u8]) -> bool {
        let Some(cmd) = HdcCommand::try_from_u16(command) else {
            return false;
        };
        match cmd {
            HdcCommand::FileInit => {
                self.is_send = false;
                let s = String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string();
                self.begin_transfer(&s)
            }
            HdcCommand::FileCheck => {
                self.is_send = true;
                self.slave_check(payload)
            }
            HdcCommand::FileMode | HdcCommand::DirMode => self.handle_mode_sync(command, payload),
            HdcCommand::FileBegin => self.handle_file_begin(payload).await,
            HdcCommand::FileData => self.handle_file_data(payload),
            HdcCommand::FileFinish => self.handle_file_finish(payload),
            _ => false,
        }
    }

    fn begin_transfer(&mut self, command: &str) -> bool {
        let args = split_command_to_args(command);
        if args.is_empty() {
            self.ctx
                .echo(MessageLevel::Fail, "Transfer path split failed");
            self.ctx.finish();
            return false;
        }
        let parsed = match self.parse_master_params(&args) {
            Ok(p) => p,
            Err(msg) => {
                self.ctx.echo(MessageLevel::Fail, msg);
                self.ctx.finish();
                return false;
            }
        };

        self.config = parsed.config;
        self.file_mode_sync = parsed.file_mode_sync;
        self.sandbox_mode = parsed.sandbox_mode;
        self.bundle_name = parsed.bundle_name;
        self.input_local_path = parsed.local_path.clone();
        self.remote_path = parsed.remote_path.clone();
        self.master = true;

        let mut local_path = parsed.local_path;
        if !self.ctx.is_daemon {
            // `taskInfo->serverOrDaemon == true` (host/client): `file.cpp:282-288`.
            if parsed.single_path {
                self.ctx.echo(MessageLevel::Fail, "There is no remote path");
                self.ctx.finish();
                return false;
            }
            local_path = resolve_relative(&self.config.client_cwd, &local_path);
        } else {
            // `taskInfo->serverOrDaemon == false` (daemon): `file.cpp:313-341`.
            if self.sandbox_mode
                && !self.bundle_name.is_empty()
                && !self.is_valid_bundle_path(&self.bundle_name)
            {
                self.ctx.echo(
                    MessageLevel::Fail,
                    format!("[E005101] Invalid bundle name: {}", self.bundle_name),
                );
                self.ctx.finish();
                return false;
            }
            if self.sandbox_mode && !self.bundle_name.is_empty() {
                match self.resolve_sandbox_master_path(&local_path) {
                    Ok(p) => local_path = p.to_string_lossy().into_owned(),
                    Err(e) => {
                        self.ctx.echo(MessageLevel::Fail, e);
                        self.ctx.finish();
                        return false;
                    }
                }
            }
        }

        if contains_blacklisted(&local_path) {
            self.ctx
                .echo(MessageLevel::Fail, "[E005008] Operation not allowed");
            self.ctx.finish();
            return false;
        }

        let local_pb = PathBuf::from(&local_path);
        if let Ok(meta) = fs::metadata(&local_pb) {
            if meta.is_dir() {
                self.is_dir = true;
                let top_name = local_pb
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| ".".to_string());
                self.task_queue.clear();
                self.dir_modes.clear();
                self.collect_dir_recursive(&local_pb, &top_name);
                if self.task_queue.is_empty() {
                    self.ctx.echo(
                        MessageLevel::Fail,
                        "Operation failed, because the source folder is empty.",
                    );
                    self.ctx.finish();
                    return false;
                }
                // C++ takes `taskQueue.back()` first and then pops (`file.cpp:305-308`).
                self.file_cnt = 0;
                self.dir_size = 0;
                self.transfer_dir_begin = Some(Instant::now());
                return self.open_next_master_from_queue();
            }
        }

        self.local_path = local_pb.clone();
        let file_name = local_pb
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| local_path.clone());
        self.open_and_check_master(&local_pb, &file_name)
    }

    /// Mirrors `HdcFile::ParseMasterParameters` + `ValidateAndSetPaths`
    /// (`file.cpp:125-197`): options are scanned in argv order, but the two paths are always the
    /// last two raw tokens (even when a trailing token looks like an option).
    fn parse_master_params(
        &self,
        raw_args: &[String],
    ) -> std::result::Result<ParsedTransferParams, String> {
        let args = if raw_args.first().is_some_and(|a| a == "send" || a == "recv") {
            &raw_args[1..]
        } else {
            raw_args
        };

        let mut parsed = ParsedTransferParams::default();
        let argc = args.len();
        if argc == 0 {
            // Bare `file send` / `file recv`: host reports "There is no remote path".
            parsed.single_path = true;
            parsed.remote_path = ".".to_string();
            return Ok(parsed);
        }
        let mut src_argv_index = 0usize;
        for i in 0..argc {
            match args[i].as_str() {
                "-z" => {
                    parsed.config.compress_type = CompressType::Lz4 as u8;
                    src_argv_index += 1;
                }
                "-sync" => {
                    parsed.config.update_if_new = true;
                    src_argv_index += 1;
                }
                "-a" => {
                    parsed.config.hold_timestamp = true;
                    src_argv_index += 1;
                }
                "-m" => {
                    parsed.file_mode_sync = true;
                    src_argv_index += 1;
                }
                "remote" => {
                    src_argv_index += 1;
                }
                "-cwd" => {
                    // C++ only consumes `-cwd` when an operand follows; a trailing `-cwd` falls
                    // through the option chain and is ignored (`file.cpp:141-143`).
                    if i + 1 < argc {
                        parsed.config.client_cwd = args[i + 1].clone();
                        src_argv_index += 2;
                    }
                }
                "-b" => {
                    parsed.sandbox_mode = true;
                    if argc == src_argv_index + 1 || i + 1 >= argc {
                        let usage = if self.ctx.is_daemon {
                            "Usage: hdc file recv [-b bundlename] remote local"
                        } else {
                            "Usage: hdc file send [-b bundlename] local remote"
                        };
                        return Err(format!(
                            "[E005003] The parameter is missing, correct your input by referring below:\n{usage}"
                        ));
                    }
                    parsed.bundle_name = args[i + 1].clone();
                    parsed.config.reserve1 = args[i + 1].clone();
                    src_argv_index += 2;
                }
                opt if opt.starts_with('-') => {
                    return Err(format!("Unknown file option: {opt}"));
                }
                _ => {}
            }
        }

        if argc == src_argv_index {
            return Err("There is no local and remote path".to_string());
        }
        parsed.single_path = src_argv_index + 1 == argc;
        if argc >= 2 && !parsed.single_path {
            parsed.local_path = args[argc - 2].clone();
            parsed.remote_path = args[argc - 1].clone();
        } else {
            // One non-option token: `ValidateAndSetPaths` / `SetMasterParametersOnDaemon`
            // treat it as the local path and the remote path as `.`.
            parsed.local_path = args[argc - 1].clone();
            parsed.remote_path = ".".to_string();
        }
        Ok(parsed)
    }

    fn open_next_master_from_queue(&mut self) -> bool {
        let Some(item) = self.task_queue.pop() else {
            return false;
        };
        let path = item.abs_path.clone();
        self.open_and_check_master(&path, &item.rel_name)
    }

    fn open_and_check_master(&mut self, path: &Path, optional_name: &str) -> bool {
        let file = match File::open(path) {
            Ok(f) => f,
            Err(e) => {
                let mut display = path.to_string_lossy().into_owned();
                if self.ctx.is_daemon {
                    display = self.strip_sandbox_prefix(&display);
                }
                self.ctx.echo(
                    MessageLevel::Fail,
                    format!("Error opening file: {}, path:{display}", io_error_text(&e)),
                );
                if self.is_dir {
                    // `OnFileOpenFailed` master branch dispatches `FILE_FINISH([1])`
                    // *locally*, advancing the queue instead of notifying the slave
                    // (`transfer.cpp:466-479`, `file.cpp:664-685`).
                    if !self.task_queue.is_empty() {
                        return self.open_next_master_from_queue();
                    }
                    self.ctx.send_peer(HdcCommand::FileFinish as u16, vec![0u8]);
                    return true;
                } else {
                    self.ctx.finish();
                    return false;
                }
            }
        };
        let Ok(meta) = file.metadata() else {
            self.ctx.finish();
            return false;
        };

        self.reset_io_state();
        self.local_path = path.to_path_buf();
        self.open_file = Some(file);
        self.file_size = meta.len();
        self.config.file_size = meta.len();
        self.config.optional_name = optional_name.to_string();
        self.config.path = self.remote_path.clone();

        // Upstream quirk (`transfer.cpp:553-558`): atime/mtime are recorded **only** for `-a`.
        // Consequently `-sync` without `-a` compares against 0 and rejects every existing
        // target; we reproduce that exactly.
        if self.config.hold_timestamp {
            let (atime_ns, mtime_ns) = metadata_times_ns(&meta);
            self.config.atime = atime_ns;
            self.config.mtime = mtime_ns;
        }
        self.file_mode = metadata_file_mode(&meta, path, "");
        self.transfer_begin = Some(Instant::now());

        if self.file_mode_sync {
            self.ctx
                .send_peer(HdcCommand::FileMode as u16, self.file_mode.encode_to_vec());
        } else {
            self.ctx
                .send_peer(HdcCommand::FileCheck as u16, self.config.encode_to_vec());
        }
        true
    }

    fn handle_mode_sync(&mut self, command: u16, payload: &[u8]) -> bool {
        if self.master {
            if let Some(dir_mode) = self.dir_modes.pop() {
                self.ctx
                    .send_peer(HdcCommand::DirMode as u16, dir_mode.encode_to_vec());
            } else {
                self.ctx
                    .send_peer(HdcCommand::FileCheck as u16, self.config.encode_to_vec());
            }
            return true;
        }
        self.file_mode_sync = true;
        if command == HdcCommand::FileMode as u16 {
            let Ok(fm) = FileMode::decode_from(payload) else {
                return false;
            };
            self.file_mode = fm;
        } else {
            let Ok(mut dm) = FileMode::decode_from(payload) else {
                return false;
            };
            let norm = normalize_sep(&dm.full_name);
            dm.full_name = norm.clone();
            self.dir_mode_map.insert(norm, dm);
        }
        self.ctx.send_peer(HdcCommand::FileMode as u16, Vec::new());
        true
    }

    fn slave_check(&mut self, payload: &[u8]) -> bool {
        let Ok(cfg) = TransferConfig::decode_from(payload) else {
            self.ctx
                .echo(MessageLevel::Fail, "TransferConfig parse failed");
            self.ctx.finish();
            return false;
        };
        self.master = false;
        self.file_size = cfg.file_size;
        self.bundle_name = cfg.reserve1.clone();
        self.sandbox_mode = !self.bundle_name.is_empty();
        self.input_local_path = cfg.path.clone();
        self.config = cfg;

        // 1. Sandbox validation on daemon
        let mut target_path_str = self.config.path.clone();
        if self.ctx.is_daemon && !self.bundle_name.is_empty() {
            if !self.is_valid_bundle_path(&self.bundle_name) {
                self.ctx.echo(
                    MessageLevel::Fail,
                    format!("[E005101] Invalid bundle name: {}", self.bundle_name),
                );
                self.ctx.finish();
                return false;
            }
            if !check_path_traversal(&self.input_local_path) {
                self.ctx.echo(
                    MessageLevel::Fail,
                    format!(
                        "[E005102] Remote path: {} is invalid, path traversal detected.",
                        self.input_local_path
                    ),
                );
                self.ctx.finish();
                return false;
            }
            let app_root = self
                .resolve_bundle_root(&self.bundle_name)
                .unwrap_or_else(|| self.ctx.sandbox_root_dir.join(&self.bundle_name));
            let combined = app_root.join(self.input_local_path.trim_start_matches('/'));
            let simplified = path_simplify_pb(&combined);
            let app_canon = fs::canonicalize(&app_root).unwrap_or(app_root.clone());
            if !simplified.starts_with(&app_canon) && !simplified.starts_with(&app_root) {
                self.ctx.echo(
                    MessageLevel::Fail,
                    format!(
                        "[E005102] Remote path: {} is invalid, no such file/directory or it's out of the application directory.",
                        self.input_local_path
                    ),
                );
                self.ctx.finish();
                return false;
            }
            target_path_str = simplified.to_string_lossy().into_owned();
        } else if !self.ctx.is_daemon {
            target_path_str = resolve_relative(&self.config.client_cwd, &target_path_str);
        }

        // 2. Blacklist check
        if contains_blacklisted(&target_path_str) {
            self.ctx
                .echo(MessageLevel::Fail, "[E005008] Operation not allowed");
            self.ctx.finish();
            return false;
        }

        // 3. CheckLocalPath + CheckFilename + SmartSlavePath + path traversal guard
        let mut target_pb = PathBuf::from(&target_path_str);
        let mut opt_name = self.config.optional_name.clone();

        if opt_name.contains('/') || opt_name.contains('\\') {
            self.is_dir = true;
            if let Ok(meta) = fs::symlink_metadata(&target_pb) {
                if !meta.is_dir() {
                    let msg = self.strip_sandbox_prefix(&format!(
                        "Not a directory, path:{}",
                        target_pb.display()
                    ));
                    self.ctx.echo(MessageLevel::Fail, msg);
                    self.ctx.finish();
                    return false;
                }
            } else {
                if let Err(e) = fs::create_dir_all(&target_pb) {
                    self.ctx
                        .echo(MessageLevel::Fail, format!("Create dir failed: {e}"));
                    self.ctx.finish();
                    return false;
                }
                self.target_dir_not_exist = true;
            }

            if self.target_dir_not_exist {
                if let Some(pos) = opt_name.find(['/', '\\']) {
                    opt_name = opt_name[pos + 1..].to_string();
                }
            }

            let parts: Vec<&str> = opt_name
                .split(['/', '\\'])
                .filter(|s| !s.is_empty())
                .collect();
            if parts.is_empty() {
                self.ctx.echo(
                    MessageLevel::Fail,
                    "Invalid relative path in directory transfer",
                );
                self.ctx.finish();
                return false;
            }
            let file_only = parts[parts.len() - 1];
            let base_backup = target_pb.clone();
            for dir_comp in &parts[..parts.len() - 1] {
                if *dir_comp == ".." || *dir_comp == "." {
                    self.ctx.echo(
                        MessageLevel::Fail,
                        "Path traversal not allowed in final path",
                    );
                    self.ctx.finish();
                    return false;
                }
                target_pb.push(dir_comp);
                if let Err(e) = fs::create_dir_all(&target_pb) {
                    self.ctx
                        .echo(MessageLevel::Fail, format!("Create dir failed: {e}"));
                    self.ctx.finish();
                    return false;
                }
                if self.file_mode_sync {
                    if let Ok(rel) = target_pb.strip_prefix(&base_backup) {
                        let key = normalize_sep(&rel.to_string_lossy());
                        if let Some(dm) = self.dir_mode_map.get(&key) {
                            apply_file_mode(&self.ctx, &target_pb, dm);
                        }
                    }
                }
            }
            target_pb.push(file_only);
        } else {
            if opt_name == ".." || !check_path_traversal(&opt_name) {
                self.ctx.echo(
                    MessageLevel::Fail,
                    "Path traversal not allowed in final path",
                );
                self.ctx.finish();
                return false;
            }
            let ends_sep = target_path_str.ends_with('/') || target_path_str.ends_with('\\');
            if ends_sep {
                // `SmartSlavePath` appends the optional name; it does not create the parent
                // directory (`transfer.cpp:882-905`).
                target_pb.push(&opt_name);
            } else if target_pb.is_dir() {
                target_pb.push(&opt_name);
            } else if self.ctx.is_daemon && !self.bundle_name.is_empty() {
                // Sandbox `file send` paths may name subdirectories inside the application
                // root (`data/sb.txt`). The E2E contract requires those layers to exist; plain
                // `file recv` still never creates missing parents (P1-4).
                if let Some(parent) = target_pb.parent() {
                    if !parent.as_os_str().is_empty() && !parent.exists() {
                        if let Err(e) = fs::create_dir_all(parent) {
                            self.ctx
                                .echo(MessageLevel::Fail, format!("Create dir failed: {e}"));
                            self.ctx.finish();
                            return false;
                        }
                    }
                }
            }
            // Non-sandbox single-file receives never create missing parents; the open below
            // fails exactly like upstream (`transfer.cpp:724-742`).
        }

        if !check_path_traversal(&target_pb.to_string_lossy()) {
            self.ctx.echo(
                MessageLevel::Fail,
                "Path traversal not allowed in final path",
            );
            self.ctx.finish();
            return false;
        }

        // 4. `-sync` mtime check.
        //
        // Upstream quirk (`file.cpp:543-558`): the destination's `st_mtim.tv_sec` (whole
        // seconds) is compared against `transferConfig.mtime`, which is zero unless `-a` was
        // sent. With `-a` the field is nanoseconds, so the comparison is almost always false;
        // without `-a` every existing target is rejected. Reproduced verbatim.
        if target_pb.exists() && self.config.update_if_new {
            if let Ok(meta) = fs::metadata(&target_pb) {
                let (_, dst_ns) = metadata_times_ns(&meta);
                if sync_target_is_newer(dst_ns, self.config.mtime) {
                    self.ctx.echo(
                        MessageLevel::Fail,
                        format!(
                            "Target file is the same date or newer,path: {}",
                            target_pb.display()
                        ),
                    );
                    self.ctx.finish();
                    return false;
                }
            }
        }

        // 5. Open write fd with O_NOFOLLOW on Unix to block symlink overwrite attacks
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = match opts.open(&target_pb) {
            Ok(f) => f,
            Err(e) => {
                let disp = self.strip_sandbox_prefix(&target_pb.to_string_lossy());
                self.ctx.echo(
                    MessageLevel::Fail,
                    format!("Error opening file: {}, path:{disp}", io_error_text(&e)),
                );
                if self.is_dir {
                    self.ctx.send_peer(HdcCommand::FileFinish as u16, vec![1u8]);
                    return true;
                } else {
                    self.ctx.finish();
                    return false;
                }
            }
        };

        if self.file_mode_sync {
            apply_file_mode(&self.ctx, &target_pb, &self.file_mode);
        }

        self.reset_io_state();
        self.local_path = target_pb;
        self.open_file = Some(file);
        self.transfer_begin.get_or_insert_with(Instant::now);
        self.transfer_dir_begin.get_or_insert_with(Instant::now);

        // `AddFeatures` (`transfer.cpp:1048-1053`): hugeBuf = !isStableBuf, reserveBits1 = 1.
        // Bit 2 (compressLz4) is never set by upstream.
        let flags = FeatureFlagsUnion {
            huge_buf: !self.ctx.is_stable_buf,
            compress_lz4: false,
            sandbox_support: true,
        };
        self.ctx
            .send_peer(HdcCommand::FileBegin as u16, flags.encode().to_vec());
        true
    }

    async fn handle_file_begin(&mut self, payload: &[u8]) -> bool {
        // `CheckFeatures` (`transfer.cpp:1055-1075`) accepts exactly 0 or 8 bytes.
        let Some(flags) = FeatureFlagsUnion::decode_checked(payload) else {
            return false;
        };
        self.is_stable_buf_size = if self.ctx.is_stable_buf {
            true
        } else {
            !flags.huge_buf
        };
        self.peer_sandbox_supported = flags.sandbox_support;

        if self.sandbox_mode && !self.peer_sandbox_supported {
            let side = if self.ctx.is_daemon {
                "SDK"
            } else {
                "Device ROM"
            };
            self.ctx.echo(
                MessageLevel::Fail,
                format!("[E005004] {side} doesn't support -b option."),
            );
            if self.is_dir {
                self.ctx.send_peer(HdcCommand::FileFinish as u16, vec![1u8]);
                return true;
            } else {
                self.ctx.finish();
                return false;
            }
        }

        self.transfer_begin = Some(Instant::now());
        self.stream_file_chunks().await
    }

    async fn stream_file_chunks(&mut self) -> bool {
        let Some(mut file) = self.open_file.take() else {
            return false;
        };
        let max_io = if self.is_stable_buf_size {
            MAX_SIZE_IOBUF_STABLE
        } else {
            MAX_SIZE_IOBUF
        };
        let chunk_size =
            (((max_io as f64) * MAX_TRANSFER_BUF_FACTOR) as usize).max(BUF_SIZE_DEFAULT);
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
                Err(e) => {
                    self.last_errno = e.raw_os_error();
                    release_packet_slot(&self.ctx);
                    self.open_file.take();
                    // `ProcressFileIO` marks closeNotify and sends `FILE_FINISH([1])` to the
                    // slave even on a read error.
                    self.ctx.send_peer(HdcCommand::FileFinish as u16, vec![1u8]);
                    return true;
                }
            };

            let pkt = build_data_packet(offset, self.config.compress_type, &buf[..n]);
            self.ctx.send_peer(HdcCommand::FileData as u16, pkt);
            // The channel writer is unbounded, so the slot is free once the frame has been
            // enqueued. Releasing it here (instead of never) is what prevents the historical
            // 64-packet stall.
            release_packet_slot(&self.ctx);
            offset += n as u64;
            self.index_io = offset;

            if n == 0 || offset >= self.file_size {
                break;
            }
            tokio::task::yield_now().await;
        }
        true
    }

    fn handle_file_data(&mut self, payload: &[u8]) -> bool {
        let Ok(pld) = TransferPayload::decode_64byte_prefix(payload) else {
            self.open_file.take();
            return false;
        };
        let rest = &payload[PAYLOAD_PREFIX_RESERVE..];
        let comp_len = pld.compress_size as usize;
        if comp_len > rest.len() || (pld.uncompress_size as usize) > MAX_SIZE_IOBUF {
            self.open_file.take();
            return false;
        }

        let clear: std::borrow::Cow<'_, [u8]> = if comp_len == 0 {
            std::borrow::Cow::Borrowed(&[])
        } else if pld.compress_type == CompressType::Lz4 as u8 {
            match decompress_chunk(
                CompressType::from(pld.compress_type),
                &rest[..comp_len],
                pld.uncompress_size as usize,
            ) {
                Ok(v) => std::borrow::Cow::Owned(v),
                Err(_) => {
                    self.open_file.take();
                    return false;
                }
            }
        } else {
            std::borrow::Cow::Borrowed(&rest[..comp_len])
        };

        if clear.len() != pld.uncompress_size as usize {
            self.open_file.take();
            return false;
        }

        if let Some(ref mut file) = self.open_file {
            if !clear.is_empty() {
                if let Err(e) = file
                    .seek(SeekFrom::Start(pld.index))
                    .and_then(|_| file.write_all(&clear))
                {
                    // `ProcressFileIO` failure is handled locally: close, print the summary and
                    // finish; upstream does not send an extra `FILE_FINISH` to the master
                    // (`transfer.cpp:338-343`).
                    self.last_errno = e.raw_os_error();
                    self.open_file.take();
                    self.emit_summary();
                    self.ctx.finish();
                    return false;
                }
            }
        } else {
            return false;
        }

        self.index_io += clear.len() as u64;
        if self.index_io >= self.file_size || pld.uncompress_size == 0 {
            if let Some(f) = self.open_file.take() {
                let _ = f.sync_data();
                if self.config.hold_timestamp && self.config.mtime > 0 {
                    let at_ns = if self.config.atime > 0 {
                        self.config.atime
                    } else {
                        self.config.mtime
                    };
                    let times = fs::FileTimes::new()
                        .set_accessed(UNIX_EPOCH + Duration::from_nanos(at_ns))
                        .set_modified(UNIX_EPOCH + Duration::from_nanos(self.config.mtime));
                    let _ = f.set_times(times);
                }
                drop(f);
            }
            self.file_cnt += 1;
            self.dir_size += self.index_io;
            self.ctx.send_peer(HdcCommand::FileFinish as u16, vec![1u8]);
        }
        true
    }

    fn handle_file_finish(&mut self, payload: &[u8]) -> bool {
        let count = payload.first().copied().unwrap_or(0);
        if count > 0 {
            self.open_file.take();
            if self.master {
                // Master only advances the directory queue / acknowledges; file counting is
                // done by the slave (`file.cpp:664-685` vs `file.cpp:355-362`).
                if self.is_dir && !self.task_queue.is_empty() {
                    return self.open_next_master_from_queue();
                }
            }
            self.ctx
                .send_peer(HdcCommand::FileFinish as u16, vec![count - 1]);
            return true;
        }
        self.emit_summary();
        self.ctx.finish();
        false
    }

    fn emit_summary(&self) {
        let start = if self.file_cnt > 1 {
            self.transfer_dir_begin.or(self.transfer_begin)
        } else {
            self.transfer_begin
        };
        let elapsed_ms = start
            .map(|t| t.elapsed().as_millis().max(1) as u64)
            .unwrap_or(1);
        let total_size = if self.file_cnt > 1 {
            self.dir_size
        } else {
            self.index_io
        };
        let rate = total_size as f64 / elapsed_ms as f64;
        // `file.cpp:371`: success when the transfer completed OR no error was recorded.
        if self.index_io >= self.file_size || self.last_errno.is_none() {
            self.ctx.echo(
                MessageLevel::Ok,
                format!(
                    "FileTransfer finish, Size:{}, File count = {}, time:{}ms rate:{:.2}kB/s",
                    total_size, self.file_cnt, elapsed_ms, rate
                ),
            );
        } else {
            let reason = self
                .last_errno
                .map(|e| io_error_text(&std::io::Error::from_raw_os_error(e)))
                .unwrap_or_else(|| "I/O error".to_string());
            self.ctx.echo(
                MessageLevel::Fail,
                format!(
                    "Transfer Stop at:{}/{}(Bytes), Reason: {}",
                    self.index_io, self.file_size, reason
                ),
            );
        }
    }

    fn reset_io_state(&mut self) {
        self.index_io = 0;
        self.last_errno = None;
    }

    fn resolve_bundle_root(&self, bundle: &str) -> Option<PathBuf> {
        let primary = self.ctx.sandbox_root_dir.join(bundle);
        if primary.exists() {
            return Some(primary);
        }
        let debug_base = Path::new(DEBUG_BUNDLE_PATH);
        if self.ctx.sandbox_root_dir.starts_with(debug_base) {
            if let Ok(entries) = fs::read_dir(debug_base) {
                let mut uids: Vec<u32> = entries
                    .filter_map(|e| e.ok())
                    .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
                    .collect();
                uids.sort_unstable();
                for uid in uids {
                    let candidate = debug_base
                        .join(uid.to_string())
                        .join("debug_hap")
                        .join(bundle);
                    if candidate.exists() {
                        return Some(candidate);
                    }
                }
            }
        }
        None
    }

    fn is_valid_bundle_path(&self, bundle: &str) -> bool {
        check_bundle_name(bundle) && self.resolve_bundle_root(bundle).is_some()
    }

    fn strip_sandbox_prefix(&self, s: &str) -> String {
        if !self.ctx.is_daemon || self.bundle_name.is_empty() {
            return s.to_string();
        }
        let prefix = self
            .resolve_bundle_root(&self.bundle_name)
            .unwrap_or_else(|| self.ctx.sandbox_root_dir.join(&self.bundle_name));
        let pstr = format!("{}/", prefix.display());
        s.strip_prefix(&pstr).unwrap_or(s).to_string()
    }

    fn resolve_sandbox_master_path(&self, input: &str) -> std::result::Result<PathBuf, String> {
        if !check_path_traversal(input) {
            return Err(format!(
                "[E005102] Remote path: {input} is invalid, path traversal detected."
            ));
        }
        let app_root = self
            .resolve_bundle_root(&self.bundle_name)
            .unwrap_or_else(|| self.ctx.sandbox_root_dir.join(&self.bundle_name));
        let combined = app_root.join(input.trim_start_matches('/'));
        let simplified = path_simplify_pb(&combined);
        let app_canon = fs::canonicalize(&app_root).unwrap_or(app_root.clone());
        if !simplified.starts_with(&app_canon) && !simplified.starts_with(&app_root) {
            return Err(format!(
                "[E005102] Remote path: {input} is invalid, no such file/directory or it's out of the application directory."
            ));
        }
        Ok(simplified)
    }

    fn collect_dir_recursive(&mut self, dir: &Path, rel_dir: &str) {
        if let Ok(meta) = fs::metadata(dir) {
            self.dir_modes.push(metadata_file_mode(&meta, dir, rel_dir));
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut items: Vec<_> = entries.filter_map(|e| e.ok()).collect();
        items.sort_by_key(|e| e.file_name());
        for entry in items {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "." || name == ".." {
                continue;
            }
            let full = entry.path();
            let rel = format!("{rel_dir}/{name}");
            let Ok(ftype) = entry.file_type() else {
                continue;
            };
            if ftype.is_dir() {
                self.collect_dir_recursive(&full, &rel);
            } else if ftype.is_file() {
                self.task_queue.push(QueueItem {
                    rel_name: rel,
                    abs_path: full,
                });
            }
        }
    }
}

/// Encodes one `CMD_FILE_DATA` / `CMD_APP_DATA` packet with 64-byte `TransferPayload` prefix
/// and optional LZ4 compression.
pub fn build_data_packet(index: u64, requested_compress: u8, data: &[u8]) -> Vec<u8> {
    let (compress_type, body): (u8, std::borrow::Cow<'_, [u8]>) =
        if !data.is_empty() && requested_compress == CompressType::Lz4 as u8 {
            let (ct, enc) = compress_chunk(data);
            (ct as u8, std::borrow::Cow::Owned(enc))
        } else {
            (CompressType::None as u8, std::borrow::Cow::Borrowed(data))
        };
    let header = TransferPayload {
        index,
        compress_type,
        compress_size: body.len() as u32,
        uncompress_size: data.len() as u32,
    };
    let prefix = header
        .encode_64byte_prefix()
        .unwrap_or([0u8; PAYLOAD_PREFIX_RESERVE]);
    let mut pkt = Vec::with_capacity(PAYLOAD_PREFIX_RESERVE + body.len());
    pkt.extend_from_slice(&prefix);
    pkt.extend_from_slice(&body);
    pkt
}

pub fn resolve_relative(cwd: &str, path: &str) -> String {
    if path.is_empty() || cwd.is_empty() {
        return path.to_string();
    }
    let pb = Path::new(path);
    if pb.is_absolute() {
        return path.to_string();
    }
    let trimmed_cwd = cwd.trim_end_matches(['/', '\\']);
    if trimmed_cwd.is_empty() {
        path.to_string()
    } else {
        format!("{trimmed_cwd}{sep}{path}", sep = std::path::MAIN_SEPARATOR)
    }
}

pub fn path_simplify_str(input: &str) -> String {
    let mut names: Vec<&str> = Vec::new();
    for group in input.split(['/', '\\']) {
        if group.is_empty() || group == "." {
            continue;
        }
        if group == ".." {
            if !names.is_empty() {
                names.pop();
            }
        } else {
            names.push(group);
        }
    }
    if names.is_empty() {
        return "/".to_string();
    }
    let mut out = String::new();
    for name in names {
        out.push('/');
        out.push_str(name);
    }
    out
}

pub fn path_simplify_pb(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(c) => out.push(c),
        }
    }
    out
}

pub fn contains_blacklisted(path: &str) -> bool {
    let norm = path_simplify_str(path);
    BLACKLIST_PATHS.iter().any(|b| norm.contains(b))
}

/// Removes Rust's `(os error N)` suffix so messages match `uv_strerror_r` output.
pub fn io_error_text(err: &std::io::Error) -> String {
    let text = err.to_string();
    if let Some(pos) = text.rfind(" (os error ") {
        text[..pos].to_string()
    } else {
        text
    }
}

fn normalize_sep(s: &str) -> String {
    s.replace('\\', "/")
}

fn system_time_to_ns(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().saturating_mul(HDC_TIME_CONVERT_BASE) + u64::from(d.subsec_nanos()))
        .unwrap_or(0)
}

fn metadata_times_ns(meta: &fs::Metadata) -> (u64, u64) {
    let at = meta.accessed().map(system_time_to_ns).unwrap_or(0);
    let mt = meta.modified().map(system_time_to_ns).unwrap_or(0);
    (at, mt)
}

/// Upstream `-sync` predicate: `(uint64_t)st_mtim.tv_sec >= transferConfig.mtime`
/// (`file.cpp:556`). Note the units mismatch is intentional.
pub fn sync_target_is_newer(dst_mtime_ns: u64, config_mtime: u64) -> bool {
    (dst_mtime_ns / HDC_TIME_CONVERT_BASE) >= config_mtime
}

/// Reads SELinux label (`security.selinux`) via `lgetxattr` on Linux/OpenHarmony.
pub fn read_selinux_context(path: &Path) -> String {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return String::new();
        };
        let mut buf = [0u8; 512];
        // SAFETY: `c_path` and attribute name are valid NUL-terminated C strings; `buf` is caller-owned.
        let n = unsafe {
            libc::lgetxattr(
                c_path.as_ptr(),
                b"security.selinux\0".as_ptr() as *const libc::c_char,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        if n > 0 {
            let slice = &buf[..(n as usize).min(buf.len())];
            return String::from_utf8_lossy(slice)
                .trim_end_matches('\0')
                .to_string();
        }
        String::new()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        String::new()
    }
}

/// Writes SELinux label (`security.selinux`) via `lsetxattr` on Linux/OpenHarmony (best effort).
pub fn write_selinux_context(path: &Path, context: &str) {
    #[cfg(target_os = "linux")]
    {
        if context.is_empty() {
            return;
        }
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return;
        };
        let mut val = context.as_bytes().to_vec();
        if !val.ends_with(&[0]) {
            val.push(0);
        }
        // SAFETY: `c_path` and attribute name are NUL-terminated; `val` buffer length matches `val.len()`.
        unsafe {
            let _ = libc::lsetxattr(
                c_path.as_ptr(),
                b"security.selinux\0".as_ptr() as *const libc::c_char,
                val.as_ptr() as *const libc::c_void,
                val.len(),
                0,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (path, context);
    }
}

fn metadata_file_mode(meta: &fs::Metadata, path: &Path, full_name: &str) -> FileMode {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        FileMode {
            perm: meta.mode() as u64,
            u_id: meta.uid() as u64,
            g_id: meta.gid() as u64,
            context: read_selinux_context(path),
            full_name: full_name.to_string(),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (meta, path);
        FileMode {
            perm: 0o644,
            full_name: full_name.to_string(),
            ..Default::default()
        }
    }
}

/// Applies `-m` metadata: mode, ownership (best effort; usually root-only), SELinux xattr,
/// and the optional platform hook.
pub fn apply_file_mode(ctx: &TaskContext, path: &Path, mode: &FileMode) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if mode.perm > 0 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode.perm as u32));
        }
        // C++ always calls chown() (`transfer.cpp:582-583,856-857`); ignore failures such as
        // EPERM for unprivileged hosts.
        let _ = std::os::unix::fs::chown(path, Some(mode.u_id as u32), Some(mode.g_id as u32));
    }
    write_selinux_context(path, &mode.context);
    if let Some(ref hook) = ctx.file_mode_hook {
        hook.apply(path, mode);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::TaskEvent;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn ctx(is_daemon: bool) -> (TaskContext, mpsc::UnboundedReceiver<TaskEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut ctx = TaskContext::host_default(7, 9, true, tx);
        ctx.is_daemon = is_daemon;
        (ctx, rx)
    }

    #[test]
    fn transfer_option_parser_matches_cpp_argv_rules() {
        let (c, _rx) = ctx(false);
        let task = TransferTask::new(c);
        let p = task
            .parse_master_params(&[
                "send".into(),
                "-z".into(),
                "-sync".into(),
                "-a".into(),
                "-m".into(),
                "a".into(),
                "b".into(),
            ])
            .unwrap();
        assert_eq!(p.local_path, "a");
        assert_eq!(p.remote_path, "b");
        assert!(p.file_mode_sync);
        assert!(!p.sandbox_mode);
        assert_eq!(p.config.compress_type, CompressType::Lz4 as u8);
        assert!(p.config.update_if_new && p.config.hold_timestamp);

        // Upstream always takes the last two raw argv tokens.
        let p = task
            .parse_master_params(&["a".into(), "b".into(), "-z".into()])
            .unwrap();
        assert_eq!(p.local_path, "b");
        assert_eq!(p.remote_path, "-z");

        // `-cwd <dir>` and `remote` are consumed option tokens.
        let p = task
            .parse_master_params(&[
                "remote".into(),
                "-cwd".into(),
                "/tmp".into(),
                "-z".into(),
                "a".into(),
                "b".into(),
            ])
            .unwrap();
        assert_eq!(p.config.client_cwd, "/tmp");
        assert_eq!(p.local_path, "a");
        assert_eq!(p.remote_path, "b");

        // Trailing `-cwd` without operand is ignored (no operand consumed).
        let p = task.parse_master_params(&["-cwd".into()]).unwrap();
        assert!(p.single_path);
        assert_eq!(p.local_path, "-cwd");

        assert_eq!(
            task.parse_master_params(&["-x".into(), "a".into(), "b".into()])
                .unwrap_err(),
            "Unknown file option: -x"
        );
        assert!(
            task.parse_master_params(&["-z".into(), "a".into()])
                .unwrap()
                .single_path
        );
    }

    #[test]
    fn sandbox_single_path_and_usage_text_follow_server_or_daemon() {
        let (c, _rx) = ctx(false);
        let host = TransferTask::new(c);
        let p = host
            .parse_master_params(&["-b".into(), "com.x".into(), "a".into()])
            .unwrap();
        assert_eq!(p.local_path, "a");
        assert_eq!(p.remote_path, ".");
        assert!(p.sandbox_mode);
        // Host (`serverOrDaemon == true`) prints the send usage.
        assert!(host
            .parse_master_params(&["-b".into()])
            .unwrap_err()
            .contains("Usage: hdc file send"));

        let (c, _rx) = ctx(true);
        let daemon = TransferTask::new(c);
        // Daemon (`serverOrDaemon == false`) prints the recv usage.
        assert!(daemon
            .parse_master_params(&["-b".into()])
            .unwrap_err()
            .contains("Usage: hdc file recv"));
    }

    #[test]
    fn blacklist_is_checked_after_absolute_simplification() {
        assert!(contains_blacklisted("/data/service/el1/public/hdc/x"));
        assert!(contains_blacklisted("data/service/el1/public/hdc/x"));
        assert!(contains_blacklisted(
            "./data/service/el2/public/hdc_service/x"
        ));
        assert!(contains_blacklisted("../../data/service/el1/public/hdc/x"));
        assert!(!contains_blacklisted("/data/local/tmp/x"));
        assert_eq!(path_simplify_str("a/./b/../c"), "/a/c");
    }

    #[test]
    fn zero_byte_file_still_emits_one_data_packet() {
        let pkt = build_data_packet(0, CompressType::None as u8, &[]);
        assert_eq!(pkt.len(), PAYLOAD_PREFIX_RESERVE);
        let pld = TransferPayload::decode_64byte_prefix(&pkt).unwrap();
        assert_eq!(pld.index, 0);
        assert_eq!(pld.compress_size, 0);
        assert_eq!(pld.uncompress_size, 0);
    }

    #[test]
    fn lz4_falls_back_to_none_for_incompressible_data() {
        let mut state = 0x1234_5678u32;
        let data: Vec<u8> = (0..4096)
            .map(|_| {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                (state >> 24) as u8
            })
            .collect();
        let pkt = build_data_packet(7, CompressType::Lz4 as u8, &data);
        let pld = TransferPayload::decode_64byte_prefix(&pkt).unwrap();
        assert_eq!(pld.compress_type, CompressType::None as u8);
        assert_eq!(pld.index, 7);
        assert_eq!(pld.compress_size, data.len() as u32);
        assert_eq!(pld.uncompress_size, data.len() as u32);
        assert_eq!(&pkt[PAYLOAD_PREFIX_RESERVE..], data.as_slice());
    }

    #[tokio::test]
    async fn empty_directory_is_rejected_with_upstream_message() {
        let dir = tempfile::tempdir().unwrap();
        let (c, mut rx) = ctx(false);
        let mut task = TransferTask::new(c);
        let cmd = format!("send {} {}", dir.path().display(), "/tmp/out");
        assert!(!task.begin_transfer(&cmd));
        let mut seen = false;
        while let Ok(ev) = rx.try_recv() {
            if let TaskEvent::Echo { level, msg } = ev {
                if level == MessageLevel::Fail {
                    assert!(msg.contains("source folder is empty"));
                    seen = true;
                }
            }
        }
        assert!(seen);
    }

    #[test]
    fn sync_predicate_matches_upstream_units() {
        let sec = HDC_TIME_CONVERT_BASE;
        assert!(sync_target_is_newer(0, 0));
        assert!(sync_target_is_newer(1_700_000_000 * sec, 0));
        assert!(sync_target_is_newer(100 * sec, 100));
        assert!(sync_target_is_newer(101 * sec, 100));
        assert!(!sync_target_is_newer(99 * sec, 100));
        assert!(!sync_target_is_newer(
            1_700_000_000 * sec,
            1_700_000_000 * sec
        ));
    }

    #[test]
    fn master_records_mtime_only_with_dash_a() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("src.bin");
        std::fs::write(&f, b"x").unwrap();
        let (c, _rx) = ctx(false);
        let mut task = TransferTask::new(c);
        assert!(task.begin_transfer(&format!("send -sync {} /tmp/dst", f.display())));
        assert_eq!(
            task.config.mtime, 0,
            "-sync without -a must not record mtime"
        );

        let (c, _rx) = ctx(false);
        let mut task = TransferTask::new(c);
        assert!(task.begin_transfer(&format!("send -a {} /tmp/dst", f.display())));
        assert!(task.config.mtime > 0, "-a must record mtime");
    }

    #[tokio::test]
    async fn two_hundred_packet_stream_releases_all_slots() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("large.bin");
        std::fs::write(&src, vec![0x5au8; 10 * 1024 * 1024]).unwrap();
        let (c, mut rx) = ctx(false);
        let counter = Arc::new(AtomicUsize::new(0));
        let mut c = c;
        c.queued_packages = Some(Arc::clone(&counter));
        let mut task = TransferTask::new(c);
        assert!(task.begin_transfer(&format!(
            "send {} {}",
            src.display(),
            dir.path().join("large.out").display()
        )));
        let flags = FeatureFlagsUnion {
            huge_buf: false,
            compress_lz4: false,
            sandbox_support: true,
        };
        let finished = tokio::time::timeout(
            Duration::from_secs(20),
            task.handle_file_begin(&flags.encode()),
        )
        .await
        .expect("stream stalled on queued_packages");
        assert!(finished);
        assert_eq!(counter.load(Ordering::Relaxed), 0);

        let mut data_packets = 0usize;
        while let Ok(ev) = rx.try_recv() {
            if let TaskEvent::SendPeer { command, .. } = ev {
                if command == HdcCommand::FileData as u16 {
                    data_packets += 1;
                }
            }
        }
        assert!(data_packets > 200, "data_packets={data_packets}");
    }

    #[test]
    fn summary_prints_success_when_no_error_even_if_short() {
        let (c, mut rx) = ctx(false);
        let mut task = TransferTask::new(c);
        task.file_size = 100;
        task.index_io = 10;
        task.file_cnt = 1;
        task.emit_summary();
        match rx.try_recv() {
            Ok(TaskEvent::Echo { level, msg }) => {
                assert_eq!(level, MessageLevel::Ok);
                assert!(msg.starts_with("FileTransfer finish"));
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }

    struct RecordingHook {
        seen: std::sync::Mutex<Vec<(PathBuf, u64, u64, String)>>,
    }
    impl crate::tasks::FileModeHook for RecordingHook {
        fn apply(&self, path: &Path, mode: &FileMode) {
            self.seen.lock().unwrap().push((
                path.to_path_buf(),
                mode.u_id,
                mode.g_id,
                mode.context.clone(),
            ));
        }
    }

    #[test]
    fn mode_apply_invokes_platform_hook() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let hook = Arc::new(RecordingHook {
            seen: std::sync::Mutex::new(Vec::new()),
        });
        let (mut c, _rx) = ctx(false);
        c.file_mode_hook = Some(hook.clone());
        let mode = FileMode {
            perm: 0o640,
            u_id: 1234,
            g_id: 5678,
            context: "u:object_r:test:s0".to_string(),
            full_name: "f".to_string(),
        };
        apply_file_mode(&c, &file, &mode);
        let seen = hook.seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, file);
        assert_eq!((seen[0].1, seen[0].2), (1234, 5678));
        assert_eq!(seen[0].3, "u:object_r:test:s0");
    }
}
