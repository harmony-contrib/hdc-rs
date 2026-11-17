//! Server command recording (`OHOS_HDC_CMD_RECORD`) and rolling log archive helpers.

use flate2::write::GzEncoder;
use flate2::Compression;
use hdc_proto::constants::{
    CMD_LOG_COMPRESS_FILE_NAME_PREFIX, CMD_LOG_COMPRESS_FILE_NAME_SUFFIX, CMD_LOG_DIR_NAME,
    CMD_LOG_FILE_NAME,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_CMD_LOG_FILE_SIZE: u64 = 50 * 1024 * 1024;
pub const MAX_COMPRESS_LOG_FILE_COUNT: usize = 47;

/// Records server commands when `OHOS_HDC_CMD_RECORD=1` (`src/common/server_cmd_log.cpp`).
pub struct ServerCmdLogger {
    enabled: bool,
    dir: PathBuf,
    lock: Mutex<()>,
}

impl ServerCmdLogger {
    pub fn new(enabled: bool, tmp_dir: &Path) -> Self {
        let dir = tmp_dir.join(CMD_LOG_DIR_NAME);
        if enabled {
            let _ = fs::create_dir_all(&dir);
        }
        Self {
            enabled,
            dir,
            lock: Mutex::new(()),
        }
    }

    pub fn format_line(target_session_id: u32, cmd_str: &str) -> String {
        let ts = format_timestamp_compact();
        format!("[{ts}] {target_session_id} {cmd_str}\n")
    }

    pub fn record(&self, target_session_id: u32, cmd_str: &str) {
        if !self.enabled {
            return;
        }
        let line = Self::format_line(target_session_id, cmd_str);
        let _guard = self.lock.lock();
        let _ = fs::create_dir_all(&self.dir);
        let log_path = self.dir.join(CMD_LOG_FILE_NAME);
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&log_path) {
            let _ = file.write_all(line.as_bytes());
        }
        if let Ok(meta) = fs::metadata(&log_path) {
            if meta.len() >= MAX_CMD_LOG_FILE_SIZE {
                self.rotate_and_compress(&log_path);
            }
        }
    }

    fn rotate_and_compress(&self, log_path: &Path) {
        let ts = format_timestamp_compact();
        let archive_name = format!(
            "{CMD_LOG_COMPRESS_FILE_NAME_PREFIX}{ts}.log{CMD_LOG_COMPRESS_FILE_NAME_SUFFIX}"
        );
        let archive_path = self.dir.join(archive_name);
        if let Ok(out_file) = fs::File::create(&archive_path) {
            let gz = GzEncoder::new(out_file, Compression::default());
            let mut tar = tar::Builder::new(gz);
            let _ = tar.append_path_with_name(log_path, CMD_LOG_FILE_NAME);
            let _ = tar.finish();
            let _ = fs::remove_file(log_path);
        }
        self.prune_old_archives();
    }

    fn prune_old_archives(&self) {
        let Ok(entries) = fs::read_dir(&self.dir) else {
            return;
        };
        let mut archives: Vec<_> = entries
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .ends_with(CMD_LOG_COMPRESS_FILE_NAME_SUFFIX)
            })
            .collect();
        if archives.len() <= MAX_COMPRESS_LOG_FILE_COUNT {
            return;
        }
        archives.sort_by_key(|e| {
            e.metadata()
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH)
        });
        let remove_cnt = archives.len() - MAX_COMPRESS_LOG_FILE_COUNT;
        for entry in archives.into_iter().take(remove_cnt) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

pub fn format_timestamp_compact() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let millis = dur.subsec_millis();
    format!("{secs:014}-{millis:03}")
}
