//! Server runtime logging (`hdc.log`, `.hdc.cache.log`, `hdc-%Y%m%d-%H%M%S.log.tgz`),
//! subserver log rotation (`-L` / `OHOS_HDC_SUBSERVER_LOG_FILE`), and server command
//! recording (`OHOS_HDC_CMD_RECORD`), matching `src/common/base.cpp` and `server_cmd_log.cpp`.

use crate::config::LogLevel;
use flate2::write::GzEncoder;
use flate2::Compression;
use hdc_proto::constants::{
    CMD_LOG_COMPRESS_FILE_NAME_PREFIX, CMD_LOG_COMPRESS_FILE_NAME_SUFFIX, CMD_LOG_DIR_NAME,
    CMD_LOG_FILE_NAME, LOG_CACHE_NAME, LOG_COMPRESS_SUFFIX, LOG_FILE_NAME, LOG_FILE_NAME_PREFIX,
    MAX_LOG_DIR_SIZE, MAX_LOG_FILE_COUNT, MAX_LOG_FILE_SIZE, SUBSERVER_LOG_FILE_PREFIX,
};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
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

/// Configurations controlling `hdc.log` / subserver log persistence and `.tgz` rolling.
#[derive(Debug, Clone)]
pub struct ServerLogConfig {
    pub tmp_dir: PathBuf,
    pub log_file_name: String,
    pub is_subserver: bool,
    pub max_file_size: u64,
    pub max_file_count: usize,
    pub max_dir_size: u64,
    pub subserver_file_limit: usize,
}

impl Default for ServerLogConfig {
    fn default() -> Self {
        Self {
            tmp_dir: std::env::temp_dir(),
            log_file_name: LOG_FILE_NAME.to_string(),
            is_subserver: false,
            max_file_size: MAX_LOG_FILE_SIZE,
            max_file_count: usize::from(MAX_LOG_FILE_COUNT),
            max_dir_size: MAX_LOG_DIR_SIZE,
            subserver_file_limit: 0,
        }
    }
}

/// Manages real-time `hdc.log`, temporary `.hdc.cache.log` buffering while compressing,
/// startup rename (`hdc-%Y%m%d-%H%M%S%03d.log` -> `.log.tgz`), and `OHOS_HDC_LOG_LIMIT` pruning.
pub struct ServerLogWriter {
    cfg: ServerLogConfig,
    rolling: AtomicBool,
    io_lock: Mutex<()>,
    roll_lock: Mutex<()>,
}

impl ServerLogWriter {
    /// Creates a new `ServerLogWriter`, rolling any pre-existing `hdc.log` from an earlier
    /// server session into `hdc-<timestamp>.log.tgz` (`Base::CompressLog` / server restart rule).
    pub fn open_and_roll_startup(cfg: ServerLogConfig) -> Arc<Self> {
        let _ = fs::create_dir_all(&cfg.tmp_dir);
        let writer = Arc::new(Self {
            cfg,
            rolling: AtomicBool::new(false),
            io_lock: Mutex::new(()),
            roll_lock: Mutex::new(()),
        });
        if writer.cfg.is_subserver {
            writer.prune_subserver_logs();
        } else {
            writer.roll_existing_if_nonempty();
        }
        writer
    }

    pub fn log_path(&self) -> PathBuf {
        self.cfg.tmp_dir.join(&self.cfg.log_file_name)
    }

    pub fn cache_path(&self) -> PathBuf {
        self.cfg.tmp_dir.join(LOG_CACHE_NAME)
    }

    /// Formats a structured HDC log line matching `[I][YYYY-MM-DD HH:MM:SS.mmm][pid] msg`.
    pub fn format_log_entry(level_tag: char, target: &str, message: &str) -> String {
        let ts = format_human_timestamp();
        let pid = std::process::id();
        if target.is_empty() {
            format!("[{level_tag}][{ts}][{pid}] {message}\n")
        } else {
            format!("[{level_tag}][{ts}][{pid}][{target}] {message}\n")
        }
    }

    /// Appends a pre-formatted line to `hdc.log` (or `.hdc.cache.log` if a `.tgz` roll is in progress)
    /// and triggers rolling compression when `hdc.log` reaches `max_file_size`.
    pub fn write_raw_line(&self, line: &str) {
        let mut need_roll = false;
        {
            let _guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
            let _ = fs::create_dir_all(&self.cfg.tmp_dir);
            let target = if !self.cfg.is_subserver && self.rolling.load(Ordering::Acquire) {
                self.cache_path()
            } else {
                self.log_path()
            };
            if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&target) {
                let _ = file.write_all(line.as_bytes());
            }
            if !self.cfg.is_subserver && !self.rolling.load(Ordering::Relaxed) {
                if let Ok(meta) = fs::metadata(self.log_path()) {
                    if meta.len() >= self.cfg.max_file_size {
                        need_roll = true;
                    }
                }
            }
        }
        if need_roll {
            self.roll_existing_if_nonempty();
        }
    }

    pub fn log_line(&self, level_tag: char, target: &str, message: &str) {
        let formatted = Self::format_log_entry(level_tag, target, message);
        self.write_raw_line(&formatted);
    }

    /// Rolls `hdc.log` -> `hdc-%Y%m%d-%H%M%S%03d.log` -> `hdc-%Y%m%d-%H%M%S%03d.log.tgz`,
    /// buffers concurrent logs into `.hdc.cache.log`, then flushes `.hdc.cache.log` into the
    /// fresh `hdc.log` and prunes excess `.log.tgz` archives.
    pub fn roll_existing_if_nonempty(&self) {
        if self.cfg.is_subserver {
            return;
        }
        let _roll_guard = self.roll_lock.lock().unwrap_or_else(|e| e.into_inner());
        let main_path = self.log_path();
        let cache_path = self.cache_path();

        let staged_path = {
            let _io_guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
            // Merge any leftover `.hdc.cache.log` from an interrupted prior run first.
            if cache_path.exists() {
                if let Ok(cached_bytes) = fs::read(&cache_path) {
                    if !cached_bytes.is_empty() {
                        if let Ok(mut f) =
                            OpenOptions::new().create(true).append(true).open(&main_path)
                        {
                            let _ = f.write_all(&cached_bytes);
                        }
                    }
                }
                let _ = fs::remove_file(&cache_path);
            }

            let has_data = fs::metadata(&main_path)
                .map(|m| m.len() > 0)
                .unwrap_or(false);
            if !has_data {
                return;
            }

            self.rolling.store(true, Ordering::Release);
            let ts = format_roll_timestamp();
            let mut candidate = self
                .cfg
                .tmp_dir
                .join(format!("{LOG_FILE_NAME_PREFIX}{ts}.log"));
            let mut seq = 1u32;
            while candidate.exists()
                || self
                    .cfg
                    .tmp_dir
                    .join(format!("{LOG_FILE_NAME_PREFIX}{ts}-{seq}{LOG_COMPRESS_SUFFIX}"))
                    .exists()
            {
                candidate = self
                    .cfg
                    .tmp_dir
                    .join(format!("{LOG_FILE_NAME_PREFIX}{ts}-{seq}.log"));
                seq += 1;
            }
            if fs::rename(&main_path, &candidate).is_err() {
                self.rolling.store(false, Ordering::Release);
                return;
            }
            // Touch fresh `hdc.log` immediately so external readers always see it.
            let _ = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&main_path);
            candidate
        };

        // Compress staged `hdc-<ts>.log` into `hdc-<ts>.log.tgz` outside `io_lock` so
        // concurrent loggers continue writing cleanly into `.hdc.cache.log`.
        let stem = staged_path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "hdc.log".to_string());
        let tgz_path = PathBuf::from(format!("{}.tgz", staged_path.display()));
        if let Ok(out_file) = fs::File::create(&tgz_path) {
            let gz = GzEncoder::new(out_file, Compression::default());
            let mut tar = tar::Builder::new(gz);
            let _ = tar.append_path_with_name(&staged_path, &stem);
            let _ = tar.finish();
            let _ = fs::remove_file(&staged_path);
        }

        // Flush `.hdc.cache.log` accumulated during compression into the new `hdc.log`.
        {
            let _io_guard = self.io_lock.lock().unwrap_or_else(|e| e.into_inner());
            if cache_path.exists() {
                if let Ok(cached_bytes) = fs::read(&cache_path) {
                    if !cached_bytes.is_empty() {
                        if let Ok(mut f) =
                            OpenOptions::new().create(true).append(true).open(&main_path)
                        {
                            let _ = f.write_all(&cached_bytes);
                        }
                    }
                }
                let _ = fs::remove_file(&cache_path);
            }
            self.rolling.store(false, Ordering::Release);
        }

        self.prune_server_archives();
    }

    fn prune_server_archives(&self) {
        let Ok(entries) = fs::read_dir(&self.cfg.tmp_dir) else {
            return;
        };
        let mut archives: Vec<(PathBuf, SystemTime, u64)> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if !name.starts_with(LOG_FILE_NAME_PREFIX) || !name.ends_with(LOG_COMPRESS_SUFFIX) {
                    return None;
                }
                let meta = e.metadata().ok()?;
                let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                Some((e.path(), mtime, meta.len()))
            })
            .collect();

        archives.sort_by_key(|(_, mtime, _)| *mtime);

        let mut total_bytes: u64 = archives.iter().map(|(_, _, sz)| *sz).sum();
        let mut remaining = archives.len();
        let max_cnt = self.cfg.max_file_count.max(1);

        for (path, _, sz) in archives {
            if remaining <= max_cnt && total_bytes <= self.cfg.max_dir_size {
                break;
            }
            if fs::remove_file(&path).is_ok() {
                remaining = remaining.saturating_sub(1);
                total_bytes = total_bytes.saturating_sub(sz);
            }
        }
    }

    fn prune_subserver_logs(&self) {
        if self.cfg.subserver_file_limit == 0 {
            return;
        }
        let Ok(entries) = fs::read_dir(&self.cfg.tmp_dir) else {
            return;
        };
        let mut files: Vec<(PathBuf, SystemTime)> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if !name.starts_with(SUBSERVER_LOG_FILE_PREFIX) || !name.ends_with(".log") {
                    return None;
                }
                let mtime = e.metadata().ok()?.modified().unwrap_or(UNIX_EPOCH);
                Some((e.path(), mtime))
            })
            .collect();
        if files.len() < self.cfg.subserver_file_limit {
            return;
        }
        files.sort_by_key(|(_, m)| *m);
        let remove_cnt = (files.len() + 1).saturating_sub(self.cfg.subserver_file_limit);
        for (path, _) in files.into_iter().take(remove_cnt) {
            let _ = fs::remove_file(path);
        }
    }
}

/// Global multiplexed `log::Log` router feeding both optional console stderr and the active
/// `ServerLogWriter` (`hdc.log` / subserver log).
pub struct GlobalHdcLogger {
    console_max_level: AtomicU8,
    file_max_level: AtomicU8,
    writer: RwLock<Option<Arc<ServerLogWriter>>>,
}

impl GlobalHdcLogger {
    fn instance() -> &'static Self {
        static INSTANCE: OnceLock<GlobalHdcLogger> = OnceLock::new();
        INSTANCE.get_or_init(|| GlobalHdcLogger {
            console_max_level: AtomicU8::new(0),
            file_max_level: AtomicU8::new(LogLevel::Info as u8),
            writer: RwLock::new(None),
        })
    }

    pub fn install(console_level: LogLevel, file_level: LogLevel) {
        let inst = Self::instance();
        inst.console_max_level
            .store(console_level as u8, Ordering::Relaxed);
        inst.file_max_level
            .store(file_level as u8, Ordering::Relaxed);
        let _ = log::set_logger(inst);
        log::set_max_level(log::LevelFilter::Trace);
    }

    pub fn attach_writer(writer: Option<Arc<ServerLogWriter>>, file_level: LogLevel) {
        let inst = Self::instance();
        inst.file_max_level
            .store(file_level as u8, Ordering::Relaxed);
        if let Ok(mut guard) = inst.writer.write() {
            *guard = writer;
        }
        let _ = log::set_logger(inst);
        log::set_max_level(log::LevelFilter::Trace);
    }
}

fn map_record_to_hdc_level(level: log::Level) -> (u8, char) {
    match level {
        log::Level::Error => (LogLevel::Fatal as u8, 'F'),
        log::Level::Warn => (LogLevel::Warn as u8, 'W'),
        log::Level::Info => (LogLevel::Info as u8, 'I'),
        log::Level::Debug => (LogLevel::Debug as u8, 'D'),
        log::Level::Trace => (LogLevel::All as u8, 'D'),
    }
}

impl log::Log for GlobalHdcLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        let (req, _) = map_record_to_hdc_level(metadata.level());
        let c_max = self.console_max_level.load(Ordering::Relaxed);
        let f_max = self.file_max_level.load(Ordering::Relaxed);
        req <= c_max || req <= f_max
    }

    fn log(&self, record: &log::Record<'_>) {
        let (req, tag) = map_record_to_hdc_level(record.level());
        let c_max = self.console_max_level.load(Ordering::Relaxed);
        let f_max = self.file_max_level.load(Ordering::Relaxed);
        if req > c_max && req > f_max {
            return;
        }
        let msg = format!("{}", record.args());
        let line = ServerLogWriter::format_log_entry(tag, record.target(), &msg);
        if req <= c_max && c_max > 0 {
            let _ = std::io::stderr().write_all(line.as_bytes());
        }
        if req <= f_max && f_max > 0 {
            if let Ok(guard) = self.writer.read() {
                if let Some(ref w) = *guard {
                    w.write_raw_line(&line);
                }
            }
        }
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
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

/// Formats `%Y%m%d-%H%M%S%03d` (e.g. `20240919-161857921`) matching upstream `hdc-*.log`.
pub fn format_roll_timestamp() -> String {
    let (y, m, d, hh, mm, ss, millis) = current_local_ymdhms_millis();
    format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}{millis:03}")
}

/// Formats `%Y-%m-%d %H:%M:%S.%03d` matching `Base::GetTimeString` (`base.cpp:131-163`).
pub fn format_human_timestamp() -> String {
    let (y, m, d, hh, mm, ss, millis) = current_local_ymdhms_millis();
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}.{millis:03}")
}

fn current_local_ymdhms_millis() -> (i32, u32, u32, u32, u32, u32, u32) {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let millis = dur.subsec_millis();
    #[cfg(unix)]
    unsafe {
        let secs = dur.as_secs() as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&secs, &mut tm).is_null() {
            return (
                tm.tm_year + 1900,
                (tm.tm_mon + 1) as u32,
                tm.tm_mday as u32,
                tm.tm_hour as u32,
                tm.tm_min as u32,
                tm.tm_sec as u32,
                millis,
            );
        }
    }
    civil_from_unix_secs(dur.as_secs(), millis)
}

fn civil_from_unix_secs(secs: u64, millis: u32) -> (i32, u32, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (proleptic Gregorian).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as i32;
    (year, m, d, hh, mm, ss, millis)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn server_log_rolls_on_startup_and_size_and_prunes_limit() {
        let tmp = TempDir::new().unwrap();
        let cfg = ServerLogConfig {
            tmp_dir: tmp.path().to_path_buf(),
            log_file_name: LOG_FILE_NAME.to_string(),
            is_subserver: false,
            max_file_size: 256,
            max_file_count: 2,
            max_dir_size: MAX_LOG_DIR_SIZE,
            subserver_file_limit: 0,
        };

        let w1 = ServerLogWriter::open_and_roll_startup(cfg.clone());
        w1.log_line('I', "server", "first server boot");
        assert!(w1.log_path().exists());

        // Second server startup rolls previous `hdc.log` into `hdc-*.log.tgz`.
        let w2 = ServerLogWriter::open_and_roll_startup(cfg.clone());
        w2.log_line('I', "server", "second server boot");

        // Trigger size-based rotation twice; `max_file_count = 2` keeps at most 2 `.log.tgz`.
        for i in 0..10 {
            w2.log_line(
                'D',
                "usb",
                &format!("verbose diagnostic payload line {i}: {}", "x".repeat(80)),
            );
        }

        let archives: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(LOG_FILE_NAME_PREFIX) && n.ends_with(LOG_COMPRESS_SUFFIX)
            })
            .collect();
        assert!(!archives.is_empty() && archives.len() <= 2, "{archives:?}");
        assert!(!w2.cache_path().exists());
    }

    #[test]
    fn cache_log_merges_into_main_log_on_roll() {
        let tmp = TempDir::new().unwrap();
        let cache = tmp.path().join(LOG_CACHE_NAME);
        fs::write(&cache, b"[I] cached line before roll\n").unwrap();

        let cfg = ServerLogConfig {
            tmp_dir: tmp.path().to_path_buf(),
            ..ServerLogConfig::default()
        };
        let writer = ServerLogWriter::open_and_roll_startup(cfg);
        assert!(!cache.exists());
        let archives: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .ends_with(LOG_COMPRESS_SUFFIX)
            })
            .collect();
        assert_eq!(archives.len(), 1);
        writer.log_line('I', "server", "fresh line");
        let content = fs::read_to_string(writer.log_path()).unwrap();
        assert!(content.contains("fresh line"));
    }

    #[test]
    fn timestamp_formats_match_upstream_shapes() {
        let roll = format_roll_timestamp();
        // `YYYYMMDD-HHMMSSmmm` => 8 + 1 + 9 = 18 chars
        assert_eq!(roll.len(), 18, "{roll}");
        assert_eq!(roll.as_bytes()[8], b'-');

        let human = format_human_timestamp();
        // `YYYY-MM-DD HH:MM:SS.mmm` => 23 chars
        assert_eq!(human.len(), 23, "{human}");
        assert_eq!(human.as_bytes()[10], b' ');
        assert_eq!(human.as_bytes()[19], b'.');
    }
}
