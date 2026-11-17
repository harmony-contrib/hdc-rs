//! Server PID lock (`ProgramMutex`), server endpoint metadata (`.HDCServer.info`),
//! endpoint conflict detection (`[E002116]`), and cross-process advisory file locking (`FileLockUtil`).

use crate::config::{hdc_tmp_dir, parse_listen_host_port};
use hdc_proto::constants::SERVER_NAME;
use hdc_proto::error_codes::err_e002116_endpoint_conflict;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerLockState {
    NotRunning = 0,
    Running = 1,
}

fn active_locks() -> &'static Mutex<HashSet<PathBuf>> {
    static ACTIVE: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashSet::new()))
}

fn lock_key(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Holds the active server lock handle (`fcntl` write lock on Unix, Mutex on Windows)
/// for the lifetime of the background server.
pub struct ServerLockGuard {
    _file: File,
    lock_path: PathBuf,
    #[cfg(windows)]
    _mutex: isize,
}

impl Drop for ServerLockGuard {
    fn drop(&mut self) {
        if let Ok(mut set) = active_locks().lock() {
            set.remove(&self.lock_path);
        }
        #[cfg(windows)]
        {
            // SAFETY: valid handle returned by CreateMutexW.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self._mutex as _);
            }
        }
    }
}

pub fn pid_file_path_in(tmp_dir: &Path) -> PathBuf {
    tmp_dir.join(format!(".{SERVER_NAME}.pid"))
}

pub fn info_file_path_in(tmp_dir: &Path) -> PathBuf {
    tmp_dir.join(format!(".{SERVER_NAME}.info"))
}

/// Checks whether an HDC server is currently running without taking permanent ownership (`check_or_new = true`).
pub fn check_server_running(tmp_dir: &Path) -> std::io::Result<ServerLockState> {
    let path = pid_file_path_in(tmp_dir);
    if path.exists() {
        let key = lock_key(&path);
        if let Ok(set) = active_locks().lock() {
            if set.contains(&key) {
                return Ok(ServerLockState::Running);
            }
        }
    }
    #[cfg(unix)]
    {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)?;
        let locked = try_fcntl_wrlck(&file)?;
        if !locked {
            return Ok(ServerLockState::Running);
        }
        // Release immediately (drop closes fd)
        Ok(ServerLockState::NotRunning)
    }
    #[cfg(windows)]
    {
        let name = windows_mutex_name(tmp_dir);
        // SAFETY: OpenMutexW with valid UTF-16 NUL-terminated string.
        let handle = unsafe {
            windows_sys::Win32::System::Threading::OpenMutexW(0x0010_0000, 0, name.as_ptr())
        };
        if handle.is_null() {
            Ok(ServerLockState::NotRunning)
        } else {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(handle);
            }
            Ok(ServerLockState::Running)
        }
    }
}

/// Acquires the exclusive HDC server lock and writes the current PID to `.HDCServer.pid`.
/// Returns `Ok(Some(guard))` if acquired, or `Ok(None)` if another server already holds it.
pub fn acquire_server_lock(tmp_dir: &Path) -> std::io::Result<Option<ServerLockGuard>> {
    fs::create_dir_all(tmp_dir)?;
    let path = pid_file_path_in(tmp_dir);
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&path)?;
    let key = lock_key(&path);
    {
        let mut set = active_locks().lock().unwrap_or_else(|e| e.into_inner());
        if set.contains(&key) {
            return Ok(None);
        }
        #[cfg(unix)]
        if !try_fcntl_wrlck(&file)? {
            return Ok(None);
        }
        set.insert(key.clone());
    }

    #[cfg(unix)]
    {
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        write!(file, "{}", std::process::id())?;
        file.flush()?;
        Ok(Some(ServerLockGuard {
            _file: file,
            lock_path: key,
        }))
    }
    #[cfg(windows)]
    {
        let name = windows_mutex_name(tmp_dir);
        let handle = unsafe {
            windows_sys::Win32::System::Threading::CreateMutexW(std::ptr::null(), 1, name.as_ptr())
        };
        if handle.is_null() {
            if let Ok(mut set) = active_locks().lock() {
                set.remove(&key);
            }
            return Ok(None);
        }
        let err = unsafe { windows_sys::Win32::Foundation::GetLastError() };
        if err == windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(handle);
            }
            if let Ok(mut set) = active_locks().lock() {
                set.remove(&key);
            }
            return Ok(None);
        }
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        write!(file, "{}", std::process::id())?;
        file.flush()?;
        Ok(Some(ServerLockGuard {
            _file: file,
            lock_path: key,
            _mutex: handle as isize,
        }))
    }
}

#[cfg(windows)]
fn windows_mutex_name(tmp_dir: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let dir = fs::canonicalize(tmp_dir).unwrap_or_else(|_| tmp_dir.to_path_buf());
    let key = pid_file_path_in(&dir);
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in key.to_string_lossy().to_ascii_lowercase().as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    let name = format!("Local\\HDCServer_{hash:016x}\0");
    std::ffi::OsStr::new(&name).encode_wide().collect()
}

#[cfg(unix)]
// `libc::F_WRLCK` is `i32` on Linux but `i16` on macOS/BSD, so the cast is
// required on some targets and redundant on others.
#[allow(clippy::unnecessary_cast)]
fn try_fcntl_wrlck(file: &File) -> std::io::Result<bool> {
    use std::os::unix::io::AsRawFd;
    let fl = libc::flock {
        l_start: 0,
        l_len: 0,
        l_pid: 0,
        l_type: libc::F_WRLCK as i16,
        l_whence: libc::SEEK_SET as i16,
    };
    // SAFETY: valid open fd and initialized flock struct.
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &fl) };
    if rc == 0 {
        Ok(true)
    } else {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EACCES) | Some(libc::EAGAIN)) {
            Ok(false)
        } else {
            Err(err)
        }
    }
}

pub fn read_server_pid(tmp_dir: &Path) -> Option<u32> {
    let content = fs::read_to_string(pid_file_path_in(tmp_dir)).ok()?;
    content.trim().parse::<u32>().ok().filter(|&p| p > 0)
}

/// Atomically writes `<pid>|<endpoint>` into `<tmp_dir>/.HDCServer.info`.
pub fn write_server_instance_info(tmp_dir: &Path, endpoint: &str) -> std::io::Result<()> {
    if endpoint.is_empty() {
        return Ok(());
    }
    let path = info_file_path_in(tmp_dir);
    let tmp_path = tmp_dir.join(format!(".{SERVER_NAME}.info.tmp.{}", std::process::id()));
    let content = format!("{}|{endpoint}", std::process::id());
    {
        let mut f = File::create(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.flush()?;
    }
    fs::rename(tmp_path, path)?;
    Ok(())
}

/// Removes `.HDCServer.info` and the `.HDCServer.pid` lock file on graceful exit
/// (`ClearInstanceResource` in `src/host/server.cpp:45-89`).
pub fn clear_server_instance_files(tmp_dir: &Path) {
    let _ = fs::remove_file(info_file_path_in(tmp_dir));
    let _ = fs::remove_file(pid_file_path_in(tmp_dir));
}

/// Inspects `.HDCServer.info` & `.HDCServer.pid` to detect endpoint conflicts (`[E002116]`),
/// matching `InspectServerInstance` in `src/host/server_instance.cpp`.
pub fn inspect_server_instance(tmp_dir: &Path, requested_endpoint: &str) -> Option<String> {
    if check_server_running(tmp_dir).ok()? != ServerLockState::Running {
        return None;
    }
    let info_str = fs::read_to_string(info_file_path_in(tmp_dir)).ok()?;
    let pid_str = fs::read_to_string(pid_file_path_in(tmp_dir)).ok()?;
    let active_pid: u32 = pid_str.trim().parse().ok()?;
    let (info_pid_str, active_endpoint) = info_str.split_once('|')?;
    if active_endpoint.contains('|')
        || active_endpoint.is_empty()
        || active_endpoint.contains(['\r', '\n'])
    {
        return None;
    }
    let info_pid: u32 = info_pid_str.parse().ok()?;
    if info_pid == 0 || info_pid != active_pid {
        return None;
    }
    if !is_endpoint_conflict(requested_endpoint, active_endpoint) {
        return None;
    }
    Some(err_e002116_endpoint_conflict(
        requested_endpoint,
        active_endpoint,
    ))
}

fn is_endpoint_conflict(requested: &str, active: &str) -> bool {
    if requested == active {
        return false;
    }
    if requested == "uds" {
        return true;
    }
    let Some((req_ip, req_port)) = parse_listen_host_port(requested) else {
        return false;
    };
    let loopback = req_ip == "::1" || req_ip.starts_with("127.");
    if active == "uds" {
        return loopback;
    }
    let Some((act_ip, act_port)) = parse_listen_host_port(active) else {
        return false;
    };
    (loopback || req_ip == act_ip) && req_port != act_port
}

pub fn default_inspect_server_instance(requested_endpoint: &str) -> Option<String> {
    inspect_server_instance(&hdc_tmp_dir(), requested_endpoint)
}

/// Kills a process by PID (`SIGKILL` on Unix, `TerminateProcess` on Windows).
pub fn kill_process(pid: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        // SAFETY: sending SIGKILL to positive pid.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        if rc == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let ok = unsafe { TerminateProcess(handle, 1) };
        unsafe { CloseHandle(handle) };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

/// Cross-process advisory locked file utility matching `FileLockUtil` & `FileLockGuard`
/// (`src/host/subserver/file_lock_util_unix.cpp`).
pub struct FileLockGuard {
    file: File,
}

impl FileLockGuard {
    pub fn with_lock<F, T>(path: &Path, f: F) -> std::io::Result<T>
    where
        F: FnOnce(&mut FileLockGuard) -> std::io::Result<T>,
    {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        lock_exclusive(&file)?;
        let mut guard = FileLockGuard { file };
        f(&mut guard)
    }

    pub fn read_all(&mut self) -> std::io::Result<String> {
        let len = self.file.metadata()?.len();
        if len > 10 * 1024 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "locked file exceeds 10MB",
            ));
        }
        self.file.seek(SeekFrom::Start(0))?;
        let mut out = String::new();
        self.file.read_to_string(&mut out)?;
        Ok(out)
    }

    pub fn rewrite(&mut self, content: &str) -> std::io::Result<()> {
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        if !content.is_empty() {
            self.file.write_all(content.as_bytes())?;
        }
        self.file.flush()?;
        Ok(())
    }

    pub fn append_line(&mut self, line: &str) -> std::io::Result<()> {
        self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(line.as_bytes())?;
        self.file.flush()?;
        Ok(())
    }

    pub fn truncate(&mut self) -> std::io::Result<()> {
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        Ok(())
    }

    pub fn filter_line(&mut self, line_to_remove: &str) -> std::io::Result<()> {
        let content = self.read_all()?;
        let mut new_content = String::new();
        for line in content.lines() {
            let clean = line.trim_end_matches('\r');
            if clean.is_empty() || clean == line_to_remove {
                continue;
            }
            new_content.push_str(clean);
            new_content.push('\n');
        }
        self.rewrite(&new_content)
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = unlock_file(&self.file);
    }
}

#[cfg(unix)]
fn lock_exclusive(file: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

#[cfg(unix)]
fn unlock_file(file: &File) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(windows)]
fn lock_exclusive(file: &File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK};
    let mut overlapped: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle() as _,
            LOCKFILE_EXCLUSIVE_LOCK,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
fn unlock_file(file: &File) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    let mut overlapped: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        UnlockFileEx(
            file.as_raw_handle() as _,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn atomic_append(path: &Path, content: &str) -> bool {
    FileLockGuard::with_lock(path, |g| g.append_line(content)).is_ok()
}

pub fn atomic_remove_line(path: &Path, line: &str) -> bool {
    FileLockGuard::with_lock(path, |g| g.filter_line(line)).is_ok()
}

pub fn atomic_read_and_clear(path: &Path) -> Option<String> {
    FileLockGuard::with_lock(path, |g| {
        let content = g.read_all()?;
        g.truncate()?;
        Ok(content)
    })
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn server_lock_and_conflict_inspection() {
        let tmp = TempDir::new().unwrap();
        assert_eq!(
            check_server_running(tmp.path()).unwrap(),
            ServerLockState::NotRunning
        );
        let guard = acquire_server_lock(tmp.path()).unwrap().unwrap();
        assert_eq!(
            check_server_running(tmp.path()).unwrap(),
            ServerLockState::Running
        );
        write_server_instance_info(tmp.path(), "::ffff:127.0.0.1:8710").unwrap();
        let conflict = inspect_server_instance(tmp.path(), "::ffff:127.0.0.1:18710").unwrap();
        assert!(conflict.contains("[E002116]"));
        assert!(inspect_server_instance(tmp.path(), "::ffff:127.0.0.1:8710").is_none());
        drop(guard);
        assert_eq!(
            check_server_running(tmp.path()).unwrap(),
            ServerLockState::NotRunning
        );
    }

    #[test]
    fn file_lock_atomic_ops() {
        let tmp = TempDir::new().unwrap();
        let p = tmp.path().join(".HDC_Subserver.pid");
        assert!(atomic_append(&p, "1001\n"));
        assert!(atomic_append(&p, "1002\n"));
        assert!(atomic_append(&p, "1003\n"));
        assert!(atomic_remove_line(&p, "1002"));
        let all = atomic_read_and_clear(&p).unwrap();
        assert_eq!(all, "1001\n1003\n");
        let after = atomic_read_and_clear(&p).unwrap();
        assert_eq!(after, "");
    }
}
