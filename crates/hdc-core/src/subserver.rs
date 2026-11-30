//! Subserver spawning, `.HDC_Subserver.pid` lifecycle, parameter validation, and `killall-sub`,
//! matching `src/host/subserver/subserver_manager.cpp`.

use crate::config::hdc_tmp_dir;
use crate::instance::{atomic_append, atomic_read_and_clear, atomic_remove_line, kill_process};
use hdc_proto::constants::MAX_CONNECTKEY_SIZE;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

pub const SUBSERVER_CONNECT_TIMEOUT_SECS: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum SubserverStatus {
    Connecting = 0,
    Connected = 1,
    ParamError = 2,
    InvalidDevice = 3,
    SubprocessFail = 4,
    PortBindFail = 5,
    ConnectTimeout = 6,
    SubserverAbandon = 7,
}

impl SubserverStatus {
    pub fn from_exit_code(code: i32) -> Self {
        match code {
            0 => Self::Connecting,
            1 => Self::Connected,
            2 => Self::ParamError,
            3 => Self::InvalidDevice,
            4 => Self::SubprocessFail,
            5 => Self::PortBindFail,
            6 => Self::ConnectTimeout,
            7 => Self::SubserverAbandon,
            _ => Self::SubprocessFail,
        }
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::Connecting => "Subserver started, connecting USB",
            Self::Connected => "Subserver connected successfully",
            Self::ParamError => "Invalid spawn-sub parameters",
            Self::InvalidDevice => "Device not found",
            Self::SubprocessFail => "Failed to start subserver process",
            Self::PortBindFail => "Port binding failed",
            Self::ConnectTimeout => "USB connection timeout",
            Self::SubserverAbandon => "Subserver cannot spawn subserver",
        }
    }
}

pub fn subserver_pid_file_path(tmp_dir: &Path) -> PathBuf {
    tmp_dir.join(".HDC_Subserver.pid")
}

/// Parses `-i <serial> -o <[ip:]port>` matching `SubserverManager::ParseCommandParam`.
pub fn parse_command_param(parameters: &str) -> Option<(String, String)> {
    let mut serial = String::new();
    let mut port = String::new();
    let mut dup_i = false;
    let mut dup_o = false;

    let find_opt = |opt: &str, out: &mut String, dup: &mut bool| -> bool {
        let Some(pos_raw) = parameters.find(opt) else {
            return false;
        };
        let mut pos = pos_raw + opt.len();
        let bytes = parameters.as_bytes();
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            return false;
        }
        let start = pos;
        while pos < bytes.len() {
            if bytes[pos].is_ascii_whitespace() {
                break;
            }
            if bytes[pos] == b'-' && (pos == start || bytes[pos - 1].is_ascii_whitespace()) {
                break;
            }
            pos += 1;
        }
        *out = parameters[start..pos].to_string();
        if out.is_empty() {
            return false;
        }
        if parameters[pos..].contains(opt) {
            *dup = true;
        }
        true
    };

    let ok_i = find_opt("-i", &mut serial, &mut dup_i);
    let ok_o = find_opt("-o", &mut port, &mut dup_o);
    if ok_i && ok_o && !dup_i && !dup_o {
        Some((serial, port))
    } else {
        None
    }
}

/// Validates `spawn-sub` parameters on the client (`SubserverManager::CheckClientParam`).
pub fn check_client_param(param: &str) -> Result<(String, String), String> {
    let Some((serial, port)) = parse_command_param(param) else {
        return Err("spawn-sub command must have correct option of '-i' and '-o'".to_string());
    };
    if serial.len() > MAX_CONNECTKEY_SIZE {
        return Err(format!(
            "Size of parament '-i' {} is too long",
            serial.len()
        ));
    }
    let normalized_port = format_subserver_port(&port)?;
    Ok((serial, normalized_port))
}

/// `-o` validation and normalization with SubserverManager-specific messages
/// (`SubserverManager::CheckPort`/`CheckPurePort`/`CheckIpPort`, `subserver_manager.cpp:182-252`).
pub fn format_subserver_port(port: &str) -> Result<String, String> {
    if port.is_empty() || port.len() > "0000::0000:0000:0000:0000%interfacename:65535".len() {
        return Err("Unknown content of parament '-o'".to_string());
    }
    let Some(idx) = port.rfind(':') else {
        return check_pure_port(port);
    };
    let host = &port[..idx];
    let port_str = &port[idx + 1..];
    if port_str.len() > 5 {
        return Err("port len incorrect".to_string());
    }
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("The port must be digit str:{port_str}"));
    }
    let port_num: u32 = port_str.parse().unwrap_or(0);
    if port_num == 0 || port_num > u32::from(u16::MAX) {
        return Err("-o content port incorrect.".to_string());
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        Ok(format!("::ffff:{ip}:{port_num}"))
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        Ok(format!("{ip}:{port_num}"))
    } else {
        Err("-o content IP incorrect.".to_string())
    }
}

fn check_pure_port(port: &str) -> Result<String, String> {
    if port.len() > 5 {
        return Err("The port-string's length must <= 5".to_string());
    }
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("The port must be digit buf:{port}"));
    }
    let port_num: u32 = port.parse().unwrap_or(0);
    if port_num == 0 || port_num > u32::from(u16::MAX) {
        return Err("Port range incorrect".to_string());
    }
    Ok(format!("::ffff:127.0.0.1:{port_num}"))
}

/// `-N` is reserved for the parent server (`SubserverManager::CheckParentProcess`,
/// `subserver_manager.cpp:137-147`).
pub fn check_parent_process() {
    let Some(parent) = parent_process_name() else {
        return;
    };
    if is_allowed_parent_name(&parent) {
        return;
    }
    println!("Error: -N is reserved for internal use");
    std::process::exit(0);
}

fn is_allowed_parent_name(name: &str) -> bool {
    matches!(name, "hdc" | "hdc.exe")
}

#[cfg(target_os = "linux")]
fn parent_process_name() -> Option<String> {
    let ppid = unsafe { libc::getppid() };
    let name = std::fs::read_to_string(format!("/proc/{ppid}/comm")).ok()?;
    Some(name.trim().to_string())
}

#[cfg(target_os = "macos")]
fn parent_process_name() -> Option<String> {
    let ppid = unsafe { libc::getppid() };
    let out = Command::new("ps")
        .args(["-p", &ppid.to_string(), "-o", "comm="])
        .output()
        .ok()?;
    let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Some(
        std::path::Path::new(&name)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or(name),
    )
}

#[cfg(windows)]
fn parent_process_name() -> Option<String> {
    // Best effort: resolving the parent image name reliably requires a toolhelp snapshot.
    None
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn parent_process_name() -> Option<String> {
    None
}

pub fn parse_pid(s: &str) -> Option<u32> {
    let trimmed = s.trim_end_matches('\r');
    if trimmed.is_empty() || trimmed.starts_with('+') || trimmed.starts_with('-') {
        return None;
    }
    let val: i64 = trimmed.parse().ok()?;
    if val <= 0 || val > i64::from(i32::MAX) {
        None
    } else {
        Some(val as u32)
    }
}

pub fn is_hdc_process(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let comm_path = format!("/proc/{pid}/comm");
        if let Ok(name) = std::fs::read_to_string(comm_path) {
            return name.trim().to_ascii_lowercase().contains("hdc");
        }
        false
    }
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            return s.contains("hdc");
        }
        false
    }
    #[cfg(windows)]
    {
        if let Ok(out) = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()
        {
            let s = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            return s.contains("hdc");
        }
        false
    }
}

pub fn register_subserver_pid(tmp_dir: &Path) {
    let path = subserver_pid_file_path(tmp_dir);
    let line = format!("{}\n", std::process::id());
    let _ = atomic_append(&path, &line);
}

pub fn unregister_subserver_pid(tmp_dir: &Path) {
    let path = subserver_pid_file_path(tmp_dir);
    let _ = atomic_remove_line(&path, &std::process::id().to_string());
}

pub fn kill_all_subservers() {
    kill_all_subservers_in(&hdc_tmp_dir());
}

pub fn kill_all_subservers_in(tmp_dir: &Path) {
    let path = subserver_pid_file_path(tmp_dir);
    let Some(content) = atomic_read_and_clear(&path) else {
        return;
    };
    for line in content.lines() {
        let Some(pid) = parse_pid(line) else {
            continue;
        };
        if !is_hdc_process(pid) {
            continue;
        }
        let _ = kill_process(pid);
    }
}

pub struct SubserverProcessEntry {
    child: Mutex<Option<Child>>,
    cached_status: Mutex<SubserverStatus>,
}

impl SubserverProcessEntry {
    pub fn new(child: Child) -> Self {
        Self {
            child: Mutex::new(Some(child)),
            cached_status: Mutex::new(SubserverStatus::Connecting),
        }
    }

    pub fn poll_status(&self) -> SubserverStatus {
        let mut status_guard = self.cached_status.lock().unwrap();
        if *status_guard != SubserverStatus::Connecting {
            return *status_guard;
        }
        let mut child_guard = self.child.lock().unwrap();
        if let Some(ref mut child) = *child_guard {
            if let Ok(Some(exit)) = child.try_wait() {
                let code = exit
                    .code()
                    .unwrap_or(SubserverStatus::SubprocessFail as i32);
                *status_guard = if code == 0 {
                    SubserverStatus::InvalidDevice
                } else {
                    SubserverStatus::from_exit_code(code)
                };
                *child_guard = None;
            }
        }
        *status_guard
    }
}

#[derive(Default)]
pub struct SubserverRegistry {
    map: Mutex<HashMap<String, Arc<SubserverProcessEntry>>>,
}

impl SubserverRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_existing(&self, serial: &str) -> Option<SubserverStatus> {
        let mut map = self.map.lock().unwrap();
        let entry = map.get(serial)?.clone();
        let status = entry.poll_status();
        if status != SubserverStatus::Connecting {
            map.remove(serial);
        }
        Some(status)
    }

    pub fn spawn_subserver(&self, serial: &str, listen_addr: &str) -> SubserverStatus {
        let Ok(exe) = std::env::current_exe() else {
            return SubserverStatus::SubprocessFail;
        };
        let mut cmd = Command::new(exe);
        cmd.args([
            "-N",
            "-m",
            "-s",
            listen_addr,
            "-o",
            listen_addr,
            "-i",
            serial,
        ]);
        if crate::config::EnvConfig::from_env().subserver_log_file_limit > 0 {
            let safe_serial: String = serial
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let log_name = format!(
                "{}{}-{}.log",
                hdc_proto::constants::SUBSERVER_LOG_FILE_PREFIX,
                safe_serial,
                crate::logging::format_roll_timestamp()
            );
            cmd.args(["-L", &log_name]);
        }
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        match child {
            Ok(c) => {
                self.map
                    .lock()
                    .unwrap()
                    .insert(serial.to_string(), Arc::new(SubserverProcessEntry::new(c)));
                SubserverStatus::Connecting
            }
            Err(_) => SubserverStatus::SubprocessFail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_validate_spawn_sub_params() {
        let (s, p) = parse_command_param("spawn-sub -i SN001 -o 18711").unwrap();
        assert_eq!(s, "SN001");
        assert_eq!(p, "18711");
        assert!(parse_command_param("spawn-sub -i SN001 -i SN002 -o 18711").is_none());
        assert!(parse_command_param("spawn-sub -o 18711").is_none());

        let (s2, p2) = check_client_param("spawn-sub -i SN001 -o 127.0.0.1:18711").unwrap();
        assert_eq!(s2, "SN001");
        assert_eq!(p2, "::ffff:127.0.0.1:18711");
        assert!(check_client_param("spawn-sub -i SN001 -o 99999").is_err());
    }

    #[test]
    fn subserver_port_errors_match_manager_messages() {
        assert_eq!(
            format_subserver_port("abc").unwrap_err(),
            "The port must be digit buf:abc"
        );
        assert_eq!(
            format_subserver_port("99999").unwrap_err(),
            "Port range incorrect"
        );
        assert_eq!(
            format_subserver_port("127.0.0.1:abc").unwrap_err(),
            "The port must be digit str:abc"
        );
        assert_eq!(
            format_subserver_port("127.0.0.1:99999").unwrap_err(),
            "-o content port incorrect."
        );
        assert_eq!(
            format_subserver_port("999.1.1.1:8710").unwrap_err(),
            "-o content IP incorrect."
        );
        assert_eq!(
            format_subserver_port(&"1".repeat(60)).unwrap_err(),
            "Unknown content of parament '-o'"
        );
        assert_eq!(
            format_subserver_port("18711").unwrap(),
            "::ffff:127.0.0.1:18711"
        );
        assert_eq!(format_subserver_port("::1:18711").unwrap(), "::1:18711");
        assert!(is_allowed_parent_name("hdc"));
        assert!(is_allowed_parent_name("hdc.exe"));
        assert!(!is_allowed_parent_name("bash"));

        assert_eq!(parse_pid("12345\r"), Some(12345));
        assert_eq!(parse_pid("0"), None);
        assert_eq!(parse_pid("-1"), None);
        assert_eq!(parse_pid("abc"), None);
    }

    #[cfg(unix)]
    #[test]
    fn exited_subserver_reports_device_not_found() {
        use std::time::{Duration, Instant};
        let child = Command::new("sh")
            .args(["-c", "exit 0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let entry = SubserverProcessEntry::new(child);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let status = entry.poll_status();
            if status != SubserverStatus::Connecting {
                assert_eq!(status, SubserverStatus::InvalidDevice);
                assert_eq!(status.message(), "Device not found");
                break;
            }
            assert!(Instant::now() < deadline, "poll_status stayed CONNECTING");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
