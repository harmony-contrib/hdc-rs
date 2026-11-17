//! Subserver spawning, `.HDC_Subserver.pid` lifecycle, parameter validation, and `killall-sub`,
//! matching `src/host/subserver/subserver_manager.cpp`.

use crate::config::{format_server_listen_string, hdc_tmp_dir};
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
    let normalized_port = format_server_listen_string(&port)?;
    Ok((serial, normalized_port))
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
                let code = exit.code().unwrap_or(SubserverStatus::SubprocessFail as i32);
                *status_guard = SubserverStatus::from_exit_code(code);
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
        let child = Command::new(exe)
            .args(["-N", "-m", "-s", listen_addr, "-o", listen_addr, "-i", serial])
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

        assert_eq!(parse_pid("12345\r"), Some(12345));
        assert_eq!(parse_pid("0"), None);
        assert_eq!(parse_pid("-1"), None);
        assert_eq!(parse_pid("abc"), None);
    }
}
