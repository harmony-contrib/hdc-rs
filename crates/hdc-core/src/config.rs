//! Environment variable parsing, runtime configuration, and server address formatting.

use hdc_proto::constants::{
    DEFAULT_PORT, DEFAULT_SERVER_ADDR, DEFAULT_SERVER_ADDR_IP, ENV_ENCRYPT_CHANNEL,
    ENV_SERVER_CMD_LOG, ENV_SERVER_HEARTBEAT, ENV_SERVER_LOG, ENV_SERVER_LOG_LIMIT,
    ENV_SERVER_PORT, ENV_SUBSERVER_LOG_FILE, IPV4_MAPPING_PREFIX, MAX_CONNECTKEY_SIZE, MAX_IP_PORT,
    MAX_LOG_FILE_COUNT, UDS_STR,
};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Off = 0,
    Fatal = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    All = 5,
    Verbose = 6,
}

impl LogLevel {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Off),
            1 => Some(Self::Fatal),
            2 => Some(Self::Warn),
            3 => Some(Self::Info),
            4 => Some(Self::Debug),
            5 => Some(Self::All),
            6 => Some(Self::Verbose),
            _ => None,
        }
    }
}

/// Cached environment configuration parsed once per invocation (`Base::UpdateEnvCache`).
#[derive(Debug, Clone)]
pub struct EnvConfig {
    pub server_port_raw: Option<String>,
    pub heartbeat_enabled: bool,
    pub encrypt_tcp: bool,
    pub cmd_record: bool,
    pub log_level: LogLevel,
    pub log_file_limit: u16,
    pub subserver_log_file_limit: u32,
}

impl Default for EnvConfig {
    fn default() -> Self {
        Self::from_env()
    }
}

impl EnvConfig {
    pub fn from_env() -> Self {
        let heartbeat_enabled = !matches!(std::env::var(ENV_SERVER_HEARTBEAT), Ok(v) if v == "1");
        let encrypt_tcp = matches!(std::env::var(ENV_ENCRYPT_CHANNEL), Ok(v) if v == "1");
        let cmd_record = matches!(std::env::var(ENV_SERVER_CMD_LOG), Ok(v) if v == "1");
        let log_level = log_level_from_env().unwrap_or(LogLevel::Debug);
        let log_file_limit = parse_log_limit_env().unwrap_or(MAX_LOG_FILE_COUNT);
        let subserver_log_file_limit = parse_subserver_log_limit_env();
        let server_port_raw = std::env::var(ENV_SERVER_PORT).ok();
        Self {
            server_port_raw,
            heartbeat_enabled,
            encrypt_tcp,
            cmd_record,
            log_level,
            log_file_limit,
            subserver_log_file_limit,
        }
    }
}

/// Parses `OHOS_HDC_LOG_LEVEL` matching `Base::GetLogLevelByEnv` (`base.cpp:84-111`):
/// an empty value means `Off`; more than one character or a non-digit is ignored.
pub fn log_level_from_env() -> Option<LogLevel> {
    let val = std::env::var(ENV_SERVER_LOG).ok()?;
    if val.len() > 1 || !val.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u8 = val.parse().unwrap_or(0);
    LogLevel::from_u8(n)
}

fn parse_log_limit_env() -> Option<u16> {
    let val = std::env::var(ENV_SERVER_LOG_LIMIT).ok()?;
    if val.len() > 5 || !val.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u16 = val.parse().ok()?;
    (n > 0).then_some(n)
}

fn parse_subserver_log_limit_env() -> u32 {
    let Ok(val) = std::env::var(ENV_SUBSERVER_LOG_FILE) else {
        return 0;
    };
    if val.is_empty() {
        return 0;
    }
    match val.parse::<i64>() {
        Ok(n) if n >= 0 => (n as u32).min(20),
        _ => 0,
    }
}

/// Validates `OHOS_HDC_SERVER_PORT` matching `InitServerAddr` in `src/host/main.cpp:562-593`.
/// Returns `Err(exact_stderr_msg)` if invalid.
pub fn init_server_addr_from_env(env_val: Option<&str>) -> Result<String, String> {
    let Some(env) = env_val else {
        return Ok(DEFAULT_SERVER_ADDR.to_string());
    };
    if env.len() > 5 {
        return Err(format!(
            "OHOS_HDC_SERVER_PORT {env} is not in (0, 65535] range"
        ));
    }
    // `atoi("") == 0` in `InitServerAddr`, so an empty value falls through to the
    // range check rather than the "not digit" branch.
    if env.is_empty() {
        return Err(format!(
            "OHOS_HDC_SERVER_PORT {env} is not in (0, 65535] range"
        ));
    }
    if !env.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("OHOS_HDC_SERVER_PORT {env} is not digit"));
    }
    let port: u32 = env.parse().unwrap_or(0);
    if port == 0 || port > u32::from(MAX_IP_PORT) {
        return Err(format!(
            "OHOS_HDC_SERVER_PORT {env} is not in (0, 65535] range"
        ));
    }
    Ok(format!("{DEFAULT_SERVER_ADDR_IP}:{port}"))
}

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub is_server_mode: bool,
    pub is_pull_server: bool,
    pub is_custom_loglevel: bool,
    pub external_cmd: bool,
    pub connect_key: String,
    pub server_listen_string: String,
    pub container_in_out: String,
    pub forward_listen_ip: String,
    pub is_subserver: bool,
    pub subserver_port: String,
    pub subserver_serial: String,
    pub subserver_log_file_name: String,
    pub log_level: LogLevel,
    pub env: EnvConfig,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        let env = EnvConfig::from_env();
        let server_listen_string =
            init_server_addr_from_env(env.server_port_raw.as_deref()).unwrap_or_default();
        Self {
            is_server_mode: false,
            is_pull_server: true,
            is_custom_loglevel: false,
            external_cmd: false,
            connect_key: String::new(),
            server_listen_string,
            container_in_out: String::new(),
            forward_listen_ip: "::ffff:127.0.0.1".to_string(),
            is_subserver: false,
            subserver_port: String::new(),
            subserver_serial: String::new(),
            subserver_log_file_name: String::new(),
            log_level: env.log_level,
            env,
        }
    }
}

/// Validates and normalizes `-s` / `-o` `[ip:]port` strings matching
/// `FormatServerListenString` in `src/host/main.cpp:306-368`.
pub fn format_server_listen_string(input: &str) -> Result<String, String> {
    if input.is_empty() {
        return Err("The port-string's length must be in [1, 5]".to_string());
    }
    if input.len() > "0000::0000:0000:0000:0000%interfacename:65535".len() {
        return Err("Unknown content of parament '-s'".to_string());
    }
    // `UDS_STR` is special-cased only for OHOS; on desktop targets it falls through
    // to port validation and prints `The port must be digit str:uds`.
    #[cfg(feature = "ohos")]
    if input == UDS_STR {
        return Ok(UDS_STR.to_string());
    }
    if let Some(colon_idx) = input.rfind(':') {
        let ip_part = &input[..colon_idx];
        let port_str = &input[colon_idx + 1..];
        let port = validate_port_str(port_str)?;
        if ip_part.parse::<Ipv4Addr>().is_ok() {
            Ok(format!("{IPV4_MAPPING_PREFIX}{ip_part}:{port}"))
        } else if ip_part.parse::<Ipv6Addr>().is_ok() {
            Ok(format!("{ip_part}:{port}"))
        } else {
            Err("-s content IP incorrect.".to_string())
        }
    } else {
        let port = validate_port_str(input)?;
        Ok(format!("{DEFAULT_SERVER_ADDR_IP}:{port}"))
    }
}

pub fn validate_port_str(port_str: &str) -> Result<u16, String> {
    if port_str.is_empty() || port_str.len() > 5 {
        return Err("The port-string's length must be in [1, 5]".to_string());
    }
    if !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("The port must be digit str:{port_str}"));
    }
    let port: u32 = port_str.parse().unwrap_or(0);
    if port == 0 || port > u32::from(MAX_IP_PORT) {
        return Err("Port range incorrect".to_string());
    }
    Ok(port as u16)
}

pub fn validate_forward_listen_ip(ip: &str) -> Result<String, String> {
    if ip.parse::<Ipv4Addr>().is_ok() {
        Ok(format!("{IPV4_MAPPING_PREFIX}{ip}"))
    } else if ip.parse::<Ipv6Addr>().is_ok() {
        Ok(ip.to_string())
    } else {
        Err(hdc_proto::error_codes::ERR_E001106_OPT_E_IP_INCORRECT.to_string())
    }
}

pub fn validate_connect_key(key: &str) -> Result<String, String> {
    if key.len() > MAX_CONNECTKEY_SIZE {
        return Err(format!(
            "Sizeo of of parament '-t' {} is too long",
            key.len()
        ));
    }
    Ok(key.to_string())
}

/// Converts a server listen string (`::ffff:127.0.0.1:8710`, `127.0.0.1:8710`, `[::1]:8710`, `::1:8710`)
/// into a `(host, port)` pair suitable for `tokio::net::TcpStream` / `TcpListener`.
pub fn parse_listen_host_port(listen: &str) -> Option<(String, u16)> {
    if listen == UDS_STR || listen.is_empty() {
        return None;
    }
    let idx = listen.rfind(':')?;
    let host_raw = &listen[..idx];
    let port: u16 = listen[idx + 1..].parse().ok()?;
    let host = if let Some(v4) = host_raw.strip_prefix(IPV4_MAPPING_PREFIX) {
        v4.to_string()
    } else {
        host_raw.trim_matches(['[', ']']).to_string()
    };
    Some((host, port))
}

/// Parses `"ip:port"` target key (stripping optional `::ffff:` prefix).
pub fn parse_connect_key_ip_port(key: &str) -> Option<(String, u16)> {
    let idx = key.rfind(':')?;
    let host_raw = &key[..idx];
    let port: u16 = key[idx + 1..].parse().ok()?;
    if port == 0 {
        return None;
    }
    let host = host_raw
        .strip_prefix(IPV4_MAPPING_PREFIX)
        .unwrap_or(host_raw)
        .to_string();
    Some((host, port))
}

/// Returns platform tmp directory (mirrors `Base::GetTmpDir`).
pub fn hdc_tmp_dir() -> PathBuf {
    std::env::temp_dir()
}

/// Resolves the Unix domain socket path for `-s uds` (`OHOS_HDC_UDS_PATH` override or `UDS_PATH`).
pub fn uds_socket_path() -> PathBuf {
    if let Ok(custom) = std::env::var(hdc_proto::constants::ENV_UDS_PATH_OVERRIDE) {
        if !custom.trim().is_empty() {
            return PathBuf::from(custom);
        }
    }
    PathBuf::from(hdc_proto::constants::UDS_PATH)
}

/// Returns current user's `.harmony` directory (`<HOME>/.harmony`).
pub fn harmony_key_dir() -> Option<PathBuf> {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return Some(PathBuf::from(home).join(".harmony"));
        }
    }
    #[cfg(windows)]
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.is_empty() {
            return Some(PathBuf::from(profile).join(".harmony"));
        }
    }
    dirs::home_dir().map(|h| h.join(".harmony"))
}

pub fn default_port() -> u16 {
    DEFAULT_PORT
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_port_validation_matches_cpp() {
        assert_eq!(
            init_server_addr_from_env(None).unwrap(),
            "::ffff:127.0.0.1:8710"
        );
        assert_eq!(
            init_server_addr_from_env(Some("18710")).unwrap(),
            "::ffff:127.0.0.1:18710"
        );
        assert!(init_server_addr_from_env(Some("70000"))
            .unwrap_err()
            .contains("not in (0, 65535] range"));
        assert!(init_server_addr_from_env(Some("abc"))
            .unwrap_err()
            .contains("is not digit"));
    }

    #[test]
    fn server_listen_string_normalization() {
        assert_eq!(
            format_server_listen_string("8710").unwrap(),
            "::ffff:127.0.0.1:8710"
        );
        assert_eq!(
            format_server_listen_string("127.0.0.1:18710").unwrap(),
            "::ffff:127.0.0.1:18710"
        );
        assert_eq!(format_server_listen_string("::1:8710").unwrap(), "::1:8710");
        assert_eq!(
            parse_listen_host_port("::ffff:127.0.0.1:8710"),
            Some(("127.0.0.1".to_string(), 8710))
        );
    }
}
