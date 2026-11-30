//! Protocol constants, version calculation, and environment variable names.

pub const SIZE_THREAD_POOL_MIN: usize = 16;
pub const SIZE_THREAD_POOL_MAX: usize = 256;
pub const GLOBAL_TIMEOUT_SECS: u64 = 30;
pub const USB_SEND_TIMEOUT_SECS: u64 = 5;
pub const DEFAULT_PORT: u16 = 8710;
/// Upstream default (`define.h:30-34`). `300` only applies when
/// `FEATURE_HOST_LOG_COMPRESS` is defined, which is not enabled by default.
pub const MAX_LOG_FILE_COUNT: u16 = 30;
/// Compressed-log rotation limit under `FEATURE_HOST_LOG_COMPRESS`.
pub const MAX_LOG_FILE_COUNT_COMPRESSED: u16 = 300;
pub const MAX_LOG_FILE_SIZE: u64 = 100 * 1024 * 1024;
pub const MAX_LOG_DIR_SIZE: u64 = 3 * 1024 * 1024 * 1024;
pub const CMD_LOG_FILE_NAME: &str = "hdc-cmd.log";
pub const CMD_LOG_DIR_NAME: &str = "hdc_cmd";
pub const CMD_LOG_FILE_TYPE: &str = ".log";
pub const CMD_LOG_COMPRESS_FILE_NAME_PREFIX: &str = "hdc-cmd-";
pub const CMD_LOG_COMPRESS_FILE_NAME_SUFFIX: &str = ".tgz";
pub const LOG_FILE_NAME: &str = "hdc.log";
pub const LOG_CACHE_NAME: &str = ".hdc.cache.log";
pub const LOG_FILE_NAME_PREFIX: &str = "hdc-";
pub const LOG_COMPRESS_SUFFIX: &str = ".log.tgz";
pub const SUBSERVER_LOG_FILE_PREFIX: &str = "hdc-subserver-";
pub const ENV_BACKGROUND_SERVER: &str = "OHOS_HDC_BACKGROUND_SERVER";
pub const ENV_UDS_PATH_OVERRIDE: &str = "OHOS_HDC_UDS_PATH";
pub const ENABLE_IO_CHECKSUM: bool = false;

pub const IPV4_MAPPING_PREFIX: &str = "::ffff:";
pub const DEFAULT_SERVER_ADDR_IP: &str = "::ffff:127.0.0.1";
pub const DEFAULT_SERVER_ADDR: &str = "::ffff:127.0.0.1:8710";

pub const ENV_SERVER_PORT: &str = "OHOS_HDC_SERVER_PORT";
pub const ENV_SERVER_LOG: &str = "OHOS_HDC_LOG_LEVEL";
pub const ENV_SERVER_LOG_LIMIT: &str = "OHOS_HDC_LOG_LIMIT";
pub const ENV_SERVER_HEARTBEAT: &str = "OHOS_HDC_HEARTBEAT";
pub const ENV_ENCRYPT_CHANNEL: &str = "OHOS_HDC_ENCRYPT_CHANNEL";
pub const ENV_SERVER_CMD_LOG: &str = "OHOS_HDC_CMD_RECORD";
pub const ENV_SUBSERVER_LOG_FILE: &str = "OHOS_HDC_SUBSERVER_LOG_FILE";

pub const STR_PSK_IDENTITY: &str = "Client_identity";
pub const TLS_AES_128_GCM_SHA256: &str = "TLS_AES_128_GCM_SHA256";
pub const UDS_PATH: &str = "/data/hdc/hdc_debug/hdc_server";
pub const UDS_STR: &str = "uds";

pub const DWORD_SERIALIZE_SIZE: usize = 4;
pub const FEATURE_FLAG_MAX_SIZE: usize = 8;
pub const BUF_SIZE_SSL_HEAD: usize = 22;
pub const BUF_SIZE_PSK: usize = 32;
pub const BUF_SIZE_PSK_ENCRYPTED: usize = 512;
pub const BUF_SIZE_MICRO: usize = 16;
pub const BUF_SIZE_TINY: usize = 64;
pub const BUF_SIZE_SMALL: usize = 256;
pub const BUF_SIZE_MEDIUM: usize = 512;
pub const BUF_SIZE_DEFAULT: usize = 1024;
pub const BUF_SIZE_DEFAULT16: usize = BUF_SIZE_DEFAULT * 16;
pub const MAX_IP_PORT: u16 = 65535;
pub const MAX_CONNECTKEY_SIZE: usize = 32;
pub const VER_PROTOCOL: u8 = 0x01;
pub const PAYLOAD_PROTECT_VCODE: u8 = 0x09;

pub const MAX_PACKET_SIZE_HISPEED: usize = 512;
pub const DEVICE_CHECK_INTERVAL_MS: u64 = 3000;
pub const SUBSERVER_DEVICE_CHECK_INTERVAL_MS: u64 = 1000;
pub const MAX_SIZE_IOBUF: usize = 511 * 1024;
pub const MAX_USBFFS_BULK: usize = 512 * 1024;
pub const MAX_SIZE_IOBUF_STABLE: usize = 60 * 1024;
pub const MAX_USBFFS_BULK_STABLE: usize = 61 * 1024;
pub const PAYLOAD_PREFIX_RESERVE: usize = 64;
pub const HDC_TIME_CONVERT_BASE: u64 = 1_000_000_000;
pub const MAX_TRANSFER_BUF_FACTOR: f64 = 0.8;
pub const MAX_UART_SIZE_IOBUF: usize = 4096;
/// Host default when a UART connect key carries only a port name
/// (`uart.h:171 DEFAULT_BAUD_RATE_VALUE`, applied at `host_uart.cpp:789-792`).
/// The help text saying 921600 is stale upstream too.
pub const UART_DEFAULT_BAUD: u32 = 1_500_000;
/// Explicitly supported legacy baud rate (used by `tconn COM5,921600` and tests).
pub const UART_BAUD_921600: u32 = 921_600;
pub const UART_DAEMON_BAUD: u32 = 1_500_000;
pub const HEARTBEAT_INTERVAL_MS: u64 = 5000;
pub const SSL_HANDSHAKE_FINISHED_WAIT_MS: u64 = 300;
pub const TCP_CONNECT_MAX_RETRY_COUNT: usize = 6;
pub const TCP_CONNECT_RETRY_TIME_MS: u64 = 500;
pub const NEW_SESSION_DROP_USB_DATA_TIME_MAX_MS: u64 = 1000;
pub const START_SERVER_FOR_CLIENT_TIME_MS: u64 = 300;
pub const START_CMD_WAIT_TIME_MS: u64 = 3000;

pub const BUNDLE_MIN_SIZE: usize = 7;
pub const BUNDLE_MAX_SIZE: usize = 128;

// Forward-port parsing and remote-command helpers (`define.h:97-104`).
pub const FORWORD_PORT_RM_BUF_SIZE: u16 = 9;
pub const FORWORD_PORT_OTHER_BUF_SIZE: u16 = 6;
pub const CMD_REMOTE_SIZE: u16 = 8;
pub const PORT_MAX_LEN: u16 = 5;
/// Host-side deleted-session-id replay window (`define.h:110-114`, `HDC_HOST`).
pub const MAX_DELETED_SESSION_ID_RECORD_COUNT: u16 = 32;
/// Daemon-side deleted-session-id replay window (`define.h:110-114`).
pub const MAX_DELETED_SESSION_ID_RECORD_COUNT_DAEMON: u16 = 10;
pub const MAX_APP_PARAM_SIZE: usize = 512;
pub const MIN_APP_PARAM_SIZE: usize = 4;
pub const RSA_KEY_BITS: usize = 3072;
pub const RSA_LEGACY_KEY_BITS: usize = 4096;
pub const RSA_TOKEN_SIZE: usize = 20;

/// Encoded version `3.2.0g` (`0x30200600`) matching upstream `define.h:130`.
pub const HDC_VERSION_NUMBER: u32 = 0x3020_0600;
/// Hash generated by `scripts/hdc_hash_gen.py` over `channel.h`, `session.h`, and `transfer.h`.
pub const HDC_MSG_HASH: &str = "73c487f8b34a2ba5";

pub const HDC_BUF_MAX_BYTES: u32 = i32::MAX as u32;
pub const HDC_HOST_DAEMON_BUF_SEPARATOR: u8 = b'\x0c'; // '\f'

pub const DEBUG_BUNDLE_PATH: &str = "/mnt/debug/";
pub const SANDBOX_ROOT_DIR: &str = "/mnt/debug/100/debug_hap/";

pub const SERVER_NAME: &str = "HDCServer";
pub const HANDSHAKE_MESSAGE: &str = "OHOS HDC";
pub const HANDSHAKE_FAILED: &str = "HS FAILED";
pub const PACKET_FLAG: [u8; 2] = *b"HW";
pub const USB_PACKET_FLAG: [u8; 2] = *b"UB";
pub const EMPTY_ECHO: &str = "[Empty]";
pub const MESSAGE_INFO: &str = "[Info]";
pub const MESSAGE_FAIL: &str = "[Fail]";
pub const MESSAGE_SUCCESS: &str = "[Success]";
pub const HUGE_BUF_TAG: u8 = b'H';
pub const WAIT_DEVICE_TAG: u8 = b'W';
pub const SERVICE_KILL_TAG: u8 = b'K';
pub const SERVICE_KILL_OFFSET: usize = 10;
pub const BANNER_FEATURE_TAG_OFFSET: usize = 11;
pub const WAIT_TAG_OFFSET: usize = 11;

pub const CMDSTR_SOFTWARE_VERSION: &str = "version";
pub const CMDSTR_SOFTWARE_HELP: &str = "help";
pub const CMDSTR_TARGET_DISCOVER: &str = "discover";
pub const CMDSTR_SERVICE_START: &str = "start";
pub const CMDSTR_SERVICE_KILL: &str = "kill";
pub const CMDSTR_GENERATE_KEY: &str = "keygen";
pub const CMDSTR_LIST_TARGETS: &str = "list targets";
pub const CMDSTR_CHECK_SERVER: &str = "checkserver";
pub const CMDSTR_CHECK_DEVICE: &str = "checkdevice";
pub const CMDSTR_WAIT_FOR: &str = "wait";
pub const CMDSTR_CONNECT_TARGET: &str = "tconn";
pub const CMDSTR_CONNECT_ANY: &str = "any";
pub const CMDSTR_TARGET_RECONNECT: &str = "reconnect";
pub const CMDSTR_SHELL: &str = "shell";
pub const CMDSTR_SHELL_EX: &str = "shell -";
pub const CMDSTR_TARGET_REBOOT: &str = "target boot";
pub const CMDSTR_TARGET_MOUNT: &str = "target mount";
pub const CMDSTR_STARTUP_MODE: &str = "smode";
pub const CMDSTR_TARGET_MODE: &str = "tmode";
pub const CMDSTR_BUGREPORT: &str = "bugreport";
pub const CMDSTR_HILOG: &str = "hilog";
pub const CMDSTR_TMODE_USB: &str = "usb";
pub const CMDSTR_TMODE_TCP: &str = "tcp";
pub const CMDSTR_TMODE_UART: &str = "uart";
pub const CMDSTR_FILE_SEND: &str = "file send";
pub const CMDSTR_FILE_RECV: &str = "file recv";
pub const CMDSTR_REMOTE_PARAMETER: &str = "remote";
pub const CMDSTR_FORWARD_FPORT: &str = "fport";
pub const CMDSTR_FORWARD_RPORT: &str = "rport";
pub const CMDSTR_APP_INSTALL: &str = "install";
pub const CMDSTR_APP_UNINSTALL: &str = "uninstall";
pub const CMDSTR_APP_SIDELOAD: &str = "sideload";
pub const CMDSTR_LIST_JDWP: &str = "jpid";
pub const CMDSTR_TRACK_JDWP: &str = "track-jpid";
pub const CMDSTR_INNER_ENABLE_KEEPALIVE: &str = "alive";
pub const CMDSTR_FLASHD_UPDATE: &str = "update";
pub const CMDSTR_FLASHD_FLASH: &str = "flash";
pub const CMDSTR_FLASHD_ERASE: &str = "erase";
pub const CMDSTR_FLASHD_FORMAT: &str = "format";
pub const CMDSTR_SPAWN_SUB: &str = "spawn-sub";
pub const CMDSTR_KILLALL_SUB: &str = "killall-sub";
pub const STR_FEATURE_ENABLE: &str = "enable";
pub const STR_FEATURE_DISABLE: &str = "disable";

// String TLV tags used in SessionHandShake::buf (each padded to 16 bytes on wire)
pub const TAG_DEVNAME: &str = "devname";
pub const TAG_HOSTNAME: &str = "hostname";
pub const TAG_PUBKEY: &str = "pubkey";
pub const TAG_EMGMSG: &str = "emgmsg";
pub const TAG_TOKEN: &str = "token";
pub const TAG_DAEOMN_AUTHSTATUS: &str = "daemonauthstatus";
pub const TAG_AUTH_TYPE: &str = "authtype";
pub const TAG_FEATURE_SHELL_OPT: &str = "1200";
pub const TAG_SUPPORT_FEATURE: &str = "supportfeatures";
pub const TAG_ENCRYPT_TCP: &str = "encrypttcp";

pub const DAEOMN_AUTH_SUCCESS: &str = "SUCCESS";
pub const DAEOMN_UNAUTHORIZED: &str = "DAEMON_UNAUTH";

pub const FEATURE_HEARTBEAT: &str = "heartbeat";
pub const FEATURE_ENCRYPT_TCP: &str = "encrypt_tcp";
pub const FEATURE_CONN_VALIDATION: &str = "conn_validation";

// USB Interface class/subclass/protocol
pub const HDC_USB_CLASS: u8 = 0xff;
pub const HDC_USB_SUBCLASS: u8 = 0x50;
pub const HDC_USB_PROTOCOL: u8 = 0x01;
pub const HDC_USB_EP_NUM: u8 = 2;

// Abstract / filesystem Unix socket names for JDWP and Credential
pub const JDWP_CONTROL_SOCKET_NAME: &str = "ohjpid-control";
pub const HDC_CREDENTIAL_SOCKET_PATH: &str = "/data/hdc/hdc_huks/hdc_credential.socket";

/// Decodes `HDC_VERSION_NUMBER` into `"Ver: X.Y.Zf"` (e.g. `"Ver: 3.2.0g"`).
///
/// Components are formatted as **lowercase hexadecimal**, matching C++
/// `StringFormat("%x.%x.%x%c", ...)` (`base.cpp:2222-2231`). This is only
/// observable when a component is >= 10.
pub fn version_from_u32(v: u32) -> String {
    let major = (v >> 28) & 0x0f;
    let minor = (v >> 20) & 0xff;
    let version = (v >> 12) & 0xff;
    let fix_idx = ((v >> 8) & 0x0f) as u8;
    let fix = char::from(b'a' + fix_idx);
    format!("Ver: {major:x}.{minor:x}.{version:x}{fix}")
}

/// Returns `"Ver: 3.2.0g"`.
pub fn get_version() -> String {
    version_from_u32(HDC_VERSION_NUMBER)
}

/// Returns `"Ver: 3.2.0g73c487f8b34a2ba5"`.
pub fn get_version_with_hash() -> String {
    format!("{}{}", get_version(), HDC_MSG_HASH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_format_matches_cpp() {
        assert_eq!(get_version(), "Ver: 3.2.0g");
        assert_eq!(get_version_with_hash(), "Ver: 3.2.0g73c487f8b34a2ba5");
        assert_eq!(version_from_u32(0x30100400), "Ver: 3.1.0e");
    }

    #[test]
    fn version_components_are_lowercase_hex() {
        // major=3, minor=10, version=11, fix='a' -> C++ "%x.%x.%x%c".
        assert_eq!(version_from_u32(0x30A0_B000), "Ver: 3.a.ba");
        // major=10, minor=15, version=16, fix='p' (15).
        assert_eq!(version_from_u32(0xA0F1_0F00), "Ver: a.f.10p");
        // Decimal formatting would have produced "Ver: 3.10.11a" / "Ver: 10.15.16p".
        assert_ne!(version_from_u32(0x30A0_B000), "Ver: 3.10.11a");
    }

    #[test]
    fn upstream_defaults_are_used() {
        assert_eq!(MAX_LOG_FILE_COUNT, 30);
        assert_eq!(MAX_LOG_FILE_COUNT_COMPRESSED, 300);
        assert_eq!(UART_DEFAULT_BAUD, 1_500_000);
        assert_eq!(UART_BAUD_921600, 921_600);
    }

    #[test]
    fn missing_forwarding_constants_match_upstream() {
        assert_eq!(FORWORD_PORT_RM_BUF_SIZE, 9);
        assert_eq!(FORWORD_PORT_OTHER_BUF_SIZE, 6);
        assert_eq!(CMD_REMOTE_SIZE, 8);
        assert_eq!(PORT_MAX_LEN, 5);
        assert_eq!(MAX_DELETED_SESSION_ID_RECORD_COUNT, 32);
        assert_eq!(MAX_DELETED_SESSION_ID_RECORD_COUNT_DAEMON, 10);
    }
}
