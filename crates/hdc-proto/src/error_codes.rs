//! Exact `[E00xxxx]` error message formatting, string masking, and path/bundle validation.

use crate::constants::{BUNDLE_MAX_SIZE, BUNDLE_MIN_SIZE};

pub const ERR_E000001_SDK_TOO_LOW: &str =
    "[E000001]:The sdk hdc.exe version is too low, please upgrade to the latest version.";
pub const ERR_E000002_UNAUTHORIZED_NO_PUBKEY: &str =
    "[E000002]:The device unauthorized.\r\nThis server's public key is not set.\r\nPlease check for a confirmation dialog on your device.\r\nOtherwise try 'hdc kill' if that seems wrong.";
pub const ERR_E000003_UNAUTHORIZED_DENIED: &str =
    "[E000003]:The device unauthorized.\r\nThe user denied the access for the device.\r\nPlease execute 'hdc kill' and redo your command,\r\nthen check for a confirmation dialog on your device.";
pub const ERR_E000004_CHANNEL_BEING_ESTABLISHED: &str =
    "[E000004]:The communication channel is being established.\r\nPlease wait for several seconds and try again.";
pub const ERR_E000005_PUBKEY_LOAD_FAILED: &str =
    "[E000005]Failed to load the authorization pub key!\r\nPlease check the key file or delete ~/.harmony/hdckey* and restart.";
pub const ERR_E000006_NO_CONTROL_PERMISSION: &str =
    "[E000006]:The current computer has not obtained the permission to debug the control device.";
pub const ERR_E000008_READ_PUBKEY_FAILED: &str =
    "[E000008]: The hdc server fails to read the public key.";
pub const ERR_E000009_READ_PRIKEY_FAILED: &str =
    "[E000009]: The hdc server fails to read the private key.";
pub const ERR_E00000A_KEY_MISMATCH: &str =
    "[E00000A]: The public key and private key of the hdc server do not match.";
pub const ERR_E000010_AUTH_FAILED: &str = "[E000010]:Auth failed, cannt login the device.";
pub const ERR_E001000_TMODE_USB_UI: &str =
    "[E001000]For USB debugging, please set it on the device's Settings UI";
pub const ERR_E001001_UNKNOWN_CMD: &str = "[E001001]Unknown command";
pub const ERR_E001003_USB_ABNORMAL: &str =
    "[E001003] USB communication abnormal, please check the USB communication link.";
pub const ERR_E001005_DEVICE_NOT_FOUND: &str = "[E001005] Device not found or connected";
pub const ERR_E001100_INVALID_PORT: &str = "[E001100]Invalid port";
pub const ERR_E001104_IP_INCORRECT: &str = "[E001104]:IP address incorrect";
pub const ERR_E001105_UNSUPPORT_OPT_S: &str =
    "[E001105] Unsupport option [s], please try command in HiShell.";
pub const ERR_E001106_OPT_E_IP_INCORRECT: &str = "[E001106]-e content IP incorrect.";
pub const ERR_E001300_EMULATOR_TMODE: &str = "[E001300]Not support tmode for Emulator";
pub const ERR_E001408_UART_ABNORMAL: &str =
    "[E001408] UART communication abnormal, please check the UART communication link.";
pub const ERR_E002101_TERMINAL_FAILED: &str =
    "[E002101]:Terminal hdc process failed, please terminal the hdc process in the task manager first.";
pub const ERR_E002102_CREATE_LOG_DIR_FAILED: &str =
    "[E002102]Create hdc_logs directory failed, the logs could not be saved into files.";
pub const ERR_E002103_START_SERVER_FAILED: &str =
    "[E002103]Failed to start the HDC server process!";
pub const ERR_E002105_UNSUPPORT_CMD: &str = "[E002105] Unsupport command";
pub const ERR_E002106_COMM_DAEMON_FAILED: &str = "[E002106] Failed to communicate with daemon";
pub const ERR_E002110_CONNECT_SERVER_FAILED: &str = "[E002110] HDC server connection failed";
pub const ERR_E002117_WRITE_ENDPOINT_FAILED: &str =
    "[E002117] Failed to write HDC server endpoint information";
pub const ERR_E003002_UNSUPPORT_INTERACTIVE_OPT: &str =
    "[E003002] Unsupport interactive shell command option";
pub const ERR_E003004_DEVICE_UNSUPPORT_SHELL_OPT: &str =
    "[E003004] Device does not support this shell option";
pub const ERR_E003005_PARAM_MISSING: &str =
    "[E003005] The parameter is missing, correct your input by referring below:\nUsage: hdc shell [-b bundlename] [COMMAND...]";
pub const ERR_E003007_INVALID_OPT_PARAM: &str =
    "[E003007] Internal error: Invalid option parameters";
pub const ERR_E003008_TLV_ADD_FAILED: &str =
    "[E003008] Internal error: Failed to add value to TLV buffer";
pub const ERR_E003009_TLV_INVALID: &str = "[E003009] Internal error: Invalid tlv buffer";
pub const ERR_E005003_FILE_PARAM_MISSING: &str =
    "[E005003] The parameter is missing, correct your input by referring below:\nUsage: hdc file send|recv [-b bundlename] [-a|-z|-m|-sync] local remote";
pub const ERR_E005008_OP_NOT_ALLOWED: &str = "[E005008] Operation not allowed";
pub const ERR_E005200_UNSUPPORT_FILE_CMD: &str = "[E005200] Unsupport file command";
pub const ERR_E006001_NO_INSTALL_PKG: &str = "[E006001] Not any installation package was found";
pub const ERR_E007100_NEED_DEBUG_MODE: &str = "[E007100] Operate need running under debug mode";
pub const ERR_E00C001_ORG_RESTRICTED: &str = "[E00C001]Operation restricted by the organization.";
pub const ERR_E00C002_REPORT_INACCESSIBLE: &str =
    "[E00C002]Execution intercepted due to inaccessibility of reporting command event.";

pub fn err_e002116_endpoint_conflict(requested: &str, active: &str) -> String {
    format!(
        "[E002116] HDC server endpoint conflict: requested {requested}, active {active}. Use \"-s {active}\" or stop the active server."
    )
}

pub fn err_e003001_invalid_bundle(bundle: &str) -> String {
    format!("[E003001] Invalid bundle name: {bundle}")
}

pub fn err_e003003_unsupport_shell_opt(opt: &str) -> String {
    format!("[E003003] Unsupport shell option: {opt}")
}

pub fn err_e003006_chdir_failed(path: &str) -> String {
    format!("[E003006] Internal error: AsyncCmd chdir failed:{path}")
}

pub fn err_e005004_unsupport_transfer_opt(func: &str, opt: &str) -> String {
    format!("[E005004] {func} doesn't support {opt} option.")
}

pub fn err_e005005_mkdir_failed(err_str: &str, masked_path: &str) -> String {
    format!("[E005005] Error create directory: {err_str}, path:{masked_path}")
}

pub fn err_e005101_invalid_bundle(bundle: &str) -> String {
    format!("[E005101] Invalid bundle name: {bundle}")
}

pub fn err_e005102_path_traversal(path: &str) -> String {
    format!("[E005102] Remote path: {path} is invalid, path traversal detected.")
}

pub fn err_e005102_out_of_app_dir(path: &str) -> String {
    format!("[E005102] Remote path: {path} is invalid, no such file/directory or it's out of the application directory.")
}

/// Masks sensitive strings matching `Hdc::MaskString` in `define_plus.h:54-66`.
pub fn mask_string(s: &str) -> String {
    if s.is_empty() {
        return String::new();
    }
    let bytes = s.as_bytes();
    let len = bytes.len();
    if len <= 6 {
        let first = s.chars().next().unwrap_or('*');
        let last = s.chars().next_back().unwrap_or('*');
        format!("{first}{}{last}", "*".repeat(len))
    } else {
        let head: String = s.chars().take(3).collect();
        let tail_chars: Vec<char> = s.chars().rev().take(3).collect();
        let tail: String = tail_chars.into_iter().rev().collect();
        format!("{head}******{tail}(L:{len})")
    }
}

pub fn mask_session_id(session_id: u32) -> String {
    mask_string(&session_id.to_string())
}

/// Validates bundle names identically to `Base::CheckBundleName` (`src/common/base.cpp:2998`):
/// length in `[7, 128]`, matching `^[0-9a-zA-Z_.]+$`.
pub fn check_bundle_name(bundle_name: &str) -> bool {
    let len = bundle_name.len();
    if !(BUNDLE_MIN_SIZE..=BUNDLE_MAX_SIZE).contains(&len) {
        return false;
    }
    bundle_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

/// Rejects any path containing `..` components (normalized across `/` and `\`),
/// matching `Base::CheckPathTraversal` (`src/common/base.cpp:3704`).
pub fn check_path_traversal(path: &str) -> bool {
    if path.contains('\0') {
        return false;
    }
    path.split(['/', '\\']).all(|comp| comp != "..")
}

/// Detects command injection characters matching `FindCommandInject` (`daemon_app.cpp:21`).
pub fn has_command_inject(input: &str) -> bool {
    const INJECT_CHARS: &[char] = &['|', ';', '&', '$', '<', '>', '`', '\\', '!', '\n'];
    input.chars().any(|c| INJECT_CHARS.contains(&c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_name_and_path_traversal_checks() {
        assert!(check_bundle_name("com.example.app"));
        assert!(!check_bundle_name("short"));
        assert!(!check_bundle_name("com.example/bad"));
        assert!(!check_bundle_name("com..bad-dash"));
        assert!(check_path_traversal("/data/local/tmp/a..b.txt"));
        assert!(!check_path_traversal("/data/local/../tmp/a.txt"));
        assert!(!check_path_traversal("foo\\..\\bar"));
    }
}
