//! Two-phase CLI splitting, global flag parsing, `HostShellOption`, `Usage`/`Verbose`,
//! and `TranslateCommand::string_to_format_command` matching `src/host/main.cpp`,
//! `src/host/host_shell_option.cpp`, and `src/host/translate.cpp` 100%.

use crate::config::{
    format_server_listen_string, validate_connect_key, validate_forward_listen_ip, RuntimeConfig,
};
use hdc_proto::constants::*;
use hdc_proto::enums::{HdcCommand, ShellExecuteTag};
use hdc_proto::error_codes::{
    check_bundle_name, err_e003001_invalid_bundle, err_e003003_unsupport_shell_opt,
    ERR_E001104_IP_INCORRECT, ERR_E003002_UNSUPPORT_INTERACTIVE_OPT, ERR_E003005_PARAM_MISSING,
    ERR_E003007_INVALID_OPT_PARAM, ERR_E003008_TLV_ADD_FAILED,
};
use hdc_proto::{registered_shell_tags, TlvBuf};
use std::net::Ipv4Addr;
use std::path::MAIN_SEPARATOR;

pub use crate::help_text::{usage, verbose};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormatCommand {
    pub cmd_flag: u16,
    /// Raw command parameters (may contain binary TLV bytes for `CMD_UNITY_EXECUTE_EX` / `CMD_SHELL_INIT`).
    pub parameters: Vec<u8>,
    pub b_jump_do: bool,
}

impl FormatCommand {
    pub fn parameters_str(&self) -> String {
        String::from_utf8_lossy(&self.parameters).into_owned()
    }
}

/// Splits command line into option args string and command string, matching
/// `SplitOptionAndCommand` (`src/host/main.cpp:41-156`).
pub fn split_option_and_command(args: &[String]) -> (Vec<String>, String) {
    split_option_and_command_with_cwd(args, None)
}

pub fn split_option_and_command_with_cwd(
    args: &[String],
    cwd_override: Option<&str>,
) -> (Vec<String>, String) {
    let mut options: Vec<String> = Vec::new();
    let mut command = String::new();
    let mut found_command = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        if !found_command {
            let next = args.get(i + 1).map(String::as_str);
            if let Some((matched, consumed)) = is_register_command(arg, next) {
                found_command = true;
                command = matched;
                if consumed == 2 {
                    i += 1;
                }
                append_cwd_when_transfer(&mut command, cwd_override);
                i += 1;
                continue;
            }
        }
        if found_command {
            if !command.is_empty() {
                command.push(' ');
            }
            if arg.contains(' ') {
                command.push('"');
                command.push_str(arg);
                command.push('"');
            } else {
                command.push_str(arg);
            }
        } else {
            options.push(arg.clone());
        }
        i += 1;
    }
    // C++ joins the option tokens into one string and re-parses it with
    // `SplitCommandToArgs` (`main.cpp:617-627`), which drops empty argv
    // elements. Mirror that so `hdc -s ""` behaves like a missing optarg.
    options.retain(|arg| !arg.is_empty());
    (options, command)
}

fn is_register_command(cmd: &str, next: Option<&str>) -> Option<(String, usize)> {
    const REGISTERED: &[&str] = &[
        CMDSTR_SOFTWARE_VERSION,
        CMDSTR_SOFTWARE_HELP,
        CMDSTR_TARGET_DISCOVER,
        CMDSTR_LIST_TARGETS,
        CMDSTR_CHECK_SERVER,
        CMDSTR_CHECK_DEVICE,
        CMDSTR_WAIT_FOR,
        CMDSTR_CONNECT_ANY,
        CMDSTR_CONNECT_TARGET,
        CMDSTR_TARGET_RECONNECT,
        CMDSTR_SHELL,
        CMDSTR_SHELL_EX,
        CMDSTR_FILE_SEND,
        CMDSTR_FILE_RECV,
        CMDSTR_FORWARD_FPORT,
        CMDSTR_FORWARD_RPORT,
        CMDSTR_SERVICE_KILL,
        CMDSTR_SERVICE_START,
        CMDSTR_GENERATE_KEY,
        CMDSTR_APP_INSTALL,
        CMDSTR_APP_UNINSTALL,
        CMDSTR_TARGET_MOUNT,
        CMDSTR_HILOG,
        CMDSTR_STARTUP_MODE,
        CMDSTR_BUGREPORT,
        CMDSTR_TARGET_MODE,
        CMDSTR_APP_SIDELOAD,
        CMDSTR_TARGET_REBOOT,
        CMDSTR_LIST_JDWP,
        CMDSTR_TRACK_JDWP,
        CMDSTR_FLASHD_UPDATE,
        CMDSTR_FLASHD_FLASH,
        CMDSTR_FLASHD_ERASE,
        CMDSTR_FLASHD_FORMAT,
        CMDSTR_SPAWN_SUB,
        CMDSTR_KILLALL_SUB,
    ];

    let double = match next {
        Some(n) => format!("{cmd} {n}"),
        None => format!("{cmd} "),
    };
    for &v in REGISTERED {
        if double == v {
            return Some((double, 2));
        }
        if cmd == v || cmd.starts_with(CMDSTR_WAIT_FOR) {
            return Some((cmd.to_string(), 1));
        }
    }
    None
}

fn append_cwd_when_transfer(command: &mut String, cwd_override: Option<&str>) {
    if !matches!(
        command.as_str(),
        CMDSTR_FILE_SEND | CMDSTR_FILE_RECV | CMDSTR_APP_INSTALL | CMDSTR_APP_SIDELOAD
    ) {
        return;
    }
    let cwd = if let Some(c) = cwd_override {
        c.to_string()
    } else if let Ok(p) = std::env::current_dir() {
        p.to_string_lossy().into_owned()
    } else {
        return;
    };
    let mut cwd_norm = cwd;
    if !cwd_norm.ends_with(['/', '\\']) {
        cwd_norm.push(MAIN_SEPARATOR);
    }
    if !command.is_empty() {
        command.push(' ');
    }
    command.push_str(CMDSTR_REMOTE_PARAMETER);
    command.push_str(" -cwd \"");
    command.push_str(&cwd_norm);
    command.push('"');
}

/// Tokenizes a command line string identically to `Base::SplitCommandToArgs` (`base.cpp:1354`):
/// whitespace separators `' '`, `'\t'`, `'\n'`, `'\r'`, double-quote toggling without backslash escaping.
pub fn split_command_to_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut in_text = false;

    for ch in input.chars() {
        if in_quotes {
            if ch == '"' {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => {
                    in_quotes = true;
                    in_text = true;
                }
                ' ' | '\t' | '\n' | '\r' => {
                    if in_text {
                        args.push(std::mem::take(&mut current));
                    }
                    in_text = false;
                }
                other => {
                    in_text = true;
                    current.push(other);
                }
            }
        }
    }
    if in_text {
        args.push(current);
    }
    args
}

/// Action requested by global CLI options before dispatching a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EarlyExit {
    HelpStderr(String),
    VersionStdout(String),
    StdoutMessage(String),
    /// A deferred option error (`-d`) was already printed; stop after option parsing
    /// without dispatching a command (`GetCommandlineOptions` returns `needExit`).
    ExitSilently,
}

/// Parses global flags (`-h`, `-v`, `-l`, `-t`, `-s`, `-e`, `-m`, `-p`, `-S`, `-f`, `-n`, `-c`, `-d`, `-o`, `-N`, `-i`, `-L`)
/// matching `GetCommandlineOptions` (`src/host/main.cpp:440-560`).
pub fn parse_global_options(opt_args: &[String], cfg: &mut RuntimeConfig) -> Result<(), EarlyExit> {
    // Re-encode options identically to getopt skipping argv[0]
    let args = if opt_args.is_empty() {
        &[]
    } else {
        &opt_args[1..]
    };

    let mut i = 0usize;
    // `-d` sets `needExit` but keeps parsing the remaining options in upstream.
    let mut need_exit = false;
    while i < args.len() {
        let tok = &args[i];
        if !tok.starts_with('-') || tok == "-" {
            i += 1;
            continue;
        }
        let chars: Vec<char> = tok[1..].chars().collect();
        let mut c_idx = 0usize;
        while c_idx < chars.len() {
            let ch = chars[c_idx];
            match ch {
                'h' => {
                    let is_verbose = args.get(i + 1).map(String::as_str) == Some("verbose")
                        && c_idx + 1 == chars.len();
                    let text = if is_verbose { verbose() } else { usage() };
                    return Err(EarlyExit::HelpStderr(text));
                }
                'v' => {
                    return Err(EarlyExit::VersionStdout(format!("{}\n", get_version())));
                }
                'f' => {}
                'm' => cfg.is_server_mode = true,
                'p' => cfg.is_pull_server = false,
                'n' => cfg.container_in_out = "-n".to_string(),
                'c' => cfg.container_in_out = "-c".to_string(),
                'S' => cfg.external_cmd = true,
                'N' => cfg.is_subserver = true,
                // Flags requiring an argument: l, t, s, e, d, o, i, L
                'l' | 't' | 's' | 'e' | 'd' | 'o' | 'i' | 'L' => {
                    let optarg: String = if c_idx + 1 < chars.len() {
                        chars[c_idx + 1..].iter().collect()
                    } else {
                        i += 1;
                        if i >= args.len() {
                            // getopt missing argument hits '?' which silently breaks
                            return Ok(());
                        }
                        args[i].clone()
                    };
                    match ch {
                        'l' => {
                            let lvl = validate_and_parse_log_level(&optarg)
                                .map_err(EarlyExit::StdoutMessage)?;
                            cfg.is_custom_loglevel = true;
                            cfg.log_level = lvl;
                        }
                        't' => {
                            cfg.connect_key =
                                validate_connect_key(&optarg).map_err(EarlyExit::StdoutMessage)?;
                        }
                        's' => {
                            cfg.server_listen_string = format_server_listen_string(&optarg)
                                .map_err(EarlyExit::StdoutMessage)?;
                        }
                        'e' => {
                            cfg.forward_listen_ip = validate_forward_listen_ip(&optarg)
                                .map_err(EarlyExit::StdoutMessage)?;
                        }
                        'd' => {
                            // Upstream prints immediately and continues the option loop, so
                            // `-d x -h` still prints Usage afterwards.
                            println!("Not support command...");
                            need_exit = true;
                        }
                        'o' => {
                            cfg.subserver_port = format_server_listen_string(&optarg)
                                .map_err(EarlyExit::StdoutMessage)?;
                        }
                        'i' => {
                            if optarg.len() > MAX_CONNECTKEY_SIZE {
                                return Err(EarlyExit::StdoutMessage(
                                    "Device serial too long".to_string(),
                                ));
                            }
                            cfg.subserver_serial = optarg;
                        }
                        'L' => cfg.subserver_log_file_name = optarg,
                        _ => unreachable!(),
                    }
                    break;
                }
                _ => {
                    // getopt '?' silently ignored
                }
            }
            c_idx += 1;
        }
        i += 1;
    }
    if need_exit {
        return Err(EarlyExit::ExitSilently);
    }
    Ok(())
}

fn validate_and_parse_log_level(optarg: &str) -> Result<crate::config::LogLevel, String> {
    if optarg.is_empty() {
        return Err("Loglevel error: empty argument!".to_string());
    }
    if !optarg.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Loglevel error: invalid number string!".to_string());
    }
    let Ok(n) = optarg.parse::<i32>() else {
        return Err("Loglevel error: invalid number format!".to_string());
    };
    if !(0..=6).contains(&n) {
        return Err("Loglevel error!".to_string());
    }
    Ok(crate::config::LogLevel::from_u8(n as u8).unwrap())
}

/// Parses `shell -b <bundle> [cmd...]` into binary `TlvBuf` (`src/host/host_shell_option.cpp`).
pub fn format_shell_options_to_tlv(
    input: &str,
    start_pos: usize,
) -> Result<(Vec<u8>, bool), String> {
    if input.is_empty() || start_pos >= input.len() {
        return Err(ERR_E003007_INVALID_OPT_PARAM.to_string());
    }
    let args = split_command_to_args(&input[start_pos..]);
    if args.is_empty() {
        return Err(ERR_E003007_INVALID_OPT_PARAM.to_string());
    }
    let mut tb = TlvBuf::with_valid_tags(registered_shell_tags());
    let mut i = 0usize;
    let mut ok = false;
    while i < args.len() {
        let arg = &args[i];
        if arg == "-b" {
            if i + 1 >= args.len() {
                return Err(ERR_E003005_PARAM_MISSING.to_string());
            }
            let bundle = &args[i + 1];
            if !check_bundle_name(bundle) {
                return Err(err_e003001_invalid_bundle(bundle));
            }
            if !tb.append_str(ShellExecuteTag::Bundle as u32, bundle) {
                return Err(ERR_E003008_TLV_ADD_FAILED.to_string());
            }
            ok = true;
            i += 2;
        } else if arg.starts_with('-') {
            return Err(err_e003003_unsupport_shell_opt(arg));
        } else {
            let cmd = args[i..].join(" ");
            if cmd.is_empty() {
                return Err(ERR_E003002_UNSUPPORT_INTERACTIVE_OPT.to_string());
            }
            if !tb.append_str(ShellExecuteTag::Cmd as u32, &cmd) {
                return Err(ERR_E003008_TLV_ADD_FAILED.to_string());
            }
            ok = true;
            break;
        }
    }
    if !ok {
        return Err(ERR_E003007_INVALID_OPT_PARAM.to_string());
    }
    let has_command = tb.find_bytes(ShellExecuteTag::Cmd as u32).is_some();
    Ok((tb.to_bytes(), has_command))
}

fn is_whole_or_has_param(input: &str, command: &str) -> bool {
    if input == command {
        return true;
    }
    if input.len() <= command.len() || !input.starts_with(command) {
        return false;
    }
    let next = input.as_bytes()[command.len()];
    next == b' ' || next == 0
}

fn target_connect(out: &mut FormatCommand) -> String {
    let raw_params = out.parameters_str();
    let trimmed_params = raw_params.trim_end_matches('\0').to_string();
    let mut params = trimmed_params.clone();
    if params.ends_with(" -remove") {
        params.truncate(params.len() - 8);
        out.cmd_flag = HdcCommand::KernelTargetDisconnect as u16;
    } else {
        out.cmd_flag = HdcCommand::KernelTargetConnect as u16;
        if params.len() > 50 {
            out.b_jump_do = true;
            out.parameters = params.into_bytes();
            return "Error connect key's size".to_string();
        }
    }
    if let Some(colon) = params.find(':') {
        let mut ip = params[..colon].to_string();
        if ip == "localhost" {
            ip = "127.0.0.1".to_string();
            params.replace_range(..colon, &ip);
        }
        if ip.parse::<Ipv4Addr>().is_err() {
            out.b_jump_do = true;
            out.parameters = params.into_bytes();
            return ERR_E001104_IP_INCORRECT.to_string();
        }
        let sport = &params[params.find(':').unwrap() + 1..];
        if sport.is_empty() || !sport.bytes().all(|b| b.is_ascii_digit()) {
            out.b_jump_do = true;
            out.parameters = params.into_bytes();
            return "Port incorrect".to_string();
        }
        let port: i32 = sport.parse().unwrap_or(0);
        if port <= 0 || port > i32::from(MAX_IP_PORT) {
            out.b_jump_do = true;
            out.parameters = params.into_bytes();
            return "IP:Port incorrect".to_string();
        }
    }
    out.parameters = params.into_bytes();
    String::new()
}

fn forward_port(c_input: &str, out: &mut FormatCommand) -> String {
    let extra = c_input.get(6..).unwrap_or("");
    if c_input.starts_with(CMDSTR_FORWARD_FPORT) && extra == "ls" {
        out.cmd_flag = HdcCommand::ForwardList as u16;
    } else if c_input.starts_with(CMDSTR_FORWARD_FPORT) && extra.starts_with("rm") {
        out.cmd_flag = HdcCommand::ForwardRemove as u16;
        if extra != "rm" {
            out.parameters = c_input.get(9..).unwrap_or("").as_bytes().to_vec();
        }
    } else {
        let valid_prefixes = [
            "tcp:",
            "localabstract:",
            "localreserved:",
            "localfilesystem:",
            "dev:",
            "jdwp:",
            "ark:",
        ];
        if !valid_prefixes.iter().any(|p| extra.starts_with(p)) {
            out.b_jump_do = true;
            out.cmd_flag = HdcCommand::ForwardInit as u16;
            out.parameters = c_input.as_bytes().to_vec();
            return "Incorrect forward command".to_string();
        }
        out.cmd_flag = HdcCommand::ForwardInit as u16;
        out.parameters = c_input.as_bytes().to_vec();
    }
    String::new()
}

/// C `atoi`-like leading-integer parse used by `RunMode` (`translate.cpp:453`):
/// `123abc` -> 123, `abc` -> 0, `+12` -> 12.
fn atoi_leading(input: &str) -> i32 {
    let trimmed = input.trim_start_matches(|c: char| c.is_ascii_whitespace());
    let (negative, digits) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let digits: String = digits.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return 0;
    }
    let magnitude: i64 = digits.parse().unwrap_or(i64::from(i32::MAX));
    let value = if negative { -magnitude } else { magnitude };
    value.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

fn run_mode(c_input: &str, out: &mut FormatCommand) -> String {
    out.cmd_flag = HdcCommand::UnityRunmode as u16;
    if c_input.len() <= CMDSTR_TARGET_MODE.len() {
        out.b_jump_do = true;
        return "Error input parameter".to_string();
    }
    let params = &c_input[CMDSTR_TARGET_MODE.len() + 1..];
    out.parameters = params.as_bytes().to_vec();
    if !params.starts_with("port") && params != CMDSTR_TMODE_USB {
        out.b_jump_do = true;
        return "Error tmode command".to_string();
    }
    if let Some(rest) = params.strip_prefix("port ") {
        if rest == "close" {
            return String::new();
        }
        let port = atoi_leading(rest);
        if port <= 0 || port > i32::from(MAX_IP_PORT) {
            out.b_jump_do = true;
            return "Incorrect port range".to_string();
        }
    }
    String::new()
}

fn target_reboot(c_input: &str, out: &mut FormatCommand) {
    out.cmd_flag = HdcCommand::UnityReboot as u16;
    if c_input != CMDSTR_TARGET_REBOOT {
        let mut param = c_input
            .get(CMDSTR_TARGET_REBOOT.len() + 1..)
            .unwrap_or("")
            .to_string();
        if param == "-bootloader" || param == "-recovery" || param == "-flashd" {
            param.remove(0);
        }
        out.parameters = param.into_bytes();
    }
}

/// Converts a client command frame (`raw` bytes, optionally with trailing NUL like C++) into
/// `(FormatCommand, error_or_immediate_echo_with_trailing_nl)`.
pub fn string_to_format_command(raw: &[u8]) -> (FormatCommand, String) {
    let mut out = FormatCommand::default();
    let input = String::from_utf8_lossy(raw).into_owned();
    let c_str = input.trim_end_matches('\0');
    let mut err = String::new();

    if c_str.starts_with(CMDSTR_SOFTWARE_HELP) {
        out.cmd_flag = HdcCommand::KernelHelp as u16;
        out.b_jump_do = true;
        err = if c_str.contains(" verbose") {
            verbose()
        } else {
            usage()
        };
    } else if c_str == CMDSTR_SOFTWARE_VERSION {
        out.cmd_flag = HdcCommand::KernelHelp as u16;
        out.b_jump_do = true;
        err = get_version();
    } else if c_str == CMDSTR_TARGET_DISCOVER {
        out.cmd_flag = HdcCommand::KernelTargetDiscover as u16;
    } else if c_str.starts_with(CMDSTR_LIST_TARGETS) {
        out.cmd_flag = HdcCommand::KernelTargetList as u16;
        if c_str.contains(" -v") {
            out.parameters = b"v".to_vec();
        }
    } else if c_str.starts_with(CMDSTR_SERVICE_START) {
        out.cmd_flag = HdcCommand::ServiceStart as u16;
    } else if c_str.starts_with(CMDSTR_CHECK_SERVER) {
        out.cmd_flag = HdcCommand::CheckServer as u16;
    } else if c_str.starts_with(CMDSTR_CHECK_DEVICE) {
        out.cmd_flag = HdcCommand::CheckDevice as u16;
        out.parameters = c_str
            .get(CMDSTR_CHECK_DEVICE.len() + 1..)
            .unwrap_or("")
            .as_bytes()
            .to_vec();
    } else if c_str.starts_with(CMDSTR_WAIT_FOR) {
        out.cmd_flag = HdcCommand::WaitFor as u16;
    } else if c_str == CMDSTR_CONNECT_ANY {
        out.cmd_flag = HdcCommand::KernelTargetAny as u16;
    } else if is_whole_or_has_param(c_str, CMDSTR_TARGET_RECONNECT) {
        out.cmd_flag = HdcCommand::KernelTargetReconnect as u16;
        if c_str.len() > CMDSTR_TARGET_RECONNECT.len() + 1 {
            let rest = &c_str[CMDSTR_TARGET_RECONNECT.len() + 1..];
            // Upstream splits only on `' '` (`translate.cpp:516-525`); tabs/newlines
            // remain part of the connect key.
            let trimmed = rest.trim_start_matches(' ');
            if !trimmed.is_empty() {
                let end = trimmed.find(' ').unwrap_or(trimmed.len());
                out.parameters = trimmed.as_bytes()[..end].to_vec();
            }
        }
    } else if c_str.starts_with(CMDSTR_CONNECT_TARGET) {
        out.parameters = c_str
            .get(CMDSTR_CONNECT_TARGET.len() + 1..)
            .unwrap_or("")
            .as_bytes()
            .to_vec();
        err = target_connect(&mut out);
    } else if c_str.starts_with(CMDSTR_SHELL_EX) {
        match format_shell_options_to_tlv(c_str, CMDSTR_SHELL_EX.len() - 1) {
            Ok((tlv_bytes, has_cmd)) => {
                out.parameters = tlv_bytes;
                out.cmd_flag = if has_cmd {
                    HdcCommand::UnityExecuteEx as u16
                } else {
                    HdcCommand::ShellInit as u16
                };
            }
            Err(e) => {
                out.b_jump_do = true;
                err = e;
            }
        }
    } else if let Some(rest) = c_str.strip_prefix("shell ") {
        out.cmd_flag = HdcCommand::UnityExecute as u16;
        out.parameters = rest.as_bytes().to_vec();
    } else if c_str == CMDSTR_SHELL {
        out.cmd_flag = HdcCommand::ShellInit as u16;
    } else if c_str.starts_with(CMDSTR_FILE_SEND) || c_str.starts_with(CMDSTR_FILE_RECV) {
        out.cmd_flag = HdcCommand::FileInit as u16;
        out.parameters = c_str.as_bytes()[5..].to_vec();
    } else if c_str.starts_with("fport ") || c_str.starts_with("rport ") {
        err = forward_port(c_str, &mut out);
    } else if c_str.starts_with(CMDSTR_APP_INSTALL) {
        out.cmd_flag = HdcCommand::AppInit as u16;
        out.parameters = c_str.as_bytes().to_vec();
    } else if c_str.starts_with(CMDSTR_APP_UNINSTALL) {
        out.cmd_flag = HdcCommand::AppUninstall as u16;
        out.parameters = c_str.as_bytes().to_vec();
        if out.parameters.len() > MAX_APP_PARAM_SIZE || out.parameters.len() < MIN_APP_PARAM_SIZE {
            err = "Package's path incorrect".to_string();
            out.b_jump_do = true;
        }
    } else if c_str == CMDSTR_TARGET_MOUNT {
        out.cmd_flag = HdcCommand::UnityRemount as u16;
    } else if c_str == CMDSTR_LIST_JDWP {
        out.cmd_flag = HdcCommand::JdwpList as u16;
    } else if c_str.starts_with(CMDSTR_TRACK_JDWP) {
        out.cmd_flag = HdcCommand::JdwpTrack as u16;
        if c_str.contains(" -p") {
            out.parameters = b"p".to_vec();
        } else if c_str.contains(" -a") {
            out.parameters = b"a".to_vec();
        }
    } else if c_str.starts_with(CMDSTR_TARGET_REBOOT) {
        target_reboot(c_str, &mut out);
    } else if c_str.starts_with(CMDSTR_TARGET_MODE) {
        err = run_mode(c_str, &mut out);
    } else if c_str.starts_with(CMDSTR_HILOG) {
        out.cmd_flag = HdcCommand::UnityHilog as u16;
        if c_str.contains(" -h") {
            out.parameters = b"h".to_vec();
        }
    } else if c_str.starts_with(CMDSTR_STARTUP_MODE) {
        out.cmd_flag = HdcCommand::UnityRootrun as u16;
        if c_str.contains(" -r") {
            out.parameters = b"r".to_vec();
        }
    } else if c_str.starts_with(CMDSTR_APP_SIDELOAD) {
        if c_str.len() == CMDSTR_APP_SIDELOAD.len() {
            err = "Incorrect command, please with local path".to_string();
            out.b_jump_do = true;
        }
        out.cmd_flag = HdcCommand::AppSideload as u16;
        out.parameters = c_str.as_bytes().to_vec();
    } else if c_str.starts_with(CMDSTR_BUGREPORT) {
        out.cmd_flag = HdcCommand::UnityBugreportInit as u16;
        if c_str == CMDSTR_BUGREPORT {
            out.parameters = b"bugreport ".to_vec();
        } else {
            out.parameters = c_str.as_bytes().to_vec();
        }
    } else if c_str.starts_with(CMDSTR_INNER_ENABLE_KEEPALIVE) {
        out.cmd_flag = HdcCommand::KernelEnableKeepalive as u16;
    } else if let Some(flash_cmd) = check_match_flashd_cmd(c_str) {
        out.cmd_flag = flash_cmd as u16;
        out.parameters = c_str.as_bytes().to_vec();
    } else if c_str.starts_with(CMDSTR_SPAWN_SUB) {
        out.cmd_flag = HdcCommand::SpawnSub as u16;
        out.parameters = c_str.as_bytes().to_vec();
    } else {
        err = "Unknown command...".to_string();
        out.b_jump_do = true;
    }

    if !err.is_empty() {
        err.push('\n');
    }
    (out, err)
}

pub fn check_match_flashd_cmd(c_str: &str) -> Option<HdcCommand> {
    if c_str.starts_with("update ") && c_str.len() > 7 {
        Some(HdcCommand::FlashdUpdateInit)
    } else if c_str.starts_with("flash ") && c_str.len() > 6 {
        Some(HdcCommand::FlashdFlashInit)
    } else if c_str.starts_with("erase ") && c_str.len() > 6 {
        Some(HdcCommand::FlashdErase)
    } else if c_str.starts_with("format ") && c_str.len() > 7 {
        Some(HdcCommand::FlashdFormat)
    } else {
        None
    }
}

/// Checks if a command runs interactive shell mode (`HdcClient::IsInteractiveShell`).
pub fn is_interactive_shell_command(command: &str) -> bool {
    // `HdcClient::SetShellInteractive` (`client.cpp:932-958`) is purely syntactic:
    // `shell` is interactive; `shell -...` stays interactive while every token is
    // either `shell` or `-b <bundle>`. A command token (or an unsupported option)
    // makes it non-interactive. Validation errors still count as interactive so the
    // client emits the non-TTY warning before the server rejects the option.
    let trimmed = command.trim_end_matches('\0');
    if trimmed == CMDSTR_SHELL {
        return true;
    }
    if !trimmed.starts_with(CMDSTR_SHELL_EX) {
        return false;
    }
    let mut skip_next = 0usize;
    for arg in split_command_to_args(trimmed) {
        if skip_next > 0 {
            skip_next -= 1;
            continue;
        }
        if arg == CMDSTR_SHELL {
            continue;
        }
        if arg == "-b" {
            skip_next += 1;
            continue;
        }
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_option_and_command_cases() {
        let args: Vec<String> = ["hdc", "-t", "SN123", "shell", "-b", "com.example.app", "ls"]
            .into_iter()
            .map(String::from)
            .collect();
        let (opts, cmd) = split_option_and_command_with_cwd(&args, Some("/tmp"));
        assert_eq!(opts, vec!["hdc", "-t", "SN123"]);
        assert_eq!(cmd, "shell -b com.example.app ls");

        let args2: Vec<String> = ["hdc", "file", "send", "a.txt", "/data/local/tmp/a.txt"]
            .into_iter()
            .map(String::from)
            .collect();
        let (_, cmd2) = split_option_and_command_with_cwd(&args2, Some("/work"));
        assert!(cmd2.starts_with("file send remote -cwd \"/work"));
        assert!(cmd2.ends_with("\" a.txt /data/local/tmp/a.txt"));
    }

    #[test]
    fn translate_shell_options_and_errors() {
        let (cmd, err) = string_to_format_command(b"shell -b com.example.app ls -l");
        assert!(err.is_empty());
        assert_eq!(cmd.cmd_flag, HdcCommand::UnityExecuteEx as u16);

        let (cmd2, err2) = string_to_format_command(b"shell -b com.example.app");
        assert!(err2.is_empty());
        assert_eq!(cmd2.cmd_flag, HdcCommand::ShellInit as u16);
        assert!(is_interactive_shell_command("shell -b com.example.app"));

        let (bad1, e1) = string_to_format_command(b"shell -b short");
        assert!(bad1.b_jump_do);
        assert!(e1.contains("[E003001] Invalid bundle name: short"));

        let (bad2, e2) = string_to_format_command(b"shell -x ls");
        assert!(bad2.b_jump_do);
        assert!(e2.contains("[E003003] Unsupport shell option: -x"));

        let (bad3, e3) = string_to_format_command(b"shell -b");
        assert!(bad3.b_jump_do);
        assert!(e3.contains("[E003005] The parameter is missing"));
    }

    #[test]
    fn empty_option_arguments_are_dropped_like_cpp_reparse() {
        // C++ re-joins and re-splits the option string, so an empty argv element
        // disappears; `-s ""` then behaves like a missing optarg.
        let args: Vec<String> = ["hdc", "-s", ""].into_iter().map(String::from).collect();
        let (opts, cmd) = split_option_and_command(&args);
        assert_eq!(opts, vec!["hdc", "-s"]);
        assert!(cmd.is_empty());
    }

    #[test]
    fn interactive_shell_classification_matches_set_shell_interactive() {
        // `client.cpp:932-958`: `shell` and `shell -b <bundle>` with no command are
        // interactive even when the bundle is invalid, because validation happens later.
        assert!(is_interactive_shell_command("shell"));
        assert!(is_interactive_shell_command("shell -b"));
        assert!(is_interactive_shell_command("shell -b short"));
        assert!(is_interactive_shell_command("shell -b com.example.app"));
        assert!(!is_interactive_shell_command("shell ls"));
        assert!(!is_interactive_shell_command("shell -b com.example.app ls"));
        assert!(!is_interactive_shell_command("shell -x"));
        assert!(!is_interactive_shell_command("list targets"));
    }

    #[test]
    fn translate_tconn_fport_tmode_boot() {
        let (c1, e1) = string_to_format_command(b"tconn localhost:8710");
        assert!(e1.is_empty());
        assert_eq!(c1.parameters_str(), "127.0.0.1:8710");

        let (c2, e2) = string_to_format_command(b"tconn 999.1.1.1:8710");
        assert!(c2.b_jump_do);
        assert!(e2.contains("[E001104]:IP address incorrect"));

        let (c3, _) = string_to_format_command(b"target boot -bootloader");
        assert_eq!(c3.parameters_str(), "bootloader");

        let (c4, e4) = string_to_format_command(b"fport bad:1 tcp:2");
        assert!(c4.b_jump_do);
        assert!(e4.contains("Incorrect forward command"));
    }

    #[test]
    fn tmode_port_uses_atoi_leading_digits() {
        let (ok, err) = string_to_format_command(b"tmode port 123abc");
        assert!(err.is_empty(), "{err:?}");
        assert!(!ok.b_jump_do);
        assert_eq!(ok.parameters_str(), "port 123abc");

        let (bad, err2) = string_to_format_command(b"tmode port abc");
        assert!(bad.b_jump_do);
        assert_eq!(err2, "Incorrect port range\n");
    }

    #[test]
    fn reconnect_parameters_split_on_space_only() {
        let (c, err) = string_to_format_command(b"reconnect 1.2.3.4:8710 extra");
        assert!(err.is_empty());
        assert_eq!(c.parameters_str(), "1.2.3.4:8710");

        let (c2, _) = string_to_format_command(b"reconnect a\tb c");
        assert_eq!(c2.parameters_str(), "a\tb");
    }

    #[test]
    fn dash_d_is_deferred_and_help_still_wins() {
        let mut cfg = RuntimeConfig::default();
        let args: Vec<String> = ["hdc", "-d", "x", "-h"]
            .into_iter()
            .map(String::from)
            .collect();
        match parse_global_options(&args, &mut cfg) {
            Err(EarlyExit::HelpStderr(text)) => {
                assert!(text.contains("OpenHarmony device connector(hdc)"))
            }
            other => panic!("expected help, got {other:?}"),
        }

        let args2: Vec<String> = ["hdc", "-d", "x"].into_iter().map(String::from).collect();
        assert_eq!(
            parse_global_options(&args2, &mut cfg),
            Err(EarlyExit::ExitSilently)
        );
    }

    #[test]
    fn empty_server_port_messages_and_uds_rejection() {
        assert_eq!(
            crate::config::init_server_addr_from_env(Some("")).unwrap_err(),
            "OHOS_HDC_SERVER_PORT  is not in (0, 65535] range"
        );
        assert_eq!(
            crate::config::format_server_listen_string("").unwrap_err(),
            "The port-string's length must be in [1, 5]"
        );
        #[cfg(not(feature = "ohos"))]
        assert_eq!(
            crate::config::format_server_listen_string("uds").unwrap_err(),
            "The port must be digit str:uds"
        );
    }
}
