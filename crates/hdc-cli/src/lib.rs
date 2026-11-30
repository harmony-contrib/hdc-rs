//! Shared host CLI orchestration for `hdc` and `hdc-rs` matching `src/host/main.cpp`.

use hdc_core::client::{
    generate_key_file, kill_local_server, kill_subservers, server_connect_error_reason,
    ChannelExecOptions, HdcChannelClient, CONNECT_SERVER_FAILED_MSG,
    HDC_SERVER_CONNECTION_FAILED_MSG,
};
use hdc_core::config::{
    format_server_listen_string, hdc_tmp_dir, init_server_addr_from_env, log_level_from_env,
    LogLevel, RuntimeConfig,
};
use hdc_core::error::HdcError;
use hdc_core::instance::{
    acquire_server_lock, check_server_running, default_inspect_server_instance,
    write_server_instance_info, ServerLockState,
};
use hdc_core::logging::GlobalHdcLogger;
use hdc_core::server::{pullup_server_with_options, HdcServer};
use hdc_core::subserver::{check_client_param, register_subserver_pid, unregister_subserver_pid};
use hdc_core::translate::{parse_global_options, split_option_and_command, usage, EarlyExit};
use hdc_proto::constants::{
    CMDSTR_GENERATE_KEY, CMDSTR_HILOG, CMDSTR_KILLALL_SUB, CMDSTR_SERVICE_KILL,
    CMDSTR_SERVICE_START, CMDSTR_SPAWN_SUB, ENV_BACKGROUND_SERVER,
};
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn init_cli_logging(cfg: &RuntimeConfig) {
    let is_bg = std::env::var(ENV_BACKGROUND_SERVER)
        .map(|v| v == "1")
        .unwrap_or(false);
    let (console_level, file_level) = if cfg.is_server_mode || cfg.is_subserver {
        if is_bg {
            let fl = log_level_from_env().unwrap_or(if cfg.is_custom_loglevel {
                cfg.log_level
            } else {
                LogLevel::Info
            });
            (LogLevel::Off, fl)
        } else {
            let cl = if cfg.is_custom_loglevel {
                cfg.log_level
            } else {
                LogLevel::Warn
            };
            let fl = if cfg.is_custom_loglevel {
                cfg.log_level
            } else {
                log_level_from_env().unwrap_or(LogLevel::Debug)
            };
            (cl, fl)
        }
    } else {
        // Client mode keeps stderr clean below `-l 5` (`parity_cli.rs` contract),
        // emitting diagnostic logs to stderr only when explicitly requested via `-l 5` / `-l 6`.
        let cl = if cfg.is_custom_loglevel && cfg.log_level >= LogLevel::All {
            cfg.log_level
        } else {
            LogLevel::Off
        };
        (cl, LogLevel::Off)
    };
    GlobalHdcLogger::install(console_level, file_level);
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn find_command_inject(input: &str) -> bool {
    const INJECT_CHARS: &[char] = &['|', ';', '&', '$', '<', '>', '`', '\\', '!', '\n'];
    input.chars().any(|c| INJECT_CHARS.contains(&c))
}

/// Matches `HdcClient::IsCaptureCommand` (`client.cpp:541-560`): after the literal
/// `hilog` prefix, skip spaces (only `' '`) and accept a token beginning with `parse`;
/// any trailing text is allowed (`hilogparse`, `hilog parsex`).
fn is_capture_command(command: &str) -> bool {
    let bytes = command.as_bytes();
    if !bytes.starts_with(CMDSTR_HILOG.as_bytes()) {
        return false;
    }
    let mut idx = CMDSTR_HILOG.len();
    while idx < bytes.len() {
        if bytes[idx] == b' ' {
            idx += 1;
            continue;
        }
        return bytes[idx..].starts_with(b"parse");
    }
    false
}

/// Executes the capture command string through the platform hilog tool
/// (`HdcClient::RunExecuteCommand`, `client.cpp:526-539`), never reading the log file.
fn run_capture_command(command: &str) {
    if find_command_inject(command) {
        println!("Incorrect command option");
        return;
    }
    #[cfg(unix)]
    {
        // Upstream uses `popen(cmd)`; inherit all stdio and ignore the exit code.
        let _ = std::process::Command::new("sh")
            .arg("-c")
            .arg(command)
            .status();
    }
    #[cfg(windows)]
    {
        // Upstream launches `GetHilogPath()` next to the hdc executable with the
        // full command line; pass the tokens after the leading `hilog`.
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let Some(dir) = exe.parent() else {
            return;
        };
        let hilog = dir.join("hilog.exe");
        if !hilog.exists() {
            return;
        }
        let args = hdc_core::translate::split_command_to_args(command);
        let _ = std::process::Command::new(hilog)
            .args(args.iter().skip(1))
            .status();
    }
}

enum ConfirmAnswer {
    Accept,
    Reject,
    Retry,
}

/// C++ `HostUpdater::ConfirmCommand` reader (`host_updater.cpp:311-338`): one byte at a
/// time, spaces skipped, only the first three printable bytes are considered
/// (lower-cased), `\r`/`\n` terminates the answer.
fn read_confirmation_answer() -> ConfirmAnswer {
    let stdin = io::stdin();
    let mut input = stdin.lock();
    read_confirmation_answer_from(&mut input)
}

fn read_confirmation_answer_from<R: Read>(input: &mut R) -> ConfirmAnswer {
    let mut info = String::new();
    let mut i = 0usize;
    loop {
        let mut byte = [0u8; 1];
        match input.read(&mut byte) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let c = byte[0];
        if i > 3 {
            break;
        }
        if info.len() >= 1024 {
            return ConfirmAnswer::Reject;
        }
        if c == b'\r' || c == b'\n' {
            break;
        }
        if c == b' ' {
            continue;
        }
        if i < 3 && (0x20..=0x7e).contains(&c) {
            info.push((c as char).to_ascii_lowercase());
        }
        i += 1;
    }
    match info.as_str() {
        "y" | "yes" => ConfirmAnswer::Accept,
        "n" | "no" => ConfirmAnswer::Reject,
        _ => ConfirmAnswer::Retry,
    }
}

/// Selects the confirmation prompt exactly like `HostUpdater::ConfirmCommand`
/// (`host_updater.cpp:289-303`): `strncmp` prefixes, `update` never prompts, and a
/// literal `" -f"` anywhere bypasses the prompt. Prompt strings are byte-identical.
fn flash_confirm_prompt(command: &str) -> Option<&'static str> {
    // Upstream compares against `"update "`, `"flash "`, `"erase "`, `"format "`
    // (trailing space included), so the bare words do not prompt.
    if command.contains(" -f") || command.starts_with("update ") {
        return None;
    }
    if command.starts_with("flash ") {
        Some("Confirm flash partition ? (Yes/No) ")
    } else if command.starts_with("erase ") {
        Some("Confirm erase partition ? (Yes/No) ")
    } else if command.starts_with("format ") {
        Some("Confirm format partition ? (Yes/No) ")
    } else {
        None
    }
}

/// Prompts up to three times (`MAX_RETRY_COUNT`) and rejects after three invalid answers.
fn confirm_flash_command(prompt: &str) -> bool {
    for _ in 0..3 {
        print!("{prompt}");
        let _ = io::stdout().flush();
        match read_confirmation_answer() {
            ConfirmAnswer::Accept => return true,
            ConfirmAnswer::Reject => return false,
            ConfirmAnswer::Retry => {}
        }
    }
    false
}

/// Normalises a raw OS connect reason for the `[E002110]` line:
/// `Connection refused (os error 61)` -> `connection refused`.
fn normalize_connect_reason(reason: &str) -> String {
    let trimmed = reason.split(" (os error").next().unwrap_or(reason).trim();
    let mut chars = trimmed.chars();
    match chars.next() {
        Some(first) => first.to_lowercase().chain(chars).collect(),
        None => String::new(),
    }
}

/// Upstream connection-failure shape (`client.cpp:726-737`, `:142-157`):
/// `Connect server failed` followed by the E002116 conflict message or
/// `[E002110] HDC server connection failed: <raw reason>`.
fn report_connection_failure(cfg: &RuntimeConfig, err: &HdcError) {
    eprintln!("{CONNECT_SERVER_FAILED_MSG}");
    if let Some(conflict_msg) = default_inspect_server_instance(&cfg.server_listen_string) {
        eprintln!("{conflict_msg}");
        return;
    }
    let reason = match server_connect_error_reason(err) {
        Some(raw) => normalize_connect_reason(raw),
        None => normalize_connect_reason(&err.to_string()),
    };
    if reason.is_empty() {
        eprintln!("{HDC_SERVER_CONNECTION_FAILED_MSG}");
    } else {
        eprintln!("{HDC_SERVER_CONNECTION_FAILED_MSG}: {reason}");
    }
}

async fn run_foreground_server(cfg: &RuntimeConfig, listen_str: &str, is_subserver: bool) -> i32 {
    if listen_str.is_empty() {
        return 0;
    }
    let tmp_dir = hdc_tmp_dir();
    let _lock_guard = if !is_subserver {
        match acquire_server_lock(&tmp_dir) {
            Ok(Some(guard)) => Some(guard),
            Ok(None) => return 0,
            Err(_) => return 0,
        }
    } else {
        None
    };

    let srv: Arc<HdcServer> = match HdcServer::bind(listen_str, cfg.clone(), cfg.env.clone()).await
    {
        Ok(s) => s,
        Err(_) => {
            println!("Initial failed");
            return 0;
        }
    };

    if !is_subserver {
        let _ = write_server_instance_info(&tmp_dir, &srv.listen_connect_string());
    }

    let srv_run = Arc::clone(&srv);
    tokio::select! {
        res = srv_run.serve() => {
            let _ = res;
        }
        _ = wait_shutdown_signal() => {
            srv.shutdown();
        }
    }
    0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocalCtrl {
    Keygen,
    KillSub,
    Kill,
    Start,
}

/// Local control commands use upstream's `strncmp` prefix matching
/// (`RunClientMode`, `main.cpp:238-248`; `DoCtrlServiceWork`, `client.cpp:309-331`).
fn local_ctrl_kind(command: &str) -> Option<LocalCtrl> {
    if command.starts_with(CMDSTR_GENERATE_KEY) {
        Some(LocalCtrl::Keygen)
    } else if command.starts_with(CMDSTR_KILLALL_SUB) {
        Some(LocalCtrl::KillSub)
    } else if command.starts_with(CMDSTR_SERVICE_KILL) {
        Some(LocalCtrl::Kill)
    } else if command.starts_with(CMDSTR_SERVICE_START) {
        Some(LocalCtrl::Start)
    } else {
        None
    }
}

async fn run_local_ctrl_command(command: &str, cfg: &RuntimeConfig) -> Option<i32> {
    match local_ctrl_kind(command)? {
        LocalCtrl::Keygen => {
            if command.contains(' ') {
                // Upstream unconditionally uses `substr(strlen("keygen") + 1)`.
                let path_part = command.get(CMDSTR_GENERATE_KEY.len() + 1..).unwrap_or("");
                // Key generation failures are silent upstream (`auth.cpp:171-227`).
                let _ = generate_key_file(Path::new(path_part));
            } else {
                println!("Unknown command");
            }
            Some(0)
        }
        LocalCtrl::KillSub => {
            kill_subservers();
            println!("Kill subservers finish");
            Some(0)
        }
        LocalCtrl::Kill => {
            let restart = command.contains(" -r");
            let tmp = hdc_tmp_dir();
            if !matches!(check_server_running(&tmp), Ok(ServerLockState::NotRunning)) {
                match kill_local_server() {
                    Ok(true) => {
                        println!("Kill server finish");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    Ok(false) => {}
                    Err(e) => {
                        println!("Kill server failed {e}");
                        return Some(0);
                    }
                }
            }
            let pull_lvl = if cfg.is_custom_loglevel {
                cfg.log_level as u8
            } else {
                LogLevel::Info as u8
            };
            if restart {
                let _ = pullup_server_with_options(
                    &cfg.server_listen_string,
                    pull_lvl,
                    Some(&cfg.forward_listen_ip),
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Some(0)
        }
        LocalCtrl::Start => {
            let restart = command.contains(" -r");
            let pull_lvl = if cfg.is_custom_loglevel {
                cfg.log_level as u8
            } else {
                LogLevel::Info as u8
            };
            let tmp = hdc_tmp_dir();
            match check_server_running(&tmp) {
                Ok(ServerLockState::NotRunning) => {
                    let _ = pullup_server_with_options(
                        &cfg.server_listen_string,
                        pull_lvl,
                        Some(&cfg.forward_listen_ip),
                    );
                }
                Ok(ServerLockState::Running) => {
                    if restart && kill_local_server().unwrap_or(false) {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        let _ = pullup_server_with_options(
                            &cfg.server_listen_string,
                            pull_lvl,
                            Some(&cfg.forward_listen_ip),
                        );
                    }
                }
                Err(_) => {}
            }
            Some(0)
        }
    }
}

/// Executes the HDC host CLI command pipeline for `argv` (`argv[0]` is program name).
pub async fn run_host_cli<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let argv: Vec<String> = args.into_iter().map(Into::into).collect();
    let (opt_args, command) = split_option_and_command(&argv);

    let mut cfg = RuntimeConfig::default();
    if let Err(err_msg) = init_server_addr_from_env(cfg.env.server_port_raw.as_deref()) {
        eprintln!("{err_msg}");
    }

    match parse_global_options(&opt_args, &mut cfg) {
        Ok(()) => {}
        Err(EarlyExit::HelpStderr(text)) => {
            eprint!("{text}");
            return 0;
        }
        Err(EarlyExit::VersionStdout(text)) => {
            print!("{text}");
            return 0;
        }
        Err(EarlyExit::StdoutMessage(msg)) => {
            println!("{msg}");
            return 0;
        }
        Err(EarlyExit::ExitSilently) => return 0,
    }

    init_cli_logging(&cfg);

    if cfg.is_subserver {
        let listen = match format_server_listen_string(&cfg.subserver_port) {
            Ok(l) => l,
            Err(e) => {
                println!("{e}");
                return 0;
            }
        };
        let tmp_dir = hdc_tmp_dir();
        register_subserver_pid(&tmp_dir);
        let code = run_foreground_server(&cfg, &listen, true).await;
        unregister_subserver_pid(&tmp_dir);
        return code;
    }

    if cfg.is_server_mode {
        let listen = cfg.server_listen_string.clone();
        return run_foreground_server(&cfg, &listen, false).await;
    }

    if cfg.server_listen_string.is_empty() {
        return 0;
    }

    if command.starts_with(CMDSTR_SPAWN_SUB) {
        if let Err(msg) = check_client_param(&command) {
            println!("{msg}");
            return 0;
        }
    }

    if command.is_empty() {
        println!("Unknown operation command...");
        eprint!("{}", usage());
        return 0;
    }

    if let Some(code) = run_local_ctrl_command(&command, &cfg).await {
        return code;
    }

    if is_capture_command(&command) {
        run_capture_command(&command);
        return 0;
    }

    // Upstream prompts only after the server handshake succeeds
    // (`CommandWorker` -> `HostUpdater::ConfirmCommand`). `client.rs` is owned by
    // another agent, so probe reachability here and never prompt without a server.
    let pull_lvl = if cfg.is_custom_loglevel {
        cfg.log_level as u8
    } else {
        LogLevel::Info as u8
    };

    if let Some(prompt) = flash_confirm_prompt(&command) {
        match HdcChannelClient::connect_to_server_with_options(
            &cfg.server_listen_string,
            cfg.is_pull_server,
            pull_lvl,
            Some(&cfg.forward_listen_ip),
            hdc_core::client::SERVER_CONNECT_WAIT,
        )
        .await
        {
            Ok(_probe) => {
                if !confirm_flash_command(prompt) {
                    return 0;
                }
            }
            Err(err) => {
                report_connection_failure(&cfg, &err);
                return 0;
            }
        }
    }

    let opts = ChannelExecOptions {
        auto_pullup: cfg.is_pull_server,
        log_level: pull_lvl,
        stdin_to_tty: io::stdin().is_terminal(),
        stream_to_stdout: true,
        forward_listen_ip: Some(cfg.forward_listen_ip.clone()),
    };
    let connect_key = (!cfg.connect_key.is_empty()).then_some(cfg.connect_key.as_str());

    if let Err(err) =
        HdcChannelClient::execute_command(&cfg.server_listen_string, connect_key, &command, opts)
            .await
    {
        report_connection_failure(&cfg, &err);
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn capture_command_grammar_matches_upstream() {
        assert!(is_capture_command("hilog parse /tmp/a.log"));
        assert!(is_capture_command("hilog  parse"));
        assert!(is_capture_command("hilogparse"));
        assert!(is_capture_command("hilog parsex anything"));
        assert!(!is_capture_command("hilog"));
        assert!(!is_capture_command("hilogx parse"));
        assert!(!is_capture_command("hilog\tparse"));
        assert!(!is_capture_command("hilog par"));
        assert!(!is_capture_command("list targets"));
    }

    #[test]
    fn command_injection_chars_match_upstream() {
        for ch in ['|', ';', '&', '$', '<', '>', '`', '\\', '!', '\n'] {
            assert!(find_command_inject(&format!("hilog parse a{ch}b")));
        }
        assert!(!find_command_inject("hilog parse /tmp/a.log"));
    }

    fn answer(input: &str) -> ConfirmAnswer {
        read_confirmation_answer_from(&mut Cursor::new(input.as_bytes()))
    }

    #[test]
    fn confirmation_answer_semantics_match_upstream() {
        assert!(matches!(answer("y\n"), ConfirmAnswer::Accept));
        assert!(matches!(answer("yes please\n"), ConfirmAnswer::Accept));
        assert!(matches!(answer("  Y\n"), ConfirmAnswer::Accept));
        assert!(matches!(answer("N\n"), ConfirmAnswer::Reject));
        assert!(matches!(answer("no\n"), ConfirmAnswer::Reject));
        // Only first three printable lower-cased chars count.
        assert!(matches!(answer("Yes\n"), ConfirmAnswer::Accept));
        assert!(matches!(answer("Yeah\n"), ConfirmAnswer::Retry));
        assert!(matches!(answer("non\n"), ConfirmAnswer::Retry));
        assert!(matches!(answer("garbage\n"), ConfirmAnswer::Retry));
        // EOF terminates the answer.
        assert!(matches!(answer(""), ConfirmAnswer::Retry));
    }

    #[test]
    fn flash_prompt_selection_matches_upstream() {
        assert_eq!(
            flash_confirm_prompt("flash part img"),
            Some("Confirm flash partition ? (Yes/No) ")
        );
        assert_eq!(
            flash_confirm_prompt("erase part"),
            Some("Confirm erase partition ? (Yes/No) ")
        );
        assert_eq!(
            flash_confirm_prompt("format part"),
            Some("Confirm format partition ? (Yes/No) ")
        );
        // Upstream compares against `"flash "` (trailing space), so the bare word
        // is not a flash task and must not prompt.
        assert_eq!(flash_confirm_prompt("flash"), None);
        assert_eq!(flash_confirm_prompt("erase"), None);
        assert_eq!(flash_confirm_prompt("format"), None);
        // `update` never prompts; `" -f"` bypasses.
        assert_eq!(flash_confirm_prompt("update pkg"), None);
        assert_eq!(flash_confirm_prompt("flash part img -f"), None);
        assert_eq!(flash_confirm_prompt("list targets"), None);
    }

    #[test]
    fn local_ctrl_prefix_matching_matches_strncmp() {
        assert_eq!(local_ctrl_kind("keygen"), Some(LocalCtrl::Keygen));
        assert_eq!(local_ctrl_kind("keygenfoo bar"), Some(LocalCtrl::Keygen));
        assert_eq!(local_ctrl_kind("killall-sub"), Some(LocalCtrl::KillSub));
        assert_eq!(local_ctrl_kind("killall-subx"), Some(LocalCtrl::KillSub));
        assert_eq!(local_ctrl_kind("kill"), Some(LocalCtrl::Kill));
        assert_eq!(local_ctrl_kind("killx"), Some(LocalCtrl::Kill));
        assert_eq!(local_ctrl_kind("start"), Some(LocalCtrl::Start));
        assert_eq!(local_ctrl_kind("startx -r"), Some(LocalCtrl::Start));
        assert_eq!(local_ctrl_kind("list targets"), None);
    }

    #[test]
    fn connect_reason_normalization() {
        assert_eq!(
            normalize_connect_reason("Connection refused (os error 61)"),
            "connection refused"
        );
        assert_eq!(
            normalize_connect_reason("connect server timeout"),
            "connect server timeout"
        );
    }
}
