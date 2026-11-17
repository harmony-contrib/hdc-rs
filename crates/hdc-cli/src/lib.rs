//! Shared host CLI orchestration for `hdc` and `hdc-rs` matching `src/host/main.cpp`.

use hdc_core::client::{
    generate_key_file, kill_local_server, kill_subservers, parse_hilog_file, ChannelExecOptions,
    HdcChannelClient,
};
use hdc_core::config::{
    format_server_listen_string, hdc_tmp_dir, init_server_addr_from_env, RuntimeConfig,
};
use hdc_core::instance::{
    acquire_server_lock, check_server_running, default_inspect_server_instance,
    write_server_instance_info, ServerLockState,
};
use hdc_core::server::{pullup_server, HdcServer};
use hdc_core::subserver::{
    check_client_param, register_subserver_pid, unregister_subserver_pid,
};
use hdc_core::tasks::updater::{confirm_prompt_for_command, is_affirmative_answer};
use hdc_core::translate::{parse_global_options, split_option_and_command, usage, EarlyExit};
use hdc_proto::constants::{
    CMDSTR_GENERATE_KEY, CMDSTR_HILOG, CMDSTR_KILLALL_SUB, CMDSTR_SERVICE_KILL,
    CMDSTR_SERVICE_START, CMDSTR_SPAWN_SUB,
};
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn init_cli_logging(cfg: &RuntimeConfig) {
    let default_level = if cfg.is_custom_loglevel {
        match cfg.log_level as u8 {
            0 => log::LevelFilter::Off,
            1 => log::LevelFilter::Error,
            2 => log::LevelFilter::Warn,
            3 => log::LevelFilter::Info,
            4 => log::LevelFilter::Debug,
            _ => log::LevelFilter::Trace,
        }
    } else if cfg.is_server_mode || cfg.is_subserver {
        log::LevelFilter::Warn
    } else {
        log::LevelFilter::Off
    };
    let mut builder = env_logger::Builder::from_default_env();
    if std::env::var_os("RUST_LOG").is_none() {
        builder.filter_level(default_level);
    }
    let _ = builder.try_init();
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

fn is_hilog_parse_command(command: &str) -> Option<&str> {
    let rest = command.strip_prefix(CMDSTR_HILOG)?;
    let trimmed = rest.trim_start();
    let after_parse = trimmed.strip_prefix("parse")?;
    if !after_parse.is_empty() && !after_parse.starts_with(char::is_whitespace) {
        return None;
    }
    Some(after_parse.trim())
}

fn confirm_flash_command(command: &str) -> bool {
    let Some(prompt) = confirm_prompt_for_command(command) else {
        return true;
    };
    let stdin = io::stdin();
    let mut locked = stdin.lock();
    let mut line = String::new();
    loop {
        print!("{prompt}");
        let _ = io::stdout().flush();
        line.clear();
        match locked.read_line(&mut line) {
            Ok(0) | Err(_) => return false,
            Ok(_) => {
                if let Some(ans) = is_affirmative_answer(&line) {
                    return ans;
                }
            }
        }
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

async fn run_local_ctrl_command(command: &str, cfg: &RuntimeConfig) -> Option<i32> {
    if command == CMDSTR_GENERATE_KEY || command.starts_with(&format!("{CMDSTR_GENERATE_KEY} ")) {
        let path_part = command
            .strip_prefix(CMDSTR_GENERATE_KEY)
            .unwrap_or("")
            .trim();
        if path_part.is_empty() {
            println!("Unknown command");
        } else if let Err(e) = generate_key_file(Path::new(path_part)) {
            eprintln!("{e}");
        }
        return Some(0);
    }

    if command == CMDSTR_KILLALL_SUB || command.starts_with(&format!("{CMDSTR_KILLALL_SUB} ")) {
        kill_subservers();
        println!("Kill subservers finish");
        return Some(0);
    }

    if command == CMDSTR_SERVICE_KILL || command.starts_with(&format!("{CMDSTR_SERVICE_KILL} ")) {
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
        if restart {
            let _ = pullup_server(&cfg.server_listen_string, cfg.log_level as u8);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        return Some(0);
    }

    if command == CMDSTR_SERVICE_START || command.starts_with(&format!("{CMDSTR_SERVICE_START} "))
    {
        let restart = command.contains(" -r");
        let tmp = hdc_tmp_dir();
        match check_server_running(&tmp) {
            Ok(ServerLockState::NotRunning) => {
                let _ = pullup_server(&cfg.server_listen_string, cfg.log_level as u8);
            }
            Ok(ServerLockState::Running) => {
                if restart && kill_local_server().unwrap_or(false) {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _ = pullup_server(&cfg.server_listen_string, cfg.log_level as u8);
                }
            }
            Err(_) => {}
        }
        return Some(0);
    }

    None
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

    if let Some(parse_target) = is_hilog_parse_command(&command) {
        if find_command_inject(&command) {
            println!("Incorrect command option");
            return 0;
        }
        if !parse_target.is_empty() {
            match parse_hilog_file(Path::new(parse_target)) {
                Ok(text) => print!("{text}"),
                Err(e) => eprintln!("parse hilog failed: {e}"),
            }
        }
        return 0;
    }

    if !confirm_flash_command(&command) {
        return 0;
    }

    let opts = ChannelExecOptions {
        auto_pullup: cfg.is_pull_server,
        log_level: cfg.log_level as u8,
        stdin_to_tty: io::stdin().is_terminal(),
        stream_to_stdout: true,
    };
    let connect_key = (!cfg.connect_key.is_empty()).then_some(cfg.connect_key.as_str());

    if let Err(err) =
        HdcChannelClient::execute_command(&cfg.server_listen_string, connect_key, &command, opts)
            .await
    {
        if let Some(conflict_msg) = default_inspect_server_instance(&cfg.server_listen_string) {
            eprintln!("{conflict_msg}");
        } else {
            eprintln!("[E002110] HDC server connection failed: {err}");
        }
    }

    0
}
