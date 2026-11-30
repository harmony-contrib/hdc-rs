//! Standalone pure-Rust OpenHarmony device daemon (`hdcd`) for real devices, testing,
//! and embedded targets.
//!
//! CLI surface mirrors upstream `src/daemon/main.cpp`: `-h/-v/-l/-u/-t/-i/-b/-forkchild`
//! are handled by a small pre-parser with upstream stream/exit semantics; the existing
//! long options remain as extensions and `--help` still works.

use clap::{Parser, ValueEnum};
use hdc_daemon::{
    apply_startup_security, default_property_store, detach_background, resolve_daemon_properties,
    DaemonMode, HdcDaemon, StaticAuthConfirm, SystemPropertyProvider, UserPermit,
};
use hdc_proto::constants::get_version;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PermitChoice {
    #[value(name = "allow-forever")]
    AllowForever,
    #[value(name = "allow-once")]
    AllowOnce,
    #[value(name = "refuse")]
    Refuse,
}

impl From<PermitChoice> for UserPermit {
    fn from(value: PermitChoice) -> Self {
        match value {
            PermitChoice::AllowForever => UserPermit::AllowForever,
            PermitChoice::AllowOnce => UserPermit::AllowOnce,
            PermitChoice::Refuse => UserPermit::Refuse,
        }
    }
}

#[derive(Debug, Parser)]
#[command(name = "hdcd", about = "Pure-Rust OpenHarmony Device Connector daemon")]
struct Args {
    /// TCP listen address (use `:0` for ephemeral test ports); overrides property mode
    #[arg(long)]
    tcp_addr: Option<SocketAddr>,

    /// Print `HDCD_LISTEN=<ip:port>` to stdout right after binding
    #[arg(long)]
    print_addr: bool,

    /// Optional UDP LAN discovery responder port (default: 8710 in TCP mode)
    #[arg(long)]
    udp_port: Option<u16>,

    /// Disable the always-on UDP discovery responder
    #[arg(long)]
    no_udp_discovery: bool,

    /// Require RSA-3072 / TLS-PSK authentication (`const.hdc.secure=1`)
    #[arg(long, conflicts_with = "no_auth")]
    auth: bool,

    /// Disable authentication (`const.hdc.secure=0`)
    #[arg(long, conflicts_with = "auth")]
    no_auth: bool,

    /// Override authorization policy when peer key is not yet in `known_hosts`
    /// (defaults to `/system/bin/hdcd_user_permit` dialog on device, `allow-once` on desktop)
    #[arg(long, value_enum)]
    auth_permit: Option<PermitChoice>,

    /// Path to daemon `hdc_keys` / `known_hosts` file
    #[arg(long)]
    known_hosts: Option<PathBuf>,

    /// App debug sandbox root directory (`-b <bundle>` transfers)
    #[arg(long)]
    sandbox_root: Option<PathBuf>,

    /// Staging temp directory (`install`, `sideload`, `flashd`)
    #[arg(long)]
    tmp_dir: Option<PathBuf>,

    /// Override the JDWP control socket path (bound by default)
    #[arg(long)]
    jdwp_socket: Option<PathBuf>,

    /// Disable the default JDWP control listener
    #[arg(long)]
    no_jdwp: bool,

    /// UART device used when UART mode is selected (default `/dev/ttyS4`)
    #[arg(long)]
    uart_device: Option<String>,

    /// Reported device name (`const.product.name`)
    #[arg(long)]
    dev_name: Option<String>,

    /// Simulate `persist.hdc.control.* = false` ("debugging is not allowed")
    #[arg(long)]
    disable_debug: bool,
}

#[derive(Debug, Default)]
struct ShortOptions {
    help: bool,
    version: bool,
    log_level: Option<i32>,
    usb: bool,
    tcp: bool,
    uart: bool,
    background: bool,
    forkchild: bool,
}

fn daemon_usage() -> String {
    let mut usage = String::from(
        "\n                         Harmony device connector daemon(HDCD) Usage: hdcd [options]...\n\n\n",
    );
    usage.push_str("general options:\n");
    usage.push_str(" -h                            - Print help\n");
    usage.push_str(" -v                            - Print hdcd version\n");
    usage.push_str(" -l 0-5                        - Print runtime log\n");
    usage.push('\n');
    usage.push_str("daemon mode options:\n");
    usage.push_str(" -b/-forkchild                 - Daemon run in background/fork mode\n");
    #[cfg(unix)]
    usage.push_str(" -i                            - Enable UART mode\n");
    usage.push_str(" -u                            - Enable USB mode\n");
    usage.push_str(" -t                            - Enable TCP mode\n");
    usage
}

fn unsupported_option(c: char) -> ! {
    println!("Option:{c} non-supported!");
    std::process::exit(0);
}

fn c_atoi(value: &str) -> i32 {
    let trimmed = value.trim_start();
    let (negative, rest) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed.strip_prefix('+').unwrap_or(trimmed)),
    };
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    let magnitude = digits.parse::<i32>().unwrap_or(0);
    if negative {
        -magnitude
    } else {
        magnitude
    }
}

fn parse_short_args(argv: &[String], passthrough: &mut Vec<String>) -> ShortOptions {
    let mut opts = ShortOptions::default();
    if argv.len() == 2 {
        match argv[1].as_str() {
            "-h" => {
                opts.help = true;
                return opts;
            }
            "-v" => {
                opts.version = true;
                return opts;
            }
            _ => {}
        }
    }

    passthrough.push(argv.first().cloned().unwrap_or_else(|| "hdcd".into()));
    let mut i = 1;
    while i < argv.len() {
        let arg = &argv[i];
        if arg == "--" {
            passthrough.extend_from_slice(&argv[i..]);
            break;
        }
        if arg.starts_with("--") {
            passthrough.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "-forkchild" {
            opts.forkchild = true;
            i += 1;
            continue;
        }
        if !arg.starts_with('-') || arg.len() == 1 {
            passthrough.push(arg.clone());
            i += 1;
            continue;
        }

        let cluster: Vec<char> = arg[1..].chars().collect();
        let mut pos = 0;
        while pos < cluster.len() {
            match cluster[pos] {
                'u' => {
                    println!("Option USB enabled");
                    opts.usb = true;
                }
                't' => {
                    println!("Option TCP enabled");
                    opts.tcp = true;
                }
                'i' => {
                    println!("Parament Enable UART");
                    opts.uart = true;
                }
                'b' => opts.background = true,
                'l' => {
                    let attached: String = cluster[pos + 1..].iter().collect();
                    let value = if attached.is_empty() {
                        i += 1;
                        if i >= argv.len() {
                            unsupported_option('l');
                        }
                        argv[i].clone()
                    } else {
                        attached
                    };
                    let level = c_atoi(&value);
                    if (0..=5).contains(&level) {
                        opts.log_level = Some(level);
                    } else {
                        log::debug!("Loglevel error!");
                    }
                    break;
                }
                other => unsupported_option(other),
            }
            pos += 1;
        }
        i += 1;
    }
    if opts.background || opts.forkchild {
        println!("Background mode, persist.hdc.mode");
    }
    opts
}

struct HdcdLogger {
    env: env_logger::Logger,
}

impl log::Log for HdcdLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        self.env.enabled(metadata)
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let msg = format!("[{}] {}", record.target(), record.args());
        let _ = hdc_daemon::platform::try_hilog_print(record.level(), &msg);
        self.env.log(record);
    }

    fn flush(&self) {
        self.env.flush();
    }
}

fn init_logger(level: Option<i32>) {
    use log::LevelFilter;
    let mut builder = env_logger::Builder::from_env(env_logger::Env::default());
    if let Some(level) = level {
        builder.filter_level(match level {
            0 => LevelFilter::Trace,
            1 => LevelFilter::Debug,
            2 => LevelFilter::Info,
            3 => LevelFilter::Warn,
            4 => LevelFilter::Error,
            _ => LevelFilter::Off,
        });
    }
    let env = builder.build();
    let max_lvl = env.filter();
    if log::set_boxed_logger(Box::new(HdcdLogger { env })).is_ok() {
        log::set_max_level(max_lvl);
    }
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

#[cfg(unix)]
fn reexec_hdcd(forkchild: bool) -> ! {
    use std::os::unix::process::CommandExt;
    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("hdcd"));
    let mut cmd = std::process::Command::new(exe);
    if forkchild {
        cmd.arg("-forkchild");
    }
    let err = cmd.exec();
    eprintln!("execl failed, {err}");
    std::process::exit(0);
}

#[cfg(not(unix))]
fn reexec_hdcd(_forkchild: bool) -> ! {
    std::process::exit(0);
}

async fn run_daemon(daemon: Arc<HdcDaemon>, print_addr: bool) -> (i32, bool) {
    let startup = match daemon.start_all().await {
        Ok(startup) => startup,
        Err(e) => {
            eprintln!("hdcd listen failed: {e}");
            return (1, false);
        }
    };
    if print_addr {
        if let Some(addr) = startup.tcp_addr {
            println!("HDCD_LISTEN={addr}");
            let _ = std::io::stdout().flush();
        }
    }
    let mut shutdown_rx = daemon.subscribe_shutdown();
    tokio::select! {
        _ = wait_shutdown_signal() => {}
        _ = shutdown_rx.changed() => {}
    }
    let restart = daemon.want_restart();
    daemon.shutdown();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), startup.join()).await;
    (0, restart)
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let mut cli_args = Vec::new();
    let shorts = parse_short_args(&argv, &mut cli_args);

    if shorts.help {
        eprint!("{}", daemon_usage());
        return;
    }
    if shorts.version {
        eprintln!("{}", get_version());
        return;
    }
    init_logger(shorts.log_level);

    if shorts.background && !shorts.forkchild {
        match detach_background() {
            Ok(true) => reexec_hdcd(true),
            Ok(false) => return,
            Err(e) => {
                eprintln!("fork failed: {e}");
                std::process::exit(1);
            }
        }
    }

    let args = match Args::try_parse_from(&cli_args) {
        Ok(args) => args,
        Err(e) => {
            let _ = e.print();
            std::process::exit(e.exit_code());
        }
    };

    let props: Arc<dyn SystemPropertyProvider> = default_property_store();
    if args.auth {
        props.set_prop("const.hdc.secure", "1");
    } else if args.no_auth {
        props.set_prop("const.hdc.secure", "0");
    }
    if args.disable_debug {
        props.set_prop("persist.hdc.control.shell", "false");
        props.set_prop("persist.hdc.control.file", "false");
        props.set_prop("persist.hdc.control.fport", "false");
    }
    if let Some(ref name) = args.dev_name {
        props.set_prop("const.product.name", name);
    }

    if let Err(msg) = apply_startup_security(props.as_ref()) {
        eprintln!("{msg}");
        std::process::exit(-1);
    }

    let resolved = resolve_daemon_properties(props.as_ref());
    let mut mode = resolved
        .mode
        .with_cli_flags(shorts.usb, shorts.tcp, shorts.uart);
    if args.tcp_addr.is_some() {
        mode.tcp = true;
    }
    if !mode.any() {
        let has_mode_properties = [
            "persist.hdc.mode",
            "persist.hdc.mode.tcp",
            "persist.hdc.mode.usb",
        ]
        .iter()
        .any(|key| props.get_prop(key).is_some());
        if has_mode_properties {
            eprintln!("Both TCP and USB are disable, cannot run continue");
            std::process::exit(-1);
        }
        mode = DaemonMode {
            tcp: true,
            ..DaemonMode::default()
        };
    }

    let mut builder = HdcDaemon::builder()
        .properties(Arc::clone(&props))
        .daemon_mode(mode)
        .uv_threads(resolved.uv_threads)
        .jdwp_enabled(!args.no_jdwp)
        .udp_discovery_enabled(!args.no_udp_discovery);
    if let Some(permit) = args.auth_permit {
        builder = builder.auth_confirm(Arc::new(StaticAuthConfirm::new(permit.into())));
    }

    if let Some(addr) = args.tcp_addr {
        builder = builder.tcp_bind_addr(addr);
    } else {
        builder = builder.tcp_port(resolved.tcp_port);
    }
    if let Some(udp_port) = args.udp_port {
        builder = builder.udp_discovery_port(udp_port);
    }
    if args.auth {
        builder = builder.force_auth_enable(true);
    } else if args.no_auth {
        builder = builder.force_auth_enable(false);
    }
    if let Some(ref p) = args.known_hosts {
        builder = builder.known_hosts_path(p);
    }
    if let Some(ref p) = args.sandbox_root {
        builder = builder.sandbox_root(p);
    }
    if let Some(ref p) = args.tmp_dir {
        builder = builder.tmp_dir(p);
    }
    if let Some(ref p) = args.jdwp_socket {
        builder = builder.jdwp_socket_path(p);
    }
    if let Some(ref device) = args.uart_device {
        builder = builder.uart_device(device);
    }
    if let Some(ref name) = args.dev_name {
        builder = builder.dev_name(name);
    }

    let daemon = builder.build();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(resolved.uv_threads.max(1))
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("failed to start tokio runtime: {e}");
            std::process::exit(1);
        }
    };
    let (code, restart) = runtime.block_on(run_daemon(Arc::clone(&daemon), args.print_addr));
    drop(runtime);
    if restart {
        reexec_hdcd(false);
    }
    std::process::exit(code);
}
