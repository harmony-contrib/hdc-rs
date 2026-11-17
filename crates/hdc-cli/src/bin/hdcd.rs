//! Standalone pure-Rust OpenHarmony device daemon (`hdcd`) for testing and embedded targets.

use clap::{Parser, ValueEnum};
use hdc_daemon::{
    HdcDaemon, MemoryPropertyStore, StaticAuthConfirm, SystemPropertyProvider, UserPermit,
};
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
    /// TCP listen address (use `:0` for ephemeral test ports)
    #[arg(long, default_value = "127.0.0.1:8710")]
    tcp_addr: SocketAddr,

    /// Print `HDCD_LISTEN=<ip:port>` to stdout right after binding
    #[arg(long)]
    print_addr: bool,

    /// Optional UDP LAN discovery responder port
    #[arg(long)]
    udp_port: Option<u16>,

    /// Require RSA-3072 / TLS-PSK authentication (`const.hdc.secure=1`)
    #[arg(long, conflicts_with = "no_auth")]
    auth: bool,

    /// Disable authentication (`const.hdc.secure=0`)
    #[arg(long, conflicts_with = "auth")]
    no_auth: bool,

    /// Authorization policy when peer key is not yet in `known_hosts`
    #[arg(long, value_enum, default_value_t = PermitChoice::AllowOnce)]
    auth_permit: PermitChoice,

    /// Path to daemon `hdc_keys` / `known_hosts` file
    #[arg(long)]
    known_hosts: Option<PathBuf>,

    /// App debug sandbox root directory (`-b <bundle>` transfers)
    #[arg(long)]
    sandbox_root: Option<PathBuf>,

    /// Staging temp directory (`install`, `sideload`, `flashd`)
    #[arg(long)]
    tmp_dir: Option<PathBuf>,

    /// Unix domain socket path for JDWP process registration (`ohjpid-control`)
    #[arg(long)]
    jdwp_socket: Option<PathBuf>,

    /// Reported device name (`const.product.name`)
    #[arg(long)]
    dev_name: Option<String>,

    /// Simulate `persist.hdc.control.* = false` ("debugging is not allowed")
    #[arg(long)]
    disable_debug: bool,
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

#[tokio::main]
async fn main() {
    let _ = env_logger::Builder::from_default_env().try_init();
    let args = Args::parse();

    let props = Arc::new(MemoryPropertyStore::new().with_secure(args.auth));
    if args.disable_debug {
        props.set_prop("persist.hdc.control.shell", "false");
        props.set_prop("persist.hdc.control.file", "false");
        props.set_prop("persist.hdc.control.fport", "false");
    }
    if let Some(ref name) = args.dev_name {
        props.set_prop("const.product.name", name);
    }

    let mut builder = HdcDaemon::builder()
        .tcp_bind_addr(args.tcp_addr)
        .properties(props)
        .auth_confirm(Arc::new(StaticAuthConfirm::new(args.auth_permit.into())));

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
    if let Some(ref name) = args.dev_name {
        builder = builder.dev_name(name);
    }

    let daemon = builder.build();
    match daemon.start_tcp_listener().await {
        Ok((bound_addr, handle)) => {
            if args.print_addr {
                println!("HDCD_LISTEN={bound_addr}");
                let _ = std::io::stdout().flush();
            }
            wait_shutdown_signal().await;
            daemon.shutdown();
            let _ = handle.await;
        }
        Err(e) => {
            eprintln!("hdcd listen failed: {e}");
            std::process::exit(1);
        }
    }
}
