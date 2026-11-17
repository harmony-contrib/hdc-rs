//! Startup/mode/JDWP contracts for the pure-Rust daemon (runs on macOS + Linux).

use hdc_daemon::{
    apply_startup_security, resolve_daemon_properties, DaemonMode, HdcDaemon, MemoryPropertyStore,
    StartupPrivilege, SystemPropertyProvider,
};
use std::sync::Arc;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

fn short_temp_dir() -> tempfile::TempDir {
    #[cfg(target_os = "macos")]
    {
        tempfile::TempDir::new_in("/tmp").unwrap()
    }
    #[cfg(not(target_os = "macos"))]
    {
        tempfile::TempDir::new().unwrap()
    }
}

#[test]
fn mode_selection_matches_upstream_properties() {
    let props = MemoryPropertyStore::new();

    // Explicit per-transport enables.
    props.set_prop("persist.hdc.mode.tcp", "enable");
    props.set_prop("persist.hdc.mode.usb", "enable");
    let mode = DaemonMode::from_properties(&props);
    assert!(mode.tcp && mode.usb);

    // disable values override enable.
    props.set_prop("persist.hdc.mode.tcp", "disable");
    assert!(!DaemonMode::from_properties(&props).tcp);

    // mode=all turns on TCP/USB (and UART on Unix).
    props.set_prop("persist.hdc.mode", "all");
    let mode = DaemonMode::from_properties(&props);
    assert!(mode.tcp && mode.usb);
    assert_eq!(mode.uart, cfg!(unix));

    // mode=uart disables TCP/USB.
    props.set_prop("persist.hdc.mode", "uart");
    let mode = DaemonMode::from_properties(&props);
    assert!(mode.uart && !mode.tcp && !mode.usb);

    // mode=tcp leaves the explicit flags alone.
    props.set_prop("persist.hdc.mode", "tcp");
    props.set_prop("persist.hdc.mode.usb", "enable");
    let mode = DaemonMode::from_properties(&props);
    assert!(mode.usb);
    assert!(!mode.tcp);

    // CLI flags layer on top.
    assert!(DaemonMode::default().with_cli_flags(true, true, true).any());
}

#[test]
fn resolves_port_and_uv_threads() {
    let props = MemoryPropertyStore::new();
    props.set_prop("persist.hdc.port", "0");
    props.set_prop("persist.hdc.uv.threads", "7");
    let resolved = resolve_daemon_properties(&props);
    assert_eq!(resolved.tcp_port, 0);
    assert_eq!(resolved.uv_threads, 7);

    props.set_prop("persist.hdc.port", "8711");
    assert_eq!(resolve_daemon_properties(&props).tcp_port, 8711);

    props.set_prop("persist.hdc.port", "not-a-port");
    props.set_prop("persist.hdc.uv.threads", "0");
    let resolved = resolve_daemon_properties(&props);
    assert_eq!(resolved.tcp_port, 0);
    assert_eq!(resolved.uv_threads, hdc_daemon::DEFAULT_UV_THREADS);
}

#[test]
fn host_profile_skips_developer_mode_and_privilege_drop() {
    let props = MemoryPropertyStore::new();
    // No const.debuggable / const.security.developermode.state on desktop.
    assert_eq!(
        apply_startup_security(&props).unwrap(),
        StartupPrivilege::Host
    );

    // A present but false developer-mode property refuses startup.
    props.set_prop("const.security.developermode.state", "false");
    let err = apply_startup_security(&props).unwrap_err();
    assert!(err.contains("non developer mode"));
}

#[tokio::test]
async fn tcp_mode_writes_actual_port_back() {
    let tmp = short_temp_dir();
    let props = Arc::new(MemoryPropertyStore::new());
    props.set_prop("persist.hdc.mode", "tcp");
    props.set_prop("persist.hdc.port", "0");
    props.set_prop("persist.hdc.mode.tcp", "enable");

    let daemon = HdcDaemon::builder()
        .properties(Arc::clone(&props) as Arc<dyn SystemPropertyProvider>)
        .daemon_mode(DaemonMode {
            tcp: true,
            ..DaemonMode::default()
        })
        .tcp_bind_addr("127.0.0.1:0".parse().unwrap())
        .udp_discovery_enabled(false)
        .jdwp_enabled(false)
        .known_hosts_path(tmp.path().join("hdc_keys"))
        .build();

    let startup = daemon.start_all().await.unwrap();
    let bound = startup.tcp_addr.expect("TCP must be bound");
    assert_ne!(bound.port(), 0);
    assert_eq!(
        props.get_prop("persist.hdc.port"),
        Some(bound.port().to_string()),
        "persist.hdc.port must be written back"
    );
    // The listener must accept a connection.
    let conn = tokio::net::TcpStream::connect(bound).await;
    assert!(conn.is_ok(), "TCP listener not reachable: {conn:?}");

    daemon.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), startup.join()).await;
}

#[cfg(unix)]
#[tokio::test]
async fn jdwp_is_started_by_default_with_path_override() {
    let tmp = short_temp_dir();
    let sock = tmp.path().join("ohjpid-control.sock");
    let props = Arc::new(MemoryPropertyStore::new());
    let daemon = HdcDaemon::builder()
        .properties(Arc::clone(&props) as Arc<dyn SystemPropertyProvider>)
        .jdwp_socket_path(&sock)
        .udp_discovery_enabled(false)
        .known_hosts_path(tmp.path().join("hdc_keys"))
        .build();

    // No TCP/USB mode selected: JDWP must still come up.
    let startup = daemon.start_all().await.unwrap();
    assert_eq!(startup.jdwp_socket.as_deref(), Some(sock.as_path()));
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !sock.exists() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(sock.exists(), "JDWP socket was not created at {sock:?}");

    daemon.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), startup.join()).await;
}

#[tokio::test]
async fn jdwp_can_be_explicitly_disabled() {
    let tmp = short_temp_dir();
    let sock = tmp.path().join("disabled.sock");
    let daemon = HdcDaemon::builder()
        .jdwp_enabled(false)
        .jdwp_socket_path(&sock)
        .udp_discovery_enabled(false)
        .known_hosts_path(tmp.path().join("hdc_keys"))
        .build();
    let startup = daemon.start_all().await.unwrap();
    assert!(startup.jdwp_socket.is_none());
    daemon.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), startup.join()).await;
}
