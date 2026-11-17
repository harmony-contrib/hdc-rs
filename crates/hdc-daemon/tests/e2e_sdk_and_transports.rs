use hdc_core::client::{
    ChannelExecOptions, DirectSession, HdcChannelClient, HdcClient, InstallOptions,
    TransferOptions, UninstallOptions,
};
use hdc_core::config::{EnvConfig, RuntimeConfig};
use hdc_core::crypto::load_or_generate_session_keypair;
use hdc_core::server::HdcServer;
use hdc_core::session::HandshakeOutcome;
#[cfg(unix)]
use hdc_core::session::{spawn_host_session, ChannelPacket, SessionConfig};
#[cfg(unix)]
use hdc_core::transport::tcp::TcpSessionTransport;
use hdc_core::transport::uart::{MockSerialWire, UartLinkTransport};
use hdc_core::transport::usb::MockUsbTransport;
use hdc_daemon::transports::DaemonUartListener;
use hdc_daemon::{
    HdcDaemon, JdwpRegistry, MemoryFlashBackend, MemoryPropertyStore, StaticAuthConfirm,
    SystemOrSimBmExecutor, SystemPropertyProvider, UserPermit,
};
#[cfg(unix)]
use hdc_proto::enums::HdcCommand;
use hdc_proto::enums::{ConnStatus, ConnType};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static ISOLATED_HOME: OnceLock<TempDir> = OnceLock::new();

fn short_temp_dir() -> TempDir {
    #[cfg(target_os = "macos")]
    {
        TempDir::new_in("/tmp").unwrap()
    }
    #[cfg(not(target_os = "macos"))]
    {
        TempDir::new().unwrap()
    }
}

fn ensure_isolated_home() -> &'static Path {
    ISOLATED_HOME
        .get_or_init(|| {
            let dir = short_temp_dir();
            std::env::set_var("HOME", dir.path());
            std::env::set_var("TMPDIR", dir.path());
            dir
        })
        .path()
}

fn clean_env(encrypt_tcp: bool) -> EnvConfig {
    let mut env = EnvConfig::from_env();
    env.encrypt_tcp = encrypt_tcp;
    env.heartbeat_enabled = true;
    env.cmd_record = false;
    env
}

async fn start_server(
    encrypt_channel: bool,
) -> (Arc<HdcServer>, String, tokio::task::JoinHandle<()>) {
    ensure_isolated_home();
    let srv = HdcServer::bind(
        "127.0.0.1:0",
        RuntimeConfig::default(),
        clean_env(encrypt_channel),
    )
    .await
    .unwrap();
    let addr = srv.listen_connect_string();
    let srv_run = Arc::clone(&srv);
    let handle = tokio::spawn(async move {
        let _ = srv_run.serve().await;
    });
    (srv, addr, handle)
}

#[tokio::test]
async fn e2e_tcp_rsa3072_auth_refuse_allow_once_and_allow_forever() {
    ensure_isolated_home();
    let tmp = short_temp_dir();
    let known_hosts = tmp.path().join("hdc_keys");

    // 1. Refuse -> Unauthorized in list_targets_verbose, and shell returns [E000003]
    {
        let confirm = Arc::new(StaticAuthConfirm::new(UserPermit::Refuse));
        let props = Arc::new(MemoryPropertyStore::new().with_secure(true));
        let daemon = HdcDaemon::builder()
            .tcp_bind_addr("127.0.0.1:0".parse().unwrap())
            .properties(props)
            .auth_confirm(confirm.clone())
            .known_hosts_path(&known_hosts)
            .build();
        let (d_addr, _dh) = daemon.start_tcp_listener().await.unwrap();
        let d_key = d_addr.to_string();

        let (srv, srv_addr, _sh) = start_server(false).await;
        let client = HdcClient::builder()
            .server_addr(&srv_addr)
            .target(&d_key)
            .auto_start_server(false)
            .build();

        let conn_res = client.connect_target(&d_key).await;
        assert!(conn_res.is_ok(), "connect_target refused={conn_res:?}");

        let list = client.list_targets_verbose().await.unwrap();
        let found = list.iter().find(|t| t.connect_key == d_key).unwrap();
        assert_eq!(found.conn_status, ConnStatus::Unauthorized);

        let err = client.shell("echo denied").await.unwrap_err();
        assert!(err.to_string().contains("[E000003]"), "err={err}");

        srv.shutdown();
        daemon.shutdown();
    }

    // 2. AllowOnce -> succeeds, and reconnect prompts a second time (observed == 2)
    {
        let confirm = Arc::new(StaticAuthConfirm::new(UserPermit::AllowOnce));
        let props = Arc::new(MemoryPropertyStore::new().with_secure(true));
        let daemon = HdcDaemon::builder()
            .tcp_bind_addr("127.0.0.1:0".parse().unwrap())
            .properties(props)
            .auth_confirm(confirm.clone())
            .known_hosts_path(&known_hosts)
            .build();
        let (d_addr, _dh) = daemon.start_tcp_listener().await.unwrap();
        let d_key = d_addr.to_string();

        let (srv, srv_addr, _sh) = start_server(false).await;
        let client = HdcClient::builder()
            .server_addr(&srv_addr)
            .target(&d_key)
            .auto_start_server(false)
            .build();

        client.connect_target(&d_key).await.unwrap();
        let out = client.shell("echo allow_once_ok").await.unwrap();
        assert!(out.contains("allow_once_ok"), "out={out:?}");
        assert_eq!(confirm.observed.lock().unwrap().len(), 1);
        assert!(!known_hosts.exists());

        client.disconnect_target(&d_key).await.unwrap();
        client.connect_target(&d_key).await.unwrap();
        assert_eq!(confirm.observed.lock().unwrap().len(), 2);

        srv.shutdown();
        daemon.shutdown();
    }

    // 3. AllowForever -> persists known_hosts, reconnect skips prompt (observed == 1)
    {
        let confirm = Arc::new(StaticAuthConfirm::new(UserPermit::AllowForever));
        let props = Arc::new(MemoryPropertyStore::new().with_secure(true));
        let daemon = HdcDaemon::builder()
            .tcp_bind_addr("127.0.0.1:0".parse().unwrap())
            .properties(props)
            .auth_confirm(confirm.clone())
            .known_hosts_path(&known_hosts)
            .build();
        let (d_addr, _dh) = daemon.start_tcp_listener().await.unwrap();
        let d_key = d_addr.to_string();

        let (srv, srv_addr, _sh) = start_server(false).await;
        let client = HdcClient::builder()
            .server_addr(&srv_addr)
            .target(&d_key)
            .auto_start_server(false)
            .build();

        client.connect_target(&d_key).await.unwrap();
        assert!(known_hosts.exists());
        assert_eq!(confirm.observed.lock().unwrap().len(), 1);

        client.disconnect_target(&d_key).await.unwrap();
        client.connect_target(&d_key).await.unwrap();
        let out = client.shell("echo forever_ok").await.unwrap();
        assert!(out.contains("forever_ok"), "out={out:?}");
        assert_eq!(confirm.observed.lock().unwrap().len(), 1);

        srv.shutdown();
        daemon.shutdown();
    }
}

#[tokio::test]
async fn e2e_tcp_tls13_psk_encrypted_session_and_downgrade_protection() {
    ensure_isolated_home();
    let tmp = short_temp_dir();

    // 1. Encrypted TLS 1.3 PSK session + >1MB LZ4 file send/recv roundtrip
    let props = Arc::new(MemoryPropertyStore::new().with_secure(true));
    let daemon = HdcDaemon::builder()
        .tcp_bind_addr("127.0.0.1:0".parse().unwrap())
        .properties(props)
        .force_auth_enable(true)
        .auth_confirm(Arc::new(StaticAuthConfirm::new(UserPermit::AllowForever)))
        .known_hosts_path(tmp.path().join("hdc_keys"))
        .build();
    let (d_addr, _dh) = daemon.start_tcp_listener().await.unwrap();
    let d_key = d_addr.to_string();

    let (srv, srv_addr, _sh) = start_server(true).await;
    let client = HdcClient::builder()
        .server_addr(&srv_addr)
        .target(&d_key)
        .auto_start_server(false)
        .timeout(Duration::from_secs(20))
        .build();

    let res = client.connect_target(&d_key).await.unwrap();
    assert!(res.contains("Connect OK"), "res={res:?}");
    let daemons = srv.list_daemons();
    let meta = daemons.iter().find(|d| d.connect_key == d_key).unwrap();
    assert!(
        meta.tls_active,
        "expected tls_active=true on encrypted session"
    );

    let sh = client.shell("echo tls_psk_shell_ok").await.unwrap();
    assert!(sh.contains("tls_psk_shell_ok"), "sh={sh:?}");

    let big_src = tmp.path().join("big_src.bin");
    let big_remote = tmp.path().join("big_remote.bin");
    let big_dst = tmp.path().join("big_dst.bin");
    let mut raw = vec![0u8; 1_100_000];
    for (idx, b) in raw.iter_mut().enumerate() {
        *b = ((idx * 17 + idx / 31) & 0xff) as u8;
    }
    std::fs::write(&big_src, &raw).unwrap();

    let send_res = client
        .send_file(
            &big_src,
            big_remote.to_str().unwrap(),
            &TransferOptions {
                compress_lz4: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        send_res.contains("FileTransfer finish"),
        "send_res={send_res:?}"
    );
    assert_eq!(std::fs::read(&big_remote).unwrap(), raw);

    let recv_res = client
        .recv_file(
            big_remote.to_str().unwrap(),
            &big_dst,
            &TransferOptions {
                compress_lz4: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(
        recv_res.contains("FileTransfer finish"),
        "recv_res={recv_res:?}"
    );
    assert_eq!(std::fs::read(&big_dst).unwrap(), raw);

    // 2. Downgrade protection: encrypted server must reject unauthenticated plaintext daemon
    let plain_daemon = HdcDaemon::builder()
        .tcp_bind_addr("127.0.0.1:0".parse().unwrap())
        .force_auth_enable(false)
        .build();
    let (plain_addr, _pdh) = plain_daemon.start_tcp_listener().await.unwrap();
    let err = client
        .connect_target(&plain_addr.to_string())
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("Connect failed"),
        "expected downgrade rejection, got {err}"
    );

    srv.shutdown();
    daemon.shutdown();
    plain_daemon.shutdown();
}

#[tokio::test]
async fn e2e_mock_usb_soft_zlp_and_reconnect() {
    ensure_isolated_home();
    let tmp = short_temp_dir();

    let daemon = HdcDaemon::builder().force_auth_enable(false).build();
    let (srv, srv_addr, _sh) = start_server(false).await;

    let (host_usb, daemon_usb) = MockUsbTransport::pair(77);
    let d_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move {
            let _ = d.serve_transport(Box::new(daemon_usb)).await;
        })
    };

    let sess = srv.attach_transport(
        "usb-dev-1".to_string(),
        Some("1-1".to_string()),
        Box::new(host_usb),
    );
    assert_eq!(
        sess.wait_handshake(Duration::from_secs(5)).await,
        HandshakeOutcome::Connected
    );

    let client = HdcClient::builder()
        .server_addr(&srv_addr)
        .target("usb-dev-1")
        .auto_start_server(false)
        .build();

    let targets = client.list_targets_verbose().await.unwrap();
    let usb_target = targets
        .iter()
        .find(|t| t.connect_key == "usb-dev-1")
        .unwrap();
    assert_eq!(usb_target.conn_type, ConnType::Usb);
    assert_eq!(usb_target.conn_status, ConnStatus::Connected);

    let sh = client.shell("echo usb_ok").await.unwrap();
    assert!(sh.contains("usb_ok"), "sh={sh:?}");

    // Transfer exact multiple of 512B to exercise USB soft-ZLP framing
    let src = tmp.path().join("zlp_exact.bin");
    let remote = tmp.path().join("zlp_remote.bin");
    let payload = vec![0xA5u8; 4096];
    std::fs::write(&src, &payload).unwrap();
    let f_out = client
        .send_file(&src, remote.to_str().unwrap(), &TransferOptions::default())
        .await
        .unwrap();
    assert!(f_out.contains("FileTransfer finish"), "f_out={f_out:?}");
    assert_eq!(std::fs::read(&remote).unwrap(), payload);

    // Reconnect USB session
    let rec = HdcChannelClient::execute_command(
        &srv_addr,
        None,
        "reconnect usb-dev-1",
        ChannelExecOptions::default(),
    )
    .await
    .unwrap();
    assert!(rec.contains("Reconnecting usb-dev-1"), "rec={rec:?}");

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(client.list_targets().await.unwrap().is_empty());

    srv.shutdown();
    daemon.shutdown();
    let _ = d_task.await;
}

#[tokio::test]
async fn e2e_mock_uart_lossy_retransmit_session() {
    ensure_isolated_home();
    let tmp = short_temp_dir();

    let daemon = HdcDaemon::builder().force_auth_enable(false).build();
    let (srv, srv_addr, _sh) = start_server(false).await;

    // Drop every 4th host packet and every 5th daemon packet to exercise UART retransmit
    let (wire_host, wire_daemon) = MockSerialWire::pair(4, 5);
    let host_uart =
        UartLinkTransport::new(wire_host, 501).with_ack_timeout(Duration::from_millis(60));
    let _check_wrap = DaemonUartListener::wrap_wire(MockSerialWire::pair(0, 0).0, 1);
    let daemon_uart =
        UartLinkTransport::new(wire_daemon, 501).with_ack_timeout(Duration::from_millis(60));

    let d_task = {
        let d = Arc::clone(&daemon);
        tokio::spawn(async move {
            let _ = d.serve_transport(Box::new(daemon_uart)).await;
        })
    };

    let sess = srv.attach_transport("uart-dev-1".to_string(), None, Box::new(host_uart));
    assert_eq!(
        sess.wait_handshake(Duration::from_secs(8)).await,
        HandshakeOutcome::Connected
    );

    let client = HdcClient::builder()
        .server_addr(&srv_addr)
        .target("uart-dev-1")
        .auto_start_server(false)
        .timeout(Duration::from_secs(15))
        .build();

    let targets = client.list_targets_verbose().await.unwrap();
    let t = targets
        .iter()
        .find(|t| t.connect_key == "uart-dev-1")
        .unwrap();
    assert_eq!(t.conn_type, ConnType::Serial);
    assert_eq!(t.conn_status, ConnStatus::Connected);

    let sh = client.shell("echo uart_retransmit_ok").await.unwrap();
    assert!(sh.contains("uart_retransmit_ok"), "sh={sh:?}");

    let src = tmp.path().join("uart_src.bin");
    let remote = tmp.path().join("uart_remote.bin");
    let back = tmp.path().join("uart_back.bin");
    let data: Vec<u8> = (0..18 * 1024).map(|i| (i % 239) as u8).collect();
    std::fs::write(&src, &data).unwrap();

    let send_out = client
        .send_file(&src, remote.to_str().unwrap(), &TransferOptions::default())
        .await
        .unwrap();
    assert!(
        send_out.contains("FileTransfer finish"),
        "send_out={send_out:?}"
    );
    let recv_out = client
        .recv_file(remote.to_str().unwrap(), &back, &TransferOptions::default())
        .await
        .unwrap();
    assert!(
        recv_out.contains("FileTransfer finish"),
        "recv_out={recv_out:?}"
    );
    assert_eq!(std::fs::read(&back).unwrap(), data);

    srv.shutdown();
    daemon.shutdown();
    let _ = d_task.await;
}

fn spawn_std_echo_server() -> (u16, Arc<std::sync::atomic::AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_c = stop.clone();
    std::thread::spawn(move || {
        while !stop_c.load(std::sync::atomic::Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = s.read(&mut buf) {
                            if n == 0 || s.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (port, stop)
}

fn free_ephemeral_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn e2e_sdk_files_sandbox_blacklist_control_apps_forwards_jdwp_flashd_and_direct_session() {
    ensure_isolated_home();
    let tmp = short_temp_dir();
    let sandbox_root = tmp.path().join("sandbox");
    let daemon_tmp = tmp.path().join("daemon_tmp");
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&sandbox_root).unwrap();
    std::fs::create_dir_all(&daemon_tmp).unwrap();
    std::fs::create_dir_all(&work).unwrap();

    let props = Arc::new(MemoryPropertyStore::new());
    let bm = Arc::new(SystemOrSimBmExecutor::simulated());
    let flash = Arc::new(MemoryFlashBackend::default());
    let jdwp = Arc::new(JdwpRegistry::new());

    let daemon = HdcDaemon::builder()
        .tcp_bind_addr("127.0.0.1:0".parse().unwrap())
        .properties(props.clone())
        .force_auth_enable(false)
        .sandbox_root(&sandbox_root)
        .tmp_dir(&daemon_tmp)
        .bm_executor(bm.clone())
        .flash_backend(flash.clone())
        .jdwp_registry(jdwp.clone())
        .build();
    let (d_addr, _dh) = daemon.start_tcp_listener().await.unwrap();
    let d_key = d_addr.to_string();

    let (srv, srv_addr, _sh) = start_server(false).await;
    let client = HdcClient::builder()
        .server_addr(&srv_addr)
        .target(&d_key)
        .auto_start_server(false)
        .timeout(Duration::from_secs(20))
        .build();
    client.connect_target(&d_key).await.unwrap();

    // A. shell & shell_bundle & invalid bundle [E003001]
    assert!(client
        .shell("echo sdk_shell_ok")
        .await
        .unwrap()
        .contains("sdk_shell_ok"));
    let bundle_dir = sandbox_root.join("com.example.app");
    std::fs::create_dir_all(&bundle_dir).unwrap();
    let pwd_cmd = if cfg!(windows) { "cd" } else { "pwd" };
    let b_out = client
        .shell_bundle("com.example.app", pwd_cmd)
        .await
        .unwrap();
    assert!(
        b_out.trim().ends_with("com.example.app"),
        "bundle pwd={b_out:?}"
    );
    let bad_b = client.shell_bundle("x", "pwd").await.unwrap_err();
    assert!(bad_b.to_string().contains("[E003001]"), "bad_b={bad_b}");

    // B. 0-byte file transfer + -a timestamp hold + -m mode + -sync skip + nested dirs
    let zero_src = work.join("empty.bin");
    let zero_rem = work.join("empty_rem.bin");
    let zero_dst = work.join("empty_back.bin");
    std::fs::write(&zero_src, b"").unwrap();
    client
        .send_file(
            &zero_src,
            zero_rem.to_str().unwrap(),
            &TransferOptions::default(),
        )
        .await
        .unwrap();
    assert!(std::fs::read(&zero_rem).unwrap().is_empty());
    client
        .recv_file(
            zero_rem.to_str().unwrap(),
            &zero_dst,
            &TransferOptions::default(),
        )
        .await
        .unwrap();
    assert!(std::fs::read(&zero_dst).unwrap().is_empty());

    // -a / -m / -sync
    let sync_src = work.join("sync_src.txt");
    let sync_rem = work.join("sync_rem.txt");
    std::fs::write(&sync_src, b"original_payload").unwrap();
    let old_time = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    std::fs::File::options()
        .write(true)
        .open(&sync_src)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(old_time))
        .unwrap();
    client
        .send_file(
            &sync_src,
            sync_rem.to_str().unwrap(),
            &TransferOptions {
                hold_timestamp: true,
                sync_mode: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let held_mtime = std::fs::metadata(&sync_rem).unwrap().modified().unwrap();
    assert_eq!(
        held_mtime
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        1_700_000_000
    );

    // Overwrite destination with newer timestamp & sentinel text, then `-sync` must refuse overwrite
    std::fs::write(&sync_rem, b"keep_newer").unwrap();
    let sync_skip = client
        .send_file(
            &sync_src,
            sync_rem.to_str().unwrap(),
            &TransferOptions {
                update_if_new: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        sync_skip.to_string().contains("same date or newer"),
        "sync_skip={sync_skip}"
    );
    assert_eq!(std::fs::read(&sync_rem).unwrap(), b"keep_newer");

    // Nested directory transfer: existing target dir vs non-existing target dir
    let dir_src = work.join("tree");
    std::fs::create_dir_all(dir_src.join("nested")).unwrap();
    std::fs::write(dir_src.join("root.txt"), b"R").unwrap();
    std::fs::write(dir_src.join("nested/leaf.txt"), b"L").unwrap();

    let dir_existing = work.join("tree_existing");
    std::fs::create_dir_all(&dir_existing).unwrap();
    client
        .send_file(
            &dir_src,
            dir_existing.to_str().unwrap(),
            &TransferOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(dir_existing.join("tree/root.txt")).unwrap(),
        b"R"
    );
    assert_eq!(
        std::fs::read(dir_existing.join("tree/nested/leaf.txt")).unwrap(),
        b"L"
    );

    let dir_new = work.join("tree_new");
    client
        .send_file(
            &dir_src,
            dir_new.to_str().unwrap(),
            &TransferOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(std::fs::read(dir_new.join("root.txt")).unwrap(), b"R");
    assert_eq!(
        std::fs::read(dir_new.join("nested/leaf.txt")).unwrap(),
        b"L"
    );

    // -b sandbox transfer + missing bundle [E005102] + blacklist [E005008]
    let sb_src = work.join("sb.txt");
    std::fs::write(&sb_src, b"sandbox-content").unwrap();
    client
        .send_file(
            &sb_src,
            "data/sb.txt",
            &TransferOptions {
                bundle_name: Some("com.example.app".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(bundle_dir.join("data/sb.txt")).unwrap(),
        b"sandbox-content"
    );

    let sb_err = client
        .send_file(
            &sb_src,
            "../escape.txt",
            &TransferOptions {
                bundle_name: Some("com.example.app".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(sb_err.to_string().contains("[E005102]"), "sb_err={sb_err}");

    let missing_bundle_err = client
        .send_file(
            &sb_src,
            "data/x.txt",
            &TransferOptions {
                bundle_name: Some("com.does.not.exist".to_string()),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        missing_bundle_err.to_string().contains("[E005101]"),
        "missing_bundle_err={missing_bundle_err}"
    );

    let bl_err = client
        .send_file(
            &sb_src,
            "/data/service/el1/public/hdc/forbidden",
            &TransferOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(bl_err.to_string().contains("[E005008]"), "bl_err={bl_err}");

    // C. install (file & directory) + uninstall + injection rejection
    let hap1 = work.join("one.hap");
    let hap_dir = work.join("haps");
    std::fs::create_dir_all(&hap_dir).unwrap();
    std::fs::write(&hap1, b"HAP1").unwrap();
    std::fs::write(hap_dir.join("a.hap"), b"HAPA").unwrap();
    std::fs::write(hap_dir.join("b.hsp"), b"HSPB").unwrap();

    let inst1 = client
        .install(
            &[hap1],
            &InstallOptions {
                replace: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(inst1.contains("AppMod finish"), "inst1={inst1:?}");

    let inst_dir = client
        .install(&[hap_dir], &InstallOptions::default())
        .await
        .unwrap();
    assert!(inst_dir.contains("AppMod finish"), "inst_dir={inst_dir:?}");

    let uninst = client
        .uninstall("com.example.app", &UninstallOptions::default())
        .await
        .unwrap();
    assert!(uninst.contains("AppMod finish"), "uninst={uninst:?}");
    assert!(bm.history.lock().unwrap().len() >= 3);

    let hist_before = bm.history.lock().unwrap().len();
    let inj_out = client
        .uninstall("com.example.app;rm -rf /", &UninstallOptions::default())
        .await
        .unwrap();
    assert!(
        inj_out.contains("Incorrect package name or option"),
        "inj_out={inj_out:?}"
    );
    assert_eq!(bm.history.lock().unwrap().len(), hist_before);

    // D. fport & rport live TCP echo + fport ls + fport rm
    let (echo_port, stop_echo) = spawn_std_echo_server();
    let fport_port = free_ephemeral_port();
    let f_src = format!("tcp:{fport_port}");
    let f_dst = format!("tcp:{echo_port}");
    client.forward(&f_src, &f_dst).await.unwrap();

    let mut f_conn = tokio::net::TcpStream::connect(("127.0.0.1", fport_port))
        .await
        .unwrap();
    f_conn.write_all(b"fwd-ping").await.unwrap();
    let mut f_buf = [0u8; 8];
    f_conn.read_exact(&mut f_buf).await.unwrap();
    assert_eq!(&f_buf, b"fwd-ping");
    drop(f_conn);

    // rport: daemon listens on rport_listen, host connects to echo_port
    let rport_listen = free_ephemeral_port();
    let r_src = format!("tcp:{rport_listen}");
    client.reverse(&r_src, &f_dst).await.unwrap();

    let mut r_conn = tokio::net::TcpStream::connect(("127.0.0.1", rport_listen))
        .await
        .unwrap();
    r_conn.write_all(b"rev-ping").await.unwrap();
    let mut r_buf = [0u8; 8];
    r_conn.read_exact(&mut r_buf).await.unwrap();
    assert_eq!(&r_buf, b"rev-ping");
    drop(r_conn);

    let forwards = client.list_forwards().await.unwrap();
    assert!(forwards
        .iter()
        .any(|f| f.forward_direction && f.rule == format!("{f_src} {f_dst}")));
    assert!(forwards
        .iter()
        .any(|f| !f.forward_direction && f.rule == format!("{r_src} {f_dst}")));

    client.remove_forward(&f_src, &f_dst).await.unwrap();
    client.remove_forward(&r_src, &f_dst).await.unwrap();
    stop_echo.store(true, std::sync::atomic::Ordering::Relaxed);

    // E. CheckControl "debugging is not allowed"
    props.set_prop("persist.hdc.control.shell", "false");
    let disallowed = client.shell("echo nope").await.unwrap_err();
    assert!(
        disallowed.to_string().contains("debugging is not allowed"),
        "disallowed={disallowed}"
    );
    props.set_prop("persist.hdc.control.shell", "true");

    // F. JDWP jpid & track-jpid (-a / -p)
    #[cfg(unix)]
    {
        let (s1, _p1) = std::os::unix::net::UnixStream::pair().unwrap();
        let (s2, _p2) = std::os::unix::net::UnixStream::pair().unwrap();
        jdwp.register_process(1001, true, "com.dbg.app".to_string(), s1);
        jdwp.register_process(1002, false, "com.rel.app".to_string(), s2);

        let jpids = client.list_jdwp().await.unwrap();
        assert_eq!(jpids, vec!["1001".to_string(), "1002".to_string()]);
    }

    // G. Flashd: update, flash -f, erase -f, format -f
    let ota_img = work.join("ota.zip");
    let boot_img = work.join("boot.img");
    std::fs::write(&ota_img, b"OTA_PACKAGE_BYTES").unwrap();
    std::fs::write(&boot_img, b"BOOT_IMAGE_BYTES").unwrap();

    let upd = HdcChannelClient::execute_command(
        &srv_addr,
        Some(&d_key),
        &format!("update {}", ota_img.display()),
        ChannelExecOptions::default(),
    )
    .await
    .unwrap();
    assert!(upd.contains("finish") || !flash.updated_files.lock().unwrap().is_empty());

    let _fl = HdcChannelClient::execute_command(
        &srv_addr,
        Some(&d_key),
        &format!("flash -f boot {}", boot_img.display()),
        ChannelExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        flash
            .flashed_partitions
            .lock()
            .unwrap()
            .get("boot")
            .map(Vec::as_slice),
        Some(b"BOOT_IMAGE_BYTES".as_slice())
    );

    let _er = HdcChannelClient::execute_command(
        &srv_addr,
        Some(&d_key),
        "erase -f userdata",
        ChannelExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        flash.erased_partitions.lock().unwrap().as_slice(),
        &["userdata".to_string()]
    );

    let _fm = HdcChannelClient::execute_command(
        &srv_addr,
        Some(&d_key),
        "format -f cache ext4",
        ChannelExecOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        flash.formatted_partitions.lock().unwrap().as_slice(),
        &[("cache".to_string(), Some("ext4".to_string()))]
    );

    // H. Serverless DirectSession SDK + live track-jpid (-a / -p) streaming over wire
    let kp = load_or_generate_session_keypair(Some(ensure_isolated_home())).unwrap();
    let direct = DirectSession::connect_tcp(&d_key, Some(kp.clone()))
        .await
        .unwrap();
    assert!(direct
        .shell("echo direct_sdk_ok")
        .await
        .unwrap()
        .contains("direct_sdk_ok"));
    assert!(direct
        .shell_bundle("bad", "pwd")
        .await
        .unwrap_err()
        .to_string()
        .contains("[E003001]"));

    let d_src = work.join("direct.bin");
    let d_rem = work.join("direct_rem.bin");
    let d_dst = work.join("direct_back.bin");
    std::fs::write(&d_src, b"DIRECT_SESSION_BYTES").unwrap();
    direct
        .send_file(&d_src, d_rem.to_str().unwrap(), &TransferOptions::default())
        .await
        .unwrap();
    direct
        .recv_file(d_rem.to_str().unwrap(), &d_dst, &TransferOptions::default())
        .await
        .unwrap();
    assert_eq!(std::fs::read(&d_dst).unwrap(), b"DIRECT_SESSION_BYTES");

    let d_hap = work.join("direct.hap");
    std::fs::write(&d_hap, b"DIRECT_HAP").unwrap();
    direct
        .install(&[d_hap], &InstallOptions::default())
        .await
        .unwrap();
    direct
        .uninstall("com.example.direct", &UninstallOptions::default())
        .await
        .unwrap();

    #[cfg(unix)]
    {
        let jpids = direct.list_jdwp().await.unwrap();
        assert_eq!(jpids, vec!["1001".to_string(), "1002".to_string()]);

        // Live wire verification of `track-jpid -a` and `track-jpid -p`
        let tp = TcpSessionTransport::connect(&d_key).await.unwrap();
        let mut scfg = SessionConfig::from_env().unwrap();
        scfg.keypair = Some(kp);
        let sess = spawn_host_session(d_key.clone(), Box::new(tp), scfg);
        assert_eq!(
            sess.wait_handshake(Duration::from_secs(5)).await,
            HandshakeOutcome::Connected
        );

        let mut rx_a = sess
            .register_channel(11, false, false, "::ffff:127.0.0.1".to_string())
            .unwrap();
        sess.send_frame(11, HdcCommand::JdwpTrack as u16, b"a\0".to_vec())
            .unwrap();
        let pkt_a = tokio::time::timeout(Duration::from_secs(3), rx_a.recv())
            .await
            .unwrap()
            .unwrap();
        let text_a = match pkt_a {
            ChannelPacket::Raw(b) => String::from_utf8_lossy(&b).into_owned(),
            other => panic!("unexpected track-jpid -a packet: {other:?}"),
        };
        assert!(
            text_a.contains("1001 com.dbg.app debug"),
            "text_a={text_a:?}"
        );
        assert!(
            text_a.contains("1002 com.rel.app release"),
            "text_a={text_a:?}"
        );
        sess.unregister_channel(11, true);

        let mut rx_p = sess
            .register_channel(12, false, false, "::ffff:127.0.0.1".to_string())
            .unwrap();
        sess.send_frame(12, HdcCommand::JdwpTrack as u16, b"p\0".to_vec())
            .unwrap();
        let pkt_p = tokio::time::timeout(Duration::from_secs(3), rx_p.recv())
            .await
            .unwrap()
            .unwrap();
        let text_p = match pkt_p {
            ChannelPacket::Raw(b) => String::from_utf8_lossy(&b).into_owned(),
            other => panic!("unexpected track-jpid -p packet: {other:?}"),
        };
        assert!(text_p.contains("1001 com.dbg.app"), "text_p={text_p:?}");
        assert!(text_p.contains("1002 com.rel.app"), "text_p={text_p:?}");
        assert!(!text_p.contains("debug"), "text_p={text_p:?}");
        sess.unregister_channel(12, true);
        sess.shutdown();
    }

    direct.shutdown();
    srv.shutdown();
    daemon.shutdown();
}
