use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::{Duration, Instant};
use tempfile::TempDir;

static INTEROP_LOCK: Mutex<()> = Mutex::new(());

const OFFICIAL_CPP_HDC: &str =
    "/Users/ranger/.meat/ide/DevEco-Studio-26.0.0.821.app/Contents/sdk/default/openharmony/toolchains/hdc";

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

fn find_official_cpp_hdc() -> Option<String> {
    if let Ok(custom) = std::env::var("OHOS_OFFICIAL_HDC_BIN") {
        if Path::new(&custom).is_file() {
            return Some(custom);
        }
    }
    if Path::new(OFFICIAL_CPP_HDC).is_file() {
        return Some(OFFICIAL_CPP_HDC.to_string());
    }
    None
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn from_child(child: Child) -> Self {
        Self(Some(child))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn rust_hdc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hdc")
}

fn rust_hdcd_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hdcd")
}

fn ephemeral_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn isolated_cmd(bin: &str, tmp: &Path, home: &Path) -> Command {
    let mut c = Command::new(bin);
    c.env("TMPDIR", tmp)
        .env("TEMP", tmp)
        .env("TMP", tmp)
        .env("HOME", home)
        .env_remove("OHOS_HDC_SERVER_PORT")
        .env_remove("OHOS_HDC_ENCRYPT_CHANNEL")
        .env_remove("OHOS_HDC_HEARTBEAT")
        .env_remove("OHOS_HDC_LOG_LEVEL")
        .env_remove("OHOS_HDC_CMD_RECORD");
    c
}

fn run_cmd(bin: &str, tmp: &Path, home: &Path, args: &[&str]) -> Output {
    isolated_cmd(bin, tmp, home)
        .args(args)
        .output()
        .expect("run hdc client")
}

fn wait_server_ready(client_bin: &str, tmp: &Path, home: &Path, addr: &str) {
    let sock: SocketAddr = addr.parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if TcpStream::connect_timeout(&sock, Duration::from_millis(100)).is_ok() {
            let chk = run_cmd(client_bin, tmp, home, &["-p", "-s", addr, "checkserver"]);
            if output_text(&chk).contains("server version:Ver:") {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("server never became ready at {addr}");
}

fn spawn_hdcd(tmp: &Path, home: &Path, extra_args: &[&str]) -> (String, ChildGuard) {
    let mut cmd = isolated_cmd(rust_hdcd_bin(), tmp, home);
    cmd.args(["--tcp-addr", "127.0.0.1:0", "--print-addr"])
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().expect("spawn hdcd");
    let stdout = child.stdout.take().expect("hdcd stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    let addr = loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read HDCD_LISTEN");
        assert!(n > 0 && Instant::now() < deadline, "hdcd exited early");
        if let Some(rest) = line.strip_prefix("HDCD_LISTEN=") {
            break rest.trim().to_string();
        }
    };
    std::thread::spawn(move || {
        let mut sink = [0u8; 256];
        while let Ok(n) = reader.read(&mut sink) {
            if n == 0 {
                break;
            }
        }
    });
    (addr, ChildGuard::from_child(child))
}

fn spawn_echo_server(stop: Arc<AtomicBool>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    std::thread::spawn(move || {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = stream.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(15));
                }
                Err(_) => break,
            }
        }
    });
    port
}

fn output_text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn cpp_client_to_rust_server_to_rust_daemon_interop() {
    let _serial = INTEROP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(official_hdc) = find_official_cpp_hdc() else {
        eprintln!("skipping live C++ interop test: official hdc not found at {OFFICIAL_CPP_HDC}");
        return;
    };

    let root = short_temp_dir();
    let srv_tmp = root.path().join("srv_tmp");
    let srv_home = root.path().join("srv_home");
    let cli_tmp = root.path().join("cli_tmp");
    let cli_home = root.path().join("cli_home");
    let daemon_tmp = root.path().join("daemon_tmp");
    let work = root.path().join("work");
    for d in [&srv_tmp, &srv_home, &cli_tmp, &cli_home, &daemon_tmp, &work] {
        std::fs::create_dir_all(d).unwrap();
    }

    let (hdcd_addr, _hdcd_guard) = spawn_hdcd(
        &daemon_tmp,
        &daemon_tmp,
        &[
            "--no-auth",
            "--dev-name",
            "rust-hdcd",
            "--tmp-dir",
            daemon_tmp.to_str().unwrap(),
        ],
    );

    let srv_port = ephemeral_port();
    let srv_addr = format!("127.0.0.1:{srv_port}");
    let mut srv_cmd = isolated_cmd(rust_hdc_bin(), &srv_tmp, &srv_home);
    srv_cmd
        .args(["-m", "-s", &srv_addr])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _srv_guard = ChildGuard::from_child(srv_cmd.spawn().unwrap());
    wait_server_ready(rust_hdc_bin(), &cli_tmp, &cli_home, &srv_addr);
    let chk = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &["-p", "-s", &srv_addr, "checkserver"],
    );
    let chk_txt = output_text(&chk);
    assert!(
        chk_txt.contains("server version:Ver: 3.2.0g"),
        "checkserver={chk_txt:?}"
    );

    // 2. tconn & list targets -v
    let tc = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &["-p", "-s", &srv_addr, "tconn", &hdcd_addr],
    );
    let tc_txt = output_text(&tc);
    assert!(tc_txt.contains("Connect OK"), "tconn={tc_txt:?}");

    let lt = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &["-p", "-s", &srv_addr, "list", "targets", "-v"],
    );
    let lt_txt = output_text(&lt);
    assert!(
        lt_txt.contains(&format!("{hdcd_addr}\t\tTCP\tConnected\trust-hdcd\thdc")),
        "list targets -v={lt_txt:?}"
    );

    // 3. shell
    let sh = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &[
            "-p",
            "-s",
            &srv_addr,
            "-t",
            &hdcd_addr,
            "shell",
            "echo",
            "hello_from_cpp_client",
        ],
    );
    let sh_txt = output_text(&sh);
    assert!(sh_txt.contains("hello_from_cpp_client"), "shell={sh_txt:?}");

    // 4. file send -z / file recv + nested directory transfer
    let local_src = work.join("payload.bin");
    let local_dst = work.join("payload_out.bin");
    let remote_file = work.join("remote_payload.bin");
    let mut raw = vec![0u8; 98 * 1024 + 17];
    for (idx, b) in raw.iter_mut().enumerate() {
        *b = ((idx * 13 + idx / 17) & 0xff) as u8;
    }
    std::fs::write(&local_src, &raw).unwrap();

    let send_out = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &[
            "-p",
            "-s",
            &srv_addr,
            "-t",
            &hdcd_addr,
            "file",
            "send",
            "-z",
            local_src.to_str().unwrap(),
            remote_file.to_str().unwrap(),
        ],
    );
    let send_txt = output_text(&send_out);
    assert!(
        send_txt.contains("FileTransfer finish"),
        "file send={send_txt:?}"
    );
    assert_eq!(std::fs::read(&remote_file).unwrap(), raw);

    let recv_out = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &[
            "-p",
            "-s",
            &srv_addr,
            "-t",
            &hdcd_addr,
            "file",
            "recv",
            remote_file.to_str().unwrap(),
            local_dst.to_str().unwrap(),
        ],
    );
    let recv_txt = output_text(&recv_out);
    assert!(
        recv_txt.contains("FileTransfer finish"),
        "file recv={recv_txt:?}"
    );
    assert_eq!(std::fs::read(&local_dst).unwrap(), raw);

    // Nested directory transfer
    let nested_src = work.join("dir_src");
    std::fs::create_dir_all(nested_src.join("sub")).unwrap();
    std::fs::write(nested_src.join("a.txt"), b"alpha").unwrap();
    std::fs::write(nested_src.join("sub/b.txt"), b"beta").unwrap();
    let nested_dst = work.join("dir_dst");
    std::fs::create_dir_all(&nested_dst).unwrap();
    let dir_send = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &[
            "-p",
            "-s",
            &srv_addr,
            "-t",
            &hdcd_addr,
            "file",
            "send",
            nested_src.to_str().unwrap(),
            nested_dst.to_str().unwrap(),
        ],
    );
    assert!(
        output_text(&dir_send).contains("File count = 2"),
        "dir_send={:?}",
        output_text(&dir_send)
    );
    assert_eq!(
        std::fs::read(nested_dst.join("dir_src/a.txt")).unwrap(),
        b"alpha"
    );
    assert_eq!(
        std::fs::read(nested_dst.join("dir_src/sub/b.txt")).unwrap(),
        b"beta"
    );

    // 5. fport TCP echo + fport ls + fport rm
    let stop_echo = Arc::new(AtomicBool::new(false));
    let echo_port = spawn_echo_server(stop_echo.clone());
    let fwd_port = ephemeral_port();
    let fwd_src = format!("tcp:{fwd_port}");
    let fwd_dst = format!("tcp:{echo_port}");
    let fp = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &[
            "-p", "-s", &srv_addr, "-t", &hdcd_addr, "fport", &fwd_src, &fwd_dst,
        ],
    );
    assert!(
        output_text(&fp).contains("Forwardport result:OK"),
        "fport={:?}",
        output_text(&fp)
    );

    let mut conn = TcpStream::connect(("127.0.0.1", fwd_port)).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    conn.write_all(b"hello-cpp-fport").unwrap();
    let mut echoed = [0u8; 15];
    conn.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"hello-cpp-fport");
    drop(conn);

    let fls = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &["-p", "-s", &srv_addr, "fport", "ls"],
    );
    assert!(
        output_text(&fls).contains(&format!("{fwd_src} {fwd_dst}")),
        "fport ls={:?}",
        output_text(&fls)
    );

    let frm = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &["-p", "-s", &srv_addr, "fport", "rm", &fwd_src, &fwd_dst],
    );
    assert!(
        output_text(&frm).contains("Remove forward ruler success"),
        "fport rm={:?}",
        output_text(&frm)
    );
    stop_echo.store(true, Ordering::Relaxed);

    // 6. install + uninstall
    let hap_path = work.join("entry.hap");
    std::fs::write(&hap_path, b"FAKE_HAP_ARCHIVE_DATA").unwrap();
    let inst = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &[
            "-p",
            "-s",
            &srv_addr,
            "-t",
            &hdcd_addr,
            "install",
            "-r",
            hap_path.to_str().unwrap(),
        ],
    );
    assert!(
        output_text(&inst).contains("AppMod finish"),
        "install={:?}",
        output_text(&inst)
    );

    let uninst = run_cmd(
        &official_hdc,
        &cli_tmp,
        &cli_home,
        &[
            "-p",
            "-s",
            &srv_addr,
            "-t",
            &hdcd_addr,
            "uninstall",
            "com.example.demo",
        ],
    );
    assert!(
        output_text(&uninst).contains("AppMod finish"),
        "uninstall={:?}",
        output_text(&uninst)
    );
}

fn run_rust_client_to_cpp_server_case(encrypt_channel: bool) {
    let _serial = INTEROP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let Some(official_hdc) = find_official_cpp_hdc() else {
        eprintln!("skipping live C++ interop test: official hdc not found at {OFFICIAL_CPP_HDC}");
        return;
    };

    let root = short_temp_dir();
    let srv_tmp = root.path().join("srv_tmp");
    let srv_home = root.path().join("srv_home");
    let cli_tmp = root.path().join("cli_tmp");
    let cli_home = root.path().join("cli_home");
    let daemon_tmp = root.path().join("daemon_tmp");
    let work = root.path().join("work");
    for d in [&srv_tmp, &srv_home, &cli_tmp, &cli_home, &daemon_tmp, &work] {
        std::fs::create_dir_all(d).unwrap();
    }

    let known_hosts = daemon_tmp.join("hdc_keys");
    let (hdcd_addr, _hdcd_guard) = spawn_hdcd(
        &daemon_tmp,
        &daemon_tmp,
        &[
            "--auth",
            "--auth-permit",
            "allow-forever",
            "--known-hosts",
            known_hosts.to_str().unwrap(),
            "--dev-name",
            if encrypt_channel {
                "tls-hdcd"
            } else {
                "rsa-hdcd"
            },
            "--tmp-dir",
            daemon_tmp.to_str().unwrap(),
        ],
    );

    let srv_port = ephemeral_port();
    let srv_addr = format!("127.0.0.1:{srv_port}");
    let mut srv_cmd = isolated_cmd(&official_hdc, &srv_tmp, &srv_home);
    if encrypt_channel {
        srv_cmd.env("OHOS_HDC_ENCRYPT_CHANNEL", "1");
    }
    srv_cmd
        .args(["-m", "-s", &srv_addr])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _srv_guard = ChildGuard::from_child(srv_cmd.spawn().unwrap());
    wait_server_ready(rust_hdc_bin(), &cli_tmp, &cli_home, &srv_addr);

    // 1. checkserver (Rust client -> C++ server)
    let chk = run_cmd(
        rust_hdc_bin(),
        &cli_tmp,
        &cli_home,
        &["-p", "-s", &srv_addr, "checkserver"],
    );
    let chk_txt = output_text(&chk);
    assert!(
        chk_txt.contains("Client version:Ver: 3.2.0g"),
        "checkserver={chk_txt:?}"
    );

    // 2. tconn (exercises C++ OpenSSL RSA-3072 auth and optionally TLS 1.3 PSK!)
    let mut tc = run_cmd(
        rust_hdc_bin(),
        &cli_tmp,
        &cli_home,
        &["-p", "-s", &srv_addr, "tconn", &hdcd_addr],
    );
    let mut tc_txt = output_text(&tc);
    if !tc_txt.contains("Connect OK") {
        std::thread::sleep(Duration::from_millis(200));
        tc = run_cmd(
            rust_hdc_bin(),
            &cli_tmp,
            &cli_home,
            &["-p", "-s", &srv_addr, "tconn", &hdcd_addr],
        );
        tc_txt = output_text(&tc);
    }
    // A retry after a successful-but-unreported first attempt reports
    // "Target is connected, repeat operation"; both outcomes mean the session
    // is up, which is what this test needs before issuing task commands.
    assert!(
        tc_txt.contains("Connect OK") || tc_txt.contains("Target is connected, repeat operation"),
        "tconn(enc={encrypt_channel})={tc_txt:?}"
    );

    // Ensure daemon persisted C++ host public key into known_hosts
    let kh_txt = std::fs::read_to_string(&known_hosts).unwrap_or_default();
    assert!(
        kh_txt.contains("BEGIN PUBLIC KEY"),
        "known_hosts={kh_txt:?}"
    );

    // 3. list targets -v
    let lt = run_cmd(
        rust_hdc_bin(),
        &cli_tmp,
        &cli_home,
        &["-p", "-s", &srv_addr, "list", "targets", "-v"],
    );
    let lt_txt = output_text(&lt);
    assert!(
        lt_txt.contains(&hdcd_addr) && lt_txt.contains("Connected"),
        "list targets={lt_txt:?}"
    );

    // 4. shell. The C++ server may still be establishing the TLS-PSK session
    // right after `tconn`, in which case it returns the transient `[E000004]`
    // "channel is being established" diagnostic; retry briefly like a user would.
    let mut sh_txt = String::new();
    for _ in 0..30 {
        let sh = run_cmd(
            rust_hdc_bin(),
            &cli_tmp,
            &cli_home,
            &[
                "-p",
                "-s",
                &srv_addr,
                "-t",
                &hdcd_addr,
                "shell",
                "echo",
                "interop_ok",
            ],
        );
        sh_txt = output_text(&sh);
        if !sh_txt.contains("[E000004]") {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(sh_txt.contains("interop_ok"), "shell={sh_txt:?}");

    // 5. file send -z & file recv (64KiB+ over plaintext or TLS 1.3 PSK)
    let src = work.join("big.bin");
    let remote = work.join("big_remote.bin");
    let dst = work.join("big_back.bin");
    let mut data = vec![0u8; 72 * 1024 + 55];
    for (i, b) in data.iter_mut().enumerate() {
        *b = ((i * 31 + 7) & 0xff) as u8;
    }
    std::fs::write(&src, &data).unwrap();

    let fs_out = run_cmd(
        rust_hdc_bin(),
        &cli_tmp,
        &cli_home,
        &[
            "-p",
            "-s",
            &srv_addr,
            "-t",
            &hdcd_addr,
            "file",
            "send",
            "-z",
            src.to_str().unwrap(),
            remote.to_str().unwrap(),
        ],
    );
    assert!(
        output_text(&fs_out).contains("FileTransfer finish"),
        "file send={:?}",
        output_text(&fs_out)
    );
    assert_eq!(std::fs::read(&remote).unwrap(), data);

    let fr_out = run_cmd(
        rust_hdc_bin(),
        &cli_tmp,
        &cli_home,
        &[
            "-p",
            "-s",
            &srv_addr,
            "-t",
            &hdcd_addr,
            "file",
            "recv",
            remote.to_str().unwrap(),
            dst.to_str().unwrap(),
        ],
    );
    assert!(
        output_text(&fr_out).contains("FileTransfer finish"),
        "file recv={:?}",
        output_text(&fr_out)
    );
    assert_eq!(std::fs::read(&dst).unwrap(), data);
}

#[test]
fn rust_client_to_cpp_server_to_rust_daemon_rsa3072_auth() {
    run_rust_client_to_cpp_server_case(false);
}

#[test]
fn rust_client_to_cpp_server_to_rust_daemon_tls13_psk() {
    run_rust_client_to_cpp_server_case(true);
}

/// `-h` and `-h verbose` must be byte-identical to the reference C++ binary.
/// The help text is version-independent; the reference build's platform-conditional
/// sections match the macOS/Linux defaults that this workspace targets.
#[test]
fn help_text_matches_official_cpp_hdc() {
    if cfg!(windows) {
        return; // Windows help text legitimately differs (`$` env prefix, `hilog parse`).
    }
    let Some(official) = find_official_cpp_hdc() else {
        return;
    };
    let tmp = short_temp_dir();
    let home = tmp.path();
    for args in [&["-h"][..], &["-h", "verbose"][..]] {
        let cpp = run_cmd(&official, tmp.path(), home, args);
        let rust = run_cmd(rust_hdc_bin(), tmp.path(), home, args);
        assert!(cpp.status.success(), "cpp hdc {:?} failed", args);
        assert!(rust.status.success(), "rust hdc {:?} failed", args);
        assert_eq!(
            String::from_utf8_lossy(&cpp.stderr),
            String::from_utf8_lossy(&rust.stderr),
            "help text mismatch for {:?}",
            args
        );
        assert_eq!(cpp.stdout, rust.stdout, "stdout mismatch for {:?}", args);
    }
}
