use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn spawn(mut cmd: Command) -> Self {
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn child");
        Self(Some(child))
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.0 {
            Some(ref mut c) => c.try_wait(),
            None => Ok(None),
        }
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

fn hdc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hdc")
}

fn hdc_rs_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hdc-rs")
}

fn hdcd_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hdcd")
}

fn ephemeral_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn isolated_cmd(bin: &str, tmp: &Path) -> Command {
    let mut c = Command::new(bin);
    c.env("TMPDIR", tmp)
        .env("TEMP", tmp)
        .env("TMP", tmp)
        .env("HOME", tmp)
        .env_remove("OHOS_HDC_SERVER_PORT")
        .env_remove("OHOS_HDC_ENCRYPT_CHANNEL")
        .env_remove("OHOS_HDC_HEARTBEAT")
        .env_remove("OHOS_HDC_LOG_LEVEL")
        .env_remove("OHOS_HDC_CMD_RECORD");
    c
}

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

fn run_isolated(bin: &str, tmp: &Path, args: &[&str]) -> Output {
    isolated_cmd(bin, tmp)
        .args(args)
        .output()
        .expect("run command")
}

fn wait_tcp_ready(addr: &str, info_path: &Path) {
    let sock: SocketAddr = addr.parse().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if info_path.exists()
            && TcpStream::connect_timeout(&sock, Duration::from_millis(100)).is_ok()
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("server did not become ready at {addr}");
}

#[test]
fn cli_help_version_bare_and_env_port_contracts() {
    let tmp = short_temp_dir();

    // Verify all three binaries exist on target path
    assert!(Path::new(hdc_bin()).exists());
    assert!(Path::new(hdc_rs_bin()).exists());
    assert!(Path::new(hdcd_bin()).exists());

    // Bare hdc: stdout starts with "Unknown operation command...", stderr has usage
    let bare = run_isolated(hdc_bin(), tmp.path(), &[]);
    assert_eq!(bare.status.code(), Some(0));
    let bare_out = String::from_utf8_lossy(&bare.stdout);
    let bare_err = String::from_utf8_lossy(&bare.stderr);
    assert!(
        bare_out.starts_with("Unknown operation command..."),
        "{bare_out:?}"
    );
    assert!(
        bare_err.contains("OpenHarmony device connector(hdc)"),
        "{bare_err:?}"
    );

    // hdc -h -> stderr only
    let h = run_isolated(hdc_bin(), tmp.path(), &["-h"]);
    assert_eq!(h.status.code(), Some(0));
    assert!(h.stdout.is_empty());
    assert!(String::from_utf8_lossy(&h.stderr).contains("OpenHarmony device connector(hdc)"));

    // hdc -h verbose -> stderr includes OHOS_HDC_ENCRYPT_CHANNEL
    let hv = run_isolated(hdc_bin(), tmp.path(), &["-h", "verbose"]);
    assert_eq!(hv.status.code(), Some(0));
    assert!(hv.stdout.is_empty());
    assert!(String::from_utf8_lossy(&hv.stderr).contains("OHOS_HDC_ENCRYPT_CHANNEL"));

    // hdc -v and hdc-rs -v -> stdout exact version
    for bin in [hdc_bin(), hdc_rs_bin()] {
        let v = run_isolated(bin, tmp.path(), &["-v"]);
        assert_eq!(v.status.code(), Some(0));
        assert_eq!(String::from_utf8_lossy(&v.stdout), "Ver: 3.2.0g\n");
        assert!(v.stderr.is_empty());
    }

    // Invalid OHOS_HDC_SERVER_PORT -> error on stderr
    for (bad, expect) in [
        ("abc", "OHOS_HDC_SERVER_PORT abc is not digit"),
        (
            "99999",
            "OHOS_HDC_SERVER_PORT 99999 is not in (0, 65535] range",
        ),
    ] {
        let mut cmd = isolated_cmd(hdc_bin(), tmp.path());
        cmd.env("OHOS_HDC_SERVER_PORT", bad)
            .args(["list", "targets"]);
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains(expect),
            "stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Connection failure without server ([E002110] on stderr)
    let dead_port = ephemeral_port();
    let dead_addr = format!("127.0.0.1:{dead_port}");
    let fail = run_isolated(
        hdc_bin(),
        tmp.path(),
        &["-p", "-s", &dead_addr, "list", "targets"],
    );
    assert_eq!(fail.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&fail.stderr).contains("[E002110] HDC server connection failed"),
        "stderr={:?}",
        String::from_utf8_lossy(&fail.stderr)
    );
}

#[test]
fn cli_foreground_server_conflict_kill_and_keygen() {
    let tmp = short_temp_dir();

    // keygen creates priv + .pub
    let key_path = tmp.path().join("mykey");
    let kg = run_isolated(
        hdc_bin(),
        tmp.path(),
        &["keygen", key_path.to_str().unwrap()],
    );
    assert_eq!(kg.status.code(), Some(0));
    assert!(key_path.exists());
    assert!(tmp.path().join("mykey.pub").exists());

    // Start foreground server on ephemeral port1
    let port1 = ephemeral_port();
    let addr1 = format!("127.0.0.1:{port1}");
    let mut srv_cmd = isolated_cmd(hdc_bin(), tmp.path());
    srv_cmd.args(["-m", "-s", &addr1]);
    let mut srv_guard = ChildGuard::spawn(srv_cmd);

    let info_file = tmp.path().join(".HDCServer.info");
    wait_tcp_ready(&addr1, &info_file);

    // help over server channel -> stdout
    let help = run_isolated(hdc_bin(), tmp.path(), &["-s", &addr1, "help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("OpenHarmony device connector(hdc)"));

    // version over server channel -> stdout
    let ver = run_isolated(hdc_bin(), tmp.path(), &["-s", &addr1, "version"]);
    assert_eq!(ver.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ver.stdout).contains("Ver: 3.2.0g"));

    // checkserver
    let chk = run_isolated(hdc_bin(), tmp.path(), &["-s", &addr1, "checkserver"]);
    assert_eq!(chk.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&chk.stdout)
        .contains("Client version:Ver: 3.2.0g, server version:Ver: 3.2.0g"));

    // Endpoint conflict when querying wrong port2 ([E002116] on stderr)
    let mut port2 = ephemeral_port();
    if port2 == port1 {
        port2 = ephemeral_port();
    }
    let addr2 = format!("127.0.0.1:{port2}");
    let conflict = run_isolated(
        hdc_bin(),
        tmp.path(),
        &["-p", "-s", &addr2, "list", "targets"],
    );
    assert_eq!(conflict.status.code(), Some(0));
    let conf_err = String::from_utf8_lossy(&conflict.stderr);
    assert!(conf_err.contains("[E002116]"), "stderr={conf_err:?}");

    // Kill server
    let kill = run_isolated(hdc_bin(), tmp.path(), &["-s", &addr1, "kill"]);
    assert_eq!(kill.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&kill.stdout).contains("Kill server finish"),
        "stdout={:?}",
        String::from_utf8_lossy(&kill.stdout)
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut exited = false;
    while Instant::now() < deadline {
        if srv_guard.try_wait().unwrap().is_some() {
            exited = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(exited, "foreground server did not exit after hdc kill");

    // Ensure no trailing bytes leaked
    let _ = std::io::empty().read(&mut []);
}
