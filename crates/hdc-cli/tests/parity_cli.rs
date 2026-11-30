//! Regression tests for upstream C++ host-CLI parity (help routing, confirmation
//! prompts, connection-failure shape, env validation, `hdc.log` rotation, and `hilog parse`).

use std::io::Write;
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
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn child");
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

fn hdc_bin() -> &'static str {
    env!("CARGO_BIN_EXE_hdc")
}

fn ephemeral_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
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

fn run_isolated(bin: &str, tmp: &Path, args: &[&str]) -> Output {
    isolated_cmd(bin, tmp)
        .args(args)
        .output()
        .expect("run command")
}

fn run_with_stdin(bin: &str, tmp: &Path, args: &[&str], input: Option<&[u8]>) -> Output {
    let mut cmd = isolated_cmd(bin, tmp);
    cmd.args(args);
    match input {
        Some(data) => {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().expect("spawn");
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(data)
                .expect("write stdin");
            child.wait_with_output().expect("wait")
        }
        None => {
            cmd.stdin(Stdio::null());
            cmd.output().expect("run")
        }
    }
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

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn help_and_version_exact_stream_routing() {
    let tmp = short_temp_dir();

    let h = run_isolated(hdc_bin(), tmp.path(), &["-h"]);
    assert_eq!(h.status.code(), Some(0));
    assert!(h.stdout.is_empty(), "stdout={:?}", stdout(&h));
    assert!(stderr(&h).contains("OpenHarmony device connector(hdc)"));

    let hv = run_isolated(hdc_bin(), tmp.path(), &["-h", "verbose"]);
    assert_eq!(hv.status.code(), Some(0));
    assert!(hv.stdout.is_empty());
    assert!(stderr(&hv).contains("OHOS_HDC_ENCRYPT_CHANNEL"));

    let v = run_isolated(hdc_bin(), tmp.path(), &["-v"]);
    assert_eq!(v.status.code(), Some(0));
    assert_eq!(stdout(&v), "Ver: 3.2.0g\n");
    assert!(v.stderr.is_empty());
}

#[test]
fn connection_failure_prints_upstream_two_line_shape() {
    let tmp = short_temp_dir();
    let dead = format!("127.0.0.1:{}", ephemeral_port());
    let out = run_isolated(
        hdc_bin(),
        tmp.path(),
        &["-p", "-s", dead.as_str(), "list", "targets"],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty(), "stdout={:?}", stdout(&out));
    let err = stderr(&out);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(
        lines.first().copied(),
        Some("Connect server failed"),
        "{err:?}"
    );
    let second = lines.get(1).copied().unwrap_or("");
    assert!(
        second.starts_with("[E002110] HDC server connection failed: "),
        "second line={second:?} full={err:?}"
    );
    assert!(
        !second.contains("connection failed: Connect server failed"),
        "double-wrapped reason: {second:?}"
    );
    assert!(
        second.contains("connection refused") || second.contains("connect server timeout"),
        "unexpected raw reason: {second:?}"
    );
}

#[test]
fn flash_erase_format_update_do_not_prompt_without_server() {
    let tmp = short_temp_dir();
    let dead = format!("127.0.0.1:{}", ephemeral_port());
    let cases: Vec<Vec<&str>> = vec![
        vec!["-p", "-s", dead.as_str(), "flash", "part", "img"],
        vec!["-p", "-s", dead.as_str(), "erase", "part"],
        vec!["-p", "-s", dead.as_str(), "format", "part"],
        vec!["-p", "-s", dead.as_str(), "update", "pkg"],
    ];

    let mut children = Vec::new();
    for args in &cases {
        let mut cmd = isolated_cmd(hdc_bin(), tmp.path());
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        children.push(cmd.spawn().expect("spawn flash probe"));
    }
    for child in children {
        let out = child.wait_with_output().expect("wait");
        assert_eq!(out.status.code(), Some(0));
        assert!(
            !stdout(&out).contains("Confirm"),
            "must not prompt without a server: {:?}",
            stdout(&out)
        );
        assert!(
            stderr(&out).contains("Connect server failed"),
            "stderr={:?}",
            stderr(&out)
        );
    }
}

#[test]
fn confirmation_prompts_after_handshake_with_upstream_input_semantics() {
    let tmp = short_temp_dir();
    let port = ephemeral_port();
    let addr = format!("127.0.0.1:{port}");
    let mut srv_cmd = isolated_cmd(hdc_bin(), tmp.path());
    srv_cmd.args(["-m", "-s", addr.as_str()]);
    let _srv = ChildGuard::spawn(srv_cmd);
    wait_tcp_ready(&addr, &tmp.path().join(".HDCServer.info"));

    let flash_prompt = "Confirm flash partition ? (Yes/No) ";
    let erase_prompt = "Confirm erase partition ? (Yes/No) ";
    let format_prompt = "Confirm format partition ? (Yes/No) ";

    let out = run_with_stdin(
        hdc_bin(),
        tmp.path(),
        &["-s", addr.as_str(), "flash", "part", "img"],
        Some(b"yes please\n"),
    );
    assert_eq!(
        stdout(&out).matches(flash_prompt).count(),
        1,
        "{:?}",
        stdout(&out)
    );

    let out = run_with_stdin(
        hdc_bin(),
        tmp.path(),
        &["-s", addr.as_str(), "erase", "part"],
        Some(b"  Y\n"),
    );
    assert_eq!(
        stdout(&out).matches(erase_prompt).count(),
        1,
        "{:?}",
        stdout(&out)
    );

    let out = run_with_stdin(
        hdc_bin(),
        tmp.path(),
        &["-s", addr.as_str(), "format", "part"],
        Some(b"n\n"),
    );
    assert_eq!(
        stdout(&out).matches(format_prompt).count(),
        1,
        "{:?}",
        stdout(&out)
    );

    let out = run_with_stdin(
        hdc_bin(),
        tmp.path(),
        &["-s", addr.as_str(), "flash", "part", "img"],
        Some(b"garbage\ngarbage\ngarbage\n"),
    );
    assert_eq!(
        stdout(&out).matches(flash_prompt).count(),
        3,
        "{:?}",
        stdout(&out)
    );

    let out = run_with_stdin(
        hdc_bin(),
        tmp.path(),
        &["-s", addr.as_str(), "flash", "part", "img"],
        None,
    );
    assert_eq!(
        stdout(&out).matches(flash_prompt).count(),
        3,
        "{:?}",
        stdout(&out)
    );

    let out = run_with_stdin(
        hdc_bin(),
        tmp.path(),
        &["-s", addr.as_str(), "flash", "part", "img", "-f"],
        Some(b"n\n"),
    );
    assert!(!stdout(&out).contains("Confirm"), "{:?}", stdout(&out));

    let out = run_with_stdin(
        hdc_bin(),
        tmp.path(),
        &["-s", addr.as_str(), "update", "pkg"],
        Some(b"n\n"),
    );
    assert!(!stdout(&out).contains("Confirm"), "{:?}", stdout(&out));
}

#[test]
fn uds_rejected_on_desktop() {
    let tmp = short_temp_dir();
    let out = run_isolated(
        hdc_bin(),
        tmp.path(),
        &["-p", "-s", "uds", "list", "targets"],
    );
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "The port must be digit str:uds\n");
    assert!(out.stderr.is_empty(), "stderr={:?}", stderr(&out));
}

#[test]
fn empty_s_argument_is_dropped_like_the_cpp_reparse() {
    let tmp = short_temp_dir();
    let out = run_isolated(hdc_bin(), tmp.path(), &["-s", ""]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "Unknown operation command...\n");
    assert!(
        stderr(&out).contains("OpenHarmony device connector(hdc)"),
        "stderr={:?}",
        stderr(&out)
    );
}

#[test]
fn empty_server_port_env_reports_range_error() {
    let tmp = short_temp_dir();
    let mut cmd = isolated_cmd(hdc_bin(), tmp.path());
    cmd.env("OHOS_HDC_SERVER_PORT", "")
        .args(["list", "targets"]);
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        stderr(&out),
        "OHOS_HDC_SERVER_PORT  is not in (0, 65535] range\n"
    );
    assert!(out.stdout.is_empty());
    assert!(!stderr(&out).contains("Connect server failed"));
}

#[test]
fn dash_d_is_soft_error_and_help_still_prints_usage() {
    let tmp = short_temp_dir();
    let out = run_isolated(hdc_bin(), tmp.path(), &["-d", "x", "-h"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("Not support command..."));
    assert!(stderr(&out).contains("OpenHarmony device connector(hdc)"));

    let out = run_isolated(hdc_bin(), tmp.path(), &["-d", "x"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "Not support command...\n");
    assert!(out.stderr.is_empty());
}

#[test]
fn local_commands_and_keygen_failures_are_silent() {
    let tmp = short_temp_dir();

    let out = run_isolated(hdc_bin(), tmp.path(), &["keygen"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "Unknown command\n");

    let missing = tmp.path().join("missing-parent").join("key");
    let out = run_isolated(
        hdc_bin(),
        tmp.path(),
        &["keygen", missing.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty(), "stdout={:?}", stdout(&out));
    assert!(out.stderr.is_empty(), "stderr={:?}", stderr(&out));

    let out = run_isolated(hdc_bin(), tmp.path(), &["killall-sub"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "Kill subservers finish\n");

    let out = run_isolated(hdc_bin(), tmp.path(), &["kill"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
}

#[cfg(unix)]
#[test]
fn hilog_parse_executes_external_tool_and_checks_injection() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = short_temp_dir();
    let shim_dir = tmp.path().join("bin");
    std::fs::create_dir_all(&shim_dir).unwrap();
    let shim = shim_dir.join("hilog");
    std::fs::write(&shim, "#!/bin/sh\nprintf 'SHIM:%s\\n' \"$*\"\n").unwrap();
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();

    let log = tmp.path().join("sample.log");
    std::fs::write(&log, "line1\nline2\n").unwrap();
    let old_path = std::env::var("PATH").unwrap_or_default();
    let path_env = format!("{}:{old_path}", shim_dir.display());

    let run = |args: &[&str]| {
        let mut cmd = isolated_cmd(hdc_bin(), tmp.path());
        cmd.env("PATH", &path_env).args(args);
        cmd.output().unwrap()
    };

    let out = run(&["-p", "hilog", "parse", log.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        stdout(&out),
        format!("SHIM:parse {}\n", log.display()),
        "must invoke the external hilog tool, not read the file"
    );

    let out = run(&["-p", "hilog", "parsex", "anything"]);
    assert_eq!(stdout(&out), "SHIM:parsex anything\n");

    let out = run(&["-p", "hilog", "parse", "a|b"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "Incorrect command option\n");
    assert!(!stdout(&out).contains("SHIM"));
}

#[test]
fn server_writes_hdc_log_and_rolls_previous_log_into_tgz_on_restart() {
    let tmp = short_temp_dir();
    let port = ephemeral_port();
    let addr = format!("127.0.0.1:{port}");

    let mut srv1_cmd = isolated_cmd(hdc_bin(), tmp.path());
    srv1_cmd.args(["-m", "-s", addr.as_str()]);
    let srv1 = ChildGuard::spawn(srv1_cmd);
    wait_tcp_ready(&addr, &tmp.path().join(".HDCServer.info"));

    let log_path = tmp.path().join("hdc.log");
    assert!(log_path.exists(), "hdc.log must be created in TMPDIR");
    let first_log = std::fs::read_to_string(&log_path).unwrap();
    assert!(
        first_log.contains("Program running. Ver: 3.2.0g"),
        "first_log={first_log:?}"
    );
    drop(srv1);
    let _ = std::fs::remove_file(tmp.path().join(".HDCServer.pid"));
    let _ = std::fs::remove_file(tmp.path().join(".HDCServer.info"));

    let port2 = ephemeral_port();
    let addr2 = format!("127.0.0.1:{port2}");
    let mut srv2_cmd = isolated_cmd(hdc_bin(), tmp.path());
    srv2_cmd.args(["-m", "-s", addr2.as_str()]);
    let _srv2 = ChildGuard::spawn(srv2_cmd);
    wait_tcp_ready(&addr2, &tmp.path().join(".HDCServer.info"));

    let rolled: Vec<_> = std::fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            n.starts_with("hdc-") && n.ends_with(".log.tgz")
        })
        .collect();
    assert_eq!(rolled.len(), 1, "expected 1 rolled .log.tgz: {rolled:?}");
    assert!(log_path.exists(), "fresh hdc.log must exist after roll");
}
