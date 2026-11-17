//! Upstream `hdcd` CLI contract (`src/daemon/main.cpp`): streams, exit codes, and options.

use std::process::{Command, Output};

fn hdcd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_hdcd"))
}

fn run(args: &[&str]) -> Output {
    hdcd().args(args).output().expect("run hdcd")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn help_goes_to_stderr_and_exits_zero() {
    let out = run(&["-h"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty(), "stdout={:?}", stdout(&out));
    let err = stderr(&out);
    assert!(
        err.contains("Harmony device connector daemon(HDCD) Usage: hdcd [options]..."),
        "stderr={err:?}"
    );
    assert!(err.contains(" -h                            - Print help"));
    assert!(err.contains(" -v                            - Print hdcd version"));
    assert!(err.contains(" -l 0-5                        - Print runtime log"));
    assert!(err.contains(" -b/-forkchild                 - Daemon run in background/fork mode"));
    assert!(err.contains(" -u                            - Enable USB mode"));
    assert!(err.contains(" -t                            - Enable TCP mode"));
    #[cfg(unix)]
    assert!(err.contains(" -i                            - Enable UART mode"));
}

#[test]
fn version_goes_to_stderr_and_exits_zero() {
    let out = run(&["-v"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty(), "stdout={:?}", stdout(&out));
    assert_eq!(stderr(&out), "Ver: 3.2.0g\n");
}

#[test]
fn unsupported_option_prints_message_and_exits_zero() {
    for (arg, expected) in [
        ("-x", "Option:x non-supported!"),
        ("-q", "Option:q non-supported!"),
    ] {
        let out = run(&[arg]);
        assert_eq!(out.status.code(), Some(0));
        assert!(
            stdout(&out).contains(expected),
            "arg={arg} stdout={:?}",
            stdout(&out)
        );
        assert!(out.stderr.is_empty(), "stderr={:?}", stderr(&out));
    }
}

#[test]
fn short_mode_flags_print_upstream_messages_to_stdout() {
    // `Base::PrintMessage` writes to stdout before the daemon starts.
    let out = run(&["-u", "-t", "-i", "--help"]);
    assert_eq!(out.status.code(), Some(0));
    let so = stdout(&out);
    assert!(so.contains("Option USB enabled"), "stdout={so:?}");
    assert!(so.contains("Option TCP enabled"), "stdout={so:?}");
    assert!(so.contains("Parament Enable UART"), "stdout={so:?}");
    assert!(!so.contains("non-supported"), "stdout={so:?}");

    // Combined getopt-style cluster prints the same messages.
    let out = run(&["-uti", "--help"]);
    assert_eq!(out.status.code(), Some(0));
    let so = stdout(&out);
    assert!(so.contains("Option USB enabled"), "stdout={so:?}");
    assert!(so.contains("Option TCP enabled"), "stdout={so:?}");
    assert!(so.contains("Parament Enable UART"), "stdout={so:?}");
}

#[test]
fn log_level_accepts_separate_and_attached_forms() {
    // `-l N` and `-lN` are consumed by the pre-parser; `--help` then exits 0.
    for args in [&["-l4", "--help"][..], &["-l", "4", "--help"][..]] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(0), "args={args:?}");
        let err = stderr(&out);
        assert!(
            !err.contains("non-supported"),
            "args={args:?} stderr={err:?}"
        );
        assert!(
            stdout(&out).contains("Usage"),
            "args={args:?} stdout={:?}",
            stdout(&out)
        );
    }
    // Missing value is treated as getopt's unknown-option path.
    let out = run(&["-l"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("Option:l non-supported!"));
}

#[test]
fn long_help_still_works() {
    let out = run(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("Usage"), "stdout={:?}", stdout(&out));
}
