//! Daemon interactive PTY shell (`src/daemon/shell.cpp`):
//! - Parses optional 8B binary `TlvBuf` (`CMD_SHELL_INIT` with `-b <bundle>`)
//! - Spawns `/bin/sh` attached to a real POSIX pseudo-terminal (`libc::openpty`)
//! - Handles `0x03` (`Ctrl+C`) -> `SIGINT` to foreground pgrp (`tcgetpgrp`)

use hdc_core::tasks::{split_command_to_args, TaskContext};
use hdc_proto::constants::SANDBOX_ROOT_DIR;
use hdc_proto::enums::{HdcCommand, MessageLevel, ShellExecuteTag};
use hdc_proto::error_codes::check_bundle_name;
use hdc_proto::{registered_shell_tags, TlvBuf};
use std::path::PathBuf;
use tokio::sync::mpsc;

pub struct ShellTask {
    ctx: TaskContext,
    sandbox_root: PathBuf,
    #[cfg(unix)]
    pty_master: Option<std::os::unix::io::RawFd>,
    stdin_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    child_started: bool,
}

impl ShellTask {
    pub fn new(ctx: TaskContext, sandbox_root: PathBuf) -> Self {
        Self {
            ctx,
            sandbox_root,
            #[cfg(unix)]
            pty_master: None,
            stdin_tx: None,
            child_started: false,
        }
    }

    pub fn stop(&mut self) {
        self.stdin_tx.take();
        #[cfg(unix)]
        if let Some(fd) = self.pty_master.take() {
            // SAFETY: closing master pty fd once when stopping shell task.
            unsafe {
                libc::close(fd);
            }
        }
    }

    pub async fn command_dispatch(&mut self, command: u16, payload: &[u8]) -> bool {
        match HdcCommand::try_from_u16(command) {
            Some(HdcCommand::ShellInit) => {
                if self.child_started {
                    return false;
                }
                let bundle = match parse_shell_init_bundle(payload) {
                    Ok(b) => b,
                    Err(msg) => {
                        self.ctx.echo(MessageLevel::Fail, msg);
                        self.ctx.finish();
                        return false;
                    }
                };
                if let Some(ref b) = bundle {
                    let root = if self.sandbox_root.as_os_str().is_empty() {
                        PathBuf::from(SANDBOX_ROOT_DIR)
                    } else {
                        self.sandbox_root.clone()
                    };
                    let target_dir = root.join(b);
                    if !check_bundle_name(b) || !target_dir.exists() {
                        self.ctx.echo(
                            MessageLevel::Fail,
                            format!("[E003001] Invalid bundle name: {b}"),
                        );
                        self.ctx.finish();
                        return false;
                    }
                    self.start_pty_shell(Some(target_dir))
                } else {
                    self.start_pty_shell(None)
                }
            }
            Some(HdcCommand::ShellData) => {
                if !self.child_started || payload.is_empty() {
                    return false;
                }
                #[cfg(unix)]
                if payload.len() == 1 && payload[0] == 0x03 {
                    if let Some(master_fd) = self.pty_master {
                        // SAFETY: send SIGINT to active pty foreground process group.
                        unsafe {
                            let pgid = libc::tcgetpgrp(master_fd);
                            if pgid > 1 {
                                libc::kill(pgid, libc::SIGINT);
                            }
                        }
                        return true;
                    }
                }
                if let Some(ref tx) = self.stdin_tx {
                    let _ = tx.send(payload.to_vec());
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    #[cfg(unix)]
    fn start_pty_shell(&mut self, work_dir: Option<PathBuf>) -> bool {
        use std::os::unix::io::FromRawFd;
        use std::os::unix::process::CommandExt;

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: standard POSIX openpty with valid stack integers.
        if unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } != 0
        {
            self.ctx
                .echo(MessageLevel::Fail, "Shell initialize failed (openpty)");
            self.ctx.finish();
            return false;
        }

        let shell_bin = if std::path::Path::new("/system/bin/sh").exists() {
            "/system/bin/sh"
        } else {
            "/bin/sh"
        };

        let mut cmd = std::process::Command::new(shell_bin);
        if let Some(dir) = work_dir {
            cmd.current_dir(dir);
        }
        cmd.env("TERM", "xterm-256color");

        // SAFETY: duplicate slave pty into child stdio and attach controlling terminal.
        unsafe {
            let s_fd = slave;
            let m_fd = master;
            cmd.pre_exec(move || {
                libc::close(m_fd);
                libc::setsid();
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                libc::ioctl(s_fd, libc::TIOCSCTTY as _, 0);
                libc::dup2(s_fd, libc::STDIN_FILENO);
                libc::dup2(s_fd, libc::STDOUT_FILENO);
                libc::dup2(s_fd, libc::STDERR_FILENO);
                if s_fd > libc::STDERR_FILENO {
                    libc::close(s_fd);
                }
                Ok(())
            });
        }

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                unsafe {
                    libc::close(master);
                    libc::close(slave);
                }
                self.ctx
                    .echo(MessageLevel::Fail, format!("Shell initialize failed: {e}"));
                self.ctx.finish();
                return false;
            }
        };
        unsafe {
            libc::close(slave);
        }

        self.pty_master = Some(master);
        self.child_started = true;

        // SAFETY: dup master fd for separate blocking read/write halves cleanly.
        let read_fd = unsafe { libc::dup(master) };
        let write_fd = unsafe { libc::dup(master) };
        let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        self.stdin_tx = Some(stdin_tx);

        // Writer thread
        std::thread::spawn(move || {
            use std::io::Write;
            let mut f = unsafe { std::fs::File::from_raw_fd(write_fd) };
            while let Some(chunk) = stdin_rx.blocking_recv() {
                if f.write_all(&chunk).is_err() {
                    break;
                }
                let _ = f.flush();
            }
        });

        // Reader + child waiter thread
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            use std::io::Read;
            let mut f = unsafe { std::fs::File::from_raw_fd(read_fd) };
            let mut buf = [0u8; 4096];
            loop {
                match f.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => ctx.echo_raw(buf[..n].to_vec()),
                }
            }
            let mut ch = child;
            let _ = ch.wait();
            ctx.finish();
        });

        true
    }

    #[cfg(not(unix))]
    fn start_pty_shell(&mut self, _work_dir: Option<PathBuf>) -> bool {
        self.ctx
            .echo(MessageLevel::Fail, "PTY shell unsupported on Windows daemon");
        self.ctx.finish();
        false
    }
}

fn parse_shell_init_bundle(payload: &[u8]) -> Result<Option<String>, String> {
    if payload.is_empty() {
        return Ok(None);
    }
    if payload.len() >= 8 {
        if let Ok(tlv) = TlvBuf::from_bytes_with_valid_tags(payload, registered_shell_tags()) {
            if !tlv.contain_invalid_tag() {
                return Ok(tlv.find_str(ShellExecuteTag::Bundle as u32));
            }
        }
    }
    let raw = String::from_utf8_lossy(payload).trim_end_matches('\0').to_string();
    let args = split_command_to_args(&raw);
    for (idx, arg) in args.iter().enumerate() {
        if arg == "-b" {
            return args
                .get(idx + 1)
                .cloned()
                .map(Some)
                .ok_or_else(|| "[E003005] The parameter is missing".to_string());
        }
    }
    Ok(None)
}
