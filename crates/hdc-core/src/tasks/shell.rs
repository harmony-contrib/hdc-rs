//! Interactive shell terminal raw-mode guard and 40 KiB anti-starvation output writer
//! matching `HdcClient::ModifyTty` and `HdcClient::WriteShellOutput` (`src/host/client.cpp:834-930`).

use std::io::Write;

/// Upstream `STDIN_POLL_INTERVAL_BYTES` (`src/host/client.cpp`).
pub const STDIN_POLL_INTERVAL_BYTES: usize = 40 * 1024;
/// Ctrl-C / ETX byte forwarded verbatim; the daemon turns it into `SIGINT` for the pty's
/// foreground process group (`shell.cpp:SpecialSignal`).
pub const CTRL_C: u8 = 0x03;
/// Ctrl-D / EOT byte; upstream forwards it to the pty like any other input.
pub const CTRL_D: u8 = 0x04;
/// Upstream warning when interactive mode is requested without a TTY (`client.cpp:963-966`).
pub const NON_TTY_WARNING: &str = "[W] Not support stdio TTY mode";
/// Both upstream clients ignore the child shell's exit status and exit 0
/// (`client.cpp` `NotifyInstanceChannelFree`, host `main.cpp:610-667`).
pub const SHELL_EXIT_STATUS_SUCCESS: i32 = 0;

/// Interactive-vs-one-shot classification matching `HdcClient::SetShellInteractive`
/// (`client.cpp:932-957`): `shell` and `shell -b <bundle>` (no command) are interactive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellMode {
    Interactive,
    OneShot,
}

pub fn classify_shell_command(command: &str) -> ShellMode {
    let command = command.trim_end_matches('\0').trim();
    if command == "shell" {
        return ShellMode::Interactive;
    }
    let Some(rest) = command.strip_prefix("shell ") else {
        return ShellMode::OneShot;
    };
    if !rest.starts_with('-') {
        return ShellMode::OneShot;
    }
    let args = super::split_command_to_args(rest);
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-b" => {
                i += 2; // option plus bundle name
            }
            _ => return ShellMode::OneShot,
        }
    }
    ShellMode::Interactive
}

/// Returns the shell exit status forwarded to the process exit code. Upstream always uses 0,
/// even for a failed child (`shell 'exit 5'` exits 0 in both implementations).
pub fn propagate_shell_exit_status(_child_status: Option<i32>) -> i32 {
    SHELL_EXIT_STATUS_SUCCESS
}

/// Input byte classification used by the stdin pump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellInput {
    /// Ctrl-C: forward `0x03` untouched so the daemon can signal the foreground pgrp.
    CtrlC,
    /// Ctrl-D: forward as data; upstream does not close the channel locally.
    CtrlD,
    Other,
}

pub fn classify_shell_input(byte: u8) -> ShellInput {
    match byte {
        CTRL_C => ShellInput::CtrlC,
        CTRL_D => ShellInput::CtrlD,
        _ => ShellInput::Other,
    }
}

/// RAII guard that puts Unix `STDIN_FILENO` into raw mode when attached to a TTY, and
/// cleanly restores original `termios` flags when dropped.
pub struct RawTtyGuard {
    #[cfg(unix)]
    saved: Option<libc::termios>,
}

impl RawTtyGuard {
    /// Attempts to switch `STDIN_FILENO` to raw mode if it is a terminal. No-op when non-TTY.
    pub fn enter_if_tty() -> Self {
        #[cfg(unix)]
        {
            // SAFETY: isatty on STDIN_FILENO is always safe.
            if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 {
                return Self { saved: None };
            }
            // SAFETY: MaybeUninit zeroed termios populated by tcgetattr.
            let mut orig = std::mem::MaybeUninit::<libc::termios>::zeroed();
            if unsafe { libc::tcgetattr(libc::STDIN_FILENO, orig.as_mut_ptr()) } != 0 {
                return Self { saved: None };
            }
            let saved = unsafe { orig.assume_init() };
            let mut raw = saved;
            // SAFETY: cfmakeraw mutates our local copy only.
            unsafe {
                libc::cfmakeraw(&mut raw);
            }
            raw.c_cc[libc::VTIME] = 0;
            raw.c_cc[libc::VMIN] = 1;
            let _ = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, &raw) };
            Self { saved: Some(saved) }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }
}

impl Drop for RawTtyGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(ref saved) = self.saved {
            // SAFETY: restores the saved termios captured in enter_if_tty.
            let _ = unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSAFLUSH, saved) };
        }
    }
}

/// Chunked writer that invokes `poll_stdin` every 40 KiB of shell output so heavy stdout
/// floods do not starve interactive Ctrl+C / keyboard input (`client.cpp:864-904`).
pub struct InteractiveOutputPacer {
    bytes_since_poll: usize,
}

impl Default for InteractiveOutputPacer {
    fn default() -> Self {
        Self::new()
    }
}

impl InteractiveOutputPacer {
    pub fn new() -> Self {
        Self {
            bytes_since_poll: 0,
        }
    }

    pub fn write_chunk<W, F>(
        &mut self,
        out: &mut W,
        data: &[u8],
        mut poll_stdin: F,
    ) -> std::io::Result<()>
    where
        W: Write,
        F: FnMut(),
    {
        let mut offset = 0usize;
        while offset < data.len() {
            let remaining = STDIN_POLL_INTERVAL_BYTES - self.bytes_since_poll;
            let take = remaining.min(data.len() - offset);
            out.write_all(&data[offset..offset + take])?;
            offset += take;
            self.bytes_since_poll += take;
            if self.bytes_since_poll >= STDIN_POLL_INTERVAL_BYTES {
                self.bytes_since_poll = 0;
                out.flush()?;
                poll_stdin();
            }
        }
        out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pacer_polls_every_40kib() {
        let mut pacer = InteractiveOutputPacer::new();
        let data = vec![b'x'; STDIN_POLL_INTERVAL_BYTES * 2 + 100];
        let mut out = Vec::new();
        let mut polls = 0usize;
        pacer
            .write_chunk(&mut out, &data, || {
                polls += 1;
            })
            .unwrap();
        assert_eq!(out.len(), data.len());
        assert_eq!(polls, 2);
    }

    #[test]
    fn shell_command_classification_matches_upstream() {
        assert_eq!(classify_shell_command("shell"), ShellMode::Interactive);
        assert_eq!(
            classify_shell_command("shell -b com.x"),
            ShellMode::Interactive
        );
        assert_eq!(classify_shell_command("shell -bcom.x"), ShellMode::OneShot);
        assert_eq!(
            classify_shell_command("shell -b com.x pwd"),
            ShellMode::OneShot
        );
        assert_eq!(classify_shell_command("shell pwd"), ShellMode::OneShot);
        assert_eq!(classify_shell_command("shell -- ls"), ShellMode::OneShot);
    }

    #[test]
    fn ctrl_byte_classification_and_exit_status() {
        assert_eq!(classify_shell_input(0x03), ShellInput::CtrlC);
        assert_eq!(classify_shell_input(0x04), ShellInput::CtrlD);
        assert_eq!(classify_shell_input(b'a'), ShellInput::Other);
        assert_eq!(propagate_shell_exit_status(Some(5)), 0);
        assert_eq!(propagate_shell_exit_status(None), 0);
    }
}
