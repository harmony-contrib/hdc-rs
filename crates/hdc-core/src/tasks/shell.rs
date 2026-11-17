//! Interactive shell terminal raw-mode guard and 40 KiB anti-starvation output writer
//! matching `HdcClient::ModifyTty` and `HdcClient::WriteShellOutput` (`src/host/client.cpp:834-930`).

use std::io::Write;

/// Upstream `STDIN_POLL_INTERVAL_BYTES` (`src/host/client.cpp`).
pub const STDIN_POLL_INTERVAL_BYTES: usize = 40 * 1024;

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

    pub fn write_chunk<W, F>(&mut self, out: &mut W, data: &[u8], mut poll_stdin: F) -> std::io::Result<()>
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
}
