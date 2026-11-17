//! Host and shared HDC task engines: file transfer, app install/uninstall, port forwarding,
//! interactive shell terminal helpers, and flashd updater/flasher.

pub mod app;
pub mod forward;
pub mod shell;
pub mod transfer;
pub mod updater;

use hdc_proto::constants::SANDBOX_ROOT_DIR;
use hdc_proto::enums::MessageLevel;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Events emitted by a running task back to its owning session or channel dispatcher.
#[derive(Debug, Clone)]
pub enum TaskEvent {
    /// Send a session protocol command frame to the remote peer (Host <-> Daemon).
    SendPeer { command: u16, payload: Vec<u8> },
    /// Send a status/error line to the user channel (`[Fail]` / `[Info]` / plain).
    Echo { level: MessageLevel, msg: String },
    /// Send raw bytes (e.g. shell stdout, flash progress) to the user channel.
    EchoRaw(Vec<u8>),
    /// Notify the owning server/channel manager (e.g. `CMD_FORWARD_SUCCESS`).
    ServerCommand { command: u16, payload: Vec<u8> },
    /// Task has completed and its channel should close (`CMD_KERNEL_CHANNEL_CLOSE([1])`).
    Finished,
}

/// Shared execution context passed to every task engine instance.
#[derive(Clone)]
pub struct TaskContext {
    pub channel_id: u32,
    pub session_id: u32,
    /// `true` on Daemon (`serverOrDaemon == false`), `false` on Host/Client (`serverOrDaemon == true`).
    pub is_daemon: bool,
    pub is_stable_buf: bool,
    /// `true` when executed inside the client process (`channelTask == true`).
    pub channel_task: bool,
    pub sandbox_root_dir: PathBuf,
    pub forward_listen_ip: String,
    pub queued_packages: Option<Arc<AtomicUsize>>,
    pub event_tx: mpsc::UnboundedSender<TaskEvent>,
}

impl TaskContext {
    pub fn host_default(
        channel_id: u32,
        session_id: u32,
        is_stable_buf: bool,
        event_tx: mpsc::UnboundedSender<TaskEvent>,
    ) -> Self {
        Self {
            channel_id,
            session_id,
            is_daemon: false,
            is_stable_buf,
            channel_task: false,
            sandbox_root_dir: PathBuf::from(SANDBOX_ROOT_DIR),
            forward_listen_ip: "::ffff:127.0.0.1".to_string(),
            queued_packages: None,
            event_tx,
        }
    }

    pub fn send_peer(&self, command: u16, payload: Vec<u8>) {
        let _ = self.event_tx.send(TaskEvent::SendPeer { command, payload });
    }

    pub fn echo(&self, level: MessageLevel, msg: impl Into<String>) {
        let _ = self.event_tx.send(TaskEvent::Echo {
            level,
            msg: msg.into(),
        });
    }

    pub fn echo_raw(&self, data: Vec<u8>) {
        let _ = self.event_tx.send(TaskEvent::EchoRaw(data));
    }

    pub fn server_command(&self, command: u16, payload: Vec<u8>) {
        let _ = self
            .event_tx
            .send(TaskEvent::ServerCommand { command, payload });
    }

    pub fn finish(&self) {
        let _ = self.event_tx.send(TaskEvent::Finished);
    }
}

/// Formats `[level_u8] + utf8_bytes` for `CMD_KERNEL_ECHO` (`src/common/session.cpp`).
pub fn encode_kernel_echo(level: MessageLevel, msg: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + msg.len());
    out.push(level as u8);
    out.extend_from_slice(msg.as_bytes());
    out
}

/// Decodes `CMD_KERNEL_ECHO` payload `[level_u8, msg...]` into `(MessageLevel, String)`.
pub fn decode_kernel_echo(payload: &[u8]) -> Option<(MessageLevel, String)> {
    let (&lvl_byte, rest) = payload.split_first()?;
    let level = MessageLevel::try_from(lvl_byte).unwrap_or(MessageLevel::Ok);
    let msg = String::from_utf8_lossy(rest).into_owned();
    Some((level, msg))
}

/// Formats a user-facing echo line matching `HdcServerForClient::EchoClient` (`server_for_client.cpp:421-462`).
pub fn format_echo_line(level: MessageLevel, msg: &str) -> String {
    let prefix = match level {
        MessageLevel::Fail => hdc_proto::constants::MESSAGE_FAIL,
        MessageLevel::Info => hdc_proto::constants::MESSAGE_INFO,
        MessageLevel::Ok => "",
    };
    let mut line = format!("{prefix}{msg}");
    if !line.ends_with('\n') {
        line.push_str("\r\n");
    }
    line
}

/// Splits a command string into arguments matching `Base::SplitCommandToArgs`
/// (`src/common/base.cpp:1354-1435`), preserving double-quoted tokens without outer quotes.
pub fn split_command_to_args(input: &str) -> Vec<String> {
    let trimmed = input.trim_end_matches('\0');
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_quotes = false;

    for ch in trimmed.chars() {
        if in_quotes {
            if ch == '"' {
                in_quotes = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '"' => {
                in_quotes = true;
                in_token = true;
            }
            ' ' | '\t' | '\n' | '\r' => {
                if in_token {
                    args.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            _ => {
                in_token = true;
                cur.push(ch);
            }
        }
    }
    if in_token {
        args.push(cur);
    }
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_args_handles_quotes_and_spaces() {
        let args = split_command_to_args(r#"send -cwd "/tmp/my dir" -z "a b.txt" /data/out.txt"#);
        assert_eq!(
            args,
            vec![
                "send",
                "-cwd",
                "/tmp/my dir",
                "-z",
                "a b.txt",
                "/data/out.txt"
            ]
        );
    }
}
