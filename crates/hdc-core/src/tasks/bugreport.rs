//! Host `bugreport [FILE]` task (`src/host/host_unity.cpp:67-165`).
//!
//! `CMD_UNITY_BUGREPORT_INIT` may carry a local file path. When present the task truncates it,
//! forwards an empty init frame to the peer and appends every `CMD_UNITY_BUGREPORT_DATA` chunk
//! at an increasing offset. Without a path the data is streamed to the user channel as raw
//! bytes (`CMD_KERNEL_ECHO_RAW`).

use super::TaskContext;
use hdc_proto::enums::{HdcCommand, MessageLevel};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};

pub struct BugreportTask {
    ctx: TaskContext,
    log: Option<File>,
    file_buf_index: u64,
    stopped: bool,
}

impl BugreportTask {
    pub fn new(ctx: TaskContext) -> Self {
        Self {
            ctx,
            log: None,
            file_buf_index: 0,
            stopped: false,
        }
    }

    pub fn stop(&mut self) {
        self.stopped = true;
        self.log.take();
    }

    pub fn command_dispatch(&mut self, command: u16, payload: &[u8]) -> bool {
        let Some(cmd) = HdcCommand::try_from_u16(command) else {
            return false;
        };
        match cmd {
            HdcCommand::UnityBugreportInit => self.begin(payload),
            HdcCommand::UnityBugreportData => {
                self.append(payload);
                true
            }
            _ => false,
        }
    }

    fn begin(&mut self, payload: &[u8]) -> bool {
        let path = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();
        if !path.is_empty() {
            // `host_unity.cpp:141-149`: O_TRUNC|O_CREAT|O_WRONLY, failure is fatal and the
            // user sees `Cannot set locallog`.
            let opened = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&path);
            match opened {
                Ok(file) => {
                    self.log = Some(file);
                    self.file_buf_index = 0;
                }
                Err(_) => {
                    self.ctx.echo(MessageLevel::Fail, "Cannot set locallog");
                    return false;
                }
            }
        }
        // `SendToAnother(CMD_UNITY_BUGREPORT_INIT, nullptr, 0)`.
        self.ctx
            .send_peer(HdcCommand::UnityBugreportInit as u16, Vec::new());
        true
    }

    fn append(&mut self, payload: &[u8]) {
        if self.stopped {
            return;
        }
        if let Some(ref mut file) = self.log {
            let _ = file.seek(SeekFrom::Start(self.file_buf_index));
            if file.write_all(payload).is_ok() {
                self.file_buf_index += payload.len() as u64;
            }
        } else {
            self.ctx.echo_raw(payload.to_vec());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::TaskEvent;
    use tokio::sync::mpsc;

    fn ctx() -> (TaskContext, mpsc::UnboundedReceiver<TaskEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (TaskContext::host_default(1, 2, false, tx), rx)
    }

    #[test]
    fn file_output_is_truncated_and_offset_appended() {
        let dir = std::env::temp_dir().join(format!("hdc_bugreport_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.txt");
        std::fs::write(&path, b"stale").unwrap();
        let (c, _rx) = ctx();
        let mut task = BugreportTask::new(c);
        assert!(task.command_dispatch(
            HdcCommand::UnityBugreportInit as u16,
            format!("{}\0", path.display()).as_bytes()
        ));
        assert!(task.command_dispatch(HdcCommand::UnityBugreportData as u16, b"one"));
        assert!(task.command_dispatch(HdcCommand::UnityBugreportData as u16, b"two"));
        assert_eq!(std::fs::read(&path).unwrap(), b"onetwo");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_file_streams_raw_and_permission_failure_reports() {
        let (c, mut rx) = ctx();
        let mut task = BugreportTask::new(c);
        assert!(task.command_dispatch(HdcCommand::UnityBugreportInit as u16, b""));
        assert!(task.command_dispatch(HdcCommand::UnityBugreportData as u16, b"raw"));
        assert!(matches!(rx.try_recv(), Ok(TaskEvent::SendPeer { .. })));
        assert!(matches!(
            rx.try_recv(),
            Ok(TaskEvent::EchoRaw(ref b)) if b.as_slice() == b"raw"
        ));

        let (c, mut rx) = ctx();
        let mut task = BugreportTask::new(c);
        let missing = std::env::temp_dir().join("hdc-no-such-dir-xyz/report.txt");
        assert!(!task.command_dispatch(
            HdcCommand::UnityBugreportInit as u16,
            format!("{}\0", missing.display()).as_bytes()
        ));
        match rx.try_recv() {
            Ok(TaskEvent::Echo { level, msg }) => {
                assert_eq!(level, MessageLevel::Fail);
                assert_eq!(msg, "Cannot set locallog");
            }
            other => panic!("unexpected event: {other:?}"),
        }
    }
}
