//! Daemon flashd updater task (`CMD_FLASHD_*`), delegating partition/image updates to [`FlashBackend`].

use crate::providers::FlashBackend;
use hdc_core::tasks::{split_command_to_args, TaskContext};
use hdc_proto::constants::PAYLOAD_PREFIX_RESERVE;
use hdc_proto::enums::{HdcCommand, MessageLevel};
use hdc_proto::headers::FeatureFlagsUnion;
use hdc_proto::serial_struct::{SerialStruct, TransferConfig, TransferPayload};
use std::sync::Arc;

pub struct FlashdTask {
    ctx: TaskContext,
    backend: Arc<dyn FlashBackend>,
    config: TransferConfig,
    buf: Vec<u8>,
}

impl FlashdTask {
    pub fn new(ctx: TaskContext, backend: Arc<dyn FlashBackend>) -> Self {
        Self {
            ctx,
            backend,
            config: TransferConfig::default(),
            buf: Vec::new(),
        }
    }

    pub async fn command_dispatch(&mut self, command: u16, payload: &[u8]) -> bool {
        let Some(cmd) = HdcCommand::try_from_u16(command) else {
            return false;
        };
        match cmd {
            // `HostUpdater` translates `update <file>` / `flash <partition> <file>` into these
            // init opcodes; accept them so a daemon-local task starts a transfer instead of
            // silently dropping the channel.
            HdcCommand::FlashdUpdateInit => {
                self.handle_init(payload, hdc_proto::constants::CMDSTR_FLASHD_UPDATE)
            }
            HdcCommand::FlashdFlashInit => {
                self.handle_init(payload, hdc_proto::constants::CMDSTR_FLASHD_FLASH)
            }
            HdcCommand::FlashdCheck => self.handle_check(payload),
            HdcCommand::FlashdData => self.handle_data(payload).await,
            HdcCommand::FlashdErase => self.handle_erase(payload).await,
            HdcCommand::FlashdFormat => self.handle_format(payload).await,
            // Builder/status frames are peer-originated in the full updater flow; the
            // daemon emits its own Begin/Progress/Finish, so keep the task alive.
            HdcCommand::FlashdBegin | HdcCommand::FlashdProgress | HdcCommand::FlashdFinish => true,
            _ => false,
        }
    }

    /// Prepares an update/flash transfer from the translated init command.
    ///
    /// Upstream `host_updater.cpp` uses this only on the host side; the daemon
    /// half is completed by the following `CHECK/BEGIN/DATA/PROGRESS/FINISH`.
    fn handle_init(&mut self, payload: &[u8], function: &str) -> bool {
        let params = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();
        self.buf.clear();
        self.config.function_name = function.to_string();
        self.config.options = params;
        true
    }

    fn handle_check(&mut self, payload: &[u8]) -> bool {
        // `HostUpdater::CheckMaster` prepends 8 zero bytes before serialized `TransferConfig`.
        let cfg_slice = payload.get(8..).unwrap_or(payload);
        let Ok(cfg) = TransferConfig::decode_from(cfg_slice) else {
            self.send_finish(MessageLevel::Fail, "Flashd parse TransferConfig failed");
            return false;
        };
        self.buf.clear();
        self.config = cfg;
        let flags = FeatureFlagsUnion::default();
        self.ctx
            .send_peer(HdcCommand::FlashdBegin as u16, flags.encode().to_vec());
        true
    }

    async fn handle_data(&mut self, payload: &[u8]) -> bool {
        let Ok(pld) = TransferPayload::decode_64byte_prefix(payload) else {
            self.send_finish(MessageLevel::Fail, "Flashd invalid TransferPayload");
            return false;
        };
        let rest = &payload[PAYLOAD_PREFIX_RESERVE..];
        let take = (pld.compress_size as usize).min(rest.len());
        self.buf.extend_from_slice(&rest[..take]);
        let pct = (self.buf.len() as u64 * 100)
            .checked_div(self.config.file_size)
            .unwrap_or(100)
            .min(100) as u8;
        self.ctx
            .send_peer(HdcCommand::FlashdProgress as u16, vec![pct]);

        if (self.buf.len() as u64) >= self.config.file_size || pld.uncompress_size == 0 {
            let res = if self.config.function_name == hdc_proto::constants::CMDSTR_FLASHD_FLASH {
                let args = split_command_to_args(&self.config.options);
                let part = args
                    .iter()
                    .find(|a| *a != "-f")
                    .map(String::as_str)
                    .unwrap_or("system");
                self.backend.flash_partition(part, &self.buf).await
            } else {
                self.backend
                    .update_package(&self.buf, &self.config.optional_name)
                    .await
            };
            match res {
                Ok(()) => self.send_finish(
                    MessageLevel::Ok,
                    &format!("{} finish", self.config.function_name),
                ),
                Err(e) => self.send_finish(MessageLevel::Fail, &e),
            }
            self.ctx.finish();
            return false;
        }
        true
    }

    async fn handle_erase(&mut self, payload: &[u8]) -> bool {
        let s = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();
        let args = split_command_to_args(&s);
        let part = args
            .iter()
            .rfind(|a| *a != "-f" && *a != "erase")
            .cloned()
            .unwrap_or_default();
        match self.backend.erase_partition(&part).await {
            Ok(()) => self.send_finish(MessageLevel::Ok, &format!("Erase {part} finish")),
            Err(e) => self.send_finish(MessageLevel::Fail, &e),
        }
        self.ctx.finish();
        false
    }

    async fn handle_format(&mut self, payload: &[u8]) -> bool {
        let s = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();
        let args: Vec<String> = split_command_to_args(&s)
            .into_iter()
            .filter(|a| a != "-f" && a != "format")
            .collect();
        let part = args.first().cloned().unwrap_or_default();
        let fs = args.get(1).map(String::as_str);
        match self.backend.format_partition(&part, fs).await {
            Ok(()) => self.send_finish(MessageLevel::Ok, &format!("Format {part} finish")),
            Err(e) => self.send_finish(MessageLevel::Fail, &e),
        }
        self.ctx.finish();
        false
    }

    fn send_finish(&self, level: MessageLevel, msg: &str) {
        let mut pkt = vec![0u8, level as u8];
        pkt.extend_from_slice(msg.as_bytes());
        self.ctx.send_peer(HdcCommand::FlashdFinish as u16, pkt);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::MemoryFlashBackend;
    use hdc_core::tasks::{TaskContext, TaskEvent};
    use hdc_proto::enums::CompressType;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    fn make_task() -> (
        FlashdTask,
        mpsc::UnboundedReceiver<TaskEvent>,
        Arc<MemoryFlashBackend>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let ctx = TaskContext::host_default(1, 2, false, tx);
        let backend = Arc::new(MemoryFlashBackend::default());
        (
            FlashdTask::new(ctx, backend.clone() as Arc<dyn FlashBackend>),
            rx,
            backend,
        )
    }

    fn data_payload(bytes: &[u8]) -> Vec<u8> {
        let pld = TransferPayload {
            index: 0,
            compress_type: CompressType::None as u8,
            compress_size: bytes.len() as u32,
            uncompress_size: bytes.len() as u32,
        };
        let mut payload = pld.encode_64byte_prefix().unwrap().to_vec();
        payload.extend_from_slice(bytes);
        payload
    }

    async fn drain(rx: &mut mpsc::UnboundedReceiver<TaskEvent>) -> Vec<TaskEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            out.push(ev);
        }
        out
    }

    #[tokio::test]
    async fn update_init_then_check_begin_data_progress_finish() {
        let (mut task, mut rx, backend) = make_task();
        assert!(
            task.command_dispatch(HdcCommand::FlashdUpdateInit as u16, b"/tmp/ota.zip\0")
                .await
        );

        let cfg = TransferConfig {
            file_size: 5,
            function_name: hdc_proto::constants::CMDSTR_FLASHD_UPDATE.to_string(),
            optional_name: "ota.zip".to_string(),
            options: "/tmp/ota.zip".to_string(),
            ..Default::default()
        };
        let mut check = vec![0u8; 8];
        check.extend_from_slice(&cfg.encode_to_vec());
        assert!(
            task.command_dispatch(HdcCommand::FlashdCheck as u16, &check)
                .await
        );

        let events = drain(&mut rx).await;
        assert!(events.iter().any(|e| matches!(
            e,
            TaskEvent::SendPeer { command, .. } if *command == HdcCommand::FlashdBegin as u16
        )));

        // The final data chunk completes the transfer and returns false.
        assert!(
            !task
                .command_dispatch(HdcCommand::FlashdData as u16, &data_payload(b"hello"))
                .await
        );

        let events = drain(&mut rx).await;
        let mut progress = false;
        let mut finish: Option<(MessageLevel, String)> = None;
        for ev in events {
            match ev {
                TaskEvent::SendPeer { command, payload }
                    if command == HdcCommand::FlashdProgress as u16 =>
                {
                    assert_eq!(payload, vec![100]);
                    progress = true;
                }
                TaskEvent::SendPeer { command, payload }
                    if command == HdcCommand::FlashdFinish as u16 =>
                {
                    finish = Some((
                        MessageLevel::try_from(payload[1]).unwrap(),
                        String::from_utf8_lossy(&payload[2..]).into_owned(),
                    ));
                }
                _ => {}
            }
        }
        assert!(progress);
        assert_eq!(finish, Some((MessageLevel::Ok, "update finish".into())));
        assert_eq!(
            backend.updated_files.lock().unwrap().as_slice(),
            &[("ota.zip".to_string(), 5)]
        );
    }

    #[tokio::test]
    async fn flash_init_reaches_flash_backend() {
        let (mut task, mut rx, backend) = make_task();
        assert!(
            task.command_dispatch(
                HdcCommand::FlashdFlashInit as u16,
                b"-f boot /tmp/boot.img\0"
            )
            .await
        );

        let cfg = TransferConfig {
            file_size: 4,
            function_name: hdc_proto::constants::CMDSTR_FLASHD_FLASH.to_string(),
            optional_name: "boot.img".to_string(),
            options: "-f boot".to_string(),
            ..Default::default()
        };
        let mut check = vec![0u8; 8];
        check.extend_from_slice(&cfg.encode_to_vec());
        task.command_dispatch(HdcCommand::FlashdCheck as u16, &check)
            .await;
        let _ = drain(&mut rx).await;

        task.command_dispatch(HdcCommand::FlashdData as u16, &data_payload(b"boot"))
            .await;
        let events = drain(&mut rx).await;
        assert!(events.iter().any(|e| matches!(
            e,
            TaskEvent::SendPeer { command, payload }
                if *command == HdcCommand::FlashdFinish as u16
                    && payload.ends_with(b"flash finish")
        )));
        assert_eq!(
            backend
                .flashed_partitions
                .lock()
                .unwrap()
                .get("boot")
                .map(Vec::as_slice),
            Some(b"boot".as_slice())
        );
    }

    #[test]
    fn flashd_output_strings_are_frozen() {
        // `send_finish` payload layout is `[0, level, msg...]`.
        let (task, mut rx, _backend) = {
            let (tx, rx) = mpsc::unbounded_channel();
            let ctx = TaskContext::host_default(1, 2, false, tx);
            (
                FlashdTask::new(
                    ctx,
                    Arc::new(MemoryFlashBackend::default()) as Arc<dyn FlashBackend>,
                ),
                rx,
                (),
            )
        };
        task.send_finish(MessageLevel::Ok, "Erase system finish");
        let ev = rx.try_recv().unwrap();
        match ev {
            TaskEvent::SendPeer { command, payload } => {
                assert_eq!(command, HdcCommand::FlashdFinish as u16);
                assert_eq!(&payload[..2], &[0, MessageLevel::Ok as u8]);
                assert_eq!(&payload[2..], b"Erase system finish");
            }
            _ => panic!("unexpected event"),
        }
    }
}
