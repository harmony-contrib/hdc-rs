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
            HdcCommand::FlashdCheck => self.handle_check(payload),
            HdcCommand::FlashdData => self.handle_data(payload).await,
            HdcCommand::FlashdErase => self.handle_erase(payload).await,
            HdcCommand::FlashdFormat => self.handle_format(payload).await,
            _ => false,
        }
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
        let s = String::from_utf8_lossy(payload).trim_end_matches('\0').to_string();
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
        let s = String::from_utf8_lossy(payload).trim_end_matches('\0').to_string();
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
