//! Pure-Rust USB host transport via `nusb`, plus an in-memory `MockUsbPair` simulating
//! `UsbHead` bulk framing, max-packet boundary soft-ZLPs, and `USB_OPTION_RESET`.

use super::{BoxFuture, SessionTransport};
use crate::{HdcError, Result};
use hdc_proto::constants::{
    HDC_USB_CLASS, HDC_USB_EP_NUM, HDC_USB_PROTOCOL, HDC_USB_SUBCLASS, MAX_PACKET_SIZE_HISPEED,
    MAX_USBFFS_BULK, NEW_SESSION_DROP_USB_DATA_TIME_MAX_MS,
};
use hdc_proto::enums::usb_option;
use hdc_proto::headers::{UsbHead, USB_HEAD_SIZE};
use hdc_proto::{ConnType, SessionFrame};
use nusb::transfer::{Direction, EndpointType, RequestBuffer};
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Debug, Clone)]
pub struct UsbDeviceSummary {
    pub bus_id: u8,
    pub dev_id: u8,
    pub serial_number: String,
    pub usb_mount_point: String,
    pub interface_number: u8,
    pub ep_in: u8,
    pub ep_out: u8,
    pub max_packet_size_out: usize,
}

/// Enumerates connected OpenHarmony HDC USB interfaces matching
/// `HdcHostUSB::IsDebuggableDev` (`class=0xff, subclass=0x50, protocol=0x01, endpoints=2`).
pub fn enumerate_hdc_usb_devices() -> Result<Vec<(nusb::DeviceInfo, UsbDeviceSummary)>> {
    let devices = nusb::list_devices().map_err(|e| HdcError::Usb(e.to_string()))?;
    let mut matched = Vec::new();
    for dev_info in devices {
        let Some(sn) = dev_info.serial_number() else {
            continue;
        };
        if sn.is_empty() {
            continue;
        }
        let Ok(dev) = dev_info.open() else {
            continue;
        };
        let active_cfg = match dev.active_configuration() {
            Ok(cfg) => cfg,
            Err(_) => {
                #[cfg(target_os = "macos")]
                {
                    if dev_info.class() == 0xff
                        && dev_info.subclass() == 0xff
                        && dev_info.protocol() == 0xff
                    {
                        let _ = dev.set_configuration(1);
                    }
                    match dev.active_configuration() {
                        Ok(c) => c,
                        Err(_) => continue,
                    }
                }
                #[cfg(not(target_os = "macos"))]
                {
                    continue;
                }
            }
        };

        for alt in active_cfg.interface_alt_settings() {
            if alt.alternate_setting() != 0 {
                continue;
            }
            if alt.class() != HDC_USB_CLASS
                || alt.subclass() != HDC_USB_SUBCLASS
                || alt.protocol() != HDC_USB_PROTOCOL
                || alt.num_endpoints() != HDC_USB_EP_NUM
            {
                continue;
            }
            let mut ep_in = 0u8;
            let mut ep_out = 0u8;
            let mut max_pkt_out = MAX_PACKET_SIZE_HISPEED;
            for ep in alt.endpoints() {
                if ep.transfer_type() != EndpointType::Bulk {
                    continue;
                }
                match ep.direction() {
                    Direction::In => ep_in = ep.address(),
                    Direction::Out => {
                        ep_out = ep.address();
                        // Use the descriptor value directly; a `.max(512)` floor would
                        // misplace soft-ZLP boundaries on full-speed (64-byte) endpoints
                        // (`host_usb.cpp:519`).
                        max_pkt_out = ep.max_packet_size().max(1);
                    }
                }
            }
            if ep_in != 0 && ep_out != 0 {
                let bus_id = dev_info.bus_number();
                let dev_id = dev_info.device_address();
                let summary = UsbDeviceSummary {
                    bus_id,
                    dev_id,
                    serial_number: sn.to_string(),
                    usb_mount_point: format!("{bus_id}-{dev_id}"),
                    interface_number: alt.interface_number(),
                    ep_in,
                    ep_out,
                    max_packet_size_out: max_pkt_out,
                };
                matched.push((dev_info, summary));
                break;
            }
        }
    }
    Ok(matched)
}

/// Live `nusb`-backed USB Host Session Transport implementing `USBHead` + soft-ZLP framing.
pub struct NusbSessionTransport {
    interface: nusb::Interface,
    ep_in: u8,
    ep_out: u8,
    max_pkt_out: usize,
    session_id: u32,
    plain_buf: Vec<u8>,
}

impl NusbSessionTransport {
    pub async fn open_and_reset(
        dev_info: &nusb::DeviceInfo,
        summary: &UsbDeviceSummary,
        session_id: u32,
    ) -> Result<Self> {
        let dev = dev_info.open().map_err(|e| HdcError::Usb(e.to_string()))?;
        let interface = dev
            .detach_and_claim_interface(summary.interface_number)
            .map_err(|e| HdcError::Usb(e.to_string()))?;
        let mut transport = Self {
            interface,
            ep_in: summary.ep_in,
            ep_out: summary.ep_out,
            max_pkt_out: summary.max_packet_size_out,
            session_id,
            plain_buf: Vec::with_capacity(MAX_USBFFS_BULK),
        };
        transport.send_reset_and_drain().await?;
        Ok(transport)
    }

    async fn bulk_out(&self, data: Vec<u8>) -> Result<()> {
        let len = data.len();
        self.interface
            .bulk_out(self.ep_out, data)
            .await
            .into_result()
            .map_err(|e| HdcError::Usb(format!("bulk_out: {e}")))?;
        if len > 0 && len.is_multiple_of(self.max_pkt_out) {
            let zlp_head = UsbHead {
                option: 0,
                session_id: self.session_id,
                data_size: 0,
                ..Default::default()
            }
            .encode()
            .to_vec();
            self.interface
                .bulk_out(self.ep_out, zlp_head)
                .await
                .into_result()
                .map_err(|e| HdcError::Usb(format!("bulk_out soft-zlp: {e}")))?;
        }
        Ok(())
    }

    async fn send_reset_and_drain(&mut self) -> Result<()> {
        let reset = UsbHead {
            option: usb_option::RESET,
            session_id: 0,
            data_size: 0,
            ..Default::default()
        }
        .encode()
        .to_vec();
        let _ = tokio::time::timeout(
            Duration::from_millis(200),
            self.interface.bulk_out(self.ep_out, reset),
        )
        .await;

        let drain_deadline = tokio::time::Instant::now()
            + Duration::from_millis(NEW_SESSION_DROP_USB_DATA_TIME_MAX_MS);
        loop {
            let now = tokio::time::Instant::now();
            if now >= drain_deadline {
                break;
            }
            let fut = self
                .interface
                .bulk_in(self.ep_in, RequestBuffer::new(MAX_USBFFS_BULK));
            match tokio::time::timeout(Duration::from_millis(50), fut).await {
                Ok(comp) if comp.status.is_ok() && !comp.data.is_empty() => continue,
                _ => break,
            }
        }
        Ok(())
    }
}

impl SessionTransport for NusbSessionTransport {
    fn conn_type(&self) -> ConnType {
        ConnType::Usb
    }

    fn send_reset<'a>(&'a mut self, session_id: u32) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let reset = UsbHead {
                option: usb_option::RESET,
                session_id,
                data_size: 0,
                ..Default::default()
            }
            .encode()
            .to_vec();
            self.interface
                .bulk_out(self.ep_out, reset)
                .await
                .into_result()
                .map_err(|e| HdcError::Usb(format!("send_reset: {e}")))?;
            Ok(())
        })
    }

    fn send_frame<'a>(&'a mut self, frame: &'a SessionFrame) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let body = frame.encode();
            let head = UsbHead {
                option: usb_option::HEADER,
                session_id: self.session_id,
                data_size: body.len() as u32,
                ..Default::default()
            }
            .encode()
            .to_vec();
            self.bulk_out(head).await?;
            for chunk in body.chunks(MAX_USBFFS_BULK) {
                self.bulk_out(chunk.to_vec()).await?;
            }
            Ok(())
        })
    }

    fn recv_frame<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<SessionFrame>>> {
        Box::pin(async move {
            let mut expected_payload = 0usize;
            loop {
                if expected_payload == 0 && !self.plain_buf.is_empty() {
                    if let Some((frame, consumed)) = SessionFrame::try_decode(&self.plain_buf)? {
                        self.plain_buf.drain(..consumed);
                        return Ok(Some(frame));
                    }
                }
                let comp = self
                    .interface
                    .bulk_in(self.ep_in, RequestBuffer::new(MAX_USBFFS_BULK))
                    .await;
                let data = comp
                    .into_result()
                    .map_err(|e| HdcError::Usb(format!("bulk_in: {e}")))?;
                if data.is_empty() {
                    // A successful zero-length bulk-in completion is a ZLP, not a
                    // disconnect. A real unplug surfaces as an error from `into_result`
                    // (`usb.cpp:137-193`).
                    continue;
                }
                if UsbHead::is_packet_header(&data) {
                    let uh = UsbHead::decode(&data)?;
                    if (uh.option & usb_option::RESET) != 0 {
                        self.plain_buf.clear();
                        expected_payload = 0;
                        continue;
                    }
                    expected_payload = uh.data_size as usize;
                    continue;
                }
                self.plain_buf.extend_from_slice(&data);
                if expected_payload > 0 {
                    expected_payload = expected_payload.saturating_sub(data.len());
                }
            }
        })
    }
}

/// Abstract raw USB bulk endpoint pair for testing both host and daemon USB framing
/// without hardware or root FunctionFS.
pub struct MockUsbTransport {
    tx: mpsc::Sender<Vec<u8>>,
    rx: mpsc::Receiver<Vec<u8>>,
    session_id: u32,
    max_pkt_size: usize,
    plain_buf: Vec<u8>,
    pending_payload: usize,
}

impl MockUsbTransport {
    pub fn pair(session_id: u32) -> (Self, Self) {
        let (tx_a, rx_b) = mpsc::channel(256);
        let (tx_b, rx_a) = mpsc::channel(256);
        let host = Self {
            tx: tx_a,
            rx: rx_a,
            session_id,
            max_pkt_size: MAX_PACKET_SIZE_HISPEED,
            plain_buf: Vec::new(),
            pending_payload: 0,
        };
        let daemon = Self {
            tx: tx_b,
            rx: rx_b,
            session_id,
            max_pkt_size: MAX_PACKET_SIZE_HISPEED,
            plain_buf: Vec::new(),
            pending_payload: 0,
        };
        (host, daemon)
    }

    async fn write_bulk_packet(&self, bytes: Vec<u8>) -> Result<()> {
        let len = bytes.len();
        self.tx
            .send(bytes)
            .await
            .map_err(|_| HdcError::ChannelClosed)?;
        if len > 0 && len.is_multiple_of(self.max_pkt_size) {
            let zlp = UsbHead {
                option: 0,
                session_id: self.session_id,
                data_size: 0,
                ..Default::default()
            }
            .encode()
            .to_vec();
            self.tx
                .send(zlp)
                .await
                .map_err(|_| HdcError::ChannelClosed)?;
        }
        Ok(())
    }
}

impl SessionTransport for MockUsbTransport {
    fn conn_type(&self) -> ConnType {
        ConnType::Usb
    }

    fn send_reset<'a>(&'a mut self, session_id: u32) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let reset = UsbHead {
                option: usb_option::RESET,
                session_id,
                data_size: 0,
                ..Default::default()
            }
            .encode()
            .to_vec();
            self.tx
                .send(reset)
                .await
                .map_err(|_| HdcError::ChannelClosed)
        })
    }

    fn send_frame<'a>(&'a mut self, frame: &'a SessionFrame) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let body = frame.encode();
            let head = UsbHead {
                option: usb_option::HEADER,
                session_id: self.session_id,
                data_size: body.len() as u32,
                ..Default::default()
            }
            .encode()
            .to_vec();
            self.write_bulk_packet(head).await?;
            for chunk in body.chunks(MAX_USBFFS_BULK) {
                self.write_bulk_packet(chunk.to_vec()).await?;
            }
            Ok(())
        })
    }

    fn recv_frame<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<SessionFrame>>> {
        Box::pin(async move {
            loop {
                if self.pending_payload == 0 && !self.plain_buf.is_empty() {
                    if let Some((frame, consumed)) = SessionFrame::try_decode(&self.plain_buf)? {
                        self.plain_buf.drain(..consumed);
                        return Ok(Some(frame));
                    }
                }
                let Some(pkt) = self.rx.recv().await else {
                    return Ok(None);
                };
                if UsbHead::is_packet_header(&pkt) {
                    let uh = UsbHead::decode(&pkt)?;
                    if (uh.option & usb_option::RESET) != 0 {
                        self.plain_buf.clear();
                        self.pending_payload = 0;
                        continue;
                    }
                    self.pending_payload = uh.data_size as usize;
                    continue;
                }
                let _ = USB_HEAD_SIZE;
                self.plain_buf.extend_from_slice(&pkt);
                self.pending_payload = self.pending_payload.saturating_sub(pkt.len());
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_usb_handles_exact_512_soft_zlp_and_large_frames() {
        let (mut host, mut daemon) = MockUsbTransport::pair(77);
        // Construct frame whose encoded body length is an exact multiple of 512 bytes:
        // SessionFrame overhead = 11 (PayloadHead) + 8 (PayloadProtect) = 19 bytes -> payload 493 => 512B!
        let f512 = SessionFrame {
            channel_id: 1,
            command: 10,
            payload: vec![0x33; 493],
        };
        assert_eq!(f512.encode().len(), 512);
        host.send_frame(&f512).await.unwrap();
        let recv1 = daemon.recv_frame().await.unwrap().unwrap();
        assert_eq!(recv1, f512);

        // Large > 512KB frame spanning multiple USB bulk writes
        let flarge = SessionFrame {
            channel_id: 2,
            command: 3003,
            payload: vec![0x7f; 600_000],
        };
        daemon.send_frame(&flarge).await.unwrap();
        let recv2 = host.recv_frame().await.unwrap().unwrap();
        assert_eq!(recv2, flarge);
    }
}
