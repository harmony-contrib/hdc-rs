//! Pure-Rust USB FunctionFS descriptor serialization (`src/daemon/usb_ffs.h` &
//! `src/daemon/daemon_usb.cpp`) plus the daemon-side bulk endpoint transport.
//!
//! The descriptor blob reproduces upstream `FillUsbV2Head` byte-for-byte: FS(64B),
//! HS(512B), SS(1024B + endpoint companions) and the MS-OS/WINUSB extension
//! descriptors. Live EP0/EP1/EP2 I/O is Linux-only and cfg-gated so the golden-byte
//! descriptor test still runs on macOS.

use hdc_core::transport::SessionTransport;

/// Little-endian FunctionFS descriptor v2 magic (`FUNCTIONFS_DESCRIPTORS_MAGIC_V2`).
pub const USB_FFS_DESCS_MAGIC: u32 = 3;
/// Little-endian FunctionFS strings magic (`FUNCTIONFS_STRINGS_MAGIC`).
pub const USB_FFS_STRINGS_MAGIC: u32 = 2;

/// Descriptor flags matching `src/daemon/usb_ffs.h` / `daemon_usb.cpp:134-135`.
pub const USB_FFS_HAS_FS_DESC: u32 = 1 << 0;
pub const USB_FFS_HAS_HS_DESC: u32 = 1 << 1;
pub const USB_FFS_HAS_SS_DESC: u32 = 1 << 2;
pub const USB_FFS_HAS_MS_OS_DESC: u32 = 1 << 3;

/// Interface strings and WINUSB GUID from `usb_ffs.h:43,190-191`.
pub const USB_FFS_INTERFACE_NAME: &str = "HDC Interface";
pub const USB_OS_DESC_GUID: &str = "{f21cc96b-063d-52e1-e3fd-f39cc7a34c40}";

/// Base directory scanned by `HdcDaemonUSB::GetDevPath` (`daemon_usb.cpp:69-95`).
pub const USB_FFS_BASE: &str = "/dev/usb-ffs/";

const USB_DIR_OUT: u8 = 0x00;
const USB_DIR_IN: u8 = 0x80;
const USB_DT_INTERFACE: u8 = 0x04;
const USB_DT_ENDPOINT: u8 = 0x05;
const USB_DT_SS_ENDPOINT_COMP: u8 = 0x30;
const USB_ENDPOINT_XFER_BULK: u8 = 0x02;
const HDC_CLASS: u8 = 0xff;
const HDC_SUBCLASS: u8 = 0x50;
const HDC_PROTOCOL: u8 = 0x01;
const HDC_FSPKT_SIZE_MAX: u16 = 64;
const HDC_HSPKT_SIZE_MAX: u16 = 512;
const HDC_SSPKT_SIZE_MAX: u16 = 1024;
const HDC_SS_MAX_BURST: u8 = 4;
/// Total descriptor blob size for the upstream `UsbFunctionfsDescV2` layout.
pub const USB_FFS_DESCS_LEN: usize = 228;
/// Total strings blob size for upstream `USB_FFS_VALUE`.
pub const USB_FFS_STRINGS_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbFfsEndpoints {
    pub control_path: String,
    pub bulk_out_path: String,
    pub bulk_in_path: String,
}

impl Default for UsbFfsEndpoints {
    fn default() -> Self {
        Self::for_base("/dev/usb-ffs/hdc")
    }
}

impl UsbFfsEndpoints {
    /// Builds EP paths below an already resolved FunctionFS instance directory.
    pub fn for_base(base: &str) -> Self {
        Self {
            control_path: format!("{base}/ep0"),
            bulk_out_path: format!("{base}/ep1"),
            bulk_in_path: format!("{base}/ep2"),
        }
    }
}

/// Resolves `/dev/usb-ffs/<entry>` exactly like `HdcDaemonUSB::GetDevPath`:
/// a single (non-dot) entry is used as-is, multiple entries select `hdc`.
pub fn detect_usb_ffs_base(root: &std::path::Path) -> Option<std::path::PathBuf> {
    let entries = std::fs::read_dir(root).ok()?;
    let mut node: Option<String> = None;
    let mut count = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        node = Some(name);
        count += 1;
    }
    if count == 0 {
        return None;
    }
    if count > 1 {
        Some(root.join("hdc"))
    } else {
        node.map(|n| root.join(n))
    }
}

fn push_interface_desc(out: &mut Vec<u8>) {
    out.extend_from_slice(&[
        9,
        USB_DT_INTERFACE,
        0, // bInterfaceNumber
        0, // bAlternateSetting
        2, // bNumEndpoints
        HDC_CLASS,
        HDC_SUBCLASS,
        HDC_PROTOCOL,
        1, // iInterface
    ]);
}

fn push_endpoint(out: &mut Vec<u8>, address: u8, max_pkt: u16) {
    out.extend_from_slice(&[7, USB_DT_ENDPOINT, address, USB_ENDPOINT_XFER_BULK]);
    out.extend_from_slice(&max_pkt.to_le_bytes());
    out.push(0); // bInterval
}

fn push_ss_companion(out: &mut Vec<u8>) {
    // usb_ss_ep_comp_descriptor: length, type, bMaxBurst, bmAttributes, wBytesPerInterval.
    out.extend_from_slice(&[6, USB_DT_SS_ENDPOINT_COMP, HDC_SS_MAX_BURST, 0, 0, 0]);
}

fn push_function_desc(out: &mut Vec<u8>, max_pkt: u16) {
    push_interface_desc(out);
    push_endpoint(out, 1 | USB_DIR_OUT, max_pkt);
    push_endpoint(out, 2 | USB_DIR_IN, max_pkt);
}

fn push_os_desc_header(out: &mut Vec<u8>, dw_length: u32, w_index: u16, count: u8) {
    // struct usb_os_desc_header is packed: u8 interface, le32 dwLength, le16 bcdVersion,
    // le16 wIndex, then union { u8 bCount; u8 Reserved; } / le16 wCount.
    out.push(0);
    out.extend_from_slice(&dw_length.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&w_index.to_le_bytes());
    out.push(count);
    out.push(0);
}

/// Builds the FunctionFS descriptors + strings blobs identical to upstream
/// `FillUsbV2Head`/`USB_FFS_VALUE` (`usb_ffs.h:51-239`, `daemon_usb.cpp:130-147`).
pub fn build_usb_ffs_descriptors() -> (Vec<u8>, Vec<u8>) {
    let mut desc = Vec::with_capacity(USB_FFS_DESCS_LEN);
    desc.extend_from_slice(&USB_FFS_DESCS_MAGIC.to_le_bytes());
    let total_len_pos = desc.len();
    desc.extend_from_slice(&0u32.to_le_bytes()); // patched below
    desc.extend_from_slice(
        &(USB_FFS_HAS_FS_DESC | USB_FFS_HAS_HS_DESC | USB_FFS_HAS_SS_DESC | USB_FFS_HAS_MS_OS_DESC)
            .to_le_bytes(),
    );
    // config1Count=3, config2Count=3, config3Count=5, configWosCount=2.
    for count in [3u32, 3, 5, 2] {
        desc.extend_from_slice(&count.to_le_bytes());
    }

    push_function_desc(&mut desc, HDC_FSPKT_SIZE_MAX);
    push_function_desc(&mut desc, HDC_HSPKT_SIZE_MAX);

    // config3: SS interface, OUT ep + companion, IN ep + companion.
    push_interface_desc(&mut desc);
    push_endpoint(&mut desc, 1 | USB_DIR_OUT, HDC_SSPKT_SIZE_MAX);
    push_ss_companion(&mut desc);
    push_endpoint(&mut desc, 2 | USB_DIR_IN, HDC_SSPKT_SIZE_MAX);
    push_ss_companion(&mut desc);

    // MS-OS compatible ID ("WINUSB") header (wIndex=4, bCount=1, dwLength=11+24).
    push_os_desc_header(&mut desc, 35, 4, 1);
    desc.extend_from_slice(&[0, 1]); // bFirstInterfaceNumber, Reserved1
    desc.extend_from_slice(b"WINUSB\0\0");
    desc.extend_from_slice(&[0u8; 8]); // SubCompatibleID
    desc.extend_from_slice(&[0u8; 6]); // Reserved2

    // MS-OS extended property (DeviceInterfaceGUID) header (wIndex=5, wCount=1).
    push_os_desc_header(&mut desc, 84, 5, 1);
    // struct UsbOsDescExtProp<20, 39>.
    desc.extend_from_slice(&73u32.to_le_bytes()); // dwLength = sizeof(*this)
    desc.extend_from_slice(&1u32.to_le_bytes()); // dwPropertyDataType
    desc.extend_from_slice(&20u16.to_le_bytes()); // wPropertyNameLength
    let mut name = [0u8; 20];
    name[..19].copy_from_slice(b"DeviceInterfaceGUID");
    desc.extend_from_slice(&name);
    desc.extend_from_slice(&39u32.to_le_bytes()); // dwPropertyDataLength
    let mut data = [0u8; 39];
    data[..38].copy_from_slice(USB_OS_DESC_GUID.as_bytes());
    desc.extend_from_slice(&data);

    let len_le = (desc.len() as u32).to_le_bytes();
    desc[total_len_pos..total_len_pos + 4].copy_from_slice(&len_le);

    let mut strings = Vec::with_capacity(USB_FFS_STRINGS_LEN);
    strings.extend_from_slice(&USB_FFS_STRINGS_MAGIC.to_le_bytes());
    strings.extend_from_slice(&(USB_FFS_STRINGS_LEN as u32).to_le_bytes());
    strings.extend_from_slice(&1u32.to_le_bytes()); // str_count
    strings.extend_from_slice(&1u32.to_le_bytes()); // lang_count
    strings.extend_from_slice(&0x0409u16.to_le_bytes()); // en-US
    let mut label = [0u8; 14];
    label[..USB_FFS_INTERFACE_NAME.len()].copy_from_slice(USB_FFS_INTERFACE_NAME.as_bytes());
    strings.extend_from_slice(&label);

    (desc, strings)
}

/// Wraps an already connected USB `SessionTransport` (e.g. `MockUsbTransport`) for daemon dispatch.
pub fn into_daemon_usb_transport<T: SessionTransport + 'static>(
    tp: T,
) -> Box<dyn SessionTransport> {
    Box::new(tp)
}

// ---------------------------------------------------------------------------
// Live FunctionFS I/O (Linux only)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
pub(crate) use linux_ffs::serve_usb_ffs;

#[cfg(target_os = "linux")]
mod linux_ffs {
    use super::*;
    use crate::providers::SystemPropertyProvider;
    use hdc_core::transport::SessionTransport;
    use hdc_core::Result;
    use hdc_proto::constants::{MAX_PACKET_SIZE_HISPEED, MAX_USBFFS_BULK};
    use hdc_proto::enums::usb_option;
    use hdc_proto::headers::{UsbHead, USB_HEAD_SIZE};
    use hdc_proto::SessionFrame;
    use std::collections::HashMap;
    use std::io::Write;
    use std::path::Path;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{mpsc, watch, Mutex};

    pub(crate) enum FfsEvent {
        Data(Vec<u8>),
        Reset,
    }

    pub(crate) struct FfsSessionTransport {
        bulk_in: Arc<Mutex<tokio::fs::File>>,
        rx: mpsc::Receiver<FfsEvent>,
        session_id: u32,
        plain_buf: Vec<u8>,
    }

    impl FfsSessionTransport {
        pub(crate) fn new(
            bulk_in: Arc<Mutex<tokio::fs::File>>,
            rx: mpsc::Receiver<FfsEvent>,
            session_id: u32,
        ) -> Self {
            Self {
                bulk_in,
                rx,
                session_id,
                plain_buf: Vec::with_capacity(64 * 1024),
            }
        }
    }

    impl SessionTransport for FfsSessionTransport {
        fn conn_type(&self) -> hdc_proto::enums::ConnType {
            hdc_proto::enums::ConnType::Usb
        }

        fn send_frame<'a>(
            &'a mut self,
            frame: &'a SessionFrame,
        ) -> hdc_core::transport::BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                let body = frame.encode();
                {
                    let mut out = self.bulk_in.lock().await;
                    let head = UsbHead {
                        option: usb_option::HEADER,
                        session_id: self.session_id,
                        data_size: body.len() as u32,
                        ..Default::default()
                    }
                    .encode();
                    out.write_all(&head).await?;
                    for chunk in body.chunks(MAX_PACKET_SIZE_HISPEED) {
                        out.write_all(chunk).await?;
                    }
                    if body.len().is_multiple_of(MAX_PACKET_SIZE_HISPEED) {
                        // Zero-length packet terminates an exact max-packet boundary.
                        out.write_all(&[]).await?;
                    }
                    out.flush().await?;
                }
                Ok(())
            })
        }

        fn recv_frame<'a>(
            &'a mut self,
        ) -> hdc_core::transport::BoxFuture<'a, Result<Option<SessionFrame>>> {
            Box::pin(async move {
                loop {
                    if let Some((frame, consumed)) = SessionFrame::try_decode(&self.plain_buf)? {
                        self.plain_buf.drain(..consumed);
                        return Ok(Some(frame));
                    }
                    match self.rx.recv().await {
                        Some(FfsEvent::Data(chunk)) => self.plain_buf.extend_from_slice(&chunk),
                        Some(FfsEvent::Reset) => {
                            self.plain_buf.clear();
                        }
                        None => return Ok(None),
                    }
                }
            })
        }
    }

    fn open_ep0(base: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(base.join("ep0"))
    }

    fn open_bulk(base: &Path, name: &str) -> std::io::Result<tokio::fs::File> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(base.join(name))?;
        Ok(tokio::fs::File::from_std(file))
    }

    /// Writes descriptors/strings to EP0 and flips the `sys.usb.ffs.ready*` properties,
    /// mirroring `HdcDaemonUSB::ConnectEPPoint` (`daemon_usb.cpp:150-204`).
    pub(crate) fn init_ep0(base: &Path, props: &dyn SystemPropertyProvider) -> std::io::Result<()> {
        let (desc, strings) = build_usb_ffs_descriptors();
        let mut ep0 = open_ep0(base)?;
        ep0.write_all(&desc)?;
        ep0.write_all(&strings)?;
        ep0.flush()?;
        props.set_prop("sys.usb.ffs.ready.hdc", "0");
        props.set_prop("sys.usb.ffs.ready", "1");
        props.set_prop("sys.usb.ffs.ready.hdc", "1");
        Ok(())
    }

    async fn run_connected(
        daemon: &Arc<crate::HdcDaemon>,
        props: &Arc<dyn SystemPropertyProvider>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        let Some(base) = detect_usb_ffs_base(Path::new(USB_FFS_BASE)) else {
            return Err(hdc_core::HdcError::Usb("no /dev/usb-ffs entry".into()));
        };
        init_ep0(&base, props.as_ref())
            .map_err(|e| hdc_core::HdcError::Usb(format!("USB FFS ep0 init failed: {e}")))?;
        let mut bulk_out = open_bulk(&base, "ep1")
            .map_err(|e| hdc_core::HdcError::Usb(format!("open ep1 failed: {e}")))?;
        let bulk_in =
            Arc::new(Mutex::new(open_bulk(&base, "ep2").map_err(|e| {
                hdc_core::HdcError::Usb(format!("open ep2 failed: {e}"))
            })?));

        let mut sessions: HashMap<u32, mpsc::Sender<FfsEvent>> = HashMap::new();
        let mut current: Option<u32> = None;
        let mut buf = vec![0u8; MAX_USBFFS_BULK];

        loop {
            let n = tokio::select! {
                _ = shutdown.changed() => return Ok(()),
                res = bulk_out.read(&mut buf) => match res {
                    Ok(0) => continue,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                },
            };
            let chunk = &buf[..n];
            if n < USB_HEAD_SIZE || !UsbHead::is_packet_header(chunk) {
                // Antique `CNXN` handshakes and raw fragments are dropped/forwarded as data.
                if n == 24 && chunk.starts_with(&[0x43, 0x4e, 0x58, 0x4e]) {
                    continue;
                }
                if let Some(sid) = current {
                    if let Some(tx) = sessions.get(&sid) {
                        let _ = tx.send(FfsEvent::Data(chunk.to_vec())).await;
                    }
                }
                continue;
            }
            let Ok(head) = UsbHead::decode(chunk) else {
                continue;
            };
            if (head.option & usb_option::RESET) != 0 {
                if let Some(tx) = sessions.remove(&head.session_id) {
                    let _ = tx.send(FfsEvent::Reset).await;
                }
                if current == Some(head.session_id) {
                    current = None;
                }
                continue;
            }
            let sid = if head.session_id == 0 {
                current.unwrap_or(0)
            } else {
                head.session_id
            };
            if (head.option & usb_option::HEADER) != 0 {
                current = Some(sid);
                if let std::collections::hash_map::Entry::Vacant(entry) = sessions.entry(sid) {
                    let (tx, rx) = mpsc::channel(256);
                    entry.insert(tx);
                    let transport = FfsSessionTransport::new(Arc::clone(&bulk_in), rx, sid);
                    let d = Arc::clone(daemon);
                    tokio::spawn(async move {
                        let _ = d.serve_transport(Box::new(transport)).await;
                    });
                }
                continue;
            }
            if let Some(tx) = sessions.get(&sid) {
                let _ = tx.send(FfsEvent::Data(chunk.to_vec())).await;
            }
        }
    }

    /// Serves USB until shutdown. Every watch iteration re-opens EP0/EP1/EP2, which
    /// implements the upstream `WatchEPTimer` watchdog reopen (`daemon_usb.cpp:717-756`).
    pub(crate) async fn serve_usb_ffs(
        daemon: Arc<crate::HdcDaemon>,
        props: Arc<dyn SystemPropertyProvider>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            if let Err(e) = run_connected(&daemon, &props, shutdown.clone()).await {
                log::warn!("USB FFS endpoint error: {e}");
            }
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint_packet(desc: &[u8], offset: usize) -> (u8, u16) {
        (
            desc[offset + 2],
            u16::from_le_bytes([desc[offset + 4], desc[offset + 5]]),
        )
    }

    #[test]
    fn usb_ffs_descriptor_golden_bytes() {
        let (desc, strings) = build_usb_ffs_descriptors();
        assert_eq!(desc.len(), USB_FFS_DESCS_LEN);
        assert_eq!(desc.len(), 228);
        assert_eq!(strings.len(), USB_FFS_STRINGS_LEN);

        // Header: magic=3, length=228, flags=FS|HS|SS|MS_OS.
        assert_eq!(&desc[0..4], &3u32.to_le_bytes());
        assert_eq!(&desc[4..8], &228u32.to_le_bytes());
        assert_eq!(&desc[8..12], &0xFu32.to_le_bytes());
        // config{1,2,3,Wos}Count = 3, 3, 5, 2.
        assert_eq!(&desc[12..16], &3u32.to_le_bytes());
        assert_eq!(&desc[16..20], &3u32.to_le_bytes());
        assert_eq!(&desc[20..24], &5u32.to_le_bytes());
        assert_eq!(&desc[24..28], &2u32.to_le_bytes());

        // Interface descriptor values are stable across speeds.
        for base in [28usize, 51, 74] {
            assert_eq!(&desc[base..base + 9], &[9, 4, 0, 0, 2, 0xff, 0x50, 0x01, 1]);
        }

        // config1 (FS) and config2 (HS): EP1 OUT 0x01 / EP2 IN 0x82.
        assert_eq!(endpoint_packet(&desc, 37), (0x01, 64));
        assert_eq!(endpoint_packet(&desc, 44), (0x82, 64));
        assert_eq!(endpoint_packet(&desc, 60), (0x01, 512));
        assert_eq!(endpoint_packet(&desc, 67), (0x82, 512));

        // config3 (SS): packet size 1024 + 6-byte endpoint companions.
        assert_eq!(endpoint_packet(&desc, 83), (0x01, 1024));
        assert_eq!(&desc[90..96], &[6, 0x30, 4, 0, 0, 0]);
        assert_eq!(endpoint_packet(&desc, 96), (0x82, 1024));
        assert_eq!(&desc[103..109], &[6, 0x30, 4, 0, 0, 0]);

        // MS-OS compatible descriptor: header at 109, WINUSB body at 120.
        assert_eq!(&desc[109..120], &[0, 35, 0, 0, 0, 1, 0, 4, 0, 1, 0]);
        assert_eq!(&desc[122..130], b"WINUSB\0\0");

        // MS-OS extended property: header at 144, GUID at 155.
        assert_eq!(&desc[144..155], &[0, 84, 0, 0, 0, 1, 0, 5, 0, 1, 0]);
        assert_eq!(&desc[155..159], &73u32.to_le_bytes());
        assert_eq!(&desc[159..163], &1u32.to_le_bytes());
        assert_eq!(&desc[163..165], &20u16.to_le_bytes());
        assert_eq!(&desc[165..185], b"DeviceInterfaceGUID\0");
        assert_eq!(&desc[185..189], &39u32.to_le_bytes());
        assert_eq!(&desc[189..228], b"{f21cc96b-063d-52e1-e3fd-f39cc7a34c40}\0");

        // Strings block: magic=2, length=32, one en-US "HDC Interface".
        assert_eq!(&strings[0..4], &2u32.to_le_bytes());
        assert_eq!(&strings[4..8], &32u32.to_le_bytes());
        assert_eq!(&strings[8..12], &1u32.to_le_bytes());
        assert_eq!(&strings[12..16], &1u32.to_le_bytes());
        assert_eq!(&strings[16..18], &0x0409u16.to_le_bytes());
        assert_eq!(&strings[18..32], b"HDC Interface\0");
    }

    #[test]
    fn usb_ffs_endpoint_detection_prefers_hdc_when_ambiguous() {
        let tmp = tempfile::tempdir().unwrap();
        let single = tmp.path().join("single");
        std::fs::create_dir(&single).unwrap();
        assert_eq!(detect_usb_ffs_base(&single), None);
        std::fs::create_dir(single.join("gadget")).unwrap();
        assert_eq!(detect_usb_ffs_base(&single), Some(single.join("gadget")));

        let multi = tmp.path().join("multi");
        std::fs::create_dir(&multi).unwrap();
        std::fs::create_dir(multi.join("a")).unwrap();
        std::fs::create_dir(multi.join("b")).unwrap();
        assert_eq!(detect_usb_ffs_base(&multi), Some(multi.join("hdc")));
    }
}
