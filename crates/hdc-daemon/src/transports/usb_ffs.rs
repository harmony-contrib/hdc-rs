//! Pure-Rust USB FunctionFS descriptor serialization (`src/daemon/usb_ffs.h` &
//! `src/daemon/daemon_usb.cpp`) plus generic `SessionTransport` integration.

use hdc_core::transport::SessionTransport;

/// Little-endian FunctionFS descriptor v2 magic (`FUNCTIONFS_DESCRIPTORS_MAGIC_V2`).
pub const USB_FFS_DESCS_MAGIC: u32 = 3;
/// Little-endian FunctionFS strings magic (`FUNCTIONFS_STRINGS_MAGIC`).
pub const USB_FFS_STRINGS_MAGIC: u32 = 2;

/// Descriptor flags matching `src/daemon/usb_ffs.h`.
pub const USB_FFS_HAS_FS_DESC: u32 = 1 << 0;
pub const USB_FFS_HAS_HS_DESC: u32 = 1 << 1;
pub const USB_FFS_HAS_SS_DESC: u32 = 1 << 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbFfsEndpoints {
    pub control_path: String,
    pub bulk_out_path: String,
    pub bulk_in_path: String,
}

impl Default for UsbFfsEndpoints {
    fn default() -> Self {
        Self {
            control_path: "/dev/usb-ffs/hdc/ep0".to_string(),
            bulk_out_path: "/dev/usb-ffs/hdc/ep1".to_string(),
            bulk_in_path: "/dev/usb-ffs/hdc/ep2".to_string(),
        }
    }
}

/// Builds a compact FunctionFS descriptors + strings blob matching OpenHarmony's
/// `0xFF / 0x50 / 0x01` vendor-specific USB interface class/subclass/protocol.
pub fn build_usb_ffs_descriptors() -> (Vec<u8>, Vec<u8>) {
    // 1. FunctionFS v2 descriptors header + FS/HS interface & bulk endpoints
    let mut desc = Vec::with_capacity(128);
    desc.extend_from_slice(&USB_FFS_DESCS_MAGIC.to_le_bytes());
    let total_len_pos = desc.len();
    desc.extend_from_slice(&0u32.to_le_bytes()); // patched below
    desc.extend_from_slice(&(USB_FFS_HAS_FS_DESC | USB_FFS_HAS_HS_DESC).to_le_bytes());
    desc.extend_from_slice(&3u32.to_le_bytes()); // fs_count: 1 intf + 2 eps
    desc.extend_from_slice(&3u32.to_le_bytes()); // hs_count: 1 intf + 2 eps

    let push_speed_descs = |out: &mut Vec<u8>, max_pkt: u16| {
        // Interface descriptor (9 bytes): bLength=9, bDescriptorType=4, bNumEndpoints=2, class=0xff, sub=0x50, proto=0x01, iIntf=1
        out.extend_from_slice(&[9, 4, 0, 0, 2, 0xff, 0x50, 0x01, 1]);
        // Bulk OUT endpoint (7 bytes): bLength=7, bDescriptorType=5, bEndpointAddress=0x01, bmAttributes=2 (Bulk)
        out.extend_from_slice(&[7, 5, 0x01, 0x02]);
        out.extend_from_slice(&max_pkt.to_le_bytes());
        out.push(0);
        // Bulk IN endpoint (7 bytes): bLength=7, bDescriptorType=5, bEndpointAddress=0x81, bmAttributes=2 (Bulk)
        out.extend_from_slice(&[7, 5, 0x81, 0x02]);
        out.extend_from_slice(&max_pkt.to_le_bytes());
        out.push(0);
    };

    push_speed_descs(&mut desc, 64);
    push_speed_descs(&mut desc, 512);
    let len_le = (desc.len() as u32).to_le_bytes();
    desc[total_len_pos..total_len_pos + 4].copy_from_slice(&len_le);

    // 2. FunctionFS strings block: en-US (0x0409) -> "HDC Interface\0"
    let label = b"HDC Interface\0";
    let mut strings = Vec::with_capacity(32);
    strings.extend_from_slice(&USB_FFS_STRINGS_MAGIC.to_le_bytes());
    let str_len_pos = strings.len();
    strings.extend_from_slice(&0u32.to_le_bytes());
    strings.extend_from_slice(&1u32.to_le_bytes()); // str_count
    strings.extend_from_slice(&1u32.to_le_bytes()); // lang_count
    strings.extend_from_slice(&0x0409u16.to_le_bytes());
    strings.extend_from_slice(label);
    let slen_le = (strings.len() as u32).to_le_bytes();
    strings[str_len_pos..str_len_pos + 4].copy_from_slice(&slen_le);

    (desc, strings)
}

/// Wraps an already connected USB `SessionTransport` (e.g. `MockUsbTransport`) for daemon dispatch.
pub fn into_daemon_usb_transport<T: SessionTransport + 'static>(tp: T) -> Box<dyn SessionTransport> {
    Box::new(tp)
}
