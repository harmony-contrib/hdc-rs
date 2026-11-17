//! Enumerations matching `src/common/define_enum.h` and `src/common/session.h`.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MessageLevel {
    Fail = 0,
    Info = 1,
    Ok = 2,
}

impl TryFrom<u8> for MessageLevel {
    type Error = u8;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Fail),
            1 => Ok(Self::Info),
            2 => Ok(Self::Ok),
            other => Err(other),
        }
    }
}

impl MessageLevel {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Fail => "[Fail]",
            Self::Info => "[Info]",
            Self::Ok => "",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ConnType {
    Usb = 0,
    Tcp = 1,
    Serial = 2,
    Bt = 3,
    Unknown = 4,
}

impl ConnType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Usb => "USB",
            Self::Tcp => "TCP",
            Self::Serial => "UART",
            Self::Bt => "BT",
            Self::Unknown => "UNKNOWN",
        }
    }
}

impl fmt::Display for ConnType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<u8> for ConnType {
    fn from(v: u8) -> Self {
        match v {
            0 => Self::Usb,
            1 => Self::Tcp,
            2 => Self::Serial,
            3 => Self::Bt,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ConnStatus {
    Unknown = 0,
    Ready = 1,
    Connected = 2,
    Offline = 3,
    Unauthorized = 4,
}

impl ConnStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Ready => "Ready",
            Self::Connected => "Connected",
            Self::Offline => "Offline",
            Self::Unauthorized => "Unauthorized",
        }
    }
}

impl fmt::Display for ConnStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<u8> for ConnStatus {
    fn from(v: u8) -> Self {
        match v {
            1 => Self::Ready,
            2 => Self::Connected,
            3 => Self::Offline,
            4 => Self::Unauthorized,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuthType {
    None = 0,
    Token = 1,
    Signature = 2,
    PublicKey = 3,
    Ok = 4,
    Fail = 5,
    SslTlsPsk = 6,
}

impl TryFrom<u8> for AuthType {
    type Error = u8;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::Token),
            2 => Ok(Self::Signature),
            3 => Ok(Self::PublicKey),
            4 => Ok(Self::Ok),
            5 => Ok(Self::Fail),
            6 => Ok(Self::SslTlsPsk),
            other => Err(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AuthVerifyType {
    RsaEncrypt = 0,
    Rsa3072Sha512 = 1,
    PskTlsAes128GcmSha256 = 2,
    Unknown = 100,
}

impl From<u8> for AuthVerifyType {
    fn from(v: u8) -> Self {
        match v {
            0 => Self::RsaEncrypt,
            1 => Self::Rsa3072Sha512,
            2 => Self::PskTlsAes128GcmSha256,
            _ => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CompressType {
    None = 0,
    Lz4 = 1,
    Lz77 = 2,
    Lzma = 3,
    Brotli = 4,
}

impl From<u8> for CompressType {
    fn from(v: u8) -> Self {
        match v {
            1 => Self::Lz4,
            2 => Self::Lz77,
            3 => Self::Lzma,
            4 => Self::Brotli,
            _ => Self::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AppModType {
    None = 0,
    Install = 1,
    Uninstall = 2,
    Sideload = 3,
}

impl From<u8> for AppModType {
    fn from(v: u8) -> Self {
        match v {
            1 => Self::Install,
            2 => Self::Uninstall,
            3 => Self::Sideload,
            _ => Self::None,
        }
    }
}

pub mod usb_option {
    pub const HEADER: u8 = 1;
    pub const RESET: u8 = 2;
    pub const RESERVE4: u8 = 4;
    pub const RESERVE8: u8 = 8;
    pub const RESERVE16: u8 = 16;
}

pub mod uart_option {
    pub const TAIL: u16 = 1;
    pub const RESET: u16 = 2;
    pub const ACK: u16 = 4;
    pub const NAK: u16 = 8;
    pub const FREE: u16 = 16;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum ShellExecuteTag {
    Cmd = 0x0000_0000,
    Bundle = 0x0000_0001,
    Default = 0xFFFF_FFFF,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TaskType {
    Unity = 0,
    Shell = 1,
    File = 2,
    Forward = 3,
    App = 4,
    Flashd = 5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum HdcCommand {
    KernelHelp = 0,
    KernelHandshake = 1,
    KernelChannelClose = 2,
    KernelTargetDiscover = 4,
    KernelTargetList = 5,
    KernelTargetAny = 6,
    KernelTargetConnect = 7,
    KernelTargetDisconnect = 8,
    KernelEcho = 9,
    KernelEchoRaw = 10,
    KernelEnableKeepalive = 11,
    KernelWakeupSlavetask = 12,
    CheckServer = 13,
    CheckDevice = 14,
    WaitFor = 15,
    ServerKill = 16,
    ServiceStart = 17,
    KernelTargetReconnect = 18,
    SslHandshake = 20,

    UnityCommandHead = 1000,
    UnityExecute = 1001,
    UnityRemount = 1002,
    UnityReboot = 1003,
    UnityRunmode = 1004,
    UnityHilog = 1005,
    UnityRootrun = 1007,
    JdwpList = 1008,
    JdwpTrack = 1009,
    UnityCommandTail = 1010,
    UnityBugreportInit = 1011,
    UnityBugreportData = 1012,
    UnityExecuteEx = 1200,

    ShellInit = 2000,
    ShellData = 2001,

    ForwardInit = 2500,
    ForwardCheck = 2501,
    ForwardCheckResult = 2502,
    ForwardActiveSlave = 2503,
    ForwardActiveMaster = 2504,
    ForwardData = 2505,
    ForwardFreeContext = 2506,
    ForwardList = 2507,
    ForwardRemove = 2508,
    ForwardSuccess = 2509,

    FileInit = 3000,
    FileCheck = 3001,
    FileBegin = 3002,
    FileData = 3003,
    FileFinish = 3004,
    AppSideload = 3005,
    FileMode = 3006,
    DirMode = 3007,

    AppInit = 3500,
    AppCheck = 3501,
    AppBegin = 3502,
    AppData = 3503,
    AppFinish = 3504,
    AppUninstall = 3505,

    FlashdUpdateInit = 4000,
    FlashdFlashInit = 4001,
    FlashdCheck = 4002,
    FlashdBegin = 4003,
    FlashdData = 4004,
    FlashdFinish = 4005,
    FlashdErase = 4006,
    FlashdFormat = 4007,
    FlashdProgress = 4008,

    HeartbeatMsg = 5000,
    SpawnSub = 6000,
}

impl HdcCommand {
    pub fn is_frequent_data_cmd(self) -> bool {
        matches!(
            self,
            Self::AppData
                | Self::FileData
                | Self::ForwardData
                | Self::ShellData
                | Self::UnityBugreportData
        )
    }

    pub fn try_from_u16(v: u16) -> Option<Self> {
        match v {
            0 => Some(Self::KernelHelp),
            1 => Some(Self::KernelHandshake),
            2 => Some(Self::KernelChannelClose),
            4 => Some(Self::KernelTargetDiscover),
            5 => Some(Self::KernelTargetList),
            6 => Some(Self::KernelTargetAny),
            7 => Some(Self::KernelTargetConnect),
            8 => Some(Self::KernelTargetDisconnect),
            9 => Some(Self::KernelEcho),
            10 => Some(Self::KernelEchoRaw),
            11 => Some(Self::KernelEnableKeepalive),
            12 => Some(Self::KernelWakeupSlavetask),
            13 => Some(Self::CheckServer),
            14 => Some(Self::CheckDevice),
            15 => Some(Self::WaitFor),
            16 => Some(Self::ServerKill),
            17 => Some(Self::ServiceStart),
            18 => Some(Self::KernelTargetReconnect),
            20 => Some(Self::SslHandshake),
            1000 => Some(Self::UnityCommandHead),
            1001 => Some(Self::UnityExecute),
            1002 => Some(Self::UnityRemount),
            1003 => Some(Self::UnityReboot),
            1004 => Some(Self::UnityRunmode),
            1005 => Some(Self::UnityHilog),
            1007 => Some(Self::UnityRootrun),
            1008 => Some(Self::JdwpList),
            1009 => Some(Self::JdwpTrack),
            1010 => Some(Self::UnityCommandTail),
            1011 => Some(Self::UnityBugreportInit),
            1012 => Some(Self::UnityBugreportData),
            1200 => Some(Self::UnityExecuteEx),
            2000 => Some(Self::ShellInit),
            2001 => Some(Self::ShellData),
            2500 => Some(Self::ForwardInit),
            2501 => Some(Self::ForwardCheck),
            2502 => Some(Self::ForwardCheckResult),
            2503 => Some(Self::ForwardActiveSlave),
            2504 => Some(Self::ForwardActiveMaster),
            2505 => Some(Self::ForwardData),
            2506 => Some(Self::ForwardFreeContext),
            2507 => Some(Self::ForwardList),
            2508 => Some(Self::ForwardRemove),
            2509 => Some(Self::ForwardSuccess),
            3000 => Some(Self::FileInit),
            3001 => Some(Self::FileCheck),
            3002 => Some(Self::FileBegin),
            3003 => Some(Self::FileData),
            3004 => Some(Self::FileFinish),
            3005 => Some(Self::AppSideload),
            3006 => Some(Self::FileMode),
            3007 => Some(Self::DirMode),
            3500 => Some(Self::AppInit),
            3501 => Some(Self::AppCheck),
            3502 => Some(Self::AppBegin),
            3503 => Some(Self::AppData),
            3504 => Some(Self::AppFinish),
            3505 => Some(Self::AppUninstall),
            4000 => Some(Self::FlashdUpdateInit),
            4001 => Some(Self::FlashdFlashInit),
            4002 => Some(Self::FlashdCheck),
            4003 => Some(Self::FlashdBegin),
            4004 => Some(Self::FlashdData),
            4005 => Some(Self::FlashdFinish),
            4006 => Some(Self::FlashdErase),
            4007 => Some(Self::FlashdFormat),
            4008 => Some(Self::FlashdProgress),
            5000 => Some(Self::HeartbeatMsg),
            6000 => Some(Self::SpawnSub),
            _ => None,
        }
    }
}
