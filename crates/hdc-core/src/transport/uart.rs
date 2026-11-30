//! UART serial session transport implementing 24-byte `UartHead` framing,
//! fragmentation (`<= 4072`B chunks), stop-and-wait ACK/NAK with retransmission,
//! cross-platform OS serial port configuration (Unix `termios` + Windows `Win32` Overlapped Comm),
//! and mock channel wire with drop simulation.

use super::{BoxFuture, SessionTransport};
use crate::{HdcError, Result};
use hdc_proto::constants::{UART_DAEMON_BAUD, UART_DEFAULT_BAUD};
use hdc_proto::enums::uart_option;
use hdc_proto::headers::{UartHead, UART_HEAD_SIZE};
use hdc_proto::{ConnType, SessionFrame};
use std::collections::VecDeque;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};

pub const UART_ACK_TIMEOUT_MS: u64 = 1000;
pub const UART_MAX_RETRIES: usize = 4;

/// Parses `"COM5,921600"` or `"/dev/cu.usbserial-0001,1500000"` into `(port_name, baud_rate)`.
pub fn parse_uart_connect_key(key: &str, default_baud: u32) -> Result<(String, u32)> {
    if let Some((port, baud_str)) = key.split_once(',') {
        let baud: u32 = baud_str
            .trim()
            .parse()
            .map_err(|_| HdcError::Uart(format!("invalid UART baud rate: {baud_str}")))?;
        if port.is_empty() || baud == 0 {
            return Err(HdcError::Uart(format!("invalid UART key: {key}")));
        }
        Ok((port.to_string(), baud))
    } else if key.is_empty() {
        Err(HdcError::Uart("empty UART port name".to_string()))
    } else {
        Ok((key.to_string(), default_baud))
    }
}

pub fn is_uart_connect_key(key: &str) -> bool {
    let port = key.split(',').next().unwrap_or("");
    port.starts_with("COM")
        || port.starts_with("\\\\.\\COM")
        || port.starts_with("/dev/ttyUSB")
        || port.starts_with("/dev/ttySerial")
        || port.starts_with("/dev/ttyAMA")
        || port.starts_with("/dev/ttyACM")
        || port.starts_with("/dev/ttyS")
        || port.starts_with("/dev/cu.")
}

/// Normalizes Windows serial device names (`COM5` / `COM12` -> `\\.\COM5` / `\\.\COM12`)
/// matching `HdcHostUART::StartUart` (`host_uart.cpp`).
pub fn normalize_windows_com_path(port_path: &str) -> String {
    let trimmed = port_path.trim();
    if trimmed.starts_with(r"\\.\") {
        trimmed.to_string()
    } else if trimmed
        .get(..3)
        .is_some_and(|p| p.eq_ignore_ascii_case("COM"))
    {
        format!(r"\\.\{}", trimmed.to_ascii_uppercase())
    } else {
        trimmed.to_string()
    }
}

/// Enumerates candidate serial ports on the host OS (`EnumSerialPort`).
pub fn enumerate_serial_ports() -> Vec<String> {
    let mut ports = Vec::new();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if let Ok(entries) = std::fs::read_dir("/dev") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = format!("/dev/{name}");
            if path.starts_with("/dev/ttyUSB")
                || path.starts_with("/dev/ttySerial")
                || path.starts_with("/dev/ttyACM")
                || path.starts_with("/dev/cu.")
            {
                ports.push(path);
            }
        }
    }
    #[cfg(windows)]
    {
        ports.extend(enumerate_windows_com_ports());
    }
    ports.sort();
    ports
}

#[cfg(windows)]
fn enumerate_windows_com_ports() -> Vec<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};
    const ERROR_ACCESS_DENIED_CODE: u32 = 5;

    let mut out = Vec::new();
    for idx in 1..=256u16 {
        let dev = format!(r"\\.\COM{idx}");
        let mut wide: Vec<u16> = dev.encode_utf16().collect();
        wide.push(0);
        // SAFETY: `wide` is NUL-terminated; `dwDesiredAccess = 0` queries device existence
        // without disturbing active readers/writers.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                0,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            )
        };
        if !handle.is_null() && handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(handle);
            }
            out.push(format!("COM{idx}"));
        } else {
            let err = unsafe { GetLastError() };
            if err == ERROR_ACCESS_DENIED_CODE {
                out.push(format!("COM{idx}"));
            }
        }
    }
    out
}

/// Cross-platform OS serial port handle implementing [`AsyncByteDuplex`].
pub struct OsSerialPort {
    #[cfg(unix)]
    inner: tokio::fs::File,
    #[cfg(windows)]
    inner: win_serial::WinSerialDuplex,
    #[cfg(not(any(unix, windows)))]
    _unsupported: (),
}

impl AsyncByteDuplex for OsSerialPort {
    fn write_bytes<'a>(&'a mut self, data: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        #[cfg(unix)]
        {
            Box::pin(async move {
                self.inner.write_all(data).await?;
                self.inner.flush().await?;
                Ok(())
            })
        }
        #[cfg(windows)]
        {
            self.inner.write_bytes(data)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = data;
            Box::pin(async { Err(HdcError::Uart("OS serial unsupported".to_string())) })
        }
    }

    fn read_bytes<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize>> {
        #[cfg(unix)]
        {
            Box::pin(async move { Ok(self.inner.read(buf).await?) })
        }
        #[cfg(windows)]
        {
            self.inner.read_bytes(buf)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = buf;
            Box::pin(async { Err(HdcError::Uart("OS serial unsupported".to_string())) })
        }
    }
}

/// Opens an OS serial port (Unix `termios` raw mode / Windows Overlapped Comm) wrapped in [`OsSerialPort`].
pub fn open_os_serial(port_path: &str, baud: u32) -> Result<OsSerialPort> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
            .open(port_path)?;
        configure_unix_termios(file.as_raw_fd(), baud)?;
        Ok(OsSerialPort {
            inner: tokio::fs::File::from_std(file),
        })
    }
    #[cfg(windows)]
    {
        Ok(OsSerialPort {
            inner: win_serial::WinSerialDuplex::open(port_path, baud)?,
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (port_path, baud);
        Err(HdcError::Uart(
            "OS serial connect unsupported on this platform".to_string(),
        ))
    }
}

#[cfg(unix)]
fn configure_unix_termios(fd: std::os::unix::io::RawFd, baud: u32) -> Result<()> {
    // SAFETY: valid open serial fd.
    unsafe {
        let mut opts: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut opts) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        libc::cfmakeraw(&mut opts);
        opts.c_cflag |= (libc::CLOCAL | libc::CREAD | libc::CS8) as libc::tcflag_t;
        opts.c_cflag &= !(libc::PARENB | libc::CSTOPB) as libc::tcflag_t;
        opts.c_cc[libc::VMIN] = 0;
        opts.c_cc[libc::VTIME] = 10;

        #[cfg(target_os = "macos")]
        {
            const IOSSIOSPEED: libc::c_ulong = 0x8004_5402;
            libc::cfsetspeed(&mut opts, libc::B19200);
            if libc::tcsetattr(fd, libc::TCSANOW, &opts) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let speed: libc::speed_t = baud as libc::speed_t;
            libc::ioctl(fd, IOSSIOSPEED, &speed);
        }
        #[cfg(target_os = "linux")]
        {
            let speed = match baud {
                2400 => libc::B2400,
                4800 => libc::B4800,
                9600 => libc::B9600,
                19200 => libc::B19200,
                38400 => libc::B38400,
                57600 => libc::B57600,
                115200 => libc::B115200,
                230400 => libc::B230400,
                460800 => libc::B460800,
                500000 => libc::B500000,
                576000 => libc::B576000,
                921600 => libc::B921600,
                1000000 => libc::B1000000,
                1152000 => libc::B1152000,
                1500000 => libc::B1500000,
                2000000 => libc::B2000000,
                2500000 => libc::B2500000,
                3000000 => libc::B3000000,
                3500000 => libc::B3500000,
                4000000 => libc::B4000000,
                _ => libc::B1500000,
            };
            libc::cfsetispeed(&mut opts, speed);
            libc::cfsetospeed(&mut opts, speed);
            libc::tcflush(fd, libc::TCIOFLUSH);
            if libc::tcsetattr(fd, libc::TCSANOW, &opts) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let speed = match baud {
                9600 => libc::B9600,
                19200 => libc::B19200,
                38400 => libc::B38400,
                57600 => libc::B57600,
                115200 => libc::B115200,
                _ => libc::B115200,
            };
            libc::cfsetispeed(&mut opts, speed);
            libc::cfsetospeed(&mut opts, speed);
            libc::tcflush(fd, libc::TCIOFLUSH);
            if libc::tcsetattr(fd, libc::TCSANOW, &opts) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
mod win_serial {
    use super::{normalize_windows_com_path, BoxFuture, HdcError, Result};
    use std::collections::VecDeque;
    use std::sync::Arc;
    use tokio::sync::{mpsc, oneshot, Mutex};
    use windows_sys::Win32::Devices::Communication::{
        GetCommState, PurgeComm, SetCommState, SetCommTimeouts, SetupComm, COMMTIMEOUTS, DCB,
        NOPARITY, ONESTOPBIT,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_IO_PENDING, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::Threading::{
        CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE,
    };

    const WIN_GENERIC_READ: u32 = 0x8000_0000;
    const WIN_GENERIC_WRITE: u32 = 0x4000_0000;
    const WIN_PURGE_ALL: u32 = 0x000F;

    struct SharedCommHandles {
        comm: usize,
        stop_event: usize,
    }

    impl Drop for SharedCommHandles {
        fn drop(&mut self) {
            // SAFETY: last owner closes both kernel handles after RX/TX threads have exited.
            unsafe {
                CloseHandle(self.comm as HANDLE);
                CloseHandle(self.stop_event as HANDLE);
            }
        }
    }

    pub struct WinSerialDuplex {
        handles: Arc<SharedCommHandles>,
        tx_req: mpsc::Sender<(Vec<u8>, oneshot::Sender<Result<()>>)>,
        rx_stream: Mutex<mpsc::Receiver<Result<Vec<u8>>>>,
        rx_pending: VecDeque<u8>,
    }

    impl WinSerialDuplex {
        pub fn open(port_path: &str, baud: u32) -> Result<Self> {
            let norm = normalize_windows_com_path(port_path);
            let mut wide: Vec<u16> = norm.encode_utf16().collect();
            wide.push(0);

            // SAFETY: `wide` is NUL-terminated; opens exclusive overlapped handle matching `host_uart.cpp`.
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    WIN_GENERIC_READ | WIN_GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED,
                    std::ptr::null_mut(),
                )
            };
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error().into());
            }

            // Configure Comm buffers, 8N1 raw binary DCB, and timeouts.
            let cfg_res: Result<()> = unsafe {
                let _ = SetupComm(handle, 64 * 1024, 64 * 1024);
                let mut dcb: DCB = std::mem::zeroed();
                dcb.DCBlength = std::mem::size_of::<DCB>() as u32;
                if GetCommState(handle, &mut dcb) == 0 {
                    Err(std::io::Error::last_os_error().into())
                } else {
                    dcb.BaudRate = baud;
                    dcb.ByteSize = 8;
                    dcb.Parity = NOPARITY;
                    dcb.StopBits = ONESTOPBIT;
                    // fBinary = 1, parity/flow-control bits cleared for raw binary framing.
                    dcb._bitfield = 0x0001;
                    if SetCommState(handle, &dcb) == 0 {
                        Err(std::io::Error::last_os_error().into())
                    } else {
                        let timeouts = COMMTIMEOUTS {
                            ReadIntervalTimeout: 20,
                            ReadTotalTimeoutMultiplier: 0,
                            ReadTotalTimeoutConstant: 200,
                            WriteTotalTimeoutMultiplier: 0,
                            WriteTotalTimeoutConstant: 2000,
                        };
                        if SetCommTimeouts(handle, &timeouts) == 0 {
                            Err(std::io::Error::last_os_error().into())
                        } else {
                            let _ = PurgeComm(handle, WIN_PURGE_ALL);
                            Ok(())
                        }
                    }
                }
            };
            if let Err(e) = cfg_res {
                unsafe {
                    CloseHandle(handle);
                }
                return Err(e);
            }

            let stop_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if stop_event.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe {
                    CloseHandle(handle);
                }
                return Err(err.into());
            }

            let handles = Arc::new(SharedCommHandles {
                comm: handle as usize,
                stop_event: stop_event as usize,
            });

            let (tx_req, mut tx_rx) = mpsc::channel::<(Vec<u8>, oneshot::Sender<Result<()>>)>(64);
            let (rx_tx, rx_stream) = mpsc::channel::<Result<Vec<u8>>>(128);

            let tx_handles = Arc::clone(&handles);
            std::thread::Builder::new()
                .name("hdc-uart-win-tx".to_string())
                .spawn(move || {
                    let io_ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
                    if io_ev.is_null() {
                        return;
                    }
                    while let Some((data, reply)) = tx_rx.blocking_recv() {
                        let res = overlapped_write_all(
                            tx_handles.comm as HANDLE,
                            io_ev,
                            tx_handles.stop_event as HANDLE,
                            &data,
                        );
                        let is_err = res.is_err();
                        let _ = reply.send(res);
                        if is_err {
                            break;
                        }
                    }
                    unsafe {
                        CloseHandle(io_ev);
                    }
                })
                .map_err(|e| HdcError::Uart(format!("spawn UART TX thread failed: {e}")))?;

            let rx_handles = Arc::clone(&handles);
            std::thread::Builder::new()
                .name("hdc-uart-win-rx".to_string())
                .spawn(move || {
                    let io_ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
                    if io_ev.is_null() {
                        return;
                    }
                    let mut buf = [0u8; 4096];
                    loop {
                        match overlapped_read_once(
                            rx_handles.comm as HANDLE,
                            io_ev,
                            rx_handles.stop_event as HANDLE,
                            &mut buf,
                        ) {
                            Ok(Some(0)) => continue,
                            Ok(Some(n)) => {
                                if rx_tx.blocking_send(Ok(buf[..n].to_vec())).is_err() {
                                    break;
                                }
                            }
                            Ok(None) => break,
                            Err(e) => {
                                let _ = rx_tx.blocking_send(Err(e));
                                break;
                            }
                        }
                    }
                    unsafe {
                        CloseHandle(io_ev);
                    }
                })
                .map_err(|e| HdcError::Uart(format!("spawn UART RX thread failed: {e}")))?;

            Ok(Self {
                handles,
                tx_req,
                rx_stream: Mutex::new(rx_stream),
                rx_pending: VecDeque::new(),
            })
        }

        pub fn write_bytes<'a>(&'a mut self, data: &'a [u8]) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                if data.is_empty() {
                    return Ok(());
                }
                let (reply_tx, reply_rx) = oneshot::channel();
                self.tx_req
                    .send((data.to_vec(), reply_tx))
                    .await
                    .map_err(|_| HdcError::ChannelClosed)?;
                reply_rx.await.map_err(|_| HdcError::ChannelClosed)?
            })
        }

        pub fn read_bytes<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize>> {
            Box::pin(async move {
                while self.rx_pending.is_empty() {
                    let mut rx = self.rx_stream.lock().await;
                    match rx.recv().await {
                        Some(Ok(chunk)) => self.rx_pending.extend(chunk),
                        Some(Err(e)) => return Err(e),
                        None => return Ok(0),
                    }
                }
                let n = buf.len().min(self.rx_pending.len());
                for slot in &mut buf[..n] {
                    *slot = self.rx_pending.pop_front().unwrap();
                }
                Ok(n)
            })
        }
    }

    impl Drop for WinSerialDuplex {
        fn drop(&mut self) {
            // Wake both overlapped worker loops immediately so they exit cleanly.
            unsafe {
                SetEvent(self.handles.stop_event as HANDLE);
            }
        }
    }

    fn overlapped_write_all(
        comm: HANDLE,
        io_ev: HANDLE,
        stop_ev: HANDLE,
        data: &[u8],
    ) -> Result<()> {
        let mut offset = 0usize;
        while offset < data.len() {
            unsafe {
                ResetEvent(io_ev);
                let mut ov: OVERLAPPED = std::mem::zeroed();
                ov.hEvent = io_ev;
                let mut written: u32 = 0;
                let chunk = &data[offset..];
                let ok = WriteFile(
                    comm,
                    chunk.as_ptr().cast(),
                    chunk.len() as u32,
                    &mut written,
                    &mut ov,
                );
                if ok == 0 {
                    let err = GetLastError();
                    if err != ERROR_IO_PENDING {
                        return Err(std::io::Error::from_raw_os_error(err as i32).into());
                    }
                    let wait_handles = [io_ev, stop_ev];
                    let wr = WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, INFINITE);
                    if wr != WAIT_OBJECT_0 {
                        return Err(HdcError::ChannelClosed);
                    }
                    if GetOverlappedResult(comm, &ov, &mut written, 0) == 0 {
                        return Err(std::io::Error::last_os_error().into());
                    }
                }
                if written == 0 {
                    return Err(HdcError::Uart("Win32 UART WriteFile wrote 0 bytes".into()));
                }
                offset += written as usize;
            }
        }
        Ok(())
    }

    fn overlapped_read_once(
        comm: HANDLE,
        io_ev: HANDLE,
        stop_ev: HANDLE,
        buf: &mut [u8],
    ) -> Result<Option<usize>> {
        unsafe {
            ResetEvent(io_ev);
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ov.hEvent = io_ev;
            let mut read_n: u32 = 0;
            let ok = ReadFile(
                comm,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut read_n,
                &mut ov,
            );
            if ok == 0 {
                let err = GetLastError();
                if err != ERROR_IO_PENDING {
                    return Err(std::io::Error::from_raw_os_error(err as i32).into());
                }
                let wait_handles = [io_ev, stop_ev];
                let wr = WaitForMultipleObjects(2, wait_handles.as_ptr(), 0, INFINITE);
                if wr != WAIT_OBJECT_0 {
                    return Ok(None);
                }
                if GetOverlappedResult(comm, &ov, &mut read_n, 0) == 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
            Ok(Some(read_n as usize))
        }
    }
}

/// Async byte-stream abstraction so `UartLinkTransport` works over real serial fds or mocks.
pub trait AsyncByteDuplex: Send + Sync {
    fn write_bytes<'a>(&'a mut self, data: &'a [u8]) -> BoxFuture<'a, Result<()>>;
    fn read_bytes<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize>>;
}

impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> AsyncByteDuplex for T {
    fn write_bytes<'a>(&'a mut self, data: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.write_all(data).await?;
            self.flush().await?;
            Ok(())
        })
    }

    fn read_bytes<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move { Ok(self.read(buf).await?) })
    }
}

/// In-memory byte-pipe duplex with optional packet-drop simulation for testing stop-and-wait retries.
pub struct MockSerialWire {
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    pending: VecDeque<u8>,
    drop_every_nth_write: usize,
    write_count: usize,
}

impl MockSerialWire {
    pub fn pair(drop_every_nth_write_a: usize, drop_every_nth_write_b: usize) -> (Self, Self) {
        let (tx_a, rx_b) = mpsc::channel(256);
        let (tx_b, rx_a) = mpsc::channel(256);
        (
            Self {
                tx: tx_a,
                rx: Mutex::new(rx_a),
                pending: VecDeque::new(),
                drop_every_nth_write: drop_every_nth_write_a,
                write_count: 0,
            },
            Self {
                tx: tx_b,
                rx: Mutex::new(rx_b),
                pending: VecDeque::new(),
                drop_every_nth_write: drop_every_nth_write_b,
                write_count: 0,
            },
        )
    }
}

impl AsyncByteDuplex for MockSerialWire {
    fn write_bytes<'a>(&'a mut self, data: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.write_count += 1;
            if self.drop_every_nth_write > 0
                && self.write_count.is_multiple_of(self.drop_every_nth_write)
            {
                // Simulate UART line drop without failing local write!
                return Ok(());
            }
            self.tx
                .send(data.to_vec())
                .await
                .map_err(|_| HdcError::ChannelClosed)
        })
    }

    fn read_bytes<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize>> {
        Box::pin(async move {
            while self.pending.is_empty() {
                let mut rx = self.rx.lock().await;
                let Some(chunk) = rx.recv().await else {
                    return Ok(0);
                };
                self.pending.extend(chunk);
            }
            let n = buf.len().min(self.pending.len());
            for b in &mut buf[..n] {
                *b = self.pending.pop_front().unwrap();
            }
            Ok(n)
        })
    }
}

/// Full stop-and-wait `UartHead` session transport (`HdcUARTBase` protocol).
pub struct UartLinkTransport<W: AsyncByteDuplex> {
    wire: W,
    session_id: u32,
    next_tx_pkg_idx: u32,
    last_dispatched_pkg_idx: u32,
    wire_buf: Vec<u8>,
    session_buf: Vec<u8>,
    ack_timeout: Duration,
}

impl<W: AsyncByteDuplex> UartLinkTransport<W> {
    pub fn new(wire: W, session_id: u32) -> Self {
        Self {
            wire,
            session_id,
            next_tx_pkg_idx: 0,
            last_dispatched_pkg_idx: 0,
            wire_buf: Vec::new(),
            session_buf: Vec::new(),
            ack_timeout: Duration::from_millis(UART_ACK_TIMEOUT_MS),
        }
    }

    pub fn with_ack_timeout(mut self, timeout: Duration) -> Self {
        self.ack_timeout = timeout;
        self
    }

    async fn read_one_uart_packet(&mut self) -> Result<Option<(UartHead, Vec<u8>)>> {
        let mut tmp = [0u8; 4096];
        loop {
            if self.wire_buf.len() >= UART_HEAD_SIZE {
                // Re-align to "HW" magic if line noise occurred
                if self.wire_buf[0..2] != *b"HW" {
                    if let Some(pos) = self.wire_buf.windows(2).position(|w| w == b"HW") {
                        self.wire_buf.drain(..pos);
                    } else {
                        let keep = usize::from(self.wire_buf.last() == Some(&b'H'));
                        let drain_to = self.wire_buf.len() - keep;
                        self.wire_buf.drain(..drain_to);
                    }
                    continue;
                }
                match UartHead::decode_and_verify(&self.wire_buf[..UART_HEAD_SIZE]) {
                    Ok(head) => {
                        let total = UART_HEAD_SIZE + head.data_size as usize;
                        if self.wire_buf.len() >= total {
                            let payload = self.wire_buf[UART_HEAD_SIZE..total].to_vec();
                            let actual_sum = if payload.is_empty() {
                                0
                            } else {
                                UartHead::calc_checksum(&payload)
                            };
                            if actual_sum != head.data_checksum {
                                self.wire_buf.drain(..total);
                                return Err(HdcError::Uart(
                                    "UART payload checksum mismatch".to_string(),
                                ));
                            }
                            self.wire_buf.drain(..total);
                            return Ok(Some((head, payload)));
                        }
                    }
                    Err(_) => {
                        // Bad head checksum: skip 1 byte to resync
                        self.wire_buf.drain(..1);
                        continue;
                    }
                }
            }
            let n = self.wire.read_bytes(&mut tmp).await?;
            if n == 0 {
                return Ok(None);
            }
            self.wire_buf.extend_from_slice(&tmp[..n]);
        }
    }

    fn reset_session_state(&mut self) {
        self.session_buf.clear();
        self.wire_buf.clear();
        self.last_dispatched_pkg_idx = 0;
    }

    async fn handle_rx_packet(&mut self, head: UartHead, payload: Vec<u8>) -> Result<()> {
        if (head.option & uart_option::ACK) != 0 {
            return Ok(());
        }
        // Host-requested reset: upstream returns `ERR_IO_SOFT_RESET` before ACKing
        // (`uart.cpp:862-868`).
        if (head.option & uart_option::RESET) != 0 {
            self.reset_session_state();
            return Ok(());
        }
        let ack = UartHead::ack(head.session_id, head.package_index);
        self.wire.write_bytes(&ack).await?;
        // Peer could not recover; free/reset the session (`uart.cpp:870-876`).
        if (head.option & uart_option::FREE) != 0 {
            self.reset_session_state();
            return Ok(());
        }
        // Last-dispatched index rule: ACK duplicates but do not deliver them again
        // (`DispatchPackageData`, `uart.cpp:453-461`).
        if head.package_index == self.last_dispatched_pkg_idx {
            return Ok(());
        }
        self.last_dispatched_pkg_idx = head.package_index;
        self.session_buf.extend_from_slice(&payload);
        Ok(())
    }

    async fn send_chunk_with_ack(&mut self, option: u16, chunk: &[u8]) -> Result<()> {
        self.next_tx_pkg_idx = self.next_tx_pkg_idx.wrapping_add(1);
        let pkg_idx = self.next_tx_pkg_idx;
        let mut head = UartHead {
            option,
            session_id: self.session_id,
            package_index: pkg_idx,
            ..Default::default()
        };
        let raw_head = head.encode_with_checksums(chunk);
        let mut packet = Vec::with_capacity(UART_HEAD_SIZE + chunk.len());
        packet.extend_from_slice(&raw_head);
        packet.extend_from_slice(chunk);

        for attempt in 0..UART_MAX_RETRIES {
            self.wire.write_bytes(&packet).await?;
            let deadline = tokio::time::Instant::now() + self.ack_timeout;
            loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                let rem = deadline - now;
                match tokio::time::timeout(rem, self.read_one_uart_packet()).await {
                    Ok(Ok(Some((rx_head, rx_payload)))) => {
                        if (rx_head.option & uart_option::ACK) != 0
                            && rx_head.package_index == pkg_idx
                        {
                            return Ok(());
                        }
                        if (rx_head.option & uart_option::NAK) != 0
                            && rx_head.package_index == pkg_idx
                        {
                            break;
                        }
                        // Incoming data packet while waiting for ACK: ACK & buffer it!
                        self.handle_rx_packet(rx_head, rx_payload).await?;
                    }
                    Ok(Ok(None)) => return Err(HdcError::ChannelClosed),
                    Ok(Err(_)) => continue,
                    Err(_) => break,
                }
            }
            if attempt + 1 == UART_MAX_RETRIES {
                return Err(HdcError::Timeout(format!(
                    "UART ACK timeout for package {pkg_idx}"
                )));
            }
        }
        unreachable!()
    }
}

impl<W: AsyncByteDuplex> SessionTransport for UartLinkTransport<W> {
    fn conn_type(&self) -> ConnType {
        ConnType::Serial
    }

    /// Sends a head-only `PKG_OPTION_RESET` packet (`HdcHostUART::SendUartSoftReset`,
    /// `host_uart.cpp:798-803`; `uart.cpp:857-885`).
    fn send_reset<'a>(&'a mut self, session_id: u32) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let mut head = UartHead {
                option: uart_option::RESET,
                session_id,
                data_size: UART_HEAD_SIZE as u32,
                ..Default::default()
            };
            let raw = head.encode_with_checksums(&[]);
            self.wire.write_bytes(&raw).await?;
            Ok(())
        })
    }

    fn send_frame<'a>(&'a mut self, frame: &'a SessionFrame) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let encoded = frame.encode();
            let total_chunks = encoded.len().div_ceil(UartHead::MAX_PAYLOAD_LEN).max(1);
            for (idx, chunk) in encoded.chunks(UartHead::MAX_PAYLOAD_LEN).enumerate() {
                let opt = if idx + 1 == total_chunks {
                    uart_option::TAIL
                } else {
                    0
                };
                self.send_chunk_with_ack(opt, chunk).await?;
            }
            Ok(())
        })
    }

    fn recv_frame<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<SessionFrame>>> {
        Box::pin(async move {
            loop {
                if let Some((frame, consumed)) = SessionFrame::try_decode(&self.session_buf)? {
                    self.session_buf.drain(..consumed);
                    return Ok(Some(frame));
                }
                let Some((head, payload)) = self.read_one_uart_packet().await? else {
                    return Ok(None);
                };
                self.handle_rx_packet(head, payload).await?;
            }
        })
    }
}

pub fn default_host_uart_baud() -> u32 {
    UART_DEFAULT_BAUD
}

pub fn default_daemon_uart_baud() -> u32 {
    UART_DAEMON_BAUD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uart_key_parsing_and_win32_normalization() {
        assert_eq!(
            parse_uart_connect_key("COM5,921600", 1_500_000).unwrap(),
            ("COM5".to_string(), 921_600)
        );
        assert_eq!(
            parse_uart_connect_key("/dev/cu.usbserial", 1_500_000).unwrap(),
            ("/dev/cu.usbserial".to_string(), 1_500_000)
        );
        assert_eq!(normalize_windows_com_path("COM5"), r"\\.\COM5");
        assert_eq!(normalize_windows_com_path("com12"), r"\\.\COM12");
        assert_eq!(normalize_windows_com_path(r"\\.\COM12"), r"\\.\COM12");
        assert!(is_uart_connect_key("COM5,921600"));
        assert!(is_uart_connect_key(r"\\.\COM12,1500000"));
        assert!(is_uart_connect_key("/dev/ttyUSB0"));
        assert!(is_uart_connect_key("/dev/ttySerial1,1500000"));
        assert!(!is_uart_connect_key("127.0.0.1:8710"));
    }

    #[tokio::test]
    async fn uart_soft_reset_packet() {
        let (wire_host, wire_daemon) = MockSerialWire::pair(0, 0);
        let mut host = UartLinkTransport::new(wire_host, 55);
        let mut daemon = UartLinkTransport::new(wire_daemon, 55);
        host.send_reset(55).await.unwrap();
        let (head, payload) = daemon.read_one_uart_packet().await.unwrap().unwrap();
        assert_ne!(head.option & uart_option::RESET, 0);
        assert!(payload.is_empty());
    }

    #[tokio::test]
    async fn uart_duplicate_package_is_acked_but_not_redispatched() {
        let (mut wire_host, wire_daemon) = MockSerialWire::pair(0, 0);
        let mut daemon = UartLinkTransport::new(wire_daemon, 9);
        let frame = SessionFrame {
            channel_id: 3,
            command: 42,
            payload: b"payload".to_vec(),
        };
        let encoded = frame.encode();
        let mut head = UartHead {
            option: uart_option::TAIL,
            session_id: 9,
            package_index: 1,
            ..Default::default()
        };
        let raw = head.encode_with_checksums(&encoded);
        let mut packet = raw.to_vec();
        packet.extend_from_slice(&encoded);

        // Two copies with the same package index: one delivery, duplicate suppressed.
        wire_host.write_bytes(&packet).await.unwrap();
        wire_host.write_bytes(&packet).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(1), daemon.recv_frame())
            .await
            .expect("first delivery timed out")
            .unwrap()
            .unwrap();
        assert_eq!(first, frame);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), daemon.recv_frame())
                .await
                .is_err()
        );
    }

    #[test]
    fn default_baud_comes_from_proto_constants() {
        assert_eq!(default_host_uart_baud(), UART_DEFAULT_BAUD);
    }

    #[tokio::test]
    async fn uart_fragmentation_and_drop_retransmit() {
        // Drop every 3rd packet written by host to exercise stop-and-wait retry!
        let (wire_host, wire_daemon) = MockSerialWire::pair(3, 0);
        let mut host =
            UartLinkTransport::new(wire_host, 55).with_ack_timeout(Duration::from_millis(50));
        let mut daemon =
            UartLinkTransport::new(wire_daemon, 55).with_ack_timeout(Duration::from_millis(50));

        // Frame larger than 2 UART chunks (> 8144 bytes)
        let big = SessionFrame {
            channel_id: 7,
            command: 1001,
            payload: (0..9000).map(|i| (i % 251) as u8).collect(),
        };
        let big_clone = big.clone();
        let recv_task = tokio::spawn(async move { daemon.recv_frame().await });
        host.send_frame(&big).await.unwrap();
        let got = recv_task.await.unwrap().unwrap().unwrap();
        assert_eq!(got, big_clone);
    }
}
