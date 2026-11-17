//! Daemon JDWP registry (`src/daemon/jdwp.cpp`):
//! - Accepts app registrations (`JsMsgHeader` `[len][pid][is_debug][pkg_name]`) over
//!   Unix domain socket (Linux abstract `\0ohjpid-control` or configured filesystem path).
//! - Serves `jpid` (`GetProcessList`) and `track-jpid [-p|-a]` (`%04x\n<body>` streaming).
//! - Passes debugger Unix socketpair fd (`sendmsg` + `SCM_RIGHTS`) to registered apps for
//!   `jdwp:<pid>` and `ark:<pid>@<tid>@<Debugger>` port forwarding.

use hdc_proto::constants::EMPTY_ECHO;
#[cfg(unix)]
use hdc_proto::constants::JDWP_CONTROL_SOCKET_NAME;
use hdc_proto::ipc::encode_track_jpid_frame;
#[cfg(unix)]
use hdc_proto::ipc::JsMsgHeader;
use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
#[cfg(unix)]
use tokio::io::AsyncReadExt;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackFilter {
    DebugOnly = 1,
    AllWithoutFlag = 0,
    AllWithFlag = 3,
}

impl TrackFilter {
    pub fn from_payload(payload: &str) -> Self {
        match payload.trim_end_matches('\0') {
            "p" => Self::AllWithoutFlag,
            "a" => Self::AllWithFlag,
            _ => Self::DebugOnly,
        }
    }
}

struct RegisteredProc {
    pid: u32,
    is_debug: bool,
    pkg_name: String,
    #[cfg(unix)]
    raw_fd: std::os::unix::io::RawFd,
    #[cfg(unix)]
    _keepalive: Arc<Mutex<Option<std::os::unix::net::UnixStream>>>,
}

#[derive(Clone)]
pub struct JdwpRegistry {
    inner: Arc<Mutex<BTreeMap<u32, RegisteredProc>>>,
    revision_tx: watch::Sender<u64>,
    revision_rx: watch::Receiver<u64>,
}

impl Default for JdwpRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl JdwpRegistry {
    pub fn new() -> Self {
        let (revision_tx, revision_rx) = watch::channel(0u64);
        Self {
            inner: Arc::new(Mutex::new(BTreeMap::new())),
            revision_tx,
            revision_rx,
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.revision_rx.clone()
    }

    pub fn notify_change(&self) {
        let next = *self.revision_tx.borrow() + 1;
        let _ = self.revision_tx.send(next);
    }

    /// Manually registers a process + Unix socket (useful in unit/integration tests and direct embedders).
    #[cfg(unix)]
    pub fn register_process(
        &self,
        pid: u32,
        is_debug: bool,
        pkg_name: String,
        peer_socket: std::os::unix::net::UnixStream,
    ) {
        use std::os::unix::io::AsRawFd;
        let raw_fd = peer_socket.as_raw_fd();
        self.inner.lock().unwrap().insert(
            pid,
            RegisteredProc {
                pid,
                is_debug,
                pkg_name,
                raw_fd,
                _keepalive: Arc::new(Mutex::new(Some(peer_socket))),
            },
        );
        self.notify_change();
    }

    pub fn unregister_process(&self, pid: u32) {
        if self.inner.lock().unwrap().remove(&pid).is_some() {
            self.notify_change();
        }
    }

    /// Formats `jpid` response (`src/daemon/daemon_unity.cpp:390-400`).
    pub fn format_jpid_list(&self) -> String {
        let map = self.inner.lock().unwrap();
        let pids: Vec<String> = map
            .values()
            .filter(|p| p.is_debug)
            .map(|p| p.pid.to_string())
            .collect();
        if pids.is_empty() {
            EMPTY_ECHO.to_string()
        } else {
            pids.join("\n")
        }
    }

    /// Formats `track-jpid` snapshot body (`src/daemon/jdwp.cpp:316-346`) and wraps with `%04x\n`.
    pub fn format_track_frame(&self, filter: TrackFilter) -> String {
        let map = self.inner.lock().unwrap();
        let mut body = String::new();
        for p in map.values() {
            match filter {
                TrackFilter::AllWithoutFlag => {
                    body.push_str(&format!("{} {}\n", p.pid, p.pkg_name));
                }
                TrackFilter::DebugOnly => {
                    if p.is_debug {
                        body.push_str(&format!("{} {}\n", p.pid, p.pkg_name));
                    }
                }
                TrackFilter::AllWithFlag => {
                    let flag = if p.is_debug { "debug" } else { "release" };
                    body.push_str(&format!("{} {} {flag}\n", p.pid, p.pkg_name));
                }
            }
        }
        encode_track_jpid_frame(&body)
    }

    /// Sends a new socketpair FD over `SCM_RIGHTS` (`SendFdToApp` in `src/daemon/jdwp.cpp:70-107`)
    /// to target `pid`, returning the local debugger `tokio::net::UnixStream` end.
    #[cfg(unix)]
    pub fn open_debugger_stream(
        &self,
        pid: u32,
        initial_msg: &[u8],
    ) -> std::result::Result<UnixStream, String> {
        use std::os::unix::io::IntoRawFd;
        let target_fd = {
            let map = self.inner.lock().unwrap();
            map.get(&pid)
                .map(|p| p.raw_fd)
                .ok_or_else(|| format!("jdwp target pid {pid} not found"))?
        };
        let (host_side, app_side) = std::os::unix::net::UnixStream::pair()
            .map_err(|e| format!("socketpair failed: {e}"))?;
        let app_raw_fd = app_side.into_raw_fd();
        let res = send_fd_to_app(target_fd, initial_msg, app_raw_fd);
        // SAFETY: close parent copy of app_raw_fd after sendmsg.
        unsafe {
            libc::close(app_raw_fd);
        }
        if !res {
            return Err("sendmsg SCM_RIGHTS failed".to_string());
        }
        host_side
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking failed: {e}"))?;
        UnixStream::from_std(host_side).map_err(|e| format!("UnixStream::from_std: {e}"))
    }

    /// Binds and serves the JDWP registration socket (`ohjpid-control` abstract on Linux, or `path`).
    #[cfg(unix)]
    pub async fn listen_control(
        &self,
        socket_path: Option<PathBuf>,
        mut shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let listener = bind_jdwp_listener(socket_path.as_deref())?;
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let reg = self.clone();
                    tokio::spawn(async move {
                        handle_jdwp_client(reg, stream).await;
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
async fn handle_jdwp_client(reg: JdwpRegistry, mut stream: UnixStream) {
    let mut buf = [0u8; JsMsgHeader::HEADER_SIZE + JsMsgHeader::MAX_PKG_SIZE];
    let n = match stream.read(&mut buf).await {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let Ok(hdr) = JsMsgHeader::decode(&buf[..n]) else {
        return;
    };
    let pid = hdr.pid;
    let Ok(std_stream) = stream.into_std() else {
        return;
    };
    let _ = std_stream.set_nonblocking(false);
    let cloned_for_wait = match std_stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    reg.register_process(pid, hdr.is_debug, hdr.pkg_name, std_stream);

    // Detect disconnect when app closes registration socket
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut s = cloned_for_wait;
        let mut tmp = [0u8; 1];
        loop {
            match s.read(&mut tmp) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(_) => break,
            }
        }
    })
    .await
    .ok();
    reg.unregister_process(pid);
}

#[cfg(unix)]
fn bind_jdwp_listener(custom_path: Option<&std::path::Path>) -> std::io::Result<tokio::net::UnixListener> {
    if let Some(p) = custom_path {
        let _ = std::fs::remove_file(p);
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        return tokio::net::UnixListener::bind(p);
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr as StdUnixAddr, UnixListener as StdUnixListener};
        let addr = StdUnixAddr::from_abstract_name(JDWP_CONTROL_SOCKET_NAME.as_bytes())?;
        let std_listener = StdUnixListener::bind_addr(&addr)?;
        std_listener.set_nonblocking(true)?;
        return tokio::net::UnixListener::from_std(std_listener);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let fallback = std::env::temp_dir().join(format!("{JDWP_CONTROL_SOCKET_NAME}.sock"));
        let _ = std::fs::remove_file(&fallback);
        tokio::net::UnixListener::bind(&fallback)
    }
}

#[cfg(unix)]
fn send_fd_to_app(sock_fd: libc::c_int, buf: &[u8], fd_to_send: libc::c_int) -> bool {
    let payload_byte = [0u8; 1];
    let data = if buf.is_empty() { &payload_byte[..] } else { buf };
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize };
    let mut cbuf = vec![0u8; cmsg_space];

    // SAFETY: msghdr and cmsghdr populated identically to src/daemon/jdwp.cpp:70-106.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;

        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            return false;
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            (&fd_to_send as *const libc::c_int).cast::<u8>(),
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<libc::c_int>(),
        );
        libc::sendmsg(sock_fd, &msg, 0) >= 0
    }
}
