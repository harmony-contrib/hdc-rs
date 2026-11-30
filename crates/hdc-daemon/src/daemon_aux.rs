//! Pure-Rust library equivalents of OpenHarmony device auxiliary utilities:
//! - `JdwpProcessRegistrar` (`src/register/hdc_jdwp.cpp`)
//! - `CredentialServer` (`credential/main.cpp`)
//! - `UserPermitClient` (`hdcd_user_permit/src/main.cpp`)
//! - `SudoEnvSanitizer` (`sudo/src/main.cpp`)

use crate::providers::{SystemPropertyProvider, UserPermit};
use hdc_core::crypto::password::{
    aes_gcm_decrypt, aes_gcm_encrypt, bytes_to_upper_hex, generate_password, hex_to_bytes,
};
use hdc_core::error::HdcError;
use hdc_core::Result;
use hdc_proto::ipc::CredentialMessage;
#[cfg(unix)]
use hdc_proto::ipc::JsMsgHeader;
use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;

/// App-side JDWP registrar connecting to `ohjpid-control` and receiving debugger fds via `SCM_RIGHTS`
/// (`src/register/hdc_jdwp.cpp`).
pub struct JdwpProcessRegistrar;

impl JdwpProcessRegistrar {
    #[cfg(unix)]
    pub async fn register_at_path(
        socket_path: &Path,
        pid: u32,
        is_debug: bool,
        pkg_name: &str,
    ) -> Result<UnixStream> {
        let mut stream = UnixStream::connect(socket_path).await?;
        let hdr = JsMsgHeader {
            pid,
            is_debug,
            pkg_name: pkg_name.to_string(),
        };
        stream.write_all(&hdr.encode()).await?;
        stream.flush().await?;
        Ok(stream)
    }

    /// Receives one passed file descriptor (`SCM_RIGHTS`) and companion payload bytes from daemon.
    #[cfg(unix)]
    pub fn recv_debugger_fd(
        sock: &std::os::unix::net::UnixStream,
    ) -> Result<(Vec<u8>, std::os::unix::io::OwnedFd)> {
        use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
        let mut data_buf = [0u8; 512];
        let mut iov = libc::iovec {
            iov_base: data_buf.as_mut_ptr().cast(),
            iov_len: data_buf.len(),
        };
        let cmsg_space =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as usize };
        let mut cbuf = vec![0u8; cmsg_space];

        // SAFETY: valid msghdr for single SCM_RIGHTS fd receipt.
        unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = cbuf.as_mut_ptr().cast();
            msg.msg_controllen = cmsg_space as _;
            let rc = libc::recvmsg(sock.as_raw_fd(), &mut msg, 0);
            if rc < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            if cmsg.is_null()
                || (*cmsg).cmsg_level != libc::SOL_SOCKET
                || (*cmsg).cmsg_type != libc::SCM_RIGHTS
            {
                return Err(HdcError::AuthFailed("missing SCM_RIGHTS fd".to_string()));
            }
            let mut raw_fd: libc::c_int = -1;
            std::ptr::copy_nonoverlapping(
                libc::CMSG_DATA(cmsg),
                (&mut raw_fd as *mut libc::c_int).cast::<u8>(),
                std::mem::size_of::<libc::c_int>(),
            );
            let owned = OwnedFd::from_raw_fd(raw_fd);
            Ok((data_buf[..rc as usize].to_vec(), owned))
        }
    }
}

/// Pure-Rust credential socket handler (`credential/main.cpp`) supporting password
/// generation (method 1) and AES-256-GCM encryption/decryption (method 2 / 3).
pub struct CredentialServer {
    pub master_key: [u8; 32],
}

impl Default for CredentialServer {
    fn default() -> Self {
        Self {
            master_key: [0x5Au8; 32],
        }
    }
}

impl CredentialServer {
    pub fn handle_message(&self, msg: &CredentialMessage) -> Result<CredentialMessage> {
        let reply_body = match msg.method_type {
            1 => generate_password().to_vec(),
            2 => {
                let raw = aes_gcm_encrypt(&self.master_key, &msg.body)?;
                bytes_to_upper_hex(&raw).into_bytes()
            }
            3 => {
                let hex_str = std::str::from_utf8(&msg.body)
                    .map_err(|e| HdcError::Crypto(format!("utf8: {e}")))?;
                let raw = hex_to_bytes(hex_str)?;
                aes_gcm_decrypt(&self.master_key, &raw)?
            }
            other => {
                return Err(HdcError::InvalidArgument(format!(
                    "unsupported credential method_type {other}"
                )));
            }
        };
        Ok(CredentialMessage {
            version: msg.version,
            method_type: msg.method_type,
            body: reply_body,
        })
    }

    #[cfg(unix)]
    pub async fn serve_stream(&self, mut stream: UnixStream) -> Result<()> {
        let mut hdr = [0u8; CredentialMessage::HEADER_LEN];
        stream.read_exact(&mut hdr).await?;
        let pre = CredentialMessage::decode(&hdr)?;
        let mut full = Vec::with_capacity(CredentialMessage::HEADER_LEN + pre.body.len());
        // Read remaining bytes declared by header
        let declared_len: usize = std::str::from_utf8(&hdr[4..8])
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        full.extend_from_slice(&hdr);
        if declared_len > 0 {
            let mut body = vec![0u8; declared_len];
            stream.read_exact(&mut body).await?;
            full.extend_from_slice(&body);
        }
        let req = CredentialMessage::decode(&full)?;
        let resp = self.handle_message(&req)?;
        stream.write_all(&resp.encode()?).await?;
        stream.flush().await?;
        Ok(())
    }

    /// Binds and serves `HDC_CREDENTIAL_SOCKET_PATH` (`/data/hdc/hdc_huks/hdc_credential.socket`)
    /// until `shutdown` fires.
    #[cfg(unix)]
    pub async fn serve_listener(
        self: std::sync::Arc<Self>,
        socket_path: std::path::PathBuf,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Result<()> {
        if let Some(parent) = socket_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(&socket_path);
        let listener = tokio::net::UnixListener::bind(&socket_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660));
        }
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                res = listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let srv = std::sync::Arc::clone(&self);
                    tokio::spawn(async move {
                        let _ = srv.serve_stream(stream).await;
                    });
                }
            }
        }
        let _ = std::fs::remove_file(&socket_path);
        Ok(())
    }
}

/// Writes `persist.hdc.daemon.auth_result` matching `hdcd_user_permit/src/main.cpp`.
pub struct UserPermitClient;

impl UserPermitClient {
    pub fn submit_decision(props: &dyn SystemPropertyProvider, permit: UserPermit) -> bool {
        let val = match permit {
            UserPermit::Refuse => "auth_result:0",
            UserPermit::AllowOnce => "auth_result:1",
            UserPermit::AllowForever => "auth_result:2",
        };
        props.set_prop("persist.hdc.daemon.auth_result", val)
    }

    pub fn read_prompt_info(
        props: &dyn SystemPropertyProvider,
    ) -> (Option<String>, Option<String>) {
        (
            props.get_prop("persist.hdc.client.hostname"),
            props.get_prop("persist.hdc.client.pubkey_sha256"),
        )
    }
}

/// Environment sanitizer matching `sudo/src/main.cpp`.
pub struct SudoEnvSanitizer;

impl SudoEnvSanitizer {
    pub fn sanitize_env(
        existing: &BTreeMap<String, String>,
        target_uid: u32,
        target_user: &str,
    ) -> BTreeMap<String, String> {
        let mut clean = BTreeMap::new();
        for key in ["PATH", "TERM", "LANG"] {
            if let Some(v) = existing.get(key) {
                clean.insert(key.to_string(), v.clone());
            }
        }
        clean
            .entry("PATH".to_string())
            .or_insert_with(|| "/system/bin:/bin:/usr/bin".to_string());
        clean.insert("USER".to_string(), target_user.to_string());
        clean.insert("LOGNAME".to_string(), target_user.to_string());
        clean.insert("UID".to_string(), target_uid.to_string());
        clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::MemoryPropertyStore;

    #[test]
    fn credential_encrypt_decrypt_and_sudo_env_work() {
        let srv = CredentialServer::default();
        let gen = srv
            .handle_message(&CredentialMessage {
                version: 1,
                method_type: 1,
                body: Vec::new(),
            })
            .unwrap();
        assert_eq!(gen.body.len(), 10);

        let enc = srv
            .handle_message(&CredentialMessage {
                version: 1,
                method_type: 2,
                body: b"secret-token".to_vec(),
            })
            .unwrap();
        let dec = srv
            .handle_message(&CredentialMessage {
                version: 1,
                method_type: 3,
                body: enc.body,
            })
            .unwrap();
        assert_eq!(dec.body, b"secret-token");

        let props = MemoryPropertyStore::new();
        assert!(UserPermitClient::submit_decision(
            &props,
            UserPermit::AllowForever
        ));
        assert_eq!(
            props.get_prop("persist.hdc.daemon.auth_result").as_deref(),
            Some("auth_result:2")
        );

        let mut env = BTreeMap::new();
        env.insert("LD_PRELOAD".to_string(), "/evil.so".to_string());
        env.insert("PATH".to_string(), "/bin".to_string());
        let sanitized = SudoEnvSanitizer::sanitize_env(&env, 2000, "shell");
        assert!(!sanitized.contains_key("LD_PRELOAD"));
        assert_eq!(sanitized.get("USER").map(String::as_str), Some("shell"));
    }
}
