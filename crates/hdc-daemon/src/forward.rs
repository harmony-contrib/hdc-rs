//! Daemon port-forwarding task wrapper connecting `ForwardTask` to `JdwpRegistry`
//! for `jdwp:<pid>` and `ark:<pid>@<tid>@<Debugger>` targets (`src/daemon/daemon_forward.cpp`).

use crate::jdwp::JdwpRegistry;
use hdc_core::tasks::forward::{
    ForwardPlatformHook, ForwardTask, HookFuture, PlatformUnixStream,
};
use hdc_core::tasks::TaskContext;
use std::sync::Arc;

pub struct DaemonForwardHook {
    jdwp: Arc<JdwpRegistry>,
}

impl DaemonForwardHook {
    pub fn new(jdwp: Arc<JdwpRegistry>) -> Self {
        Self { jdwp }
    }
}

impl ForwardPlatformHook for DaemonForwardHook {
    fn setup_jdwp<'a>(
        &'a self,
        pid: u32,
        check_only: bool,
    ) -> HookFuture<'a, Result<Option<PlatformUnixStream>, String>> {
        Box::pin(async move {
            #[cfg(unix)]
            {
                if check_only {
                    return Ok(None);
                }
                self.jdwp.open_debugger_stream(pid, b"!").map(Some)
            }
            #[cfg(not(unix))]
            {
                let _ = (pid, check_only);
                Err("jdwp forwarding requires unix".to_string())
            }
        })
    }

    fn setup_ark<'a>(
        &'a self,
        spec: &'a str,
        check_only: bool,
    ) -> HookFuture<'a, Result<Option<PlatformUnixStream>, String>> {
        Box::pin(async move {
            #[cfg(unix)]
            {
                if check_only {
                    return Ok(None);
                }
                let pid_str = spec.split('@').next().unwrap_or("");
                let pid: u32 = pid_str
                    .parse()
                    .map_err(|_| format!("Invalid ark pid spec: {spec}"))?;
                let marker = format!("ark:{spec}");
                self.jdwp
                    .open_debugger_stream(pid, marker.as_bytes())
                    .map(Some)
            }
            #[cfg(not(unix))]
            {
                let _ = (spec, check_only);
                Err("ark forwarding requires unix".to_string())
            }
        })
    }
}

pub fn create_daemon_forward_task(ctx: TaskContext, jdwp: Arc<JdwpRegistry>) -> ForwardTask {
    ForwardTask::with_hook(ctx, Arc::new(DaemonForwardHook::new(jdwp)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn daemon_forward_hook_passes_scm_rights_fd_for_jdwp_and_ark() {
        use crate::aux::JdwpProcessRegistrar;
        use std::os::unix::net::UnixStream as StdUnixStream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let registry = Arc::new(JdwpRegistry::new());
        let (daemon_side, app_side) = StdUnixStream::pair().unwrap();
        registry.register_process(4242, true, "com.example.debug".to_string(), daemon_side);

        let hook = DaemonForwardHook::new(registry.clone());

        // Verify check_only=true returns Ok(None) without sending an fd
        assert!(hook.setup_jdwp(4242, true).await.unwrap().is_none());
        assert!(hook
            .setup_ark("4242@1@ArkTS", true)
            .await
            .unwrap()
            .is_none());

        // Verify jdwp:<pid> opens debugger stream and passes FD via SCM_RIGHTS
        let mut host_jdwp = hook.setup_jdwp(4242, false).await.unwrap().unwrap();
        let (marker, fd) = JdwpProcessRegistrar::recv_debugger_fd(&app_side).unwrap();
        assert_eq!(marker, b"!");
        let app_jdwp_std = StdUnixStream::from(fd);
        app_jdwp_std.set_nonblocking(true).unwrap();
        let mut app_jdwp = tokio::net::UnixStream::from_std(app_jdwp_std).unwrap();

        host_jdwp.write_all(b"JDWP-Handshake").await.unwrap();
        let mut buf = [0u8; 14];
        app_jdwp.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"JDWP-Handshake");

        // Verify ark:<pid>@<tid>@<Debugger> passes ark marker + functional FD
        let mut host_ark = hook
            .setup_ark("4242@7@ArkTS", false)
            .await
            .unwrap()
            .unwrap();
        let (ark_marker, ark_fd) = JdwpProcessRegistrar::recv_debugger_fd(&app_side).unwrap();
        assert_eq!(ark_marker, b"ark:4242@7@ArkTS");
        let app_ark_std = StdUnixStream::from(ark_fd);
        app_ark_std.set_nonblocking(true).unwrap();
        let mut app_ark = tokio::net::UnixStream::from_std(app_ark_std).unwrap();

        app_ark.write_all(b"pong").await.unwrap();
        let mut pong = [0u8; 4];
        host_ark.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
    }
}
