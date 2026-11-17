//! Daemon one-shot command executor (`HdcDaemonUnity` in `src/daemon/daemon_unity.cpp`):
//! `CMD_UNITY_EXECUTE`, `CMD_UNITY_EXECUTE_EX`, `CMD_UNITY_REMOUNT`, `CMD_UNITY_REBOOT`,
//! `CMD_UNITY_RUNMODE`, `CMD_UNITY_ROOTRUN`, `CMD_UNITY_HILOG`, `CMD_UNITY_BUGREPORT_INIT`,
//! `CMD_JDWP_LIST`, and `CMD_JDWP_TRACK`.

use crate::jdwp::{JdwpRegistry, TrackFilter};
use crate::platform::{NativePlatform, PlatformBackends};
use crate::providers::SystemPropertyProvider;
use crate::shell::{resolve_bundle_path, ActiveUserProvider, DefaultActiveUserProvider};
use hdc_core::tasks::TaskContext;
use hdc_proto::constants::CMDSTR_TMODE_USB;
use hdc_proto::enums::{HdcCommand, MessageLevel, ShellExecuteTag};
use hdc_proto::{registered_shell_tags, TlvBuf};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncReadExt;

/// Longest accepted reboot target (`system_depend.cpp:59-89`).
const MAX_REBOOT_ARG_LEN: usize = 12;

pub struct UnityTask {
    ctx: TaskContext,
    props: Arc<dyn SystemPropertyProvider>,
    jdwp: Arc<JdwpRegistry>,
    sandbox_root: PathBuf,
    platform: Arc<dyn PlatformBackends>,
    user_provider: Arc<dyn ActiveUserProvider>,
    on_restart_requested: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl UnityTask {
    pub fn new(
        ctx: TaskContext,
        props: Arc<dyn SystemPropertyProvider>,
        jdwp: Arc<JdwpRegistry>,
        sandbox_root: PathBuf,
        on_restart_requested: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Self {
        let platform: Arc<dyn PlatformBackends> = Arc::new(NativePlatform::new(props.clone()));
        Self {
            ctx,
            props,
            jdwp,
            sandbox_root,
            platform,
            user_provider: Arc::new(DefaultActiveUserProvider),
            on_restart_requested,
        }
    }

    /// Overrides remount/reboot/privilege backends (host tests).
    pub fn with_platform(mut self, platform: Arc<dyn PlatformBackends>) -> Self {
        self.platform = platform;
        self
    }

    /// Overrides the active-user lookup used for bundle debug roots.
    pub fn with_user_provider(mut self, provider: Arc<dyn ActiveUserProvider>) -> Self {
        self.user_provider = provider;
        self
    }

    pub async fn command_dispatch(&mut self, command: u16, payload: &[u8]) -> bool {
        let Some(cmd) = HdcCommand::try_from_u16(command) else {
            return false;
        };
        let raw_str = String::from_utf8_lossy(payload)
            .trim_end_matches('\0')
            .to_string();

        match cmd {
            HdcCommand::UnityExecute => {
                self.exec_shell_cmd(&raw_str, None, HdcCommand::KernelEchoRaw as u16)
                    .await;
                false
            }
            HdcCommand::UnityExecuteEx => {
                self.exec_shell_extend(payload).await;
                false
            }
            HdcCommand::UnityRemount => {
                self.remount();
                false
            }
            HdcCommand::UnityReboot => {
                self.reboot(&raw_str);
                false
            }
            HdcCommand::UnityRunmode => {
                self.set_run_mode(&raw_str);
                false
            }
            HdcCommand::UnityRootrun => {
                self.root_run(&raw_str);
                false
            }
            HdcCommand::UnityHilog => {
                let cmd_line = if raw_str == "h" { "hilog -h" } else { "hilog" };
                self.exec_shell_cmd(cmd_line, None, HdcCommand::KernelEchoRaw as u16)
                    .await;
                false
            }
            HdcCommand::UnityBugreportInit => {
                self.exec_shell_cmd("hidumper", None, HdcCommand::UnityBugreportData as u16)
                    .await;
                false
            }
            HdcCommand::JdwpList => {
                let list = self.jdwp.format_jpid_list();
                self.ctx.echo(MessageLevel::Ok, list);
                self.ctx.finish();
                false
            }
            HdcCommand::JdwpTrack => {
                let filter = TrackFilter::from_payload(&raw_str);
                let reg = Arc::clone(&self.jdwp);
                let ctx = self.ctx.clone();
                tokio::spawn(async move {
                    let mut rx = reg.subscribe();
                    loop {
                        let frame = reg.format_track_frame(filter);
                        // Upstream refuses to send an empty list (`jdwp.cpp:545-575`) and
                        // streams through `CMD_KERNEL_ECHO(MSG_OK)` (`jdwp.cpp:570-583`).
                        if !frame.is_empty() {
                            ctx.echo(MessageLevel::Ok, frame);
                        }
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                    ctx.finish();
                });
                true
            }
            _ => false,
        }
    }

    async fn exec_shell_extend(&self, payload: &[u8]) {
        let tlv = TlvBuf::from_bytes_with_valid_tags(payload, registered_shell_tags()).ok();
        let bundle = tlv
            .as_ref()
            .and_then(|t| t.find_str(ShellExecuteTag::Bundle as u32));
        let cmd_str = tlv
            .as_ref()
            .and_then(|t| t.find_str(ShellExecuteTag::Cmd as u32));
        let invalid = tlv.as_ref().is_none_or(|t| t.contain_invalid_tag());

        let (Some(bundle), Some(cmd_str)) = (bundle, cmd_str) else {
            self.ctx.echo(
                MessageLevel::Fail,
                "[E003004] Device does not support this shell option",
            );
            self.ctx.finish();
            return;
        };
        if invalid {
            self.ctx.echo(
                MessageLevel::Fail,
                "[E003004] Device does not support this shell option",
            );
            self.ctx.finish();
            return;
        }

        let user = self.user_provider.active_user_id();
        let Some(work_dir) = resolve_bundle_path(&self.sandbox_root, &bundle, user) else {
            self.ctx.echo(
                MessageLevel::Fail,
                format!("[E003001] Invalid bundle name: {bundle}"),
            );
            self.ctx.finish();
            return;
        };
        self.exec_shell_cmd(
            cmd_str.trim_end_matches('\0'),
            Some(work_dir),
            HdcCommand::KernelEchoRaw as u16,
        )
        .await;
    }

    async fn exec_shell_cmd(&self, cmd_line: &str, work_dir: Option<PathBuf>, out_cmd: u16) {
        let mut cmd = if cfg!(windows) {
            let mut c = tokio::process::Command::new("cmd.exe");
            c.args(["/C", cmd_line]);
            c
        } else {
            let shell_bin = if std::path::Path::new("/system/bin/sh").exists() {
                "/system/bin/sh"
            } else {
                "/bin/sh"
            };
            let mut c = tokio::process::Command::new(shell_bin);
            c.args(["-c", cmd_line]);
            c
        };
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(dir) = work_dir {
            cmd.current_dir(dir);
        }
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                self.ctx
                    .echo(MessageLevel::Fail, format!("Execute shell failed: {e}"));
                self.ctx.finish();
                return;
            }
        };

        let mut stdout = child.stdout.take();
        let mut stderr = child.stderr.take();
        let mut out_buf = [0u8; 4096];
        let mut err_buf = [0u8; 4096];

        loop {
            tokio::select! {
                res = async {
                    match stdout.as_mut() {
                        Some(s) => s.read(&mut out_buf).await,
                        None => std::future::pending().await,
                    }
                } => {
                    match res {
                        Ok(0) | Err(_) => stdout = None,
                        Ok(n) => self.emit_shell_output(out_cmd, out_buf[..n].to_vec()),
                    }
                }
                res = async {
                    match stderr.as_mut() {
                        Some(s) => s.read(&mut err_buf).await,
                        None => std::future::pending().await,
                    }
                } => {
                    match res {
                        Ok(0) | Err(_) => stderr = None,
                        Ok(n) => self.emit_shell_output(out_cmd, err_buf[..n].to_vec()),
                    }
                }
            }
            if stdout.is_none() && stderr.is_none() {
                break;
            }
        }
        let _ = child.wait().await;
        self.ctx.finish();
    }

    /// `currentDataCommand`: shell output is raw by default, but `bugreport`
    /// streams hidumper output through `CMD_UNITY_BUGREPORT_DATA`
    /// (`daemon_unity.cpp:69,487-491`).
    fn emit_shell_output(&self, out_cmd: u16, data: Vec<u8>) {
        if out_cmd == HdcCommand::KernelEchoRaw as u16 {
            self.ctx.echo_raw(data);
        } else {
            self.ctx.send_peer(out_cmd, data);
        }
    }

    /// `HdcDaemonUnity::RemountDevice` (`daemon_unity.cpp:283-314`).
    fn remount(&self) {
        let debug_mode = self.props.get_prop("const.debuggable").unwrap_or_default();
        if debug_mode != "1" {
            self.ctx.echo(
                MessageLevel::Fail,
                "[E007100] Operate need running under debug mode",
            );
            self.ctx.finish();
            return;
        }
        if !self.platform.is_root() {
            self.ctx
                .echo(MessageLevel::Fail, "Operate need running as root");
            self.ctx.finish();
            return;
        }
        match self.platform.remount() {
            Ok(()) => self.ctx.echo(MessageLevel::Ok, "Mount finish"),
            Err(e) => {
                log::info!("Mount failed: {e}");
                self.ctx.echo(MessageLevel::Fail, "Mount failed");
            }
        }
        self.ctx.finish();
    }

    /// `HdcDaemonUnity::RebootDevice` + `SystemDepend::RebootDevice`.
    fn reboot(&self, cmd: &str) {
        if cmd.len() > MAX_REBOOT_ARG_LEN
            || !matches!(
                cmd,
                "" | "recovery"
                    | "bootloader"
                    | "fastboot"
                    | "shutdown"
                    | "restart"
                    | "cold"
                    | "flashd"
            )
        {
            log::warn!("RebootDevice: unauthorized reboot target:{cmd}");
            self.ctx.finish();
            return;
        }
        let reason = if cmd.is_empty() {
            "reboot".to_string()
        } else {
            format!("reboot,{cmd}")
        };
        let _ = self.platform.reboot(&reason);
        self.ctx.finish();
    }

    /// `HdcDaemonUnity::SetDeviceRunMode` (`daemon_unity.cpp:322-375`).
    fn set_run_mode(&self, cmd: &str) {
        if self.platform.is_emulator() {
            self.ctx.echo(
                MessageLevel::Fail,
                "[E001300]Not support tmode for Emulator",
            );
            self.ctx.finish();
            return;
        }
        if cmd == CMDSTR_TMODE_USB {
            self.ctx.echo(
                MessageLevel::Fail,
                "[E001000]For USB debugging, please set it on the device's Settings UI",
            );
            self.ctx.finish();
            return;
        }
        if !cmd.starts_with("port") {
            self.ctx
                .echo(MessageLevel::Fail, "[E001001]Unknown command");
            self.ctx.finish();
            return;
        }

        let mut parts = cmd.split_whitespace();
        let _port = parts.next();
        match parts.next() {
            None => {
                self.ctx
                    .echo(MessageLevel::Ok, "Set device run mode successful.");
                let _ = self.props.set_prop("persist.hdc.mode", "tcp");
                let _ = self.props.set_prop("persist.hdc.mode.tcp", "enable");
            }
            Some("close") => {
                let _ = self.props.set_prop("persist.hdc.port", "0");
                let _ = self.props.set_prop("persist.hdc.mode.tcp", "disable");
            }
            Some(token) => {
                if token.is_empty()
                    || !token.bytes().all(|b| b.is_ascii_digit())
                    || token.parse::<u16>().is_err()
                {
                    self.ctx.echo(MessageLevel::Fail, "[E001100]Invalid port");
                    self.ctx.finish();
                    return;
                }
                self.ctx
                    .echo(MessageLevel::Ok, "Set device run mode successful.");
                let _ = self.props.set_prop("persist.hdc.mode", "tcp");
                let _ = self.props.set_prop("persist.hdc.port", token);
                let _ = self.props.set_prop("persist.hdc.mode.tcp", "enable");
            }
        }
        self.ctx.finish();
    }

    /// `HdcDaemonUnity` `CMD_UNITY_ROOTRUN` (`daemon_unity.cpp:466-485`).
    fn root_run(&self, cmd: &str) {
        let debug_mode = self.props.get_prop("const.debuggable").unwrap_or_default();
        if debug_mode != "1" {
            self.ctx.echo(
                MessageLevel::Fail,
                "Cannot set root run mode in undebuggable version.",
            );
            self.ctx.finish();
            return;
        }
        if cmd == "r" {
            let _ = self.props.set_prop("persist.hdc.root", "0");
        } else {
            let _ = self.props.set_prop("persist.hdc.root", "1");
        }
        if let Some(ref cb) = self.on_restart_requested {
            cb();
        }
        self.ctx.finish();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::MockPlatform;
    use crate::providers::{MemoryPropertyStore, SystemPropertyProvider};
    use hdc_core::tasks::{TaskContext, TaskEvent};
    use std::sync::Mutex;
    use tokio::sync::mpsc;

    fn make_task(
        props: Arc<MemoryPropertyStore>,
        platform: Arc<MockPlatform>,
    ) -> (
        UnityTask,
        mpsc::UnboundedReceiver<TaskEvent>,
        Arc<Mutex<Vec<()>>>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut ctx = TaskContext::host_default(1, 2, false, tx);
        ctx.is_daemon = true;
        let restarts = Arc::new(Mutex::new(Vec::new()));
        let flag = Arc::clone(&restarts);
        let task = UnityTask::new(
            ctx,
            props,
            Arc::new(JdwpRegistry::new()),
            PathBuf::new(),
            Some(Arc::new(move || flag.lock().unwrap().push(()))),
        )
        .with_platform(platform);
        (task, rx, restarts)
    }

    async fn events(rx: &mut mpsc::UnboundedReceiver<TaskEvent>) -> Vec<TaskEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            out.push(ev);
        }
        out
    }

    fn echoed(evs: &[TaskEvent]) -> Vec<(MessageLevel, String)> {
        evs.iter()
            .filter_map(|e| match e {
                TaskEvent::Echo { level, msg } => Some((*level, msg.clone())),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn runmode_table_matches_upstream() {
        let props = Arc::new(MemoryPropertyStore::new());
        let platform = Arc::new(MockPlatform::new(true));
        let (mut task, mut rx, _) = make_task(props.clone(), platform);

        task.command_dispatch(HdcCommand::UnityRunmode as u16, b"usb")
            .await;
        let evs = events(&mut rx).await;
        assert_eq!(
            echoed(&evs),
            vec![(
                MessageLevel::Fail,
                "[E001000]For USB debugging, please set it on the device's Settings UI".into()
            )]
        );
        assert_eq!(props.get_prop("persist.hdc.mode"), None);

        task.command_dispatch(HdcCommand::UnityRunmode as u16, b"wifi")
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(MessageLevel::Fail, "[E001001]Unknown command".into())]
        );

        task.command_dispatch(HdcCommand::UnityRunmode as u16, b"port")
            .await;
        let evs = events(&mut rx).await;
        assert_eq!(
            echoed(&evs),
            vec![(MessageLevel::Ok, "Set device run mode successful.".into())]
        );
        assert_eq!(props.get_prop("persist.hdc.mode").as_deref(), Some("tcp"));
        assert_eq!(
            props.get_prop("persist.hdc.mode.tcp").as_deref(),
            Some("enable")
        );
        assert_eq!(props.get_prop("persist.hdc.port"), None);

        task.command_dispatch(HdcCommand::UnityRunmode as u16, b"port close")
            .await;
        let evs = events(&mut rx).await;
        assert!(echoed(&evs).is_empty(), "close must not echo");
        assert_eq!(props.get_prop("persist.hdc.port").as_deref(), Some("0"));
        assert_eq!(
            props.get_prop("persist.hdc.mode.tcp").as_deref(),
            Some("disable")
        );

        task.command_dispatch(HdcCommand::UnityRunmode as u16, b"port abc")
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(MessageLevel::Fail, "[E001100]Invalid port".into())]
        );

        task.command_dispatch(HdcCommand::UnityRunmode as u16, b"port 70000")
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(MessageLevel::Fail, "[E001100]Invalid port".into())]
        );

        task.command_dispatch(HdcCommand::UnityRunmode as u16, b"port 1234")
            .await;
        assert_eq!(props.get_prop("persist.hdc.port").as_deref(), Some("1234"));
        assert_eq!(
            props.get_prop("persist.hdc.mode.tcp").as_deref(),
            Some("enable")
        );
    }

    #[tokio::test]
    async fn emulator_runmode_is_rejected() {
        let props = Arc::new(MemoryPropertyStore::new());
        let platform = Arc::new(MockPlatform::new(true).emulator());
        let (mut task, mut rx, _) = make_task(props, platform);
        task.command_dispatch(HdcCommand::UnityRunmode as u16, b"port")
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(
                MessageLevel::Fail,
                "[E001300]Not support tmode for Emulator".into()
            )]
        );
    }

    #[tokio::test]
    async fn reboot_whitelists_targets_and_sets_powerctrl_property() {
        let props = Arc::new(MemoryPropertyStore::new());
        let platform = Arc::new(MockPlatform::new(true));
        let (mut task, mut rx, _) = make_task(props, platform.clone());

        task.command_dispatch(HdcCommand::UnityReboot as u16, b"recovery")
            .await;
        assert_eq!(platform.reboot_reasons(), vec!["reboot,recovery"]);
        assert!(echoed(&events(&mut rx).await).is_empty(), "no extra echo");

        task.command_dispatch(HdcCommand::UnityReboot as u16, b"magic")
            .await;
        task.command_dispatch(HdcCommand::UnityReboot as u16, b"a-very-long-target")
            .await;
        assert_eq!(platform.reboot_reasons(), vec!["reboot,recovery"]);

        task.command_dispatch(HdcCommand::UnityReboot as u16, b"")
            .await;
        assert_eq!(platform.reboot_reasons(), vec!["reboot,recovery", "reboot"]);
    }

    #[tokio::test]
    async fn rootrun_requires_debuggable_and_invokes_restart() {
        let props = Arc::new(MemoryPropertyStore::new());
        let platform = Arc::new(MockPlatform::new(true));
        let (mut task, mut rx, restarts) = make_task(props.clone(), platform);

        task.command_dispatch(HdcCommand::UnityRootrun as u16, b"r")
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(
                MessageLevel::Fail,
                "Cannot set root run mode in undebuggable version.".into()
            )]
        );
        assert!(restarts.lock().unwrap().is_empty());

        props.set_prop("const.debuggable", "1");
        task.command_dispatch(HdcCommand::UnityRootrun as u16, b"")
            .await;
        assert_eq!(props.get_prop("persist.hdc.root").as_deref(), Some("1"));
        assert_eq!(restarts.lock().unwrap().len(), 1);

        task.command_dispatch(HdcCommand::UnityRootrun as u16, b"r")
            .await;
        assert_eq!(props.get_prop("persist.hdc.root").as_deref(), Some("0"));
        assert_eq!(restarts.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn remount_requires_debuggable_root_and_reports_platform_result() {
        let props = Arc::new(MemoryPropertyStore::new());
        let not_debug = Arc::new(MockPlatform::new(true));
        let (mut task, mut rx, _) = make_task(props.clone(), not_debug.clone());
        task.command_dispatch(HdcCommand::UnityRemount as u16, b"")
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(
                MessageLevel::Fail,
                "[E007100] Operate need running under debug mode".into()
            )]
        );
        assert_eq!(not_debug.remount_call_count(), 0);

        props.set_prop("const.debuggable", "1");
        let not_root = Arc::new(MockPlatform::new(false));
        let (mut task, mut rx, _) = make_task(props.clone(), not_root);
        task.command_dispatch(HdcCommand::UnityRemount as u16, b"")
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(MessageLevel::Fail, "Operate need running as root".into())]
        );

        let ok = Arc::new(MockPlatform::new(true));
        let (mut task, mut rx, _) = make_task(props.clone(), ok.clone());
        task.command_dispatch(HdcCommand::UnityRemount as u16, b"")
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(MessageLevel::Ok, "Mount finish".into())]
        );
        assert_eq!(ok.remount_call_count(), 1);

        let failed = Arc::new(MockPlatform::new(true).with_remount_error("boom"));
        let (mut task, mut rx, _) = make_task(props, failed);
        task.command_dispatch(HdcCommand::UnityRemount as u16, b"")
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(MessageLevel::Fail, "Mount failed".into())]
        );
    }

    #[tokio::test]
    async fn execute_ex_requires_bundle_and_command() {
        use hdc_proto::enums::ShellExecuteTag;
        use hdc_proto::{registered_shell_tags, TlvBuf};

        let props = Arc::new(MemoryPropertyStore::new());
        let platform = Arc::new(MockPlatform::new(true));
        let (mut task, mut rx, _) = make_task(props, platform);

        let mut tlv = TlvBuf::with_valid_tags(registered_shell_tags());
        tlv.append_str(ShellExecuteTag::Cmd as u32, "echo hi");
        task.command_dispatch(HdcCommand::UnityExecuteEx as u16, &tlv.to_bytes())
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(
                MessageLevel::Fail,
                "[E003004] Device does not support this shell option".into()
            )]
        );

        let mut tlv = TlvBuf::with_valid_tags(registered_shell_tags());
        tlv.append_str(ShellExecuteTag::Bundle as u32, "com.example.app");
        task.command_dispatch(HdcCommand::UnityExecuteEx as u16, &tlv.to_bytes())
            .await;
        assert_eq!(
            echoed(&events(&mut rx).await),
            vec![(
                MessageLevel::Fail,
                "[E003004] Device does not support this shell option".into()
            )]
        );
    }
}
