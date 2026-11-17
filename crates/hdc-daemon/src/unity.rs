//! Daemon one-shot command executor (`HdcDaemonUnity` in `src/daemon/daemon_unity.cpp`):
//! `CMD_UNITY_EXECUTE`, `CMD_UNITY_EXECUTE_EX`, `CMD_UNITY_REMOUNT`, `CMD_UNITY_REBOOT`,
//! `CMD_UNITY_RUNMODE`, `CMD_UNITY_ROOTRUN`, `CMD_UNITY_HILOG`, `CMD_UNITY_BUGREPORT_INIT`,
//! `CMD_JDWP_LIST`, and `CMD_JDWP_TRACK`.

use crate::jdwp::{JdwpRegistry, TrackFilter};
use crate::providers::SystemPropertyProvider;
use hdc_core::tasks::TaskContext;
use hdc_proto::constants::{DEFAULT_PORT, SANDBOX_ROOT_DIR};
use hdc_proto::enums::{HdcCommand, MessageLevel, ShellExecuteTag};
use hdc_proto::error_codes::check_bundle_name;
use hdc_proto::{registered_shell_tags, TlvBuf};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use tokio::io::AsyncReadExt;

pub struct UnityTask {
    ctx: TaskContext,
    props: Arc<dyn SystemPropertyProvider>,
    jdwp: Arc<JdwpRegistry>,
    sandbox_root: PathBuf,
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
        Self {
            ctx,
            props,
            jdwp,
            sandbox_root,
            on_restart_requested,
        }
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
                let target = if raw_str.is_empty() {
                    "reboot".to_string()
                } else {
                    format!("reboot,{raw_str}")
                };
                let _ = self.props.set_prop("sys.powerctl", &target);
                self.ctx.echo(MessageLevel::Ok, format!("Reboot ({raw_str}) triggered"));
                self.ctx.finish();
                false
            }
            HdcCommand::UnityRunmode => {
                self.set_run_mode(&raw_str);
                false
            }
            HdcCommand::UnityRootrun => {
                if raw_str == "r" {
                    let _ = self.props.set_prop("persist.hdc.root", "0");
                } else {
                    let _ = self.props.set_prop("persist.hdc.root", "1");
                }
                if let Some(ref cb) = self.on_restart_requested {
                    cb();
                }
                self.ctx.finish();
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
                        ctx.echo_raw(frame.into_bytes());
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
        let Ok(tlv) = TlvBuf::from_bytes_with_valid_tags(payload, registered_shell_tags()) else {
            self.ctx
                .echo(MessageLevel::Fail, "[E003005] Invalid shell TLV options");
            self.ctx.finish();
            return;
        };
        if tlv.contain_invalid_tag() {
            self.ctx
                .echo(MessageLevel::Fail, "[E003005] Unsupported shell TLV tag");
            self.ctx.finish();
            return;
        }

        let work_dir = if let Some(bundle) = tlv.find_str(ShellExecuteTag::Bundle as u32) {
            let root = if self.sandbox_root.as_os_str().is_empty() {
                PathBuf::from(SANDBOX_ROOT_DIR)
            } else {
                self.sandbox_root.clone()
            };
            let dir = root.join(&bundle);
            if !check_bundle_name(&bundle) || !dir.exists() {
                self.ctx.echo(
                    MessageLevel::Fail,
                    format!("[E003001] Invalid bundle name: {bundle}"),
                );
                self.ctx.finish();
                return;
            }
            Some(dir)
        } else {
            None
        };

        let Some(cmd_str) = tlv.find_str(ShellExecuteTag::Cmd as u32) else {
            self.ctx
                .echo(MessageLevel::Fail, "[E003005] Missing shell command");
            self.ctx.finish();
            return;
        };
        self.exec_shell_cmd(cmd_str.trim_end_matches('\0'), work_dir, HdcCommand::KernelEchoRaw as u16)
            .await;
    }

    async fn exec_shell_cmd(&self, cmd_line: &str, work_dir: Option<PathBuf>, _out_cmd: u16) {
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
                        Ok(n) => self.ctx.echo_raw(out_buf[..n].to_vec()),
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
                        Ok(n) => self.ctx.echo_raw(err_buf[..n].to_vec()),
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

    fn remount(&self) {
        let debuggable = self.props.get_prop("const.debuggable").unwrap_or_default();
        if !debuggable.is_empty() && debuggable != "1" {
            self.ctx.echo(
                MessageLevel::Fail,
                "[E007100] Operate need running under debug mode",
            );
            self.ctx.finish();
            return;
        }
        let _ = self.props.set_prop("persist.hdc.remount", "1");
        self.ctx.echo(MessageLevel::Ok, "Mount finish");
        self.ctx.finish();
    }

    fn set_run_mode(&self, cmd: &str) {
        if cmd == "usb" {
            let _ = self.props.set_prop("persist.hdc.mode", "usb");
            self.ctx
                .echo(MessageLevel::Ok, "Set device run mode successful.");
        } else if cmd == "port" || cmd.starts_with("port ") {
            if let Some(arg) = cmd.strip_prefix("port ") {
                if arg == "close" {
                    let _ = self.props.set_prop("persist.hdc.port", "0");
                    self.ctx
                        .echo(MessageLevel::Ok, "Set device run mode successful.");
                    self.ctx.finish();
                    return;
                }
                match arg.trim().parse::<u16>() {
                    Ok(p) if p > 0 => {
                        let _ = self.props.set_prop("persist.hdc.mode", "tcp");
                        let _ = self.props.set_prop("persist.hdc.port", &p.to_string());
                        self.ctx
                            .echo(MessageLevel::Ok, "Set device run mode successful.");
                    }
                    _ => {
                        self.ctx
                            .echo(MessageLevel::Fail, "Set device run mode failed");
                    }
                }
            } else {
                let _ = self.props.set_prop("persist.hdc.mode", "tcp");
                let _ = self
                    .props
                    .set_prop("persist.hdc.port", &DEFAULT_PORT.to_string());
                self.ctx
                    .echo(MessageLevel::Ok, "Set device run mode successful.");
            }
        } else {
            self.ctx
                .echo(MessageLevel::Fail, "Set device run mode failed");
        }
        self.ctx.finish();
    }
}
