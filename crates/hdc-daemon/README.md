# hdc-daemon

Pure-Rust OpenHarmony Device Connector device daemon (`HdcDaemon`) and on-device
auxiliary library equivalents.

## Features

- `HdcDaemon` / `HdcDaemonBuilder` — Async session accept loop, command gating (`persist.hdc.control.*`), task muxing
- `DaemonAuthManager` — `const.hdc.secure` / `known_hosts` enforcement, RSA-3072 verification, and 4-flight TLS 1.3 PSK server upgrade
- `providers` — Pluggable traits (`SystemPropertyProvider`, `AuthConfirmProvider`, `BmExecutor`, `FlashBackend`) with in-memory & system defaults
- `jdwp` & `forward` — `ohjpid-control` listener, `track-jpid`, and `SCM_RIGHTS` debugger FD passing for `jdwp:` / `ark:` forwarding
- `transports` — `DaemonTcpListener`, UDP discovery responder, `DaemonUartListener`, Linux FunctionFS descriptors, and OpenHarmony container bridge transport
- `daemon_aux` — `JdwpProcessRegistrar`, `CredentialServer`, `UserPermitClient`, and `SudoEnvSanitizer`
