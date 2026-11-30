# hdc-rs

A 100% pure-Rust reimplementation of **hdc** (OpenHarmony Device Connector) and
**hdcd**, organized as a composable multi-crate Cargo workspace with zero
C/C++/OpenSSL FFI dependencies.

Built for both drop-in CLI usage (`hdc`, `hdc-rs`, `hdcd`) and programmatic
third-party integration (`HdcClient` via server or serverless `DirectSession`),
wire-compatible with upstream `developtools_hdc` (`Ver: 3.2.0g` / `0x30200600`).

## Installation

Install prebuilt binaries with [cargo-binstall](https://github.com/cargo-bins/cargo-binstall):

```sh
cargo binstall hdc-cli
hdc --version
```

The CLI crate is `hdc-cli`; it installs `hdc`, `hdc-rs`, and `hdcd` (standalone
device daemon for testing and embedded environments).

To build from source:

```sh
cargo install hdc-cli --locked
```

## CLI Usage

`hdc` and `hdc-rs` implement the standard OpenHarmony Device Connector CLI flags,
global options, stdout/stderr routing, and server lifecycle:

```sh
hdc -h [verbose]                        # Print help / full verbose command & env var reference
hdc -v / version                        # Print Ver: 3.2.0g
hdc start [-r]                          # Start (or restart) background HDC server
hdc kill [-r]                           # Stop (or restart) HDC server
hdc checkserver                         # Compare client and server versions
hdc list targets [-v]                   # List connected TCP / USB / UART devices
hdc tconn <ip:port|COMx,baud> [-remove] # Connect / disconnect target daemon
hdc shell [-b bundlename] [command...]  # Run shell command or interactive raw TTY session
hdc file send [-a|-sync|-z|-m|-b pkg] <local> <remote>
hdc file recv [-a|-sync|-z|-m|-b pkg] <remote> <local>
hdc install [-r|-s|-w|-u|-p|-g] <src...>
hdc uninstall [-k|-s|-n|-m|-v|-u] <package>
hdc fport <localnode> <remotenode>      # Forward host -> device (tcp, localabstract, localfilesystem, dev, jdwp, ark)
hdc rport <remotenode> <localnode>      # Reverse forward device -> host
hdc fport ls / fport rm <taskstr>       # List / remove forwarding rules
hdc jpid / track-jpid [-a|-p]           # Inspect debuggable JDWP / ArkTS processes
hdc bugreport [file] / hilog [-h|parse] / keygen <file>
hdc target mount / target boot / smode [-r] / tmode <usb|port [p]|port close>
hdc update / flash [-f] / erase [-f] / format [-f] / sideload
```

Run the standalone pure-Rust daemon for testing or custom Linux/OpenHarmony hosts:

```sh
hdcd --tcp-addr 127.0.0.1:8710 --auth --auth-permit allow-forever --print-addr
```

## Third-Party Rust SDK

Add `hdc-core` (and `hdc-proto` / `hdc-daemon` if needed) to your project:

```toml
[dependencies]
hdc-core = "0.1"
tokio = { version = "1", features = ["full"] }
```

### Connect via Host Server (`HdcClient`)

```rust,no_run
use hdc_core::{HdcClient, TransferOptions, InstallOptions};
use std::path::{Path, PathBuf};

#[tokio::main]
async fn main() -> hdc_core::Result<()> {
    let client = HdcClient::builder()
        .server_addr("127.0.0.1:8710")
        .target("192.168.1.50:8710")
        .auto_start_server(true)
        .build();

    let targets = client.list_targets_verbose().await?;
    println!("targets: {targets:?}");

    let out = client.shell("uname -a").await?;
    println!("{out}");

    client
        .send_file(
            Path::new("./app.bin"),
            "/data/local/tmp/app.bin",
            &TransferOptions { compress_lz4: true, ..Default::default() },
        )
        .await?;

    client.forward("tcp:18080", "tcp:8080").await?;
    client.install(&[PathBuf::from("./entry.hap")], &InstallOptions { replace: true, ..Default::default() }).await?;
    Ok(())
}
```

### Serverless Direct Connection (`DirectSession`)

Talk directly to an `hdcd` endpoint without spawning an `HdcServer` process:

```rust,no_run
use hdc_core::{DirectSession, TransferOptions};
use std::path::Path;

#[tokio::main]
async fn main() -> hdc_core::Result<()> {
    let session = DirectSession::connect_tcp("127.0.0.1:8710", None).await?;
    let echo = session.shell("echo direct").await?;
    println!("{echo}");
    session.recv_file("/etc/os-release", Path::new("./os-release"), &TransferOptions::default()).await?;
    session.shutdown();
    Ok(())
}
```

### Embed or Customize the Device Daemon (`HdcDaemon`)

```rust,no_run
use hdc_daemon::{HdcDaemon, MemoryPropertyStore, StaticAuthConfirm, UserPermit};
use std::sync::Arc;

#[tokio::main]
async fn main() -> hdc_core::Result<()> {
    let daemon = HdcDaemon::builder()
        .tcp_bind_addr("127.0.0.1:0".parse().unwrap())
        .properties(Arc::new(MemoryPropertyStore::new().with_secure(true)))
        .auth_confirm(Arc::new(StaticAuthConfirm::new(UserPermit::AllowOnce)))
        .build();

    let (bound, handle) = daemon.start_tcp_listener().await?;
    println!("listening on {bound}");
    let _ = handle.await;
    Ok(())
}
```

## Architecture

A four-crate workspace following a clean protocol / host-engine / daemon / CLI split:

| Crate | Purpose |
| --- | --- |
| [`hdc-proto`](crates/hdc-proto) | Pure wire types, enums (`HdcCommand`, `AuthType`, `ConnType`), 10-byte `PayloadHead` framing, 64-byte `TransferPayload` prefixes, `SerialStruct` TLV codec (`SessionHandShake`, `PayloadProtect`, `TransferConfig`), TLS-PSK identity/wire records, `ChannelHandShake`, `JsMsgHeader`, `CredentialMessage`, and pure-Rust LZ4 chunk compression. |
| [`hdc-core`](crates/hdc-core) | Host session engine, RSA-3072 PKCS#8/PSS-SHA512 authentication, pure-Rust TLS 1.3 PSK (`TLS_PSK_WITH_AES_128_GCM_SHA256`) engine, TCP/USB (`nusb` + `MockUsbTransport`)/UART transports, host task state machines (`TransferTask`, `AppTask`, `ForwardTask`, `ShellTask`, `BugreportTask`, `UpdaterTask`), `HdcServer`, `HdcChannelClient`, and public `HdcClient` / `DirectSession` SDK. |
| [`hdc-daemon`](crates/hdc-daemon) | Async device daemon (`HdcDaemon`), pluggable platform providers (`SystemPropertyProvider`, `AuthConfirmProvider`, `BmExecutor`, `FlashBackend`), daemon auth state machine, PTY shell execution, `JdwpRegistry` (`SCM_RIGHTS` FD passing), TCP/USB-FFS/UART/Bridge listeners, and auxiliary tools (`CredentialServer`, `JdwpProcessRegistrar`, `UserPermitClient`, `SudoEnvSanitizer`). |
| [`hdc-cli`](crates/hdc-cli) | Command-line frontend (`hdc`, `hdc-rs`) with two-phase option/command splitting, `.HDCServer.pid`/`.HDCServer.info` locking & `[E002116]` conflict inspection, subserver lifecycle, plus the standalone `hdcd` daemon binary. |

## Environment Variables

- `OHOS_HDC_SERVER_PORT` — Server TCP listen port (`1..=65535`, default `8710`)
- `OHOS_HDC_ENCRYPT_CHANNEL` — Set to `1` to negotiate TLS 1.3 PSK (`AUTH_SSL_TLS_PSK`) over TCP
- `OHOS_HDC_HEARTBEAT` — Set to `1` to disable session heartbeats
- `OHOS_HDC_LOG_LEVEL` — Log verbosity (`0..=6`; takes priority over `-l` when pulling up background server)
- `OHOS_HDC_CMD_RECORD` — Set to `1` to record server commands to timestamped logs in temp dir (`hdc_cmd/`)
- `OHOS_HDC_LOG_LIMIT` — Archive count threshold for `hdc-*.log.tgz` rotation cleanup (default `30`, 100 MiB roll, 3 GiB cap)
- `OHOS_HDC_SUBSERVER_LOG_FILE` — Max subserver log file count (`hdc-subserver-*.log`, `0..=20`)
- `OHOS_HDC_UDS_PATH` — Override Unix domain socket path when compiled with `--features ohos` (`-s uds`, default `/data/hdc/hdc_debug/hdc_server`)

## Parity with upstream

See [docs/PARITY.md](docs/PARITY.md) for the reference versions, verification
method, byte-level/cross-binary test coverage, and the small set of documented
platform deviations.

## License

Apache-2.0 — see [LICENSE](LICENSE).
