# hdc-core

Pure-Rust host engine and third-party Rust SDK for OpenHarmony Device Connector
(`hdc`).

## Public SDK Entrypoints

- `HdcClient` / `HdcClientBuilder` — High-level async API backed by a local or remote `HdcServer`
- `DirectSession` — Serverless direct-to-daemon session over TCP or custom `SessionTransport`
- `HdcServer` — Full async host server supporting TCP, `nusb` USB, `UartLinkTransport`, forwarding, and subservers
- `HdcChannelClient` — Raw string command executor matching `HdcClient::ExecuteCommand`
- `crypto` — Pure-Rust RSA-3072 key management, PSS-SHA512 / OAEP-SHA1 auth, AES-256-GCM password protection, and 4-flight TLS 1.3 PSK (`Tls13PskClient` / `Tls13PskServer`)
- `tasks` — Async task state machines (`TransferTask`, `AppTask`, `ForwardTask`, `ShellTask`, `UpdaterTask`)

See the root [README.md](../../README.md) for quickstart examples.
