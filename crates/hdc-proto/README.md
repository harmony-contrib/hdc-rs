# hdc-proto

Pure-Rust wire protocol, framing, and serialization primitives for the
OpenHarmony Device Connector (`hdc` / `hdcd`, `Ver: 3.2.0g` / `0x30200600`).

## Modules

- `constants` — Wire versions, buffer limits, command strings, magic headers, and TLS-PSK labels
- `enums` — `HdcCommand`, `AuthType`, `AuthVerifyType`, `ConnType`, `ConnStatus`, `TransferFileType`, forwarding node types
- `headers` — 10-byte `PayloadHead`, 64-byte `TransferPayload`, `FeatureFlagsUnion`, `ChannelHandShake`, and channel payload helpers
- `serial_struct` — C++-compatible protobuf-style wire codec for `SessionHandShake`, `PayloadProtect`, `TransferConfig`, `FileMode`, `HeartbeatMsg`
- `tlv` — Key/value `TlvBuf` and `StringTlvMap` codecs (`ShellExecuteTag`, `SessionHandShake::buf`)
- `tls_psk` — TLS 1.3 PSK wire identity & inner encrypted packet header (`0x5A5A` magic + nonce + record)
- `lz4` — Size-prefixed LZ4 block compression/decompression via `lz4_flex`
- `ipc` — `JsMsgHeader` (`ohjpid-control` JDWP registration) and `CredentialMessage`
- `error_codes` — Canonical `[E00xxxx]` errors and path/bundle safety checks
