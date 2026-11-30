# Parity with upstream `developtools_hdc`

`hdc-rs` is a pure-Rust reimplementation of OpenHarmony's `hdc` (host) and
`hdcd` (device daemon). Behaviour, wire bytes, CLI text, runtime logging,
transports, and on-device system integrations are aligned with the C++ reference in
[`openharmony/developtools_hdc`](https://github.com/openharmony/developtools_hdc).

## Reference versions

| Artifact | Version | Use |
|---|---|---|
| Upstream C++ source (`master`) | `HDC_VERSION_NUMBER = 0x30200600` (`Ver: 3.2.0g`) | Primary specification |
| DevEco Studio SDK `hdc` binary | `Ver: 3.2.0f` | Secondary black-box oracle and interop peer |
| This workspace | `Ver: 3.2.0g` (`0x30200600`) | Target |

Where source and the shipped 3.2.0f binary differ because of version drift
(for example `The port must be digit str:` vs `buf:`), the Rust code follows the
C++ source, which matches the version this workspace advertises.

## Coverage

| Subsystem | Status | Evidence |
|---|---|---|
| Wire protocol: headers, `SessionHandShake`, `TransferConfig`, `PayloadProtect`, USB/UART/channel frames, TLV, tar (including safe relative symlinks), LZ4, IPC | Byte-compatible | `hdc-proto` golden & symlink tar tests |
| Host CLI: two-phase split, 36-command registry, global options, `-e` pullup forwarding, `-s uds` (`--features ohos`), help/verbose text, validation messages, exit codes | Byte-compatible | `translate.rs`, `parity_cli.rs`, `cpp_interop::help_text_matches_official_cpp_hdc` |
| Server & Logging: session multiplexing, `hdc.log` / `.hdc.cache.log` / `hdc-%Y%m%d-%H%M%S%03d.log.tgz` 100 MiB & startup rotation, `OHOS_HDC_LOG_LIMIT`, `-L` subserver logs, TCP + UDS listeners, RSA-3072 + TLS 1.3 PSK, permits, keepalive, LAN discovery, USB hotplug | Aligned | `server.rs`, `logging.rs`, `session.rs`, `parity_cli.rs` |
| Transports: TCP, USB (`nusb` cross-platform + Linux FunctionFS), UART (Unix `termios` + Windows `Win32` Overlapped `\\.\COMx` & `COM1..=COM256` discovery, `,baud` parsing), Emulator Bridge | Aligned | `transport/usb.rs`, `transport/uart.rs`, `transports/**` |
| Tasks: `file send/recv` (`-a`, `-sync`, `-z`, `-m` DAC + `security.selinux` xattr, `-b` multi-user sandbox), `install`/`uninstall`/`sideload` (4 GiB limit + `/data/updater` OTA staging), `fport`/`rport`, PTY `shell`, `bugreport`, streaming `flashd`/`updater` | Aligned | `tasks/**`, `app.rs`, `flashd.rs`, daemon E2E |
| Daemon (`hdcd`): `libbegetutil.z.so` live `GetParameter`/`SetParameter` (`param` fallback), `/system/bin/hdcd_user_permit` UI confirmation, `/system/bin/bm` execution, `/dev/block/by-name/*` flashing/erasing/formatting, `libhilog.so` `HiLogPrint`, `libselinux.so.1` contexts, `CredentialServer` UDS, enterprise `persist.hdc.validation_status` | Aligned | `providers.rs`, `auth.rs`, `platform.rs`, `daemon_startup.rs`, `hdcd_cli_contract.rs` |
| Cross-binary interop: official C++ host ↔ Rust daemon, Rust client ↔ C++ server ↔ Rust daemon | Passing | `crates/hdc-cli/tests/cpp_interop.rs` |

## How parity is verified

1. **Unit and wire golden tests** — `cargo test --workspace --all-targets`.
   Protocol serializers, TLV, tar (regular files, directories, and relative symlinks),
   LZ4, UART/USB framing, TLS-PSK key schedule, RSA-PSS/legacy signatures, `hdc.log`
   rotation, CLI translation, and daemon opcode tables all have byte- or string-level
   assertions.
2. **Cross-binary interop** — `crates/hdc-cli/tests/cpp_interop.rs` drives the
   official C++ host binary against the Rust daemon (and the Rust client against
   the C++ server) for RSA-3072 auth, TLS 1.3 PSK, checkserver, shell, file
   send/recv, forwarding, and install. The tests skip automatically when the
   reference binary is absent; set `OHOS_OFFICIAL_HDC_BIN` to override its path.
3. **Differential CLI matrix** — `-h`, `-h verbose`, `version`, every command with
   missing/extra/invalid arguments, option combinations, quoting, and environment
   variables are compared byte-for-byte against the reference binary with isolated
   `HOME`/`TMPDIR` and a unique `OHOS_HDC_SERVER_PORT`.
4. **Daemon lifecycle & device integration** — mode selection (`-u/-t/-i/-b/-forkchild`),
   live property bootstrap, JDWP default listener, USB FunctionFS descriptors,
   credential UDS listener, enterprise connect validation, and graceful restart are
   covered by daemon integration tests.

Acceptance gate:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets --no-fail-fast
cargo build --release --package hdc-cli --locked
```

## Design choices & safety boundaries

- **Zero compile-time C/C++/OpenSSL FFI dependencies.** Host builds link no C
  crypto or USB libraries. On OpenHarmony Linux devices, `hdcd` binds optional
  system shared libraries (`libbegetutil.z.so`, `libselinux.so.1`, `libhilog.so`)
  lazily at runtime via `dlopen`/`dlsym`, falling back gracefully when absent so
  the exact same crate graph builds and runs on macOS, Linux, and Windows.
- **Reference-only crashes are not reproduced.** The 3.2.0f binary aborts
  (`SIGABRT`) after `keygen FILE`; this implementation writes both key files and
  exits 0, matching the source's intended behaviour.
- **Upstream quirks are reproduced where they affect observable behaviour.**
  For example, `-sync` records the source timestamp only with `-a` and compares
  whole seconds, because that is what the C++ does even though it makes
  `-sync` alone reject existing targets. `CMD_FORWARD_CHECK_RESULT` always
  reports success because the C++ casts the payload pointer, not the boolean.
- **Tar symlinks enforce archive containment.** `TypeFlag::SoftLink` entries
  inside directory `install` tars round-trip when their link target stays within
  the archive root; absolute or `..`-escaping symlinks are rejected on both
  compression and extraction to prevent symlink-escape attacks.
- **`-l5`/`-l6` internal trace volume may differ.** User-visible command output,
  error text, `hdc.log` lifecycle, and exit codes are aligned; internal libuv
  handle debug strings are not an interface guarantee.
