# Parity with upstream `developtools_hdc`

`hdc-rs` is a pure-Rust reimplementation of OpenHarmony's `hdc` (host) and
`hdcd` (device daemon). Behaviour, wire bytes, CLI text, and process lifecycle
are aligned with the C++ reference in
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
| Wire protocol: headers, `SessionHandShake`, `TransferConfig`, `PayloadProtect`, USB/UART/channel frames, TLV, tar, LZ4, IPC | Byte-compatible | `hdc-proto` golden tests |
| Host CLI: two-phase split, 36-command registry, global options, help/verbose text, validation messages, exit codes | Byte-compatible | `translate.rs`, `parity_cli.rs`, `cpp_interop::help_text_matches_official_cpp_hdc` |
| Server: session multiplexing, auth state machine, TLS 1.3 PSK, permits, local commands, keepalive, discovery, USB hotplug, shutdown cleanup | Aligned | `server.rs`, `session.rs`, `transport/**` tests |
| Tasks: file send/recv options, sandbox, sync/timestamp/mode, install/uninstall, forward, shell, bugreport, flashd/updater | Aligned | `tasks/**`, daemon E2E |
| Daemon: mode selection, CLI, property bootstrap, privilege/developer gate, JDWP, USB FFS descriptors, UART, bridge, reboot/remount/runmode/rootrun, app/shell hardening, auth defaults | Aligned (host-testable parts) | `hdc-daemon` tests |
| Cross-binary interop: official C++ host ↔ Rust daemon, Rust client ↔ C++ server ↔ Rust daemon | Passing | `crates/hdc-cli/tests/cpp_interop.rs` |

## How parity is verified

1. **Unit and wire golden tests** — `cargo test --workspace --all-targets`.
   Protocol serializers, TLV, tar, LZ4, UART/USB framing, TLS-PSK key schedule,
   RSA-PSS/legacy signatures, CLI translation, and daemon opcode tables all have
   byte- or string-level assertions.
2. **Cross-binary interop** — `crates/hdc-cli/tests/cpp_interop.rs` drives the
   official C++ host binary against the Rust daemon (and the Rust client against
   the C++ server) for RSA-3072 auth, TLS 1.3 PSK, checkserver, shell, file
   send/recv, forwarding, and install. The tests skip automatically when the
   reference binary is absent; set `OHOS_OFFICIAL_HDC_BIN` to override its path.
3. **Differential CLI matrix** — `-h`, `-h verbose`, `version`, every command with
   missing/extra/invalid arguments, option combinations, quoting, and environment
   variables are compared byte-for-byte against the reference binary with isolated
   `HOME`/`TMPDIR` and a unique `OHOS_HDC_SERVER_PORT`.
4. **Daemon lifecycle** — mode selection (`-u/-t/-i/-b/-forkchild`), property
   bootstrap, JDWP default listener, USB FunctionFS descriptors, and graceful
   restart are covered by daemon integration tests.

Acceptance gate:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets --no-fail-fast
cargo build --release --package hdc-cli --locked
```

## Verification snapshot (2026-11-17)

- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`: clean.
- Cross-target clippy (`x86_64-unknown-linux-gnu` and `x86_64-pc-windows-msvc`) with `-D warnings`: clean, covering the platform-gated transports and daemon paths.
- `cargo test --workspace --all-targets --no-fail-fast`: **175 tests, 0 failures**
  across 13 targets, including five daemon E2E scenarios and four C++ interop cases.
- Differential CLI matrix against the official 3.2.0f binary (233 `hdc`
  invocations, isolated dirs/ports): **218 pass**; the 10 output and 3 exit
  mismatches are all attributable to the documented quirks above (`keygen`
  SIGABRT, piped-stdout buffering loss, `-l5/-l6` traces, and 3.2.0f vs 3.2.0g
  wording). `-m` and `wait` block by design. A couple of server-race cases
  occasionally time out on the reference under machine load; each passed on
  isolated rerun.
- 12 `hdcd` invocations are Rust-only because the SDK ships no reference daemon
  binary; their CLI/daemon contracts are covered by `hdcd_cli_contract.rs` and
  `daemon_startup.rs`.

## Deliberate deviations

These are documented differences, not accidental drift:

- **Reference-only crashes are not reproduced.** The 3.2.0f binary aborts
  (`SIGABRT`) after `keygen FILE`; this implementation writes both key files and
  exits 0, matching the source's intended behaviour.
- **Upstream quirks are reproduced where they affect observable behaviour.**
  For example, `-sync` records the source timestamp only with `-a` and compares
  whole seconds, because that is what the C++ does even though it makes
  `-sync` alone reject existing targets. `CMD_FORWARD_CHECK_RESULT` always
  reports success because the C++ casts the payload pointer, not the boolean.
- **OHOS-only integrations that need device services are gated or not yet
  implemented.** Desktop builds reject `-s uds` exactly like the C++ host; the
  OHOS UDS listener, HUKS-wrapped private keys, enterprise command interception,
  and statistic reporting remain future work. SELinux labelling is best-effort
  via `dlsym`; platform behaviour is isolated behind traits so device backends
  can be added without touching protocol code.
- **Windows serial (`COMx`) UART is not implemented** in this revision; it
  returns the explicit "unsupported on this platform" error. Linux/macOS UART is
  implemented and tested with mock links.
- **`-l5`/`-l6` internal trace volume may differ.** User-visible command output,
  error text, and exit codes are aligned; libuv-style `[D]` trace lines are not
  an interface guarantee.
- **Some reference stdout-buffering artifacts are not reproduced.** The C++ client
  reaches `_exit(0)` without flushing piped stdout, and `HostUpdater::ConfirmCommand`
  flush calls target stdin rather than stdout. As a result, local `spawn-sub`
  validation messages, `keygen` errors, and an unanswered `flash` prompt are
  invisible in the reference when stdout is a pipe. This implementation emits them
  normally; on an interactive terminal both binaries show the same text.
- **Tar archives skip symlinks/special entries** instead of emitting them like
  `scandir`-based C++ compression. Regular files and directories are byte
  compatible; this is a safety choice for extraction.
- **Wire strings are decoded as UTF-8 (lossily for invalid sequences).** The C++
  implementation treats them as arbitrary bytes. UTF-8 paths (the norm on
  OpenHarmony) round-trip exactly; a non-UTF-8 Linux file name is not yet
  byte-preserving across `TransferConfig`/`FileMode`.
- **Platform libc `getopt` quirks are normalised.** The macOS/BSD getopt
  permutation edge cases are handled by the same parser on every host rather
  than reproducing each libc's behaviour.

### Why the residual matrix differences are not functional gaps

The differential matrix has three sources of remaining difference:

1. **Version drift between the specification and the runnable oracle.** The
   only shipped reference host binary is `Ver: 3.2.0f`; this workspace targets
   the `master` source at `Ver: 3.2.0g`. A few diagnostics changed between them
   (for example `The port must be digit buf:` → `str:`, and the bare `tmode`
   branch). Matching the binary would mean diverging from the source this
   project advertises.
2. **Reference implementation bugs.** `keygen FILE` writes both keys and then
   aborts with `SIGABRT`; local messages printed just before `_exit(0)` are lost
   when stdout is a pipe; the flash confirmation flushes stdin instead of stdout,
   so an unanswered prompt is invisible when piped. These do not change what the
   command does — only what a redirected stdout happens to retain. Reproducing
   them would make the Rust CLI less usable for no functional gain.
3. **Internal trace output.** At `-l5`/`-l6` the C++ host prints libuv handle
   types, random channel ids, and C++ file/line tags. A Rust implementation has
   no equivalent internal objects to report; command output and exit status are
   identical.
