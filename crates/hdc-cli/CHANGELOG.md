# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/harmony-contrib/hdc-rs/releases/tag/hdc-cli-v0.1.0) - 2026-12-01

### Added

- *(daemon)* align real-device begetutil props, auth UI, streaming flashd, bm, and HiLog

- *(core,cli)* align host hdc.log rotation, Win32 UART, UDS channel, and SELinux sync

- complete upstream 3.2.0g parity across protocol, host, daemon, and CLI

- *(cli)* implement hdc, hdc-rs, and hdcd binaries

### Fixed

- *(ci)* resolve cross-platform clippy warnings across host and daemon

- *(ci)* make Windows tests pass

### Other

- add E2E SDK/transport suite, CLI contracts, and C++ interop tests
