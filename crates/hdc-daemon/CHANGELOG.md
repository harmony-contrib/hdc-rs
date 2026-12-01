# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/harmony-contrib/hdc-rs/releases/tag/hdc-daemon-v0.1.0) - 2026-12-01

### Added

- *(daemon)* align real-device begetutil props, auth UI, streaming flashd, bm, and HiLog

- complete upstream 3.2.0g parity across protocol, host, daemon, and CLI

- *(daemon)* implement pure-Rust hdcd daemon, JDWP, and providers

### Fixed

- *(ci)* fix hex literal grouping in Linux hilog bridge

- *(ci)* fix Windows Win32 UART ReadFile/WriteFile buffer casts and log roll collision

- *(ci)* resolve cross-platform clippy warnings across host and daemon

- *(ci)* make Windows tests pass

- *(ci)* support Windows checkout and macOS stable clippy

### Other

- add E2E SDK/transport suite, CLI contracts, and C++ interop tests
