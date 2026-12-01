# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0](https://github.com/harmony-contrib/hdc-rs/releases/tag/hdc-core-v0.1.0) - 2026-12-01

### Added

- *(core,cli)* align host hdc.log rotation, Win32 UART, UDS channel, and SELinux sync

- complete upstream 3.2.0g parity across protocol, host, daemon, and CLI

- *(core)* implement host engine, TLS 1.3 PSK, transports, and SDK

### Fixed

- *(ci)* fix Windows Win32 UART ReadFile/WriteFile buffer casts and log roll collision

- *(ci)* resolve cross-platform clippy warnings across host and daemon

- *(ci)* make Windows tests pass

- *(ci)* support Windows checkout and macOS stable clippy
