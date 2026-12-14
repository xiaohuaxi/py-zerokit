# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added
- `py_zerokit.toml`: consistent TOML 1.1.0 parser backed by unmodified bundled `tomli 2.4.1` across Python 3.9+, exporting `loads`, `load`, `TOMLDecodeError`, `TOML_SPEC`, and `TOMLI_VERSION`.
- `py_zerokit.atomic_io`: POSIX atomic file writes (`atomic_write_bytes`, `atomic_write_text`) with `0o600` default mode, `umask`-independent `fchmod`, parent-symlink support, final-component symlink/non-regular rejection (`UnsafeTargetError`), and parent directory `fsync` error reporting (`DirectorySyncError`).
- `py_zerokit.file_lock`: POSIX exclusive `flock` primitives (`acquire`, `FileLock`, `fd_lock`) with explicit `blocking` keyword, non-`OSError` `LockBusyError`, `O_NOFOLLOW` + regular-file/EUID checks (`UnsafeLockFileError`), and non-unlinking release semantics.
- `py_zerokit.vendor` (`py-zerokit-vendor` CLI): zero-dependency `sync` / `check` tool for module-level vendoring with deterministic SHA-256 `vendor.txt` manifests.
