# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.1] - 2026-12-25

### Fixed
- `py_zerokit.private_fs`: on Windows, accept the current process's own `TokenOwner` SID alongside `TokenUser` when `TokenOwner` is privileged (`LOCAL SYSTEM` `S-1-5-18` or `BUILTIN\Administrators` `S-1-5-32-544`), so elevated administrator processes (such as elevated terminals and GitHub Actions `windows-latest` runners) no longer reject directories and files they created via standard library APIs (`Path.mkdir()`, `tempfile.mkdtemp()`, `open()`). Non-elevated tokens (`TokenOwner == TokenUser`) still strictly accept only `TokenUser` and reject `BUILTIN\Administrators`-owned objects, non-privileged group `TokenOwner` SIDs remain fail-closed rejected, and newly created private directories/files (`mkdir_private`, `create_private_exclusive_fd`, `atomic_write_private_*`) continue writing explicit `O:<user_sid>D:P(...)` so they remain owned by `TokenUser`.

## [0.3.0] - 2026-12-25

### Added
- `py_zerokit.file_lock`: added native Windows cross-process file locking via `ctypes` `kernel32.LockFileEx` / `UnlockFileEx` using a 1-byte high-offset sentinel (`0x7FFFFFFF`) so mandatory locks do not block reading lock-file headers, with `use_last_error=True`, `ERROR_LOCK_VIOLATION` / `ERROR_IO_PENDING` handling, symlink/junction/directory rejection, POSIX-only `mode` semantics (Windows always opens with `0o600` and relies on parent NTFS ACLs), synchronous-fd scope for `fd_lock()`, nested same-fd `fd_lock()` rejection (`RuntimeError`), and optional keyword-only `shared` and `timeout` parameters on `acquire()` and `fd_lock()` (POSIX `flock` defaults unchanged).
- `py_zerokit.atomic_io`: added native Windows support with `O_BINARY` writes, file-level `fsync` (skipping POSIX-only `fchmod` and directory-fd `fsync`; access control relies on parent NTFS ACLs), symlink/junction rejection, and bounded exponential-backoff retries (up to 6 retries, 315 ms total planned sleep backoff, excluding syscall/scheduling time) for transient `os.replace()` `PermissionError` (`winerror` 5 / 32) sharing violations (POSIX path remains zero-retry).
- `py_zerokit.atomic_io`: exported public `replace_file(src, dst)` reusing the bounded Windows retry logic (POSIX zero-retry), added keyword-only `dir_sync: bool = True` to `atomic_write_bytes()` and `atomic_write_text()` (documenting that directory rename durability is POSIX-only), guarded short writes returning `<= 0` bytes with `OSError(errno.EIO, ...)`, and extracted the internal `_atomic_write_bytes_impl(..., _open_tmp=...)` hook shared with `private_fs`.
- `py_zerokit.private_fs`: added new cross-platform private filesystem primitives module (`deps=("atomic_io",)`, lazy-importing `ctypes`/`msvcrt` on Windows only) exporting `is_reparse_link`, `is_owned_by_current_user`, `is_private_path`, `chmod_private`, `verify_private_dir`, `mkdir_private`, `create_private_exclusive_fd`, `atomic_write_private_bytes`, and `atomic_write_private_text` alongside re-exported `UnsafeTargetError` and `DirectorySyncError`. Enforces POSIX `O_NOFOLLOW` + `fchmod`/`fstat` checks (never falling back to racy path-based `os.chmod`) and Windows `FILE_PERSISTENT_ACLS` verification, strict `TokenUser`-only ownership, `SE_DACL_PROTECTED` + strict ACE/SID boundary auditing, creation-time `SECURITY_ATTRIBUTES` (`O:<user_sid>D:P(...)`), two-phase HANDLE/fd cleanup, and read-only `verify_private_dir()` / `mkdir_private(..., exist_ok=True)` without implicitly re-ACLing existing directories.

## [0.2.0] - 2026-12-14

### Changed
- **Breaking** (`py_zerokit.toml`): removed implementation-specific `TOMLI_VERSION` from public exports; keep using `TOML_SPEC` (`"1.1.0"`) for the supported TOML specification version (`_tomli.__version__` and `THIRD_PARTY_NOTICES` remain available for provenance).
- **Breaking** (`py_zerokit.vendor`): disabled `argparse` option abbreviation (`allow_abbrev=False`) on the root, `sync`, and `check` parsers so abbreviated flags such as `--d`, `--m`, or `--f` are rejected with exit code `2`.
- **Contract** (`py_zerokit.file_lock`): disallowed nested `with lock:` on the same `FileLock` instance (raises `RuntimeError` while keeping the outer lock held until the outer context exits) and documented `FileLock` as a return-type handle with `acquire()` as the sole supported entry point and a private constructor signature.
- **Forward-compatibility** (`py_zerokit.vendor`): decoupled `vendor.txt` manifest syntax parsing from the local `_PUBLIC_MODULES` allowlist so older CLI versions can still verify newer cross-version manifests offline, while catching unknown-module closure errors cleanly with `ERROR:` on `stderr` and exit code `1`.

### Fixed
- `py_zerokit.atomic_io`: prevented secondary `os.close(dir_fd)` failures during exception unwinding from masking the primary exception.
- `py_zerokit.atomic_io` & `py_zerokit.file_lock`: replaced version-hardcoded `"in v0.1.0"` text in Windows `NotImplementedError` messages with version-agnostic `"is POSIX-only"`.
- Docs: added Simplified Chinese documentation (`README.zh-CN.md`) and ensured `README.md` uses PyPI-safe absolute GitHub URLs.

## [0.1.0] - 2026-12-14

### Added
- `py_zerokit.toml`: consistent TOML 1.1.0 parser backed by unmodified bundled `tomli 2.4.1` across Python 3.9+, exporting `loads`, `load`, `TOMLDecodeError`, `TOML_SPEC`, and `TOMLI_VERSION`.
- `py_zerokit.atomic_io`: POSIX atomic file writes (`atomic_write_bytes`, `atomic_write_text`) with `0o600` default mode, `umask`-independent `fchmod`, parent-symlink support, final-component symlink/non-regular rejection (`UnsafeTargetError`), and parent directory `fsync` error reporting (`DirectorySyncError`).
- `py_zerokit.file_lock`: POSIX exclusive `flock` primitives (`acquire`, `FileLock`, `fd_lock`) with explicit `blocking` keyword, non-`OSError` `LockBusyError`, `O_NOFOLLOW` + regular-file/EUID checks (`UnsafeLockFileError`), and non-unlinking release semantics.
- `py_zerokit.vendor` (`py-zerokit-vendor` CLI): zero-dependency `sync` / `check` tool for module-level vendoring with deterministic SHA-256 `vendor.txt` manifests.
