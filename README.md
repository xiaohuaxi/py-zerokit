# py-zerokit

English | [简体中文](https://github.com/xiaohuaxi/py-zerokit/blob/main/README.zh-CN.md)

Zero-dependency Python 3.9+ stdlib primitives (dual-mode: `pip install` or module-level vendoring).

`py-zerokit` is not just a compatibility shim for older Python versions—it consolidates frequently reused, domain-agnostic pure-stdlib building blocks (both purpose-built safety primitives such as `atomic_io` and `file_lock`, and unmodified industrial-grade pure-Python libraries such as `tomli`) in one place for both new and legacy Python 3.9+ projects to install or vendor on demand. Written strictly against the Python 3.9+ standard library with relative imports only, every runtime module can be installed normally **or** vendored individually into a zero-dependency project without rewriting imports.

## Modules

| Module | Platform | Summary |
| --- | --- | --- |
| `py_zerokit.toml` | All (Linux, macOS, Windows) | Consistent TOML 1.1.0 parser (`loads`, `load`, `TOMLDecodeError`, `TOML_SPEC`) backed by unmodified `tomli 2.4.1` across all Python 3.9+ versions. |
| `py_zerokit.atomic_io` | All (Linux, macOS, Windows) | Crash-safe atomic file writes (`atomic_write_bytes`, `atomic_write_text`) and bounded-retry `replace_file` with POSIX private `0o600` default, `umask`-independent `fchmod`, optional parent-dir `fsync` (`dir_sync=True`, `DirectorySyncError`), short-write `EIO` guard, Windows binary-mode writes (parent NTFS ACL permissions) & bounded `os.replace` retry on transient sharing conflicts (`winerror` 5/32), and final-component symlink/junction/non-regular rejection (`UnsafeTargetError`). |
| `py_zerokit.file_lock` | All (Linux, macOS, Windows) | Process file locks (`acquire`, `FileLock`, `fd_lock`) backed by POSIX `flock` or Win32 `LockFileEx`/`UnlockFileEx` (high-offset `0x7FFFFFFF` 1-byte sentinel so lock-file headers remain readable), with explicit `blocking`, optional `shared` and `timeout`, non-`OSError` `LockBusyError`, symlink/junction/non-regular rejection (`UnsafeLockFileError`), and never unlinking lock files. |
| `py_zerokit.private_fs` | All (Linux, macOS, Windows) | Private filesystem primitives (`is_reparse_link`, `is_owned_by_current_user`, `is_private_path`, `chmod_private`, `verify_private_dir`, `mkdir_private`, `create_private_exclusive_fd`, `atomic_write_private_bytes`, `atomic_write_private_text`, re-exporting `UnsafeTargetError` and `DirectorySyncError`) enforcing POSIX `0o600`/`0o700` + `O_NOFOLLOW` or Windows `FILE_PERSISTENT_ACLS` + current-process ownership (`TokenUser`, plus privileged `TokenOwner` when elevated) + protected NTFS DACLs (`SE_DACL_PROTECTED`). |

## Mode 1: Standard `pip install`

```bash
pip install py-zerokit
```

```python
from py_zerokit import atomic_io, file_lock, private_fs, toml

cfg = toml.loads('title = "demo"\nitems = {a = 1, b = 2,}\n')
atomic_io.atomic_write_text("/tmp/state.json", "{}\n", mode=0o600)

with file_lock.acquire("/tmp/state.lock", blocking=True) as lock:
    ...

private_fs.mkdir_private("/tmp/my-app-secrets")
private_fs.atomic_write_private_text("/tmp/my-app-secrets/token.json", "{}\n")
```

> **Note on `TOMLDecodeError`**: Always catch `py_zerokit.toml.TOMLDecodeError` (or its base class `ValueError`). Because `py_zerokit.toml` uses the bundled `tomli 2.4.1` on every Python version to avoid TOML 1.0 vs 1.1 divergence across Python 3.9+, `py_zerokit.toml.TOMLDecodeError` is distinct from stdlib `tomllib.TOMLDecodeError`.

> **Note on `atomic_io` durability & Windows behavior**: On POSIX, after `os.replace()`, `atomic_io` calls `fsync` on the parent directory when `dir_sync=True` (default). Passing `dir_sync=False` skips parent-directory `fsync` while keeping file-level `fsync` and atomic replacement. On filesystems/platforms where directory `fsync` is unsupported (reporting `EINVAL`, `ENOSYS`, `ENOTSUP`, `EOPNOTSUPP`, or `EISDIR`), directory sync is gracefully skipped while atomic replacement and file-level `fsync` still apply. Genuine I/O, read-only, or permission errors (such as `EIO`, `EROFS`, `EPERM`, or `EBADF`) are never silently swallowed and raise `DirectorySyncError` (with the new file already visible). On Windows, `atomic_io` writes with `O_BINARY`, keeps file-level `fsync`, skips POSIX-only `fchmod` and directory-fd `fsync` (directory rename durability is not guaranteed on Windows and access control relies on parent directory NTFS ACLs rather than POSIX `mode`), and performs bounded short exponential-backoff retries (up to 6 retries, 315 ms total planned sleep backoff, excluding syscall/scheduling time) on transient `PermissionError` (`winerror` 5/32) during `os.replace()` / `replace_file()`.

> **Note on `private_fs` security boundaries**: `private_fs` strictly enforces single-user confidentiality and never silently degrades on filesystems without permission/ACL enforcement (raising `OSError(errno.ENOTSUP, ...)` if POSIX ignores mode bits or if a Windows volume lacks `FILE_PERSISTENT_ACLS` such as FAT32/exFAT—use `atomic_io` on non-ACL volumes). On POSIX, `private_fs` inspects effective UID (`os.geteuid()`) and classic mode bits (`0o600`/`0o700`, `(mode & 0o077) == 0`; extended macOS ACLs are not audited), uses `O_NOFOLLOW` + `fchmod`, and never falls back to racy path-based `os.chmod`. On Windows, ownership matches the current process `TokenUser` SID, plus the process's own `TokenOwner` SID only when that `TokenOwner` is `LOCAL SYSTEM` (`S-1-5-18`) or `BUILTIN\Administrators` (`S-1-5-32-544`) (so non-elevated tokens still accept only `TokenUser` and reject `BUILTIN\Administrators`-owned objects, while elevated tokens accept objects created with their default kernel owner; newly created private files and directories still write explicit `O:<user_sid>D:P(...)` so they remain owned by `TokenUser`), `is_private_path()` / `verify_private_dir()` require `SE_DACL_PROTECTED` and allow only `TokenUser`, `LOCAL SYSTEM` (`S-1-5-18`), and `BUILTIN\Administrators` (`S-1-5-32-544`) with fail-closed `INHERIT_ONLY_ACE` auditing, `verify_private_dir()` and `mkdir_private(..., exist_ok=True)` never re-ACL existing directories, and `atomic_write_private_*` creates private temp files from birth without modifying broad-permission parent directories (note that a broad-permission parent still cannot stop same-directory writers from deleting/replacing entries, and temp-file cleanup on failure is best-effort).

> **Note on `FileLock` construction, re-entry & Windows contract**: `FileLock` is exported as a return-type handle for type annotations only—`acquire()` is the sole supported entry point, and the `FileLock` constructor signature is private and not guaranteed to remain compatible across versions. Re-entering the same `FileLock` instance with nested `with lock:`—or calling `fd_lock()` on a descriptor already held by `acquire()` or an outer `fd_lock()`—raises `RuntimeError` while keeping the outer lock held. `mode` controls permissions on POSIX only (validated on Windows for API parity, where files are created with `0o600` and access control relies on parent NTFS ACLs). On Windows, `LockFileEx` locks a 1-byte sentinel at offset `0x7FFFFFFF` (avoiding `msvcrt.locking` pitfalls and leaving file headers readable), `fd_lock()` supports standard synchronous regular file descriptors only (not `FILE_FLAG_OVERLAPPED` handles), and directory descriptors are rejected—callers needing directory-level mutual exclusion on Windows should lock a regular sidecar lock file instead.

## Mode 2: Module-Level Vendoring (`py-zerokit-vendor`)

`py-zerokit` ships a zero-dependency CLI (`py-zerokit-vendor` / `python3 -m py_zerokit.vendor`) that copies only the requested modules, license notices, and a deterministic `vendor.txt` manifest (SHA-256 per file) into your repository. `vendor.py` itself is never copied into downstream projects.

### Sync selected modules

```bash
# Via uvx (no local install required)
uvx --from "py-zerokit==0.3.1" py-zerokit-vendor sync --dest ./src/my_pkg/_vendor --modules toml,atomic_io,file_lock,private_fs

# Or in an installed environment
python3 -m py_zerokit.vendor sync --dest ./scripts/_vendor --modules toml

# Refresh an existing _vendor directory using modules listed in vendor.txt
py-zerokit-vendor sync --dest ./src/my_pkg/_vendor --refresh
```

### Verify vendored files (offline drift & integrity check)

```bash
py-zerokit-vendor check --dest ./src/my_pkg/_vendor
```

`check` verifies every SHA-256 entry in `vendor.txt`, flags missing files and unexpected files under `<dest>/py_zerokit/` (ignoring `__pycache__` / `.pyc`), and when run with the same `py-zerokit` version also verifies byte-for-byte agreement with the upstream module closure. Note that `vendor.txt` is intended for drift and integrity verification in CI/reviews, not as an independent cryptographic trust root against someone modifying both code and manifest in the same commit.

### Importing vendored modules

- **Inside a Python package** (`src/my_pkg/_vendor/py_zerokit/`):
  ```python
  from ._vendor.py_zerokit import atomic_io, file_lock, private_fs, toml
  ```
  Remember to include non-`.py` metadata in `pyproject.toml`:
  ```toml
  [tool.setuptools.package-data]
  "my_pkg._vendor" = ["vendor.txt"]
  "my_pkg._vendor.py_zerokit" = ["LICENSE", "THIRD_PARTY_NOTICES", "py.typed"]
  "my_pkg._vendor.py_zerokit._tomli" = ["LICENSE", "py.typed"]
  ```

- **Next to a standalone script** (`scripts/_vendor/py_zerokit/`):
  ```python
  from _vendor.py_zerokit import toml
  ```
  (If the script can also be imported as a package module, branch on `if __package__:`.) Avoid mutating `sys.path` or sharing symlinks across independently distributed script directories.

## License

MIT License. See [LICENSE](https://github.com/xiaohuaxi/py-zerokit/blob/main/LICENSE) and [THIRD_PARTY_NOTICES](https://github.com/xiaohuaxi/py-zerokit/blob/main/THIRD_PARTY_NOTICES) (for unmodified `tomli 2.4.1`, MIT License).
