# py-zerokit

[English](README.md) | 简体中文

零依赖 Python 3.9+ 标准库基础件（双模式：支持标准 `pip install`，也支持按模块 vendoring）。

`py-zerokit` 不仅仅是为了兼容旧版 Python 而写的垫片——它的目标是把高频复用的业务无关纯标准库基础件（既包含 `atomic_io`、`file_lock` 这类专门打磨的安全原语，也包含原样收录的工业级纯 Python 库如 `tomli`）统一收口到一处，供新旧 Python 3.9+ 项目按需安装或 vendoring。全仓严格基于 Python 3.9+ 标准库编写，且包内一律使用相对导入，每个运行时模块都可以常规安装使用，**也可以**按模块单独拷贝进零依赖项目，无需改写任何导入语句。

## 模块一览

| 模块 | 支持平台 | 简介 |
| --- | --- | --- |
| `py_zerokit.toml` | 全平台（Linux、macOS、Windows） | 在所有 Python 3.9+ 版本上行为一致的 TOML 1.1.0 解析器（导出 `loads`、`load`、`TOMLDecodeError`、`TOML_SPEC`），底层由原样收录的 `tomli 2.4.1` 驱动。 |
| `py_zerokit.atomic_io` | 全平台（Linux、macOS、Windows） | 崩溃安全的原子文件写入（`atomic_write_bytes`、`atomic_write_text`）与有界重试替换（`replace_file`）；POSIX 下默认私有权限 `0o600`、提供不受 `umask` 影响的 `fchmod`、可选父目录 `fsync`（`dir_sync=True`，失败抛出 `DirectorySyncError`）与短写 `EIO` 保护；Windows 下以 `O_BINARY` 写入（访问控制依赖父目录 NTFS ACL）并对瞬态 `os.replace` 共享冲突（`winerror` 5/32）做有界短退避重试；拒绝末级符号链接/NTFS 联接点或非普通文件（`UnsafeTargetError`）。 |
| `py_zerokit.file_lock` | 全平台（Linux、macOS、Windows） | 跨进程文件锁（`acquire`、`FileLock`、`fd_lock`），POSIX 使用 `flock`，Windows 使用 Win32 `LockFileEx`/`UnlockFileEx`（锁定高偏移 `0x7FFFFFFF` 1 字节哨兵，不阻塞其他进程读取锁文件头部），支持显式 `blocking`、可选 `shared` 与 `timeout`、非 `OSError` 子类的 `LockBusyError`、符号链接/联接点/非普通文件校验（`UnsafeLockFileError`），且释放锁时永不删除锁文件。 |
| `py_zerokit.private_fs`（`main` 未发布） | 全平台（Linux、macOS、Windows） | 私有文件系统原语（`is_reparse_link`、`is_owned_by_current_user`、`is_private_path`、`chmod_private`、`verify_private_dir`、`mkdir_private`、`create_private_exclusive_fd`、`atomic_write_private_bytes`、`atomic_write_private_text`，重导出 `UnsafeTargetError` 与 `DirectorySyncError`），在 POSIX 强制 `0o600`/`0o700` 与 `O_NOFOLLOW`，在 Windows 强制 `FILE_PERSISTENT_ACLS`、严格 `TokenUser` 属主与受保护 NTFS DACL（`SE_DACL_PROTECTED`）。 |

## 方式一：标准 `pip install`

```bash
pip install py-zerokit
```

```python
from py_zerokit import atomic_io, file_lock, toml

cfg = toml.loads('title = "demo"\nitems = {a = 1, b = 2,}\n')
atomic_io.atomic_write_text("/tmp/state.json", "{}\n", mode=0o600)

with file_lock.acquire("/tmp/state.lock", blocking=True) as lock:
    ...
```

### 使用 `main` 分支未发布模块（`private_fs`）

`py_zerokit.private_fs` 当前位于 `main` 分支（尚未包含在 PyPI `0.2.0` 中）。请先从 `main` 源码检出安装：

```bash
python3 -m pip install -e .
```

```python
from py_zerokit import private_fs

private_fs.mkdir_private("/tmp/my-app-secrets")
private_fs.atomic_write_private_text("/tmp/my-app-secrets/token.json", "{}\n")
```

> **关于 `TOMLDecodeError` 的说明**：请始终捕获 `py_zerokit.toml.TOMLDecodeError`（或其基类 `ValueError`）。为了避免 Python 3.9+ 不同版本之间出现 TOML 1.0 与 1.1 行为分歧，`py_zerokit.toml` 在所有 Python 版本上均使用内置的 `tomli 2.4.1`，因此 `py_zerokit.toml.TOMLDecodeError` 与标准库 `tomllib.TOMLDecodeError` 并非同一个异常类。

> **关于 `atomic_io` 持久性与 Windows 行为的说明**：在 POSIX 上，执行 `os.replace()` 之后，默认（`dir_sync=True`）会对父目录调用 `fsync` 以保障崩溃持久性；传入 `dir_sync=False` 可跳过父目录 `fsync`（仍保留文件级 `fsync` 与原子替换）。如果所在文件系统或平台不支持目录级 `fsync`（返回 `EINVAL`、`ENOSYS`、`ENOTSUP`、`EOPNOTSUPP` 或 `EISDIR`），目录同步会被安全跳过，原子替换与文件级 `fsync` 仍照常生效。对于真实的 I/O、只读文件系统或权限错误（如 `EIO`、`EROFS`、`EPERM` 或 `EBADF`），绝不会静默吞掉，而是抛出 `DirectorySyncError`（此时新文件已可见）。在 Windows 上，`atomic_io` 以 `O_BINARY` 二进制模式写入、保留文件级 `fsync`、跳过 POSIX 专属的 `fchmod` 与目录 fd `fsync`（Windows 不保证目录重命名持久性，且访问控制依赖父目录 NTFS ACL 而非 POSIX `mode`），并在 `os.replace()` / `replace_file()` 遇到杀软/索引器导致的瞬态 `PermissionError`（`winerror` 5/32）时执行有界短指数退避重试（最多 6 次，计划休眠退避时间合计 315 ms，不含系统调用与调度耗时）。

> **关于 `private_fs` 安全边界的说明**：`private_fs` 严格保障单用户保密性，绝不在不支持权限/ACL 强制的文件系统上静默降级（POSIX 忽略权限位或 Windows 卷缺少 `FILE_PERSISTENT_ACLS` 如 FAT32/exFAT 时均抛出 `OSError(errno.ENOTSUP, ...)`；非 ACL 卷请改用 `atomic_io`）。在 POSIX 上仅校验有效 UID（`os.geteuid()`）与传统模式位（`0o600`/`0o700`，`(mode & 0o077) == 0`，不审计 macOS 扩展 ACL），使用 `O_NOFOLLOW` + `fchmod` 且绝不回退到存在竞态的按路径 `os.chmod`。在 Windows 上属主严格匹配 `TokenUser` SID（不将 `TokenOwner` / `BUILTIN\Administrators` 视为等价），`is_private_path()` / `verify_private_dir()` 要求 `SE_DACL_PROTECTED` 且仅放行 `TokenUser`、`LOCAL SYSTEM`（`S-1-5-18`）与 `BUILTIN\Administrators`（`S-1-5-32-544`），对 `INHERIT_ONLY_ACE` 采用 fail-closed 审计；`verify_private_dir()` 与 `mkdir_private(..., exist_ok=True)` 绝不修改既有目录 ACL；`atomic_write_private_*` 在诞生瞬间即赋予临时文件私有权限而不改写宽权限父目录（但宽权限父目录仍无法阻止同目录写者删除/替换目录项，且失败后的临时文件清理为尽力而为）。

> **关于 `FileLock` 构造、重入与 Windows 契约的说明**：`FileLock` 仅作为返回句柄类型导出供类型注解使用，`acquire()` 是唯一受支持的获取入口；`FileLock` 构造器签名属于私有实现，不保证跨版本兼容。对同一 `FileLock` 实例嵌套执行 `with lock:`，或在已由 `acquire()` 或外层 `fd_lock()` 持锁的同一文件描述符上嵌套调用 `fd_lock()`，均会抛出 `RuntimeError` 且不会提前释放外层持有的锁。`mode` 权限控制仅适用于 POSIX（Windows 保留参数校验但固定以 `0o600` 创建文件，访问控制依赖父目录 NTFS ACL）。在 Windows 上，`LockFileEx` 锁定偏移 `0x7FFFFFFF` 处的 1 字节哨兵（规避 `msvcrt.locking` 缺陷且不阻塞读取锁文件头部），`fd_lock()` 仅支持普通同步常规文件描述符（不支持 `FILE_FLAG_OVERLAPPED` 异步句柄），且不支持对目录句柄加锁——如需目录级互斥，请由上层改锁常规 sidecar 锁文件。

## 方式二：按模块 Vendoring（`py-zerokit-vendor`）

`py-zerokit` 内置零依赖命令行工具（`py-zerokit-vendor` / `python3 -m py_zerokit.vendor`），仅将你所需的模块、许可声明以及确定性的 `vendor.txt` 清单（记录每个文件的 SHA-256）复制到你的仓库中。`vendor.py` 自身永远不会被复制到下游项目。

### 同步所选模块

```bash
# 通过 uvx 同步已发布的 v0.2.0 模块（无需本地安装）
uvx --from "py-zerokit==0.2.0" py-zerokit-vendor sync --dest ./src/my_pkg/_vendor --modules toml,atomic_io,file_lock

# 或从 main 源码检出先执行 `python3 -m pip install -e .`（或设置 PYTHONPATH=src）后调用
python3 -m py_zerokit.vendor sync --dest ./src/my_pkg/_vendor --modules toml,atomic_io,file_lock,private_fs

# 根据现有 vendor.txt 中的模块列表刷新 _vendor 目录
py-zerokit-vendor sync --dest ./src/my_pkg/_vendor --refresh
```

### 校验已同步文件（离线漂移与完整性检查）

```bash
py-zerokit-vendor check --dest ./src/my_pkg/_vendor
```

`check` 会逐条校验 `vendor.txt` 中的 SHA-256 哈希，报告 `<dest>/py_zerokit/` 下缺失的文件或多余的未声明文件（忽略 `__pycache__` / `.pyc`）；当运行环境的 `py-zerokit` 版本与清单一致时，还会核对与上游模块闭包的逐字节一致性。请注意，`vendor.txt` 用于在 CI 和代码审查中检测漂移与完整性，而非抵御同一提交中同时篡改代码与清单的独立密码学信任根。

### 导入已同步模块

- **在 Python 包内部使用**（`src/my_pkg/_vendor/py_zerokit/`）：
  ```python
  from ._vendor.py_zerokit import atomic_io, file_lock, toml
  ```
  请在 `pyproject.toml` 中一并打包非 `.py` 元数据文件：
  ```toml
  [tool.setuptools.package-data]
  "my_pkg._vendor" = ["vendor.txt"]
  "my_pkg._vendor.py_zerokit" = ["LICENSE", "THIRD_PARTY_NOTICES", "py.typed"]
  "my_pkg._vendor.py_zerokit._tomli" = ["LICENSE", "py.typed"]
  ```

- **在独立脚本同级目录使用**（`scripts/_vendor/py_zerokit/`）：
  ```python
  from _vendor.py_zerokit import toml
  ```
  （如果该脚本同时可能作为包模块被导入，可按 `if __package__:` 分支处理。）请避免修改 `sys.path`，也不要在各自独立分发的脚本目录间共享符号链接。

## 许可证

采用 MIT License。详见 [LICENSE](LICENSE) 与 [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES)（包含原样收录的 `tomli 2.4.1`，同样为 MIT License）。
