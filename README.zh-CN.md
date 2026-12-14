# py-zerokit

[English](README.md) | 简体中文

零依赖 Python 3.9+ 标准库基础件（双模式：支持标准 `pip install`，也支持按模块 vendoring）。

`py-zerokit` 不仅仅是为了兼容旧版 Python 而写的垫片——它的目标是把高频复用的业务无关纯标准库基础件（既包含 `atomic_io`、`file_lock` 这类专门打磨的安全原语，也包含原样收录的工业级纯 Python 库如 `tomli`）统一收口到一处，供新旧 Python 3.9+ 项目按需安装或 vendoring。全仓严格基于 Python 3.9+ 标准库编写，且包内一律使用相对导入，每个运行时模块都可以常规安装使用，**也可以**按模块单独拷贝进零依赖项目，无需改写任何导入语句。

## 模块一览（`v0.2.0`）

| 模块 | 支持平台 | 简介 |
| --- | --- | --- |
| `py_zerokit.toml` | 全平台（Linux、macOS、Windows） | 在所有 Python 3.9+ 版本上行为一致的 TOML 1.1.0 解析器（导出 `loads`、`load`、`TOMLDecodeError`、`TOML_SPEC`），底层由原样收录的 `tomli 2.4.1` 驱动。 |
| `py_zerokit.atomic_io` | POSIX（Windows 可正常导入，调用时抛出 `NotImplementedError`） | 崩溃安全的原子文件写入（`atomic_write_bytes`、`atomic_write_text`），默认私有权限 `0o600`、不受 `umask` 影响的 `fchmod`、兼容父目录符号链接、拒绝末级路径符号链接或非普通文件（`UnsafeTargetError`），并在替换后对父目录执行 `fsync`（失败时抛出 `DirectorySyncError`）。 |
| `py_zerokit.file_lock` | POSIX（Windows 可正常导入，调用时抛出 `NotImplementedError`） | 基于 POSIX `flock` 的独占文件锁（`acquire`、`FileLock`、`fd_lock`），显式提供 `blocking` 关键字参数、非 `OSError` 子类的 `LockBusyError`、通过 `O_NOFOLLOW` 及普通文件/UID 校验防不安全锁文件（`UnsafeLockFileError`），且释放锁时永不删除锁文件。 |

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

> **关于 `TOMLDecodeError` 的说明**：请始终捕获 `py_zerokit.toml.TOMLDecodeError`（或其基类 `ValueError`）。为了避免 Python 3.9+ 不同版本之间出现 TOML 1.0 与 1.1 行为分歧，`py_zerokit.toml` 在所有 Python 版本上均使用内置的 `tomli 2.4.1`，因此 `py_zerokit.toml.TOMLDecodeError` 与标准库 `tomllib.TOMLDecodeError` 并非同一个异常类。

> **关于 `atomic_io` 目录 `fsync` 持久性的说明**：在执行 `os.replace()` 之后，`atomic_io` 会对父目录调用 `fsync` 以保障崩溃持久性。如果所在文件系统或平台不支持目录级 `fsync`（返回 `EINVAL`、`ENOSYS`、`ENOTSUP`、`EOPNOTSUPP` 或 `EISDIR`），目录同步会被安全跳过，原子替换与文件级 `fsync` 仍照常生效。对于真实的 I/O、只读文件系统或权限错误（如 `EIO`、`EROFS`、`EPERM` 或 `EBADF`），绝不会静默吞掉，而是抛出 `DirectorySyncError`（此时新文件已可见）。

> **关于 `FileLock` 构造与重入的说明**：`FileLock` 仅作为返回句柄类型导出供类型注解使用，`acquire()` 是唯一受支持的获取入口；`FileLock` 构造器签名属于私有实现，不保证跨版本兼容。对同一 `FileLock` 实例嵌套执行 `with lock:` 会抛出 `RuntimeError`，且不会提前释放外层持有的锁。

## 方式二：按模块 Vendoring（`py-zerokit-vendor`）

`py-zerokit` 内置零依赖命令行工具（`py-zerokit-vendor` / `python3 -m py_zerokit.vendor`），仅将你所需的模块、许可声明以及确定性的 `vendor.txt` 清单（记录每个文件的 SHA-256）复制到你的仓库中。`vendor.py` 自身永远不会被复制到下游项目。

### 同步所选模块

```bash
# 通过 uvx 直接运行（无需本地安装）
uvx --from "py-zerokit==0.2.0" py-zerokit-vendor sync --dest ./src/my_pkg/_vendor --modules toml,atomic_io,file_lock

# 或在已安装环境中调用
python3 -m py_zerokit.vendor sync --dest ./scripts/_vendor --modules toml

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
