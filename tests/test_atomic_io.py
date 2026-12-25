from __future__ import annotations

import errno
import inspect
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from py_zerokit import atomic_io


def _make_win_permission_error(winerror: int | None, msg: str = "sharing violation") -> PermissionError:
    exc = PermissionError(errno.EACCES, msg)
    if winerror is not None:
        exc.winerror = winerror  # type: ignore[attr-defined]
    return exc


@unittest.skipIf(os.name == "nt", "POSIX-only atomic_io tests")
class TestAtomicIOPosix(unittest.TestCase):
    def test_write_bytes_bytearray_memoryview_and_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = root / "b.bin"
            atomic_io.atomic_write_bytes(p1, b"abc")
            self.assertEqual(p1.read_bytes(), b"abc")

            atomic_io.atomic_write_bytes(p1, bytearray(b"defg"))
            self.assertEqual(p1.read_bytes(), b"defg")

            atomic_io.atomic_write_bytes(p1, memoryview(b"hijklm")[1:5])
            self.assertEqual(p1.read_bytes(), b"ijkl")

            p2 = root / "t.txt"
            atomic_io.atomic_write_text(str(p2), "你好, world\n")
            self.assertEqual(p2.read_text(encoding="utf-8"), "你好, world\n")

            p3 = root / "latin.txt"
            atomic_io.atomic_write_text(p3, "café", encoding="latin-1", mode=0o640)
            self.assertEqual(p3.read_bytes(), "café".encode("latin-1"))
            self.assertEqual(stat.S_IMODE(p3.stat().st_mode), 0o640)

    def test_long_multibyte_utf8_filename_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            long_name = ("中" * 80) + ".txt"
            self.assertEqual(len(long_name.encode("utf-8")), 244)
            target = root / long_name
            atomic_io.atomic_write_text(target, "长文件名测试\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "长文件名测试\n")
            self.assertEqual([p.name for p in root.iterdir()], [long_name])

    def test_relative_filename_uses_cwd_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                atomic_io.atomic_write_bytes("rel.dat", b"ok")
                self.assertEqual(Path(tmp, "rel.dat").read_bytes(), b"ok")
            finally:
                os.chdir(old_cwd)

    def test_relative_path_anchored_against_concurrent_cwd_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dir_a = root / "cwd_a"
            dir_b = root / "cwd_b"
            dir_a.mkdir()
            dir_b.mkdir()
            tok_a = dir_a / "token.bin"
            tok_b = dir_b / "token.bin"
            tok_a.write_bytes(b"old-a")
            tok_b.write_bytes(b"old-b")
            old_cwd = os.getcwd()
            real_open = os.open

            # 1. CWD switches from dir_a to dir_b after parent dir_fd opens -> writes/replaces dir_a
            switched = False

            def open_with_chdir(path: str, flags: int, *args: int) -> int:
                nonlocal switched
                if (flags & os.O_CREAT) and not switched:
                    switched = True
                    os.chdir(dir_b)
                return real_open(path, flags, *args)

            os.chdir(dir_a)
            try:
                with mock.patch.object(atomic_io.os, "open", side_effect=open_with_chdir):
                    atomic_io.atomic_write_bytes("token.bin", b"new-a")
            finally:
                os.chdir(old_cwd)
            self.assertTrue(switched)
            self.assertEqual(tok_a.read_bytes(), b"new-a")
            self.assertEqual(tok_b.read_bytes(), b"old-b")
            self.assertEqual([p.name for p in dir_a.iterdir()], ["token.bin"])
            self.assertEqual([p.name for p in dir_b.iterdir()], ["token.bin"])

            # 2. CWD switches before os.replace failure -> temp file in dir_a is cleaned up cleanly
            os.chdir(dir_a)
            try:
                def chdir_and_fail_replace(_src: str, _dst: str) -> None:
                    os.chdir(dir_b)
                    raise OSError(errno.EXDEV, "simulated replace failure")

                with mock.patch.object(atomic_io.os, "replace", side_effect=chdir_and_fail_replace):
                    with self.assertRaises(OSError) as ctx_rep:
                        atomic_io.atomic_write_bytes("token.bin", b"abort-a")
            finally:
                os.chdir(old_cwd)
            self.assertEqual(ctx_rep.exception.errno, errno.EXDEV)
            self.assertEqual(tok_a.read_bytes(), b"new-a")
            self.assertEqual(tok_b.read_bytes(), b"old-b")
            self.assertEqual([p.name for p in dir_a.iterdir()], ["token.bin"])
            self.assertEqual([p.name for p in dir_b.iterdir()], ["token.bin"])

    def test_mode_ignores_umask(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prev = os.umask(0o077)
            try:
                pub = root / "pub.txt"
                atomic_io.atomic_write_bytes(pub, b"pub", mode=0o644)
                self.assertEqual(stat.S_IMODE(pub.stat().st_mode), 0o644)

                os.umask(0o000)
                priv = root / "priv.txt"
                atomic_io.atomic_write_bytes(priv, b"priv")
                self.assertEqual(stat.S_IMODE(priv.stat().st_mode), 0o600)
            finally:
                os.umask(prev)

    def test_allows_parent_directory_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            link_dir = root / "link"
            link_dir.symlink_to(real_dir)

            target = link_dir / "state.json"
            atomic_io.atomic_write_text(target, '{"ok": true}\n')
            self.assertEqual((real_dir / "state.json").read_text(encoding="utf-8"), '{"ok": true}\n')

    def test_rejects_final_symlink_dangling_and_non_regular(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real.txt"
            real.write_text("keep", encoding="utf-8")

            sym = root / "sym.txt"
            sym.symlink_to(real)
            with self.assertRaises(atomic_io.UnsafeTargetError) as ctx:
                atomic_io.atomic_write_bytes(sym, b"overwrite")
            self.assertEqual(ctx.exception.errno, errno.ELOOP)
            self.assertEqual(real.read_text(encoding="utf-8"), "keep")

            dangling = root / "dangling.txt"
            dangling.symlink_to(root / "does_not_exist.txt")
            with self.assertRaises(atomic_io.UnsafeTargetError) as ctx2:
                atomic_io.atomic_write_bytes(dangling, b"x")
            self.assertEqual(ctx2.exception.errno, errno.ELOOP)

            sub_dir = root / "subdir"
            sub_dir.mkdir()
            with self.assertRaises(atomic_io.UnsafeTargetError) as ctx3:
                atomic_io.atomic_write_bytes(sub_dir, b"x")
            self.assertEqual(ctx3.exception.errno, errno.EISDIR)

            fifo = root / "pipe"
            os.mkfifo(fifo)
            with self.assertRaises(atomic_io.UnsafeTargetError) as ctx4:
                atomic_io.atomic_write_bytes(fifo, b"x")
            self.assertEqual(ctx4.exception.errno, errno.EINVAL)

            with self.assertRaises(atomic_io.UnsafeTargetError):
                atomic_io.atomic_write_bytes(str(root / "newdir") + "/", b"x")

    def test_invalid_arguments_and_missing_parent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad_mode in (-1, 0o1000, True, "600"):
                with self.assertRaises(ValueError):
                    atomic_io.atomic_write_bytes(root / "a", b"x", mode=bad_mode)  # type: ignore[arg-type]

            with self.assertRaises(TypeError):
                atomic_io.atomic_write_bytes(b"/tmp/bad", b"x")  # type: ignore[arg-type]

            with self.assertRaises(TypeError):
                atomic_io.atomic_write_text(root / "a", b"not-str")  # type: ignore[arg-type]

            with self.assertRaises(FileNotFoundError):
                atomic_io.atomic_write_bytes(root / "missing_parent" / "a.txt", b"x")

    def test_partial_write_loop_writes_all_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "chunked.bin"
            real_write = os.write
            calls = 0

            def short_write(fd: int, buf: memoryview) -> int:
                nonlocal calls
                calls += 1
                return real_write(fd, buf[:3])

            with mock.patch.object(atomic_io.os, "write", side_effect=short_write):
                atomic_io.atomic_write_bytes(target, b"0123456789")

            self.assertGreaterEqual(calls, 4)
            self.assertEqual(target.read_bytes(), b"0123456789")

    def test_posix_replace_never_retries_on_permission_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "no_retry.bin"
            target.write_bytes(b"orig")
            replace_mock = mock.Mock(side_effect=_make_win_permission_error(32))
            sleep_mock = mock.Mock()
            with mock.patch.object(atomic_io.os, "replace", replace_mock):
                with mock.patch.object(atomic_io.time, "sleep", sleep_mock):
                    with self.assertRaises(PermissionError):
                        atomic_io.atomic_write_bytes(target, b"new")
            self.assertEqual(replace_mock.call_count, 1)
            sleep_mock.assert_not_called()
            self.assertEqual(target.read_bytes(), b"orig")
            self.assertEqual([p.name for p in root.iterdir()], ["no_retry.bin"])

    def test_failure_before_replace_cleans_up_temp_and_preserves_old(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "data.bin"
            target.write_bytes(b"original")

            opened_fds: list[int] = []
            real_open = os.open

            def tracking_open(path: str, flags: int, *args: int) -> int:
                fd = real_open(path, flags, *args)
                opened_fds.append(fd)
                return fd

            with mock.patch.object(atomic_io.os, "open", side_effect=tracking_open):
                with mock.patch.object(
                    atomic_io.os, "write", side_effect=OSError(errno.ENOSPC, "disk full")
                ):
                    with self.assertRaises(OSError):
                        atomic_io.atomic_write_bytes(target, b"new")
            self.assertEqual(len(opened_fds), 2)
            for fd in opened_fds:
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(fd)
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)
            self.assertEqual(target.read_bytes(), b"original")
            self.assertEqual([p.name for p in root.iterdir()], ["data.bin"])

            opened_fds.clear()
            with mock.patch.object(atomic_io.os, "open", side_effect=tracking_open):
                with mock.patch.object(
                    atomic_io.os, "replace", side_effect=OSError(errno.EXDEV, "cross-dev")
                ):
                    with self.assertRaises(OSError):
                        atomic_io.atomic_write_bytes(target, b"new")
            self.assertEqual(len(opened_fds), 2)
            for fd in opened_fds:
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(fd)
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)
            self.assertEqual(target.read_bytes(), b"original")
            self.assertEqual([p.name for p in root.iterdir()], ["data.bin"])

    def test_parent_dir_open_and_fsync_error_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "cfg.toml"
            real_open = os.open

            # Unsupported errno when opening parent dir -> skip dir fsync, write still succeeds
            def open_einval_for_dir(path: str, flags: int, *args: int) -> int:
                if path == str(root) and (flags & os.O_RDONLY) == os.O_RDONLY and not (flags & os.O_CREAT):
                    raise OSError(errno.EINVAL, "no dir open", path)
                return real_open(path, flags, *args)

            with mock.patch.object(atomic_io.os, "open", side_effect=open_einval_for_dir):
                atomic_io.atomic_write_bytes(target, b"v1")
            self.assertEqual(target.read_bytes(), b"v1")

            # Unsupported errno on dir fsync -> tolerated
            real_fsync = os.fsync
            fsync_calls = 0

            def fsync_dir_enotsup(fd: int) -> None:
                nonlocal fsync_calls
                fsync_calls += 1
                if fsync_calls == 2:
                    raise OSError(errno.EINVAL, "dir fsync unsupported")
                real_fsync(fd)

            with mock.patch.object(atomic_io.os, "fsync", side_effect=fsync_dir_enotsup):
                atomic_io.atomic_write_bytes(target, b"v2")
            self.assertEqual(target.read_bytes(), b"v2")

            # Real I/O error on dir fsync -> raises DirectorySyncError while new content is visible
            # and dir_fd is closed
            fsync_calls = 0
            opened_fds: list[int] = []

            def tracking_open(path: str, flags: int, *args: int) -> int:
                fd = real_open(path, flags, *args)
                opened_fds.append(fd)
                return fd

            def fsync_dir_eio(fd: int) -> None:
                nonlocal fsync_calls
                fsync_calls += 1
                if fsync_calls == 2:
                    raise OSError(errno.EIO, "input/output error")
                real_fsync(fd)

            with mock.patch.object(atomic_io.os, "open", side_effect=tracking_open):
                with mock.patch.object(atomic_io.os, "fsync", side_effect=fsync_dir_eio):
                    with self.assertRaises(atomic_io.DirectorySyncError) as ctx:
                        atomic_io.atomic_write_bytes(target, b"v3")
            self.assertEqual(ctx.exception.errno, errno.EIO)
            self.assertEqual(ctx.exception.filename, str(root))
            self.assertIsInstance(ctx.exception.__cause__, OSError)
            self.assertEqual(target.read_bytes(), b"v3")
            for fd in opened_fds:
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(fd)
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

            # EROFS, EPERM, and EBADF are NOT swallowed by _UNSUPPORTED_DIR_SYNC_ERRNOS
            self.assertNotIn(errno.EROFS, atomic_io._UNSUPPORTED_DIR_SYNC_ERRNOS)
            self.assertNotIn(errno.EPERM, atomic_io._UNSUPPORTED_DIR_SYNC_ERRNOS)
            self.assertNotIn(errno.EBADF, atomic_io._UNSUPPORTED_DIR_SYNC_ERRNOS)
            for strict_err in (errno.EROFS, errno.EPERM, errno.EBADF):
                fsync_calls = 0
                opened_fds.clear()
                payload = f"v4-{strict_err}".encode("ascii")

                def fsync_dir_strict(fd: int, err_code: int = strict_err) -> None:
                    nonlocal fsync_calls
                    fsync_calls += 1
                    if fsync_calls == 2:
                        raise OSError(err_code, "strict dir fsync error")
                    real_fsync(fd)

                with mock.patch.object(atomic_io.os, "open", side_effect=tracking_open):
                    with mock.patch.object(atomic_io.os, "fsync", side_effect=fsync_dir_strict):
                        with self.assertRaises(atomic_io.DirectorySyncError) as ctx_s:
                            atomic_io.atomic_write_bytes(target, payload)
                self.assertEqual(ctx_s.exception.errno, strict_err)
                self.assertEqual(target.read_bytes(), payload)
                self.assertEqual(len(opened_fds), 2)
                for fd in opened_fds:
                    with self.assertRaises(OSError) as fd_ctx:
                        os.fstat(fd)
                    self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

    def test_dir_fd_close_error_does_not_mask_primary_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "cfg.toml"
            real_open = os.open
            real_close = os.close
            dir_fds: list[int] = []

            def tracking_open(path: str, flags: int, *args: int) -> int:
                fd = real_open(path, flags, *args)
                if path == str(root) and (flags & os.O_RDONLY) == os.O_RDONLY and not (flags & os.O_CREAT):
                    dir_fds.append(fd)
                return fd

            def failing_dir_close(fd: int) -> None:
                if fd in dir_fds:
                    real_close(fd)
                    raise OSError(errno.EIO, "simulated dir_fd close failure")
                real_close(fd)

            with mock.patch.object(atomic_io.os, "open", side_effect=tracking_open):
                with mock.patch.object(atomic_io.os, "close", side_effect=failing_dir_close):
                    with mock.patch.object(
                        atomic_io.os, "write", side_effect=OSError(errno.ENOSPC, "disk full")
                    ):
                        with self.assertRaises(OSError) as ctx:
                            atomic_io.atomic_write_bytes(target, b"payload")
            self.assertEqual(ctx.exception.errno, errno.ENOSPC)
            self.assertEqual(len(dir_fds), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(dir_fds[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

    def test_replace_file_posix_zero_retry_and_type_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src.bin"
            dst = root / "dst.bin"
            src.write_bytes(b"new-data")
            dst.write_bytes(b"old-data")

            atomic_io.replace_file(src, dst)
            self.assertFalse(src.exists())
            self.assertEqual(dst.read_bytes(), b"new-data")

            with self.assertRaises(TypeError):
                atomic_io.replace_file(b"src", dst)  # type: ignore[arg-type]
            with self.assertRaises(TypeError):
                atomic_io.replace_file(dst, b"dst")  # type: ignore[arg-type]

            replace_mock = mock.Mock(side_effect=_make_win_permission_error(32))
            sleep_mock = mock.Mock()
            with mock.patch.object(atomic_io.os, "replace", replace_mock):
                with mock.patch.object(atomic_io.time, "sleep", sleep_mock):
                    with self.assertRaises(PermissionError):
                        atomic_io.replace_file(str(dst), str(root / "other.bin"))
            self.assertEqual(replace_mock.call_count, 1)
            sleep_mock.assert_not_called()

    def test_dir_sync_false_skips_parent_dir_sync_and_validates_bool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "fast.txt"
            real_open = os.open
            real_fsync = os.fsync
            open_paths: list[str] = []
            fsync_count = 0

            def tracking_open(path: str, flags: int, *args: int) -> int:
                open_paths.append(path)
                return real_open(path, flags, *args)

            def tracking_fsync(fd: int) -> None:
                nonlocal fsync_count
                fsync_count += 1
                real_fsync(fd)

            with mock.patch.object(atomic_io.os, "open", side_effect=tracking_open):
                with mock.patch.object(atomic_io.os, "fsync", side_effect=tracking_fsync):
                    atomic_io.atomic_write_bytes(target, b"fast-bytes", dir_sync=False)
            self.assertEqual(target.read_bytes(), b"fast-bytes")
            self.assertEqual(len(open_paths), 1)
            self.assertNotEqual(open_paths[0], str(root))
            self.assertEqual(fsync_count, 1)

            open_paths.clear()
            fsync_count = 0
            with mock.patch.object(atomic_io.os, "open", side_effect=tracking_open):
                with mock.patch.object(atomic_io.os, "fsync", side_effect=tracking_fsync):
                    atomic_io.atomic_write_text(target, "fast-text\n", dir_sync=False)
            self.assertEqual(target.read_text(encoding="utf-8"), "fast-text\n")
            self.assertEqual(len(open_paths), 1)
            self.assertEqual(fsync_count, 1)

            for bad_dir_sync in (0, 1, None, "true"):
                with self.assertRaises(TypeError):
                    atomic_io.atomic_write_bytes(target, b"x", dir_sync=bad_dir_sync)  # type: ignore[arg-type]
                with self.assertRaises(TypeError):
                    atomic_io.atomic_write_text(target, "x", dir_sync=bad_dir_sync)  # type: ignore[arg-type]

    def test_short_write_returning_zero_or_negative_raises_eio_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "short.bin"
            target.write_bytes(b"original")

            for bad_ret in (0, -1):
                opened_fds: list[int] = []
                real_open = os.open

                def tracking_open(path: str, flags: int, *args: int) -> int:
                    fd = real_open(path, flags, *args)
                    opened_fds.append(fd)
                    return fd

                with mock.patch.object(atomic_io.os, "open", side_effect=tracking_open):
                    with mock.patch.object(atomic_io.os, "write", return_value=bad_ret):
                        with self.assertRaises(OSError) as ctx:
                            atomic_io.atomic_write_bytes(target, b"new-payload")
                self.assertEqual(ctx.exception.errno, errno.EIO)
                self.assertEqual(len(opened_fds), 2)
                for fd in opened_fds:
                    with self.assertRaises(OSError) as fd_ctx:
                        os.fstat(fd)
                    self.assertEqual(fd_ctx.exception.errno, errno.EBADF)
                self.assertEqual(target.read_bytes(), b"original")
                self.assertEqual([p.name for p in root.iterdir()], ["short.bin"])

    def test_internal_atomic_write_hook_contract(self) -> None:
        sig = inspect.signature(atomic_io._atomic_write_bytes_impl)
        self.assertEqual(
            list(sig.parameters),
            ["path", "data", "mode", "dir_sync", "_open_tmp"],
        )
        self.assertEqual(sig.parameters["mode"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(sig.parameters["dir_sync"].kind, inspect.Parameter.KEYWORD_ONLY)
        self.assertEqual(sig.parameters["_open_tmp"].kind, inspect.Parameter.KEYWORD_ONLY)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "hooked.bin"
            seen_tmp: list[str] = []

            def custom_open_tmp(tmp_path: str) -> int:
                seen_tmp.append(tmp_path)
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
                fd = os.open(tmp_path, flags, 0o600)
                os.set_inheritable(fd, False)
                return fd

            fchmod_mock = mock.Mock(side_effect=AssertionError("fchmod must be skipped when mode=None"))
            with mock.patch.object(atomic_io.os, "fchmod", fchmod_mock):
                atomic_io._atomic_write_bytes_impl(
                    target,
                    b"hook-ok",
                    mode=None,
                    dir_sync=False,
                    _open_tmp=custom_open_tmp,
                )
            self.assertEqual(len(seen_tmp), 1)
            self.assertEqual(os.path.dirname(seen_tmp[0]), str(root))
            self.assertEqual(target.read_bytes(), b"hook-ok")
            fchmod_mock.assert_not_called()

            # Failure after _open_tmp returns still closes fd and cleans up temp file
            opened: list[int] = []

            def failing_hook_open(tmp_path: str) -> int:
                fd = custom_open_tmp(tmp_path)
                opened.append(fd)
                return fd

            with mock.patch.object(atomic_io.os, "write", side_effect=OSError(errno.ENOSPC, "full")):
                with self.assertRaises(OSError):
                    atomic_io._atomic_write_bytes_impl(
                        target,
                        b"fail-hook",
                        mode=None,
                        dir_sync=False,
                        _open_tmp=failing_hook_open,
                    )
            self.assertEqual(len(opened), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(opened[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)
            self.assertEqual(target.read_bytes(), b"hook-ok")
            self.assertEqual([p.name for p in root.iterdir()], ["hooked.bin"])


class TestAtomicIOWindowsMocked(unittest.TestCase):
    def test_windows_skips_fchmod_and_dir_fsync_but_keeps_file_fsync(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "state.json"
            real_open = os.open
            real_fsync = os.fsync
            open_paths: list[str] = []
            fsync_count = 0

            def tracking_open(path: str, flags: int, *args: int) -> int:
                open_paths.append(path)
                return real_open(path, flags, *args)

            def tracking_fsync(fd: int) -> None:
                nonlocal fsync_count
                fsync_count += 1
                real_fsync(fd)

            fchmod_mock = mock.Mock(side_effect=AssertionError("fchmod must not be called on Windows"))
            with mock.patch.object(atomic_io.os, "name", "nt"):
                with mock.patch.object(atomic_io.os, "open", side_effect=tracking_open):
                    with mock.patch.object(atomic_io.os, "fsync", side_effect=tracking_fsync):
                        with mock.patch.object(atomic_io.os, "fchmod", fchmod_mock, create=True):
                            atomic_io.atomic_write_text(target, '{"win": true}\n')

            self.assertEqual(target.read_text(encoding="utf-8"), '{"win": true}\n')
            self.assertEqual(len(open_paths), 1)
            self.assertNotEqual(open_paths[0], str(root))
            self.assertEqual(fsync_count, 1)
            fchmod_mock.assert_not_called()

    def test_windows_replace_retries_transient_sharing_violations_and_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "config.toml"
            target.write_bytes(b"old")
            real_replace = os.replace
            attempts = 0
            sleeps: list[float] = []

            def flaky_replace(src: str, dst: str) -> None:
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise _make_win_permission_error(32, "ERROR_SHARING_VIOLATION")
                if attempts == 2:
                    raise _make_win_permission_error(5, "ERROR_ACCESS_DENIED")
                real_replace(src, dst)

            with mock.patch.object(atomic_io.os, "name", "nt"):
                with mock.patch.object(atomic_io.os, "replace", side_effect=flaky_replace):
                    with mock.patch.object(atomic_io.time, "sleep", side_effect=sleeps.append):
                        atomic_io.atomic_write_bytes(target, b"updated")

            self.assertEqual(attempts, 3)
            self.assertEqual(sleeps, [0.005, 0.010])
            self.assertEqual(target.read_bytes(), b"updated")
            self.assertEqual([p.name for p in root.iterdir()], ["config.toml"])

            # Succeeds on the 7th (final) attempt after all 6 planned backoff sleeps (315 ms)
            attempts = 0
            sleeps.clear()

            def succeed_on_final(src: str, dst: str) -> None:
                nonlocal attempts
                attempts += 1
                if attempts <= len(atomic_io._WIN_REPLACE_RETRY_DELAYS):
                    raise _make_win_permission_error(32)
                real_replace(src, dst)

            with mock.patch.object(atomic_io.os, "name", "nt"):
                with mock.patch.object(atomic_io.os, "replace", side_effect=succeed_on_final):
                    with mock.patch.object(atomic_io.time, "sleep", side_effect=sleeps.append):
                        atomic_io.atomic_write_bytes(target, b"final-ok")

            self.assertEqual(attempts, 7)
            self.assertEqual(sleeps, list(atomic_io._WIN_REPLACE_RETRY_DELAYS))
            self.assertAlmostEqual(sum(sleeps), 0.315, places=6)
            self.assertEqual(target.read_bytes(), b"final-ok")
            self.assertEqual([p.name for p in root.iterdir()], ["config.toml"])

    def test_windows_replace_exhaustion_cleans_up_temp_and_propagates_permission_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "locked.bin"
            target.write_bytes(b"keep-me")
            sleeps: list[float] = []
            opened_fds: list[int] = []
            real_open = os.open

            def tracking_open(path: str, flags: int, *args: int) -> int:
                fd = real_open(path, flags, *args)
                opened_fds.append(fd)
                return fd

            replace_mock = mock.Mock(side_effect=_make_win_permission_error(32))
            with mock.patch.object(atomic_io.os, "name", "nt"):
                with mock.patch.object(atomic_io.os, "open", side_effect=tracking_open):
                    with mock.patch.object(atomic_io.os, "replace", replace_mock):
                        with mock.patch.object(atomic_io.time, "sleep", side_effect=sleeps.append):
                            with self.assertRaises(PermissionError) as ctx:
                                atomic_io.atomic_write_bytes(target, b"overwrite")

            self.assertEqual(getattr(ctx.exception, "winerror", None), 32)
            self.assertEqual(replace_mock.call_count, 7)
            self.assertEqual(sleeps, list(atomic_io._WIN_REPLACE_RETRY_DELAYS))
            self.assertEqual(target.read_bytes(), b"keep-me")
            self.assertEqual([p.name for p in root.iterdir()], ["locked.bin"])
            self.assertEqual(len(opened_fds), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(opened_fds[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

    def test_windows_replace_does_not_retry_other_permission_or_os_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "strict.bin"
            target.write_bytes(b"orig")

            for exc in (
                _make_win_permission_error(19, "ERROR_WRITE_PROTECT"),
                _make_win_permission_error(None, "no winerror"),
                OSError(errno.EXDEV, "cross-device"),
            ):
                replace_mock = mock.Mock(side_effect=exc)
                sleep_mock = mock.Mock()
                with mock.patch.object(atomic_io.os, "name", "nt"):
                    with mock.patch.object(atomic_io.os, "replace", replace_mock):
                        with mock.patch.object(atomic_io.time, "sleep", sleep_mock):
                            with self.assertRaises(type(exc)):
                                atomic_io.atomic_write_bytes(target, b"new")
                self.assertEqual(replace_mock.call_count, 1)
                sleep_mock.assert_not_called()
                self.assertEqual(target.read_bytes(), b"orig")
                self.assertEqual([p.name for p in root.iterdir()], ["strict.bin"])

    def test_windows_target_validation_rejects_junction_allows_cloud_placeholder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "doc.txt"

            with mock.patch.object(atomic_io.os, "name", "nt"):
                # NTFS junction rejected as UnsafeTargetError(ELOOP) without creating temp files
                fake_junc = SimpleNamespace(
                    st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=0xA0000003
                )
                with mock.patch.object(atomic_io.os, "lstat", return_value=fake_junc):
                    with self.assertRaises(atomic_io.UnsafeTargetError) as ctx:
                        atomic_io.atomic_write_bytes(target, b"x")
                self.assertEqual(ctx.exception.errno, errno.ELOOP)
                self.assertEqual(list(root.iterdir()), [])

                # OneDrive cloud placeholder regular file is allowed
                target.write_bytes(b"old")
                fake_cloud = SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o600, st_reparse_tag=0x9000001A
                )
                with mock.patch.object(atomic_io.os, "lstat", return_value=fake_cloud):
                    atomic_io.atomic_write_bytes(target, b"new-cloud")
                self.assertEqual(target.read_bytes(), b"new-cloud")

                # Missing parent directory still raises FileNotFoundError
                with self.assertRaises(FileNotFoundError):
                    atomic_io.atomic_write_bytes(root / "no_such_dir" / "a.txt", b"x")

    def test_replace_file_windows_retries_and_non_retried_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src.bin"
            dst = root / "dst.bin"
            src.write_bytes(b"v2")
            dst.write_bytes(b"v1")
            real_replace = os.replace
            attempts = 0
            sleeps: list[float] = []

            def flaky_replace(s: str, d: str) -> None:
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    raise _make_win_permission_error(5)
                if attempts == 2:
                    raise _make_win_permission_error(32)
                real_replace(s, d)

            with mock.patch.object(atomic_io.os, "name", "nt"):
                with mock.patch.object(atomic_io.os, "replace", side_effect=flaky_replace):
                    with mock.patch.object(atomic_io.time, "sleep", side_effect=sleeps.append):
                        atomic_io.replace_file(src, dst)
            self.assertEqual(attempts, 3)
            self.assertEqual(sleeps, [0.005, 0.010])
            self.assertEqual(dst.read_bytes(), b"v2")

            # Non-retried winerror fails immediately
            replace_mock = mock.Mock(side_effect=_make_win_permission_error(19))
            sleep_mock = mock.Mock()
            with mock.patch.object(atomic_io.os, "name", "nt"):
                with mock.patch.object(atomic_io.os, "replace", replace_mock):
                    with mock.patch.object(atomic_io.time, "sleep", sleep_mock):
                        with self.assertRaises(PermissionError):
                            atomic_io.replace_file(dst, root / "dst2.bin")
            self.assertEqual(replace_mock.call_count, 1)
            sleep_mock.assert_not_called()


@unittest.skipUnless(os.name == "nt", "Native Windows atomic_io tests")
class TestAtomicIOWindowsNative(unittest.TestCase):
    def test_native_windows_binary_exact_overwrite_and_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "exact.bin"
            payload = b"line1\nline2\r\n\x1aend\x00\n"
            atomic_io.atomic_write_bytes(target, payload)
            self.assertEqual(target.read_bytes(), payload)

            atomic_io.atomic_write_text(target, "hello\nworld\n")
            self.assertEqual(target.read_bytes(), b"hello\nworld\n")
            self.assertEqual([p.name for p in root.iterdir()], ["exact.bin"])

            sub = root / "adir"
            sub.mkdir()
            with self.assertRaises(atomic_io.UnsafeTargetError) as ctx:
                atomic_io.atomic_write_bytes(sub, b"x")
            self.assertEqual(ctx.exception.errno, errno.EISDIR)

            with self.assertRaises(FileNotFoundError):
                atomic_io.atomic_write_bytes(root / "missing" / "f.bin", b"x")

    def test_native_windows_junction_rejected_and_real_sharing_conflict_retries(self) -> None:
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real_dir"
            real_dir.mkdir()
            junction = root / "dir_junction"
            mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction), str(real_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(mk.returncode, 0, msg=f"mklink /J failed: {mk.stdout!r} {mk.stderr!r}")

            with self.assertRaises(atomic_io.UnsafeTargetError) as jctx:
                atomic_io.atomic_write_bytes(junction, b"x")
            self.assertEqual(jctx.exception.errno, errno.ELOOP)

            # Real open handle on target triggers a Windows sharing conflict during os.replace;
            # closing the handle after the first PermissionError verifies retry recovery.
            target = root / "contended.bin"
            target.write_bytes(b"before")
            real_replace = os.replace
            calls = 0
            conflicts = 0
            holder = open(target, "rb")
            try:
                def observe_replace(src: str, dst: str) -> None:
                    nonlocal calls, conflicts
                    calls += 1
                    try:
                        real_replace(src, dst)
                    except PermissionError as exc:
                        self.assertIn(getattr(exc, "winerror", None), (5, 32))
                        conflicts += 1
                        if not holder.closed:
                            holder.close()
                        raise

                with mock.patch.object(atomic_io.os, "replace", side_effect=observe_replace):
                    atomic_io.atomic_write_bytes(target, b"after")
            finally:
                if not holder.closed:
                    holder.close()

            self.assertGreaterEqual(conflicts, 1)
            self.assertGreaterEqual(calls, 2)
            self.assertEqual(target.read_bytes(), b"after")
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["contended.bin", "dir_junction", "real_dir"])


if __name__ == "__main__":
    unittest.main()
