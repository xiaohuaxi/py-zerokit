from __future__ import annotations

import errno
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from py_zerokit import atomic_io


class TestAtomicIOWindowsBoundary(unittest.TestCase):
    def test_windows_raises_not_implemented_without_side_effects(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "out.txt"
            with mock.patch.object(atomic_io.os, "name", "nt"):
                with self.assertRaises(NotImplementedError) as ctx1:
                    atomic_io.atomic_write_bytes(target, b"hello")
                self.assertIn("POSIX-only", str(ctx1.exception))
                self.assertNotIn("v0.1.0", str(ctx1.exception))
                with self.assertRaises(NotImplementedError) as ctx2:
                    atomic_io.atomic_write_text(target, "hello")
                self.assertIn("POSIX-only", str(ctx2.exception))
                self.assertNotIn("v0.1.0", str(ctx2.exception))
            self.assertFalse(target.exists())
            self.assertEqual(list(Path(tmp).iterdir()), [])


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


if __name__ == "__main__":
    unittest.main()
