from __future__ import annotations

import errno
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import textwrap
from types import SimpleNamespace
import unittest
from unittest import mock

from py_zerokit import file_lock


class TestFileLockWindowsBoundary(unittest.TestCase):
    def test_lock_busy_is_not_oserror(self) -> None:
        self.assertFalse(issubclass(file_lock.LockBusyError, OSError))
        self.assertTrue(issubclass(file_lock.UnsafeLockFileError, OSError))

    def test_windows_raises_not_implemented(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "a.lock"
            with mock.patch.object(file_lock.os, "name", "nt"):
                with self.assertRaises(NotImplementedError) as ctx1:
                    file_lock.acquire(target, blocking=False)
                self.assertIn("POSIX-only", str(ctx1.exception))
                self.assertNotIn("v0.1.0", str(ctx1.exception))
                with self.assertRaises(NotImplementedError) as ctx2:
                    with file_lock.fd_lock(0, blocking=False):
                        pass
                self.assertIn("POSIX-only", str(ctx2.exception))
                self.assertNotIn("v0.1.0", str(ctx2.exception))
            self.assertFalse(target.exists())


@unittest.skipIf(os.name == "nt", "POSIX-only file_lock tests")
class TestFileLockPosix(unittest.TestCase):
    def test_acquire_context_manager_release_idempotent_and_no_unlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "daemon.lock"
            prev_umask = os.umask(0o000)
            try:
                lock = file_lock.acquire(lock_path, blocking=True)
            finally:
                os.umask(prev_umask)

            self.assertEqual(lock.path, lock_path)
            fd = lock.fileno()
            self.assertGreaterEqual(fd, 0)
            self.assertFalse(os.get_inheritable(fd))
            self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)

            with lock as entered:
                self.assertIs(entered, lock)
                self.assertTrue(lock._entered)
                os.write(entered.fileno(), b"pid=123\n")

            # After exit: released, entered flag reset, idempotent release, fileno and re-enter fail, file NOT unlinked
            self.assertFalse(lock._entered)
            lock.release()
            with self.assertRaises(ValueError):
                lock.fileno()
            with self.assertRaises(ValueError):
                with lock:
                    pass
            self.assertTrue(lock_path.is_file())
            self.assertEqual(lock_path.read_bytes(), b"pid=123\n")

    def test_nested_context_manager_raises_and_keeps_outer_lock_held(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "nested.lock"
            lock = file_lock.acquire(lock_path, blocking=True)
            with lock:
                with self.assertRaises(RuntimeError) as ctx:
                    with lock:
                        self.fail("nested with on same FileLock must raise RuntimeError")
                self.assertIn("already entered", str(ctx.exception))
                # Outer lock must still be held after nested __enter__ fails
                self.assertGreaterEqual(lock.fileno(), 0)
                with self.assertRaises(file_lock.LockBusyError):
                    file_lock.acquire(lock_path, blocking=False)

            # Exiting outer context cleanly releases the lock and resets _entered
            self.assertFalse(lock._entered)
            with self.assertRaises(ValueError):
                lock.fileno()
            with file_lock.acquire(lock_path, blocking=False) as reacquired:
                self.assertGreaterEqual(reacquired.fileno(), 0)

    def test_blocking_keyword_is_mandatory_and_mode_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "k.lock"
            with self.assertRaises(TypeError):
                file_lock.acquire(lock_path)  # type: ignore[call-arg]
            with self.assertRaises(TypeError):
                file_lock.acquire(lock_path, True)  # type: ignore[misc]
            with self.assertRaises(TypeError):
                file_lock.fd_lock(0)  # type: ignore[call-arg]

            for bad_mode in (-1, 0o1000, False, "600"):
                with self.assertRaises(ValueError):
                    file_lock.acquire(lock_path, blocking=False, mode=bad_mode)  # type: ignore[arg-type]

            with self.assertRaises(TypeError):
                file_lock.acquire(b"/tmp/bytes.lock", blocking=False)  # type: ignore[arg-type]

    def test_real_multiprocess_contention_and_busy_not_caught_by_oserror(self) -> None:
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        holder_code = textwrap.dedent(
            """
            import sys
            from py_zerokit import file_lock

            lock = file_lock.acquire(sys.argv[1], blocking=True)
            sys.stdout.write("LOCKED\\n")
            sys.stdout.flush()
            sys.stdin.readline()
            lock.release()
            sys.stdout.write("RELEASED\\n")
            sys.stdout.flush()
            """
        )
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "shared.lock"
            env = dict(os.environ)
            env["PYTHONPATH"] = src_dir
            proc = subprocess.Popen(
                [sys.executable, "-c", holder_code, str(lock_path)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env=env,
            )
            try:
                assert proc.stdout is not None and proc.stdin is not None
                ready = proc.stdout.readline().strip()
                self.assertEqual(ready, "LOCKED")

                # Must raise LockBusyError, NOT be caught by except OSError,
                # NOT alter lock file permissions when requesting a different mode,
                # and close the opened fd on failure.
                self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)
                opened_fds: list[int] = []
                real_open = os.open

                def tracking_open(path: str, flags: int, *args: int) -> int:
                    fd = real_open(path, flags, *args)
                    opened_fds.append(fd)
                    return fd

                caught_busy = False
                with mock.patch.object(file_lock.os, "open", side_effect=tracking_open):
                    try:
                        try:
                            file_lock.acquire(lock_path, blocking=False, mode=0o644)
                        except OSError as exc:
                            self.fail(f"LockBusyError must not be caught by except OSError: {exc!r}")
                    except file_lock.LockBusyError as exc:
                        caught_busy = True
                        self.assertIsInstance(exc.__cause__, OSError)
                self.assertTrue(caught_busy)
                self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)
                self.assertEqual(len(opened_fds), 1)
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(opened_fds[0])
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

                # Release child lock and verify blocking acquire succeeds
                proc.stdin.write("go\n")
                proc.stdin.flush()
                done = proc.stdout.readline().strip()
                self.assertEqual(done, "RELEASED")

                with file_lock.acquire(lock_path, blocking=True, mode=0o640) as lock:
                    self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o640)
            finally:
                if proc.stdin:
                    proc.stdin.close()
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    err = proc.stderr.read()
                    proc.stderr.close()
                else:
                    err = ""
                rc = proc.wait(timeout=5)
                self.assertEqual(rc, 0, msg=f"holder stderr={err!r}")

    def test_fd_lock_preserves_caller_fd_and_reports_busy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dir_fd1 = os.open(tmp, os.O_RDONLY)
            dir_fd2 = os.open(tmp, os.O_RDONLY)
            try:
                with file_lock.fd_lock(dir_fd1, blocking=True):
                    with self.assertRaises(file_lock.LockBusyError):
                        with file_lock.fd_lock(dir_fd2, blocking=False):
                            pass
                # After exiting context, fd is still open and lock is released
                os.fstat(dir_fd1)
                with file_lock.fd_lock(dir_fd2, blocking=False):
                    pass
            finally:
                os.close(dir_fd1)
                os.close(dir_fd2)

    def test_rejects_symlink_dir_fifo_and_wrong_owner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real = root / "real.lock"
            real.write_bytes(b"")

            sym = root / "sym.lock"
            sym.symlink_to(real)
            with self.assertRaises(file_lock.UnsafeLockFileError) as ctx1:
                file_lock.acquire(sym, blocking=False)
            self.assertEqual(ctx1.exception.errno, errno.ELOOP)

            sub = root / "adir"
            sub.mkdir()
            with self.assertRaises(file_lock.UnsafeLockFileError) as ctx2:
                file_lock.acquire(sub, blocking=False)
            self.assertEqual(ctx2.exception.errno, errno.EISDIR)

            fifo = root / "afifo"
            os.mkfifo(fifo)
            with self.assertRaises(file_lock.UnsafeLockFileError) as ctx3:
                file_lock.acquire(fifo, blocking=False)
            self.assertEqual(ctx3.exception.errno, errno.EINVAL)

            other_uid = os.geteuid() + 1
            opened_fds: list[int] = []
            real_open = os.open

            def tracking_open(path: str, flags: int, *args: int) -> int:
                fd = real_open(path, flags, *args)
                opened_fds.append(fd)
                return fd

            with mock.patch.object(file_lock.os, "open", side_effect=tracking_open):
                with mock.patch.object(file_lock.os, "geteuid", return_value=other_uid):
                    with self.assertRaises(file_lock.UnsafeLockFileError) as ctx4:
                        file_lock.acquire(real, blocking=False)
                    self.assertEqual(ctx4.exception.errno, errno.EPERM)
            self.assertEqual(len(opened_fds), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(opened_fds[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

    def test_non_contention_oserrors_propagate_unwrapped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Missing parent dir -> FileNotFoundError (not LockBusyError / UnsafeLockFileError)
            with self.assertRaises(FileNotFoundError):
                file_lock.acquire(root / "missing" / "a.lock", blocking=False)

            # Non-busy flock error (e.g. ENOLCK) propagates as OSError and closes fd
            lock_path = root / "err.lock"
            fake_fcntl = SimpleNamespace(
                LOCK_EX=2,
                LOCK_NB=4,
                LOCK_UN=8,
                flock=mock.Mock(side_effect=OSError(errno.ENOLCK, "no locks available")),
            )
            opened_fds: list[int] = []
            real_open = os.open

            def tracking_open(path: str, flags: int, *args: int) -> int:
                fd = real_open(path, flags, *args)
                opened_fds.append(fd)
                return fd

            with mock.patch.object(file_lock.os, "open", side_effect=tracking_open):
                with mock.patch.object(file_lock, "_load_fcntl", return_value=fake_fcntl):
                    with self.assertRaises(OSError) as ctx:
                        file_lock.acquire(lock_path, blocking=False)
                    self.assertNotIsInstance(ctx.exception, file_lock.LockBusyError)
                    self.assertEqual(ctx.exception.errno, errno.ENOLCK)
            self.assertEqual(len(opened_fds), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(opened_fds[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)


if __name__ == "__main__":
    unittest.main()
