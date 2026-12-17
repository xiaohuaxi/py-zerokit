from __future__ import annotations

import contextlib
import ctypes
import errno
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

from py_zerokit import file_lock

_REAL_PATH_CLS = type(Path())

_TEST_WINERROR_TO_ERRNO: dict[int, int] = {
    5: errno.EACCES,
    6: errno.EBADF,
    33: errno.EACCES,
}


def _default_fake_win_error(winerror: int) -> OSError:
    err_no = _TEST_WINERROR_TO_ERRNO.get(winerror, errno.EIO)
    exc = OSError(err_no, f"Win32 error {winerror}")
    exc.winerror = winerror  # type: ignore[attr-defined]
    return exc


class _ManagedChild:
    """Subprocess helper with bounded handshake timeouts and ResourceWarning-safe cleanup."""

    def __init__(self, code: str, *args: str) -> None:
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        env = dict(os.environ)
        env["PYTHONPATH"] = src_dir
        self.proc = subprocess.Popen(
            [sys.executable, "-c", code, *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
        )
        self._readers: list[threading.Thread] = []
        self._closed = False

    def __enter__(self) -> _ManagedChild:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if not self._closed:
            self.abort()

    def readline(self, timeout: float = 10.0) -> str:
        assert self.proc.stdout is not None
        out: list[str] = []

        def _read() -> None:
            assert self.proc.stdout is not None
            try:
                out.append(self.proc.stdout.readline())
            except ValueError:
                pass

        thread = threading.Thread(target=_read, daemon=True)
        self._readers.append(thread)
        thread.start()
        thread.join(timeout)
        if thread.is_alive():
            raise TimeoutError(f"Timed out waiting {timeout:.1f}s for child stdout line")
        return out[0].strip() if out else ""

    def send(self, text: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(text)
        self.proc.stdin.flush()

    def _join_readers_and_close_pipes(self) -> None:
        for thread in self._readers:
            thread.join(timeout=2.0)
        self._readers.clear()
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if stream is not None and not stream.closed:
                try:
                    stream.close()
                except OSError:
                    pass

    def abort(self) -> None:
        self._closed = True
        if self.proc.poll() is None:
            try:
                self.proc.kill()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass
        self._join_readers_and_close_pipes()

    def finish(self, timeout: float = 10.0) -> tuple[int, str]:
        self._closed = True
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            self.proc.stdin.close()
        stderr_out: list[str] = []

        def _read_stderr() -> None:
            assert self.proc.stderr is not None
            try:
                stderr_out.append(self.proc.stderr.read())
            except ValueError:
                pass

        err_thread = threading.Thread(target=_read_stderr, daemon=True)
        self._readers.append(err_thread)
        err_thread.start()
        try:
            rc = self.proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.abort()
            raise TimeoutError(f"Timed out waiting {timeout:.1f}s for child exit") from None
        err_thread.join(timeout=2.0)
        self._join_readers_and_close_pipes()
        return rc, (stderr_out[0] if stderr_out else "")


def _make_real_path(*args: object, **kwargs: object) -> Path:
    return _REAL_PATH_CLS(*args, **kwargs)


@contextlib.contextmanager
def _patch_win32_env(backend: file_lock._Win32Backend):
    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(file_lock.os, "name", "nt"))
        stack.enter_context(mock.patch("pathlib.Path", _make_real_path))
        stack.enter_context(mock.patch.object(file_lock, "_load_win32", return_value=backend))
        yield


def _make_fake_win32_backend(
    *,
    lock_side_effect=None,
    unlock_side_effect=None,
    overlapped_result_side_effect=None,
    handle_base: int = 1000,
    win_error=None,
):
    class _FakeOverlapped(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", ctypes.c_uint32),
            ("OffsetHigh", ctypes.c_uint32),
            ("hEvent", ctypes.c_void_p),
        ]

    state = {"last_error": 0, "lock_calls": [], "unlock_calls": [], "ov_calls": []}

    def get_last_error() -> int:
        return state["last_error"]

    def set_last_error(code: int) -> None:
        state["last_error"] = code

    def get_osfhandle(fd: int) -> int:
        return handle_base + fd

    def lock_file_ex(handle, dw_flags, dw_reserved, n_low, n_high, ov_ptr):
        ov = ov_ptr._obj
        state["lock_calls"].append(
            {
                "handle": handle,
                "dw_flags": dw_flags,
                "dw_reserved": dw_reserved,
                "n_low": n_low,
                "n_high": n_high,
                "offset": ov.Offset,
                "offset_high": ov.OffsetHigh,
                "h_event": ov.hEvent,
            }
        )
        if lock_side_effect is not None:
            return lock_side_effect(state, handle, dw_flags, dw_reserved, n_low, n_high, ov)
        return 1

    def unlock_file_ex(handle, dw_reserved, n_low, n_high, ov_ptr):
        ov = ov_ptr._obj
        state["unlock_calls"].append(
            {
                "handle": handle,
                "dw_reserved": dw_reserved,
                "n_low": n_low,
                "n_high": n_high,
                "offset": ov.Offset,
                "offset_high": ov.OffsetHigh,
                "h_event": ov.hEvent,
            }
        )
        if unlock_side_effect is not None:
            return unlock_side_effect(state, handle, dw_reserved, n_low, n_high, ov)
        return 1

    def get_overlapped_result(handle, ov_ptr, transferred_ptr, b_wait):
        ov = ov_ptr._obj
        state["ov_calls"].append(
            {
                "handle": handle,
                "offset": ov.Offset,
                "offset_high": ov.OffsetHigh,
                "b_wait": b_wait,
            }
        )
        if overlapped_result_side_effect is not None:
            return overlapped_result_side_effect(state, handle, ov, transferred_ptr._obj, b_wait)
        return 1

    backend = file_lock._Win32Backend(
        overlapped_cls=_FakeOverlapped,
        byref=ctypes.byref,
        c_uint32=ctypes.c_uint32,
        get_osfhandle=get_osfhandle,
        lock_file_ex=lock_file_ex,
        unlock_file_ex=unlock_file_ex,
        get_overlapped_result=get_overlapped_result,
        get_last_error=get_last_error,
        set_last_error=set_last_error,
        win_error=win_error if win_error is not None else _default_fake_win_error,
    )
    return backend, state


class TestFileLockCommon(unittest.TestCase):
    def test_lock_busy_is_not_oserror(self) -> None:
        self.assertFalse(issubclass(file_lock.LockBusyError, OSError))
        self.assertTrue(issubclass(file_lock.UnsafeLockFileError, OSError))

    def test_timeout_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "t.lock"
            with self.assertRaises(ValueError):
                file_lock.acquire(lock_path, blocking=False, timeout=0.1)
            with self.assertRaises(ValueError):
                with file_lock.fd_lock(0, blocking=False, timeout=0.0):
                    pass

            for bad_timeout in (-0.1, float("nan"), float("inf"), float("-inf"), True, "1"):
                with self.assertRaises(ValueError):
                    file_lock.acquire(lock_path, blocking=True, timeout=bad_timeout)  # type: ignore[arg-type]
                with self.assertRaises(ValueError):
                    with file_lock.fd_lock(0, blocking=True, timeout=bad_timeout):  # type: ignore[arg-type]
                        pass

    def test_import_is_lazy_without_fcntl_ctypes_msvcrt_or_pathlib(self) -> None:
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        code = textwrap.dedent(
            """
            import sys
            sys.path.insert(0, sys.argv[1])
            import py_zerokit.file_lock
            for mod_name in ("fcntl", "ctypes", "msvcrt", "pathlib"):
                assert mod_name not in sys.modules, f"{mod_name} eagerly imported"
            """
        )
        proc = subprocess.run(
            [sys.executable, "-S", "-c", code, src_dir],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_at_fork_hooks_registration_and_callbacks(self) -> None:
        self.assertFalse(hasattr(file_lock, "_at_fork_before"))
        self.assertFalse(hasattr(file_lock, "_at_fork_after_in_parent"))

        fake_register = mock.Mock()
        with mock.patch.object(file_lock.os, "register_at_fork", fake_register, create=True):
            file_lock._register_at_fork_hooks()
        fake_register.assert_called_once_with(
            after_in_child=file_lock._at_fork_after_in_child,
        )

        with mock.patch.object(file_lock.os, "register_at_fork", None, create=True):
            file_lock._register_at_fork_hooks()

        orig_lock = file_lock._HELD_FDS_LOCK
        orig_fds = file_lock._HELD_FDS
        test_lock = threading.Lock()
        test_fds = {99999}
        try:
            file_lock._HELD_FDS_LOCK = test_lock
            file_lock._HELD_FDS = test_fds

            # Simulate child inheriting a locked mutex and non-empty held-fd set
            test_lock.acquire()
            self.assertTrue(test_lock.locked())
            file_lock._at_fork_after_in_child()
            self.assertIsNot(file_lock._HELD_FDS_LOCK, test_lock)
            self.assertFalse(file_lock._HELD_FDS_LOCK.locked())
            self.assertIsNot(file_lock._HELD_FDS, test_fds)
            self.assertEqual(file_lock._HELD_FDS, set())
            # Parent's original set object must not be mutated
            self.assertEqual(test_fds, {99999})
        finally:
            if test_lock.locked():
                test_lock.release()
            file_lock._HELD_FDS_LOCK = orig_lock
            file_lock._HELD_FDS = orig_fds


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

    def test_nested_fd_lock_on_same_fd_rejected_and_preserves_outer_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "nested_fd.lock"
            with file_lock.acquire(lock_path, blocking=True) as lock:
                with self.assertRaises(RuntimeError) as ctx:
                    with file_lock.fd_lock(lock.fileno(), blocking=True, shared=True):
                        self.fail("nested fd_lock on FileLock fd must raise RuntimeError")
                self.assertIn("already held", str(ctx.exception))
                # Outer exclusive lock must remain intact; third-party shared & exclusive attempts fail
                with self.assertRaises(file_lock.LockBusyError):
                    file_lock.acquire(lock_path, blocking=False, shared=True)
                with self.assertRaises(file_lock.LockBusyError):
                    file_lock.acquire(lock_path, blocking=False)

            # After outer FileLock exits, third-party acquisition succeeds
            with file_lock.acquire(lock_path, blocking=False, shared=True):
                pass

            # Nested fd_lock on the same raw fd is also rejected while preserving the outer lock
            fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                with file_lock.fd_lock(fd, blocking=True):
                    with self.assertRaises(RuntimeError):
                        with file_lock.fd_lock(fd, blocking=True, shared=True):
                            self.fail("nested fd_lock on same fd must raise RuntimeError")
                    with self.assertRaises(file_lock.LockBusyError):
                        file_lock.acquire(lock_path, blocking=False, shared=True)

                # Outer fd_lock cleanly released; same fd can be locked again
                with file_lock.fd_lock(fd, blocking=False, shared=True):
                    pass
            finally:
                os.close(fd)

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

    def test_shared_locks_and_timeout_polling_on_posix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "rw.lock"
            with file_lock.acquire(lock_path, blocking=True, shared=True):
                with file_lock.acquire(lock_path, blocking=False, shared=True):
                    with self.assertRaises(file_lock.LockBusyError) as ctx:
                        file_lock.acquire(lock_path, blocking=False)
                    self.assertIn("Exclusive", str(ctx.exception))

            with file_lock.acquire(lock_path, blocking=True):
                with self.assertRaises(file_lock.LockBusyError) as ctx_sh:
                    file_lock.acquire(lock_path, blocking=False, shared=True)
                self.assertIn("Shared", str(ctx_sh.exception))

                # Timeout polling expires cleanly and closes fd
                opened_fds: list[int] = []
                real_open = os.open

                def tracking_open(path: str, flags: int, *args: int) -> int:
                    fd = real_open(path, flags, *args)
                    opened_fds.append(fd)
                    return fd

                with mock.patch.object(file_lock.os, "open", side_effect=tracking_open):
                    with self.assertRaises(file_lock.LockBusyError):
                        file_lock.acquire(lock_path, blocking=True, timeout=0.015)
                self.assertEqual(len(opened_fds), 1)
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(opened_fds[0])
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

            # Timeout polling succeeds when unlocked
            with file_lock.acquire(lock_path, blocking=True, timeout=0.05) as acquired:
                self.assertGreaterEqual(acquired.fileno(), 0)

    def test_real_multiprocess_contention_and_busy_not_caught_by_oserror(self) -> None:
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
            with _ManagedChild(holder_code, str(lock_path)) as child:
                self.assertEqual(child.readline(timeout=10.0), "LOCKED")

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
                child.send("go\n")
                self.assertEqual(child.readline(timeout=10.0), "RELEASED")

                with file_lock.acquire(lock_path, blocking=True, mode=0o640) as lock:
                    self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o640)

                rc, err = child.finish(timeout=10.0)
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
                LOCK_SH=1,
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

    def test_inherited_lock_release_in_different_pid_skips_unlock_and_held_fd_removal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "pid_guard.lock"
            real_pid = os.getpid()
            fake_child_pid = real_pid + 1

            # 1. FileLock.release() in a different PID closes fd without calling unlock_fn or _release_held_fd
            unlock_mock = mock.Mock()
            raw_fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
            file_lock._reserve_held_fd(raw_fd)
            try:
                lock = file_lock.FileLock(lock_path, raw_fd, unlock_mock)
                with mock.patch.object(file_lock.os, "getpid", return_value=fake_child_pid):
                    lock.release()
                unlock_mock.assert_not_called()
                self.assertIn(raw_fd, file_lock._HELD_FDS)
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(raw_fd)
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)
            finally:
                file_lock._release_held_fd(raw_fd)

            # 2. fd_lock() exit in a different PID skips unlock and _release_held_fd
            raw_fd2 = os.open(str(lock_path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                with mock.patch.object(
                    file_lock.os, "getpid", side_effect=[real_pid, fake_child_pid]
                ):
                    with file_lock.fd_lock(raw_fd2, blocking=False):
                        pass
                self.assertIn(raw_fd2, file_lock._HELD_FDS)
                with self.assertRaises(file_lock.LockBusyError):
                    file_lock.acquire(lock_path, blocking=False)
            finally:
                file_lock._release_held_fd(raw_fd2)
                os.close(raw_fd2)

    @unittest.skipUnless(hasattr(os, "fork"), "POSIX os.fork is required")
    def test_posix_fork_resets_held_fds_and_lock_state(self) -> None:
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        script = textwrap.dedent(
            """
            import errno
            import importlib
            import os
            from pathlib import Path
            import sys
            import traceback

            sys.path.insert(0, sys.argv[1])
            from py_zerokit import file_lock

            root = Path(sys.argv[2])
            reload_lock_path = root / "reload_before.lock"
            parent_lock_path = root / "parent.lock"
            parent_fd_lock_path = root / "parent_fd.lock"
            child_raw_path = root / "child_raw.lock"
            child_lock_path = root / "child_acquire.lock"

            # (a) importlib.reload(file_lock) and host before-fork hook using file_lock must not deadlock on fork()
            file_lock = importlib.reload(file_lock)
            file_lock = importlib.reload(file_lock)
            host_before_ran = []

            def _host_before() -> None:
                with file_lock.acquire(reload_lock_path, blocking=False):
                    host_before_ran.append(True)

            os.register_at_fork(before=_host_before)

            sys.stdout.flush()
            sys.stderr.flush()
            reload_pid = os.fork()
            if reload_pid == 0:
                try:
                    assert file_lock._HELD_FDS == set()
                    assert not file_lock._HELD_FDS_LOCK.locked()
                except BaseException:
                    traceback.print_exc()
                    os._exit(1)
                os._exit(0)

            _, reload_status = os.waitpid(reload_pid, 0)
            assert os.WIFEXITED(reload_status) and os.WEXITSTATUS(reload_status) == 0, (
                f"reload fork child exited abnormally: status={reload_status}"
            )
            assert host_before_ran == [True]

            # (b1 & c) Parent holds acquire() across fork(); child exits inherited context,
            # parent lock stays intact, and child reuses the closed fd number for new locks.
            is_child = False
            with file_lock.acquire(parent_lock_path, blocking=True) as parent_lock:
                parent_fd = parent_lock.fileno()
                assert parent_fd in file_lock._HELD_FDS

                sys.stdout.flush()
                sys.stderr.flush()
                pid = os.fork()
                if pid == 0:
                    is_child = True
                else:
                    _, status = os.waitpid(pid, 0)
                    assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, (
                        f"acquire child exited abnormally: status={status}"
                    )
                    # Parent lock state and registry must remain intact after child exited inherited context.
                    assert parent_fd in file_lock._HELD_FDS
                    try:
                        file_lock.acquire(parent_lock_path, blocking=False)
                    except file_lock.LockBusyError:
                        pass
                    else:
                        raise AssertionError("parent lock unexpectedly unlocked in parent")
                    try:
                        with file_lock.fd_lock(parent_fd, blocking=False):
                            raise AssertionError("nested fd_lock in parent should still fail")
                    except RuntimeError:
                        pass

            if is_child:
                try:
                    # Child exited inherited `with file_lock.acquire(...)` -> parent_lock.release() ran.
                    assert file_lock._HELD_FDS == set(), f"stale held fds: {file_lock._HELD_FDS!r}"
                    assert not file_lock._HELD_FDS_LOCK.locked()
                    parent_lock.release()  # idempotent
                    try:
                        os.fstat(parent_fd)
                    except OSError as exc:
                        assert exc.errno == errno.EBADF, f"unexpected errno: {exc}"
                    else:
                        raise AssertionError("inherited parent_fd should be closed in child")

                    # Parent lock must STILL be held exclusively (third-party independent fd hits LockBusyError).
                    try:
                        file_lock.acquire(parent_lock_path, blocking=False)
                    except file_lock.LockBusyError:
                        pass
                    else:
                        raise AssertionError("parent lock unexpectedly released after child FileLock exit")

                    # Reopen a fresh file so POSIX reuses the exact same fd number as parent_fd.
                    reused_fd = os.open(
                        str(child_raw_path), os.O_RDWR | os.O_CREAT, 0o600
                    )
                    try:
                        assert reused_fd == parent_fd, (
                            f"expected reused fd {parent_fd}, got {reused_fd}"
                        )
                        with file_lock.fd_lock(reused_fd, blocking=False):
                            try:
                                with file_lock.fd_lock(reused_fd, blocking=False):
                                    raise AssertionError("nested fd_lock should fail")
                            except RuntimeError:
                                pass
                    finally:
                        os.close(reused_fd)

                    # Now acquire() should also reuse parent_fd without false RuntimeError.
                    with file_lock.acquire(child_lock_path, blocking=False) as child_lock:
                        assert child_lock.fileno() == parent_fd, (
                            f"expected acquire fd {parent_fd}, got {child_lock.fileno()}"
                        )
                        try:
                            with file_lock.fd_lock(child_lock.fileno(), blocking=False):
                                raise AssertionError("nested fd_lock on child FileLock should fail")
                        except RuntimeError:
                            pass
                except BaseException:
                    traceback.print_exc()
                    os._exit(1)
                os._exit(0)

            assert parent_fd not in file_lock._HELD_FDS
            with file_lock.acquire(parent_lock_path, blocking=False) as reacquired:
                assert reacquired.fileno() >= 0

            # (b2) Parent holds fd_lock() across fork(); child normally exits inherited `with fd_lock():`
            # and must NOT unlock parent's exclusive flock.
            raw_parent_fd = os.open(str(parent_fd_lock_path), os.O_RDWR | os.O_CREAT, 0o600)
            is_fd_child = False
            try:
                with file_lock.fd_lock(raw_parent_fd, blocking=True):
                    assert raw_parent_fd in file_lock._HELD_FDS
                    sys.stdout.flush()
                    sys.stderr.flush()
                    fd_pid = os.fork()
                    if fd_pid == 0:
                        is_fd_child = True
                    else:
                        _, fd_status = os.waitpid(fd_pid, 0)
                        assert os.WIFEXITED(fd_status) and os.WEXITSTATUS(fd_status) == 0, (
                            f"fd_lock child exited abnormally: status={fd_status}"
                        )
                        assert raw_parent_fd in file_lock._HELD_FDS
                        try:
                            file_lock.acquire(parent_fd_lock_path, blocking=False)
                        except file_lock.LockBusyError:
                            pass
                        else:
                            raise AssertionError("parent fd_lock unexpectedly released in parent")

                if is_fd_child:
                    try:
                        # Inherited fd remains open (fd_lock does not close fd), and parent lock stays intact.
                        os.fstat(raw_parent_fd)
                        try:
                            file_lock.acquire(parent_fd_lock_path, blocking=False)
                        except file_lock.LockBusyError:
                            pass
                        else:
                            raise AssertionError(
                                "parent fd_lock unexpectedly released when child exited inherited with block"
                            )
                        os.close(raw_parent_fd)
                        reused_fd2 = os.open(
                            str(child_raw_path), os.O_RDWR | os.O_CREAT, 0o600
                        )
                        try:
                            assert reused_fd2 == raw_parent_fd, (
                                f"expected reused fd {raw_parent_fd}, got {reused_fd2}"
                            )
                            with file_lock.fd_lock(reused_fd2, blocking=False):
                                pass
                        finally:
                            os.close(reused_fd2)
                    except BaseException:
                        traceback.print_exc()
                        os._exit(1)
                    os._exit(0)
            finally:
                if not is_fd_child:
                    os.close(raw_parent_fd)

            assert raw_parent_fd not in file_lock._HELD_FDS
            with file_lock.acquire(parent_fd_lock_path, blocking=False) as reacquired_fd_lock:
                assert reacquired_fd_lock.fileno() >= 0
            """
        )
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "error::DeprecationWarning",
                    "-W",
                    "error::ResourceWarning",
                    "-c",
                    script,
                    src_dir,
                    tmp,
                ],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"fork test failed (rc={proc.returncode}): stderr={proc.stderr!r}",
            )


class TestFileLockWindowsMocked(unittest.TestCase):
    def test_load_win32_configures_kernel32_with_use_last_error_and_caches(self) -> None:
        fake_kernel32 = SimpleNamespace(
            LockFileEx=SimpleNamespace(),
            UnlockFileEx=SimpleNamespace(),
            GetOverlappedResult=SimpleNamespace(),
        )
        windll_mock = mock.Mock(return_value=fake_kernel32)
        fake_msvcrt = SimpleNamespace(get_osfhandle=mock.Mock())
        fake_get_last_error = mock.Mock(return_value=0)
        fake_set_last_error = mock.Mock()
        fake_win_error = mock.Mock()

        prev_backend = file_lock._WIN32_BACKEND
        file_lock._WIN32_BACKEND = None
        try:
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.dict(sys.modules, {"msvcrt": fake_msvcrt}))
                stack.enter_context(mock.patch.object(ctypes, "WinDLL", windll_mock, create=True))
                stack.enter_context(
                    mock.patch.object(ctypes, "get_last_error", fake_get_last_error, create=True)
                )
                stack.enter_context(
                    mock.patch.object(ctypes, "set_last_error", fake_set_last_error, create=True)
                )
                stack.enter_context(
                    mock.patch.object(ctypes, "WinError", fake_win_error, create=True)
                )
                backend1 = file_lock._load_win32()
                backend2 = file_lock._load_win32()

            self.assertIs(backend1, backend2)
            windll_mock.assert_called_once_with("kernel32", use_last_error=True)
            ov_cls = backend1.overlapped_cls
            ov_ptr = ctypes.POINTER(ov_cls)
            ptr_size = ctypes.sizeof(ctypes.c_void_p)
            self.assertEqual(ctypes.sizeof(ov_cls), 3 * ptr_size + 8)
            self.assertEqual(ov_cls.Internal.offset, 0)
            self.assertEqual(ov_cls.InternalHigh.offset, ptr_size)
            self.assertEqual(ov_cls.Offset.offset, 2 * ptr_size)
            self.assertEqual(ov_cls.OffsetHigh.offset, 2 * ptr_size + 4)
            self.assertEqual(ov_cls.hEvent.offset, 2 * ptr_size + 8)
            self.assertEqual(
                fake_kernel32.LockFileEx.argtypes,
                [
                    ctypes.c_void_p,
                    ctypes.c_uint32,
                    ctypes.c_uint32,
                    ctypes.c_uint32,
                    ctypes.c_uint32,
                    ov_ptr,
                ],
            )
            self.assertIs(fake_kernel32.LockFileEx.restype, ctypes.c_int)
            self.assertEqual(
                fake_kernel32.UnlockFileEx.argtypes,
                [
                    ctypes.c_void_p,
                    ctypes.c_uint32,
                    ctypes.c_uint32,
                    ctypes.c_uint32,
                    ov_ptr,
                ],
            )
            self.assertIs(fake_kernel32.UnlockFileEx.restype, ctypes.c_int)
            self.assertEqual(
                fake_kernel32.GetOverlappedResult.argtypes,
                [
                    ctypes.c_void_p,
                    ov_ptr,
                    ctypes.POINTER(ctypes.c_uint32),
                    ctypes.c_int,
                ],
            )
            self.assertIs(fake_kernel32.GetOverlappedResult.restype, ctypes.c_int)
            self.assertIs(backend1.get_osfhandle, fake_msvcrt.get_osfhandle)
            self.assertIs(backend1.get_last_error, fake_get_last_error)
            self.assertIs(backend1.set_last_error, fake_set_last_error)
            self.assertIs(backend1.win_error, fake_win_error)
        finally:
            file_lock._WIN32_BACKEND = prev_backend

    def test_high_offset_sentinel_flags_and_symmetric_unlock(self) -> None:
        backend, state = _make_fake_win32_backend()
        cases = [
            (True, False, file_lock._LOCKFILE_EXCLUSIVE_LOCK),
            (False, False, file_lock._LOCKFILE_EXCLUSIVE_LOCK | file_lock._LOCKFILE_FAIL_IMMEDIATELY),
            (True, True, 0),
            (False, True, file_lock._LOCKFILE_FAIL_IMMEDIATELY),
        ]

        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "win.lock"
            with _patch_win32_env(backend):
                for blocking, shared, expected_flags in cases:
                    state["lock_calls"].clear()
                    state["unlock_calls"].clear()

                    lock = file_lock.acquire(lock_path, blocking=blocking, shared=shared)
                    fd = lock.fileno()
                    self.assertFalse(os.get_inheritable(fd))
                    self.assertEqual(len(state["lock_calls"]), 1)
                    lcall = state["lock_calls"][0]
                    self.assertEqual(lcall["handle"], 1000 + fd)
                    self.assertEqual(lcall["dw_flags"], expected_flags)
                    self.assertEqual(lcall["dw_reserved"], 0)
                    self.assertEqual(lcall["n_low"], 1)
                    self.assertEqual(lcall["n_high"], 0)
                    self.assertEqual(lcall["offset"], 0x7FFFFFFF)
                    self.assertEqual(lcall["offset_high"], 0)
                    self.assertIsNone(lcall["h_event"])

                    with lock:
                        os.write(lock.fileno(), b"meta")

                    # Symmetric unlock with exact same handle, offset 0x7FFFFFFF, length 1
                    self.assertEqual(len(state["unlock_calls"]), 1)
                    ucall = state["unlock_calls"][0]
                    self.assertEqual(ucall["handle"], 1000 + fd)
                    self.assertEqual(ucall["dw_reserved"], 0)
                    self.assertEqual(ucall["n_low"], 1)
                    self.assertEqual(ucall["n_high"], 0)
                    self.assertEqual(ucall["offset"], 0x7FFFFFFF)
                    self.assertEqual(ucall["offset_high"], 0)
                    self.assertIsNone(ucall["h_event"])

                    # fd closed, release idempotent, file preserved
                    with self.assertRaises(OSError) as fd_ctx:
                        os.fstat(fd)
                    self.assertEqual(fd_ctx.exception.errno, errno.EBADF)
                    lock.release()
                    self.assertEqual(len(state["unlock_calls"]), 1)
                    self.assertTrue(lock_path.is_file())

    def test_exception_inside_with_unlocks_and_closes_fd(self) -> None:
        backend, state = _make_fake_win32_backend()
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "exc.lock"
            with _patch_win32_env(backend):
                lock = file_lock.acquire(lock_path, blocking=True)
                fd = lock.fileno()
                with self.assertRaises(RuntimeError):
                    with lock:
                        raise RuntimeError("boom")
            self.assertEqual(len(state["unlock_calls"]), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(fd)
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

    def test_windows_acquire_uses_0o600_regardless_of_posix_mode(self) -> None:
        backend, _state = _make_fake_win32_backend()
        observed_modes: list[int] = []
        real_open = os.open

        def recording_open(path: str, flags: int, mode: int = 0o777) -> int:
            observed_modes.append(mode)
            return real_open(path, flags, mode)

        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "ro_mode.lock"
            with _patch_win32_env(backend):
                with mock.patch.object(file_lock.os, "open", side_effect=recording_open):
                    with file_lock.acquire(lock_path, blocking=True, mode=0o400) as lock:
                        self.assertGreaterEqual(lock.fileno(), 0)
        self.assertEqual(observed_modes, [0o600])

    def test_nonblocking_lock_violation_raises_lock_busy_and_closes_fd(self) -> None:
        def busy_lock(state, *_args):
            state["last_error"] = file_lock._ERROR_LOCK_VIOLATION
            return 0

        def fake_win_error(code: int) -> OSError:
            exc = PermissionError(errno.EACCES, f"winerr {code}")
            exc.winerror = code  # type: ignore[attr-defined]
            return exc

        for win_error_fn in (None, fake_win_error):
            backend, _state = _make_fake_win32_backend(
                lock_side_effect=busy_lock, win_error=win_error_fn
            )
            with tempfile.TemporaryDirectory() as tmp:
                lock_path = Path(tmp) / "busy.lock"
                opened_fds: list[int] = []
                real_open = os.open

                def tracking_open(path: str, flags: int, *args: int) -> int:
                    fd = real_open(path, flags, *args)
                    opened_fds.append(fd)
                    return fd

                with _patch_win32_env(backend):
                    with mock.patch.object(file_lock.os, "open", side_effect=tracking_open):
                        with self.assertRaises(file_lock.LockBusyError) as ctx:
                            file_lock.acquire(lock_path, blocking=False)
                self.assertIsInstance(ctx.exception.__cause__, OSError)
                self.assertEqual(getattr(ctx.exception.__cause__, "winerror", None), 33)
                self.assertEqual(len(opened_fds), 1)
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(opened_fds[0])
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

    def test_timeout_polling_success_and_expiry_on_windows(self) -> None:
        # 1. Succeeds on 3rd attempt
        attempts = {"count": 0}

        def succeed_third(state, *_args):
            attempts["count"] += 1
            if attempts["count"] < 3:
                state["last_error"] = file_lock._ERROR_LOCK_VIOLATION
                return 0
            return 1

        backend, state = _make_fake_win32_backend(lock_side_effect=succeed_third)
        clock = {"now": 100.0}
        sleeps: list[float] = []

        def fake_monotonic() -> float:
            return clock["now"]

        def fake_sleep(secs: float) -> None:
            sleeps.append(secs)
            clock["now"] += secs

        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "poll_ok.lock"
            with _patch_win32_env(backend):
                with mock.patch.object(file_lock.time, "monotonic", side_effect=fake_monotonic):
                    with mock.patch.object(file_lock.time, "sleep", side_effect=fake_sleep):
                        with file_lock.acquire(lock_path, blocking=True, timeout=0.1) as lock:
                            self.assertGreaterEqual(lock.fileno(), 0)
            self.assertEqual(len(state["lock_calls"]), 3)
            for call in state["lock_calls"]:
                self.assertEqual(
                    call["dw_flags"],
                    file_lock._LOCKFILE_EXCLUSIVE_LOCK | file_lock._LOCKFILE_FAIL_IMMEDIATELY,
                )
            self.assertEqual(sleeps, [0.005, 0.010])
            self.assertEqual(len(state["unlock_calls"]), 1)

        # 2. Times out after deadline and closes fd
        def always_busy(state, *_args):
            state["last_error"] = file_lock._ERROR_LOCK_VIOLATION
            return 0

        backend2, state2 = _make_fake_win32_backend(lock_side_effect=always_busy)
        clock["now"] = 200.0
        sleeps.clear()
        opened_fds: list[int] = []
        real_open = os.open

        def tracking_open(path: str, flags: int, *args: int) -> int:
            fd = real_open(path, flags, *args)
            opened_fds.append(fd)
            return fd

        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "poll_timeout.lock"
            with _patch_win32_env(backend2):
                with mock.patch.object(file_lock.os, "open", side_effect=tracking_open):
                    with mock.patch.object(file_lock.time, "monotonic", side_effect=fake_monotonic):
                        with mock.patch.object(file_lock.time, "sleep", side_effect=fake_sleep):
                            with self.assertRaises(file_lock.LockBusyError):
                                file_lock.acquire(lock_path, blocking=True, timeout=0.020)
            self.assertEqual(len(state2["lock_calls"]), 3)
            self.assertEqual(len(sleeps), 3)
            for actual, expected in zip(sleeps, (0.005, 0.010, 0.005)):
                self.assertAlmostEqual(actual, expected, places=6)
            self.assertEqual(len(opened_fds), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(opened_fds[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

            # 3. timeout=0 tries once and does not sleep
            sleeps.clear()
            state2["lock_calls"].clear()
            with _patch_win32_env(backend2):
                with mock.patch.object(file_lock.time, "monotonic", side_effect=fake_monotonic):
                    with mock.patch.object(file_lock.time, "sleep", side_effect=fake_sleep):
                        with self.assertRaises(file_lock.LockBusyError):
                            file_lock.acquire(lock_path, blocking=True, timeout=0.0)
            self.assertEqual(len(state2["lock_calls"]), 1)
            self.assertEqual(sleeps, [])

            # 4. Delayed wakeup past deadline must NOT re-attempt acquisition even if lock became free
            delayed_attempts = {"count": 0}

            def busy_only_first(state, *_args):
                delayed_attempts["count"] += 1
                if delayed_attempts["count"] == 1:
                    state["last_error"] = file_lock._ERROR_LOCK_VIOLATION
                    return 0
                return 1

            backend3, state3 = _make_fake_win32_backend(lock_side_effect=busy_only_first)
            clock["now"] = 300.0
            sleeps.clear()
            opened_fds.clear()

            def delayed_sleep(secs: float) -> None:
                sleeps.append(secs)
                # Simulate scheduler stall / suspend-resume overshooting the 5 ms deadline to 105 ms
                clock["now"] += 0.105

            with _patch_win32_env(backend3):
                with mock.patch.object(file_lock.os, "open", side_effect=tracking_open):
                    with mock.patch.object(file_lock.time, "monotonic", side_effect=fake_monotonic):
                        with mock.patch.object(file_lock.time, "sleep", side_effect=delayed_sleep):
                            with self.assertRaises(file_lock.LockBusyError):
                                file_lock.acquire(lock_path, blocking=True, timeout=0.005)
            self.assertEqual(len(state3["lock_calls"]), 1)
            self.assertEqual(len(sleeps), 1)
            self.assertAlmostEqual(sleeps[0], 0.005, places=6)
            self.assertEqual(len(opened_fds), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(opened_fds[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

    def test_error_io_pending_and_unlock_errors(self) -> None:
        def pending_op(state, *_args):
            state["last_error"] = file_lock._ERROR_IO_PENDING
            return 0

        # 1. Both LockFileEx and UnlockFileEx return ERROR_IO_PENDING and succeed via GetOverlappedResult
        backend_ok, state_ok = _make_fake_win32_backend(
            lock_side_effect=pending_op,
            unlock_side_effect=pending_op,
            overlapped_result_side_effect=lambda *_args: 1,
        )
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "pending_ok.lock"
            with _patch_win32_env(backend_ok):
                with file_lock.acquire(lock_path, blocking=False) as lock:
                    self.assertGreaterEqual(lock.fileno(), 0)
            self.assertEqual(len(state_ok["ov_calls"]), 2)
            self.assertEqual(state_ok["ov_calls"][0]["offset"], 0x7FFFFFFF)
            self.assertEqual(state_ok["ov_calls"][0]["b_wait"], 1)
            self.assertEqual(state_ok["ov_calls"][1]["offset"], 0x7FFFFFFF)

        # 2. LockFileEx ERROR_IO_PENDING -> GetOverlappedResult reports ERROR_LOCK_VIOLATION and closes fd
        def ov_busy(state, *_args):
            state["last_error"] = file_lock._ERROR_LOCK_VIOLATION
            return 0

        real_open = os.open

        backend_busy, _ = _make_fake_win32_backend(
            lock_side_effect=pending_op,
            overlapped_result_side_effect=ov_busy,
        )
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "pending_busy.lock"
            opened_fds: list[int] = []

            def tracking_open(path: str, flags: int, *args: int) -> int:
                fd = real_open(path, flags, *args)
                opened_fds.append(fd)
                return fd

            with _patch_win32_env(backend_busy):
                with mock.patch.object(file_lock.os, "open", side_effect=tracking_open):
                    with self.assertRaises(file_lock.LockBusyError):
                        file_lock.acquire(lock_path, blocking=False)
            self.assertEqual(len(opened_fds), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(opened_fds[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

        # 3. Non-contention LockFileEx error propagates as OSError (not LockBusyError) and closes fd
        def invalid_handle(state, *_args):
            state["last_error"] = 6
            return 0

        backend_err, _ = _make_fake_win32_backend(lock_side_effect=invalid_handle)
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "err.lock"
            opened_fds = []

            def tracking_open_err(path: str, flags: int, *args: int) -> int:
                fd = real_open(path, flags, *args)
                opened_fds.append(fd)
                return fd

            with _patch_win32_env(backend_err):
                with mock.patch.object(file_lock.os, "open", side_effect=tracking_open_err):
                    with self.assertRaises(OSError) as ctx:
                        file_lock.acquire(lock_path, blocking=True)
            self.assertNotIsInstance(ctx.exception, file_lock.LockBusyError)
            self.assertEqual(getattr(ctx.exception, "winerror", None), 6)
            self.assertEqual(len(opened_fds), 1)
            with self.assertRaises(OSError) as fd_ctx:
                os.fstat(opened_fds[0])
            self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

        # 4. UnlockFileEx failure (direct & via ERROR_IO_PENDING) still closes fd in FileLock.release
        for unlock_se, ov_se in (
            (invalid_handle, None),
            (pending_op, invalid_handle),
        ):
            backend_uerr, _ = _make_fake_win32_backend(
                unlock_side_effect=unlock_se,
                overlapped_result_side_effect=ov_se,
            )
            with tempfile.TemporaryDirectory() as tmp:
                lock_path = Path(tmp) / "unlock_err.lock"
                with _patch_win32_env(backend_uerr):
                    lock = file_lock.acquire(lock_path, blocking=True)
                    fd = lock.fileno()
                    with self.assertRaises(OSError) as uctx:
                        lock.release()
                self.assertEqual(getattr(uctx.exception, "winerror", None), 6)
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(fd)
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

    def test_windows_hygiene_rejects_links_dirs_and_non_regular_allows_cloud_file(self) -> None:
        backend, _ = _make_fake_win32_backend()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "lock.file"
            sub = root / "subdir"
            sub.mkdir()

            with _patch_win32_env(backend):
                # Directory rejected with EISDIR
                with self.assertRaises(file_lock.UnsafeLockFileError) as dir_ctx:
                    file_lock.acquire(sub, blocking=False)
                self.assertEqual(dir_ctx.exception.errno, errno.EISDIR)
                self.assertIn("regular lock file", str(dir_ctx.exception))

                # Symlink (S_IFLNK) rejected with ELOOP
                fake_sym = SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0)
                with mock.patch.object(file_lock.os, "lstat", return_value=fake_sym):
                    with self.assertRaises(file_lock.UnsafeLockFileError) as sym_ctx:
                        file_lock.acquire(target, blocking=False)
                self.assertEqual(sym_ctx.exception.errno, errno.ELOOP)

                # NTFS junction (IO_REPARSE_TAG_MOUNT_POINT) rejected with ELOOP
                fake_junc = SimpleNamespace(
                    st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=0xA0000003
                )
                with mock.patch.object(file_lock.os, "lstat", return_value=fake_junc):
                    with self.assertRaises(file_lock.UnsafeLockFileError) as junc_ctx:
                        file_lock.acquire(target, blocking=False)
                self.assertEqual(junc_ctx.exception.errno, errno.ELOOP)

                # Pre-stat non-regular (e.g. FIFO) rejected with EINVAL
                fake_fifo = SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_reparse_tag=0)
                with mock.patch.object(file_lock.os, "lstat", return_value=fake_fifo):
                    with self.assertRaises(file_lock.UnsafeLockFileError) as fifo_ctx:
                        file_lock.acquire(target, blocking=False)
                self.assertEqual(fifo_ctx.exception.errno, errno.EINVAL)

                # Post-open fstat non-regular rejected and closes fd
                opened_fds: list[int] = []
                real_open = os.open

                def tracking_open(path: str, flags: int, *args: int) -> int:
                    fd = real_open(path, flags, *args)
                    opened_fds.append(fd)
                    return fd

                with mock.patch.object(file_lock.os, "open", side_effect=tracking_open):
                    with mock.patch.object(
                        file_lock.os,
                        "fstat",
                        return_value=SimpleNamespace(st_mode=stat.S_IFCHR | 0o600),
                    ):
                        with self.assertRaises(file_lock.UnsafeLockFileError) as chr_ctx:
                            file_lock.acquire(target, blocking=False)
                self.assertEqual(chr_ctx.exception.errno, errno.EINVAL)
                self.assertEqual(len(opened_fds), 1)
                with self.assertRaises(OSError) as fd_ctx:
                    os.fstat(opened_fds[0])
                self.assertEqual(fd_ctx.exception.errno, errno.EBADF)

                # Cloud placeholder regular file (e.g. OneDrive 0x9000001A) is allowed
                cloud_path = root / "cloud.lock"
                cloud_path.write_bytes(b"")
                fake_cloud = SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o600, st_reparse_tag=0x9000001A
                )
                with mock.patch.object(file_lock.os, "lstat", return_value=fake_cloud):
                    with file_lock.acquire(cloud_path, blocking=True) as lock:
                        self.assertGreaterEqual(lock.fileno(), 0)

    def test_windows_fd_lock_preserves_fd_and_rejects_dir_or_non_regular(self) -> None:
        backend, state = _make_fake_win32_backend()
        with tempfile.TemporaryDirectory() as tmp:
            reg_path = Path(tmp) / "reg.lock"
            fd = os.open(str(reg_path), os.O_RDWR | os.O_CREAT, 0o600)
            try:
                with _patch_win32_env(backend):
                    with file_lock.fd_lock(fd, blocking=True):
                        self.assertEqual(len(state["lock_calls"]), 1)
                        self.assertEqual(state["lock_calls"][0]["offset"], 0x7FFFFFFF)
                        self.assertEqual(state["lock_calls"][0]["n_low"], 1)
                    self.assertEqual(len(state["unlock_calls"]), 1)
                    self.assertEqual(state["unlock_calls"][0]["offset"], 0x7FFFFFFF)
                    # Caller fd stays open
                    os.fstat(fd)

                    # Directory fd rejected without calling LockFileEx
                    state["lock_calls"].clear()
                    with mock.patch.object(
                        file_lock.os,
                        "fstat",
                        return_value=SimpleNamespace(st_mode=stat.S_IFDIR | 0o755),
                    ):
                        with self.assertRaises(file_lock.UnsafeLockFileError) as dir_ctx:
                            with file_lock.fd_lock(fd, blocking=False):
                                pass
                    self.assertEqual(dir_ctx.exception.errno, errno.EISDIR)
                    self.assertEqual(state["lock_calls"], [])

                    # Non-regular fd rejected without calling LockFileEx
                    with mock.patch.object(
                        file_lock.os,
                        "fstat",
                        return_value=SimpleNamespace(st_mode=stat.S_IFIFO | 0o600),
                    ):
                        with self.assertRaises(file_lock.UnsafeLockFileError) as pipe_ctx:
                            with file_lock.fd_lock(fd, blocking=False):
                                pass
                    self.assertEqual(pipe_ctx.exception.errno, errno.EINVAL)
                    self.assertEqual(state["lock_calls"], [])

                    # Failed fd_lock above must not leave fd stuck in held registry; re-locking works
                    state["unlock_calls"].clear()
                    with file_lock.fd_lock(fd, blocking=True):
                        # Nested fd_lock on the same fd is rejected before touching Win32 LockFileEx/UnlockFileEx
                        with self.assertRaises(RuntimeError):
                            with file_lock.fd_lock(fd, blocking=True, shared=True):
                                self.fail("nested fd_lock on same fd must raise RuntimeError")
                        self.assertEqual(len(state["lock_calls"]), 1)
                        self.assertEqual(state["unlock_calls"], [])
                    self.assertEqual(len(state["unlock_calls"]), 1)

                    # Nested fd_lock on FileLock.fileno() is also rejected without unlocking outer lock
                    state["lock_calls"].clear()
                    state["unlock_calls"].clear()
                    with file_lock.acquire(reg_path, blocking=True) as lock:
                        with self.assertRaises(RuntimeError):
                            with file_lock.fd_lock(lock.fileno(), blocking=True, shared=True):
                                self.fail("nested fd_lock on FileLock fd must raise RuntimeError")
                        self.assertEqual(len(state["lock_calls"]), 1)
                        self.assertEqual(state["unlock_calls"], [])
                    self.assertEqual(len(state["unlock_calls"]), 1)
            finally:
                os.close(fd)


@unittest.skipUnless(os.name == "nt", "Native Windows LockFileEx tests")
class TestFileLockWindowsNative(unittest.TestCase):
    def test_real_multiprocess_contention_and_header_readable_under_sentinel_lock(self) -> None:
        holder_code = textwrap.dedent(
            """
            import os, sys
            from py_zerokit import file_lock

            lock = file_lock.acquire(sys.argv[1], blocking=True)
            os.lseek(lock.fileno(), 0, os.SEEK_SET)
            os.write(lock.fileno(), b"pid=child\\n")
            sys.stdout.write("LOCKED\\n")
            sys.stdout.flush()
            sys.stdin.readline()
            lock.release()
            sys.stdout.write("RELEASED\\n")
            sys.stdout.flush()
            """
        )
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "win_shared.lock"
            with _ManagedChild(holder_code, str(lock_path)) as child:
                self.assertEqual(child.readline(timeout=10.0), "LOCKED")

                # High-offset sentinel lock must NOT block reading file metadata at offset 0
                self.assertEqual(lock_path.read_bytes(), b"pid=child\n")

                # Exclusive, shared non-blocking, and finite-timeout attempts must raise LockBusyError
                with self.assertRaises(file_lock.LockBusyError):
                    file_lock.acquire(lock_path, blocking=False)
                with self.assertRaises(file_lock.LockBusyError):
                    file_lock.acquire(lock_path, blocking=False, shared=True)
                with self.assertRaises(file_lock.LockBusyError):
                    file_lock.acquire(lock_path, blocking=True, timeout=0.05)

                child.send("go\n")
                self.assertEqual(child.readline(timeout=10.0), "RELEASED")

                with file_lock.acquire(lock_path, blocking=True, timeout=2.0) as lock:
                    self.assertGreaterEqual(lock.fileno(), 0)

                rc, err = child.finish(timeout=10.0)
                self.assertEqual(rc, 0, msg=f"holder stderr={err!r}")

    def test_native_windows_shared_locks_and_directory_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_path = root / "rw.lock"
            with file_lock.acquire(lock_path, blocking=True, shared=True):
                with file_lock.acquire(lock_path, blocking=False, shared=True):
                    with self.assertRaises(file_lock.LockBusyError):
                        file_lock.acquire(lock_path, blocking=False)

            sub = root / "adir"
            sub.mkdir()
            with self.assertRaises(file_lock.UnsafeLockFileError) as ctx:
                file_lock.acquire(sub, blocking=False)
            self.assertEqual(ctx.exception.errno, errno.EISDIR)

    def test_native_windows_fd_lock_unlock_reacquire_mode_nested_and_junction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock_path = root / "fd_reacquire.lock"

            # 1. fd_lock explicitly unlocks via UnlockFileEx while keeping the caller fd open
            fd = os.open(str(lock_path), os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
            try:
                with file_lock.fd_lock(fd, blocking=True):
                    with self.assertRaises(file_lock.LockBusyError):
                        file_lock.acquire(lock_path, blocking=False)
                # Caller fd is still open; another handle must now acquire immediately
                os.fstat(fd)
                with file_lock.acquire(lock_path, blocking=False) as other:
                    self.assertGreaterEqual(other.fileno(), 0)
            finally:
                os.close(fd)

            # 2. POSIX read-only mode (0o400) must not make lock file read-only on Windows
            ro_path = root / "mode_400.lock"
            with file_lock.acquire(ro_path, blocking=True, mode=0o400):
                pass
            with file_lock.acquire(ro_path, blocking=True) as reacquired:
                self.assertGreaterEqual(reacquired.fileno(), 0)

            # 3. Nested fd_lock on FileLock.fileno() raises RuntimeError and keeps outer exclusive lock
            nested_path = root / "nested_win.lock"
            with file_lock.acquire(nested_path, blocking=True) as outer:
                with self.assertRaises(RuntimeError):
                    with file_lock.fd_lock(outer.fileno(), blocking=True, shared=True):
                        self.fail("nested fd_lock on FileLock fd must raise RuntimeError")
                with self.assertRaises(file_lock.LockBusyError):
                    file_lock.acquire(nested_path, blocking=False, shared=True)

            # 4. Native NTFS junction is rejected with ELOOP
            real_dir = root / "real_dir"
            real_dir.mkdir()
            junction = root / "lock_junction"
            mk = subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junction), str(real_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(mk.returncode, 0, msg=f"mklink /J failed: {mk.stdout!r} {mk.stderr!r}")
            with self.assertRaises(file_lock.UnsafeLockFileError) as jctx:
                file_lock.acquire(junction, blocking=False)
            self.assertEqual(jctx.exception.errno, errno.ELOOP)


if __name__ == "__main__":
    unittest.main()
