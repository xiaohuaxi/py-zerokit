from __future__ import annotations

import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

import py_zerokit
from py_zerokit import vendor


class TestVendorCLI(unittest.TestCase):
    def _run_cli(self, *args: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
            rc = vendor.main(list(args))
        return rc, out.getvalue(), err.getvalue()

    def test_sync_subset_atomic_io_omits_tomli_and_vendor_py(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "_vendor"
            rc, out, err = self._run_cli("sync", "--dest", str(dest), "--modules", "atomic_io")
            self.assertEqual(rc, 0, msg=err)
            self.assertIn("atomic_io", out)

            self.assertTrue((dest / "__init__.py").is_file())
            self.assertTrue((dest / "vendor.txt").is_file())
            pkg = dest / "py_zerokit"
            self.assertTrue((pkg / "atomic_io.py").is_file())
            self.assertTrue((pkg / "__init__.py").is_file())
            self.assertTrue((pkg / "LICENSE").is_file())
            self.assertTrue((pkg / "py.typed").is_file())
            self.assertFalse((pkg / "vendor.py").exists())
            self.assertFalse((pkg / "private_fs.py").exists())
            self.assertFalse((pkg / "THIRD_PARTY_NOTICES").exists())
            self.assertFalse((pkg / "_tomli").exists())

            manifest = (dest / "vendor.txt").read_text(encoding="utf-8")
            self.assertIn(f"py-zerokit=={py_zerokit.__version__}", manifest)
            self.assertIn("# modules: atomic_io", manifest)
            self.assertNotIn(str(tmp), manifest)

            rc2, out2, err2 = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc2, 0, msg=err2)
            self.assertIn("OK:", out2)

    def test_sync_private_fs_pulls_atomic_io_closure_and_omits_tomli_and_vendor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "_vendor"
            rc, out, err = self._run_cli("sync", "--dest", str(dest), "--modules", "private_fs")
            self.assertEqual(rc, 0, msg=err)
            self.assertIn("private_fs", out)

            pkg = dest / "py_zerokit"
            self.assertTrue((pkg / "private_fs.py").is_file())
            self.assertTrue((pkg / "atomic_io.py").is_file())
            self.assertTrue((pkg / "__init__.py").is_file())
            self.assertTrue((pkg / "LICENSE").is_file())
            self.assertTrue((pkg / "py.typed").is_file())
            self.assertFalse((pkg / "file_lock.py").exists())
            self.assertFalse((pkg / "toml.py").exists())
            self.assertFalse((pkg / "vendor.py").exists())
            self.assertFalse((pkg / "THIRD_PARTY_NOTICES").exists())
            self.assertFalse((pkg / "_tomli").exists())

            manifest = (dest / "vendor.txt").read_text(encoding="utf-8")
            self.assertIn("# modules: private_fs", manifest)
            self.assertIn("# sha256 py_zerokit/atomic_io.py ", manifest)
            self.assertIn("# sha256 py_zerokit/private_fs.py ", manifest)

            rc2, out2, err2 = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc2, 0, msg=err2)
            self.assertIn("OK:", out2)

    def test_sync_all_modules_preserves_siblings_and_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "_vendor"
            dest.mkdir()
            (dest / "__init__.py").write_text("# keep me\n", encoding="utf-8")
            sibling = dest / "other_pkg"
            sibling.mkdir()
            (sibling / "mod.py").write_text("X = 1\n", encoding="utf-8")

            rc, _, err = self._run_cli(
                "sync", "--dest", str(dest), "--modules", "toml, file_lock, atomic_io"
            )
            self.assertEqual(rc, 0, msg=err)
            self.assertEqual((dest / "__init__.py").read_text(encoding="utf-8"), "# keep me\n")
            self.assertEqual((sibling / "mod.py").read_text(encoding="utf-8"), "X = 1\n")

            pkg = dest / "py_zerokit"
            self.assertTrue((pkg / "THIRD_PARTY_NOTICES").is_file())
            self.assertTrue((pkg / "_tomli" / "LICENSE").is_file())
            self.assertTrue((pkg / "_tomli" / "_parser.py").is_file())
            self.assertFalse((pkg / "vendor.py").exists())

            # Refresh re-syncs using recorded modules
            rc_ref, out_ref, err_ref = self._run_cli("sync", "--dest", str(dest), "--refresh")
            self.assertEqual(rc_ref, 0, msg=err_ref)
            self.assertIn("atomic_io, file_lock, toml", out_ref)

            # __pycache__ and .pyc/.pyo files are ignored by check
            cache_dir = pkg / "__pycache__"
            cache_dir.mkdir()
            (cache_dir / "toml.cpython-312.pyc").write_bytes(b"00")
            (pkg / "stale.pyo").write_bytes(b"00")
            rc_chk, _, err_chk = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc_chk, 0, msg=err_chk)

    def test_check_detects_modified_missing_unexpected_and_upstream_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "_vendor"
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "toml")
            self.assertEqual(rc, 0, msg=err)

            # 1. Tamper single file
            toml_dst = dest / "py_zerokit" / "toml.py"
            orig = toml_dst.read_bytes()
            toml_dst.write_bytes(orig + b"\n# tampered\n")
            rc, _, err = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc, 1)
            self.assertIn("modified: py_zerokit/toml.py", err)
            toml_dst.write_bytes(orig)

            # 2. Unexpected extra file + unexpected symlink dir
            extra_f = dest / "py_zerokit" / "extra.py"
            extra_f.write_text("x = 1\n", encoding="utf-8")
            rc, _, err = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc, 1)
            self.assertIn("unexpected: py_zerokit/extra.py", err)
            extra_f.unlink()

            if os.name != "nt":
                sym_dir = dest / "py_zerokit" / "symdir"
                sym_dir.symlink_to(tmp)
                rc, _, err = self._run_cli("check", "--dest", str(dest))
                self.assertEqual(rc, 1)
                self.assertIn("unexpected: py_zerokit/symdir", err)
                sym_dir.unlink()

            # 3. Missing file
            toml_dst.unlink()
            rc, _, err = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc, 1)
            self.assertIn("missing: py_zerokit/toml.py", err)
            toml_dst.write_bytes(orig)

            # 4. Same-version upstream drift (both file and manifest modified together)
            tampered = orig + b"\n# drift\n"
            toml_dst.write_bytes(tampered)
            mpath = dest / "vendor.txt"
            mtext = mpath.read_text(encoding="utf-8")
            old_sha = vendor._sha256_bytes(orig)
            new_sha = vendor._sha256_bytes(tampered)
            mpath.write_text(mtext.replace(old_sha, new_sha), encoding="utf-8")
            rc, _, err = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc, 1)
            self.assertIn("upstream drift: py_zerokit/toml.py", err)

            # 5. Different version in manifest (with blank lines and ordinary # comment) skips upstream comparison
            mpath.write_text(
                "\n# custom user comment\n"
                + mtext.replace(old_sha, new_sha).replace(
                    f"py-zerokit=={py_zerokit.__version__}", "py-zerokit==0.0.9"
                ),
                encoding="utf-8",
            )
            rc, _, err = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc, 0, msg=err)

            # 6. Same-version manifest missing/extra entries
            toml_dst.write_bytes(orig)
            lines = [ln for ln in mtext.splitlines() if "py_zerokit/py.typed" not in ln]
            lines.append(f"# sha256 py_zerokit/ghost.py {'0' * 64}")
            mpath.write_text("\n".join(lines) + "\n", encoding="utf-8")
            rc, _, err = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc, 1)
            self.assertIn("upstream missing from manifest: py_zerokit/py.typed", err)
            self.assertIn("upstream extra in manifest: py_zerokit/ghost.py", err)

    def test_unmanaged_file_protection_and_force_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "_vendor"
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "file_lock")
            self.assertEqual(rc, 0, msg=err)

            # Unmanaged file blocks sync unless --force is given
            rogue = dest / "py_zerokit" / "rogue.py"
            rogue.write_text("# local edit\n", encoding="utf-8")
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "file_lock")
            self.assertEqual(rc, 1)
            self.assertIn("rogue.py", err)

            # Corrupt or missing manifest + existing dir still treats files as unmanaged
            (dest / "vendor.txt").write_text("corrupt\n", encoding="utf-8")
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "file_lock")
            self.assertEqual(rc, 1)

            (dest / "vendor.txt").unlink()
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "file_lock")
            self.assertEqual(rc, 1)

            rc, _, err = self._run_cli(
                "sync", "--dest", str(dest), "--modules", "file_lock", "--force"
            )
            self.assertEqual(rc, 0, msg=err)
            self.assertFalse(rogue.exists())

            # Rollback if replacing staging -> pkg_dst fails
            real_replace = os.replace
            replace_count = 0

            def fail_second_replace(src: os.PathLike[str], dst: os.PathLike[str]) -> None:
                nonlocal replace_count
                replace_count += 1
                if replace_count == 2:
                    raise OSError("boom during replace")
                real_replace(src, dst)

            with mock.patch.object(vendor.os, "replace", side_effect=fail_second_replace):
                with self.assertRaises(OSError):
                    self._run_cli("sync", "--dest", str(dest), "--modules", "file_lock")
            self.assertTrue((dest / "py_zerokit" / "file_lock.py").is_file())
            self.assertEqual(list(dest.glob(".py_zerokit.*")), [])
            self.assertEqual(list(dest.glob(".vendor.txt.*.tmp")), [])

            # Rollback if manifest replace fails during re-sync (restores old dir and old manifest)
            orig_manifest = (dest / "vendor.txt").read_text(encoding="utf-8")

            def fail_manifest_replace(src: os.PathLike[str], dst: os.PathLike[str]) -> None:
                if Path(dst) == dest / "vendor.txt":
                    raise OSError("manifest replace failed")
                real_replace(src, dst)

            with mock.patch.object(vendor.os, "replace", side_effect=fail_manifest_replace):
                with self.assertRaises(OSError):
                    self._run_cli("sync", "--dest", str(dest), "--modules", "toml")
            self.assertTrue((dest / "py_zerokit" / "file_lock.py").is_file())
            self.assertFalse((dest / "py_zerokit" / "toml.py").exists())
            self.assertEqual((dest / "vendor.txt").read_text(encoding="utf-8"), orig_manifest)
            self.assertEqual(list(dest.glob(".py_zerokit.*")), [])
            self.assertEqual(list(dest.glob(".vendor.txt.*.tmp")), [])
            rc_chk, _, err_chk = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc_chk, 0, msg=err_chk)

            # Rollback if manifest replace fails during initial sync (cleans up new pkg_dst)
            fresh_dest = Path(tmp) / "_fresh_vendor"

            def fail_fresh_manifest(src: os.PathLike[str], dst: os.PathLike[str]) -> None:
                if Path(dst) == fresh_dest / "vendor.txt":
                    raise OSError("fresh manifest replace failed")
                real_replace(src, dst)

            with mock.patch.object(vendor.os, "replace", side_effect=fail_fresh_manifest):
                with self.assertRaises(OSError):
                    self._run_cli("sync", "--dest", str(fresh_dest), "--modules", "atomic_io")
            self.assertFalse((fresh_dest / "py_zerokit").exists())
            self.assertFalse((fresh_dest / "vendor.txt").exists())
            self.assertEqual(list(fresh_dest.glob(".py_zerokit.*")), [])
            self.assertEqual(list(fresh_dest.glob(".vendor.txt.*.tmp")), [])

            # Backup rmtree failure after manifest commit warns on stderr without losing new state
            real_rmtree = shutil.rmtree
            backup_paths: list[Path] = []

            def fail_backup_rmtree(path: os.PathLike[str], *args: object, **kwargs: object) -> None:
                p = Path(path)
                if p.name.startswith(".py_zerokit.bak."):
                    backup_paths.append(p)
                    raise OSError("busy backup dir")
                real_rmtree(path, *args, **kwargs)

            with mock.patch.object(vendor.shutil, "rmtree", side_effect=fail_backup_rmtree):
                rc_warn, out_warn, err_warn = self._run_cli(
                    "sync", "--dest", str(dest), "--modules", "atomic_io"
                )
            self.assertEqual(rc_warn, 0, msg=err_warn)
            self.assertIn("Synced py-zerokit==", out_warn)
            self.assertIn("WARNING:", err_warn)
            self.assertIn("backup directory", err_warn)
            self.assertEqual(len(backup_paths), 1)
            self.assertTrue((dest / "py_zerokit" / "atomic_io.py").is_file())
            self.assertFalse((dest / "py_zerokit" / "file_lock.py").exists())
            rc_chk2, _, err_chk2 = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc_chk2, 0, msg=err_chk2)

    def test_sync_protects_foreign_or_symlink_manifest_and_init_py(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "_vendor"
            dest.mkdir()
            sibling = dest / "sibling_pkg"
            sibling.mkdir()
            (sibling / "x.py").write_text("X = 1\n", encoding="utf-8")

            # 1. Unrelated vendor.txt (no py_zerokit dir yet) is protected without --force
            mpath = dest / "vendor.txt"
            mpath.write_text("requests==2.32.0\n", encoding="utf-8")
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "atomic_io")
            self.assertEqual(rc, 1)
            self.assertIn("refusing to overwrite", err)
            self.assertEqual(mpath.read_text(encoding="utf-8"), "requests==2.32.0\n")

            # 2. Manifest lacking py-zerokit-vendor header is protected without --force
            rc_tmp, _, err_tmp = self._run_cli(
                "sync", "--dest", str(root / "_tmp"), "--modules", "atomic_io"
            )
            self.assertEqual(rc_tmp, 0, msg=err_tmp)
            no_header = "\n".join(
                ln
                for ln in (root / "_tmp" / "vendor.txt").read_text(encoding="utf-8").splitlines()
                if not ln.startswith("# Managed by py-zerokit-vendor")
            ) + "\n"
            mpath.write_text(no_header, encoding="utf-8")
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "atomic_io")
            self.assertEqual(rc, 1)
            self.assertIn("not managed by py-zerokit-vendor", err)
            mpath.unlink()

            if os.name != "nt":
                # 3. Symlink vendor.txt (both live and dangling) is refused EVEN with --force
                outside_manifest = root / "outside_vendor.txt"
                outside_manifest.write_text("precious\n", encoding="utf-8")
                mpath.symlink_to(outside_manifest)
                rc, _, err = self._run_cli(
                    "sync", "--dest", str(dest), "--modules", "atomic_io", "--force"
                )
                self.assertEqual(rc, 1)
                self.assertIn("symlink", err)
                self.assertEqual(outside_manifest.read_text(encoding="utf-8"), "precious\n")
                mpath.unlink()

                dangling_target = root / "must_not_create.txt"
                mpath.symlink_to(dangling_target)
                rc, _, err = self._run_cli(
                    "sync", "--dest", str(dest), "--modules", "atomic_io", "--force"
                )
                self.assertEqual(rc, 1)
                self.assertFalse(dangling_target.exists())
                mpath.unlink()

                # 4. Dangling __init__.py symlink is refused without creating external file
                outside_init = root / "escaped_init.py"
                init_path = dest / "__init__.py"
                init_path.symlink_to(outside_init)
                rc, _, err = self._run_cli(
                    "sync", "--dest", str(dest), "--modules", "atomic_io", "--force"
                )
                self.assertEqual(rc, 1)
                self.assertIn("__init__.py", err)
                self.assertFalse(outside_init.exists())
                init_path.unlink()

                # 5. Live __init__.py symlink is also refused
                real_init = root / "real_init.py"
                real_init.write_text("# external\n", encoding="utf-8")
                init_path.symlink_to(real_init)
                rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "atomic_io")
                self.assertEqual(rc, 1)
                self.assertIn("__init__.py", err)
                init_path.unlink()

            # 6. Directory at __init__.py is refused; sibling untouched
            (dest / "__init__.py").mkdir()
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "atomic_io")
            self.assertEqual(rc, 1)
            self.assertIn("__init__.py", err)
            (dest / "__init__.py").rmdir()
            self.assertEqual((sibling / "x.py").read_text(encoding="utf-8"), "X = 1\n")

    def test_check_rejects_symlinks_and_unreadable_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / "_vendor"
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "toml")
            self.assertEqual(rc, 0, msg=err)

            # Non-dir intermediate and non-regular target file checks (cross-platform)
            tomli_dir = dest / "py_zerokit" / "_tomli"
            tomli_backup = root / "_tomli_real"
            shutil.move(str(tomli_dir), str(tomli_backup))
            tomli_dir.write_text("not a dir", encoding="utf-8")
            rc, _, err = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc, 1)
            self.assertIn("not a directory: py_zerokit/_tomli", err)
            tomli_dir.unlink()
            shutil.move(str(tomli_backup), str(tomli_dir))

            toml_file = dest / "py_zerokit" / "toml.py"
            toml_bytes = toml_file.read_bytes()
            toml_file.unlink()
            toml_file.mkdir()
            rc, _, err = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc, 1)
            self.assertIn("not a regular file: py_zerokit/toml.py", err)
            toml_file.rmdir()
            toml_file.write_bytes(toml_bytes)

            if os.name != "nt":
                # 1. Symlink manifest vendor.txt refused
                manifest_real = root / "real_vendor.txt"
                shutil.move(str(dest / "vendor.txt"), str(manifest_real))
                (dest / "vendor.txt").symlink_to(manifest_real)
                rc, _, err = self._run_cli("check", "--dest", str(dest))
                self.assertEqual(rc, 1)
                self.assertIn("symlink refused", err)
                (dest / "vendor.txt").unlink()
                shutil.move(str(manifest_real), str(dest / "vendor.txt"))

                # 2. Symlink package root <dest>/py_zerokit refused
                pkg_real = root / "external_pkg"
                shutil.move(str(dest / "py_zerokit"), str(pkg_real))
                (dest / "py_zerokit").symlink_to(pkg_real)
                rc, _, err = self._run_cli("check", "--dest", str(dest))
                self.assertEqual(rc, 1)
                self.assertIn("symlink refused", err)
                (dest / "py_zerokit").unlink()
                shutil.move(str(pkg_real), str(dest / "py_zerokit"))

                # 3. Symlink intermediate directory <dest>/py_zerokit/_tomli refused
                ext_tomli = root / "external_tomli"
                shutil.move(str(dest / "py_zerokit" / "_tomli"), str(ext_tomli))
                (dest / "py_zerokit" / "_tomli").symlink_to(ext_tomli)
                rc, _, err = self._run_cli("check", "--dest", str(dest))
                self.assertEqual(rc, 1)
                self.assertIn("symlink directory: py_zerokit/_tomli", err)
                (dest / "py_zerokit" / "_tomli").unlink()
                shutil.move(str(ext_tomli), str(dest / "py_zerokit" / "_tomli"))

                # 4. Symlink target file <dest>/py_zerokit/toml.py refused
                ext_toml = root / "external_toml.py"
                ext_toml.write_bytes(toml_bytes)
                toml_file.unlink()
                toml_file.symlink_to(ext_toml)
                rc, _, err = self._run_cli("check", "--dest", str(dest))
                self.assertEqual(rc, 1)
                self.assertIn("symlink: py_zerokit/toml.py", err)
                toml_file.unlink()
                toml_file.write_bytes(toml_bytes)

                # 5. Unreadable subdirectory fails both check and non-force sync via os.walk onerror
                if os.geteuid() != 0:
                    locked_dir = dest / "py_zerokit" / "unreadable_sub"
                    locked_dir.mkdir()
                    (locked_dir / "hidden.py").write_text("x = 1\n", encoding="utf-8")
                    os.chmod(locked_dir, 0o000)
                    try:
                        rc, _, err = self._run_cli("check", "--dest", str(dest))
                        self.assertEqual(rc, 1)
                        self.assertIn("unreadable directory", err)

                        rc_s, _, err_s = self._run_cli(
                            "sync", "--dest", str(dest), "--modules", "toml"
                        )
                        self.assertEqual(rc_s, 1)
                        self.assertIn("unreadable directory", err_s)
                    finally:
                        os.chmod(locked_dir, 0o755)
                        shutil.rmtree(locked_dir)

                    # Also verify unreadable expected directory triggers unreadable file error
                    os.chmod(tomli_dir, 0o000)
                    try:
                        rc, _, err = self._run_cli("check", "--dest", str(dest))
                        self.assertEqual(rc, 1)
                        self.assertIn("unreadable:", err)
                    finally:
                        os.chmod(tomli_dir, 0o755)

    def test_error_paths_and_manifest_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "_vendor"

            # Missing manifest for check & refresh
            rc, _, err = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc, 1)
            self.assertIn("missing manifest", err)

            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--refresh")
            self.assertEqual(rc, 1)
            self.assertIn("--refresh requires", err)

            # Empty / unknown modules
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", " , ")
            self.assertEqual(rc, 2)
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "vendor")
            self.assertEqual(rc, 2)
            self.assertIn("Unknown module", err)

            # Non-directory target path
            dest.mkdir(parents=True)
            (dest / "py_zerokit").write_text("file not dir", encoding="utf-8")
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "toml")
            self.assertEqual(rc, 1)
            self.assertIn("not a regular directory", err)
            (dest / "py_zerokit").unlink()

            # Invalid manifests (strict parsing for check and --refresh)
            mpath = dest / "vendor.txt"
            hdr = "# Managed by py-zerokit-vendor; do not edit manually.\n"
            valid_sha = "# sha256 py_zerokit/toml.py " + "0" * 64 + "\n"
            bad_manifests = [
                hdr + "# modules: toml\n" + valid_sha,
                hdr + "py-zerokit==0.1.0\n" + valid_sha,
                hdr + "py-zerokit==0.1.0\n# modules: toml\n",
                hdr + "py-zerokit==0.1.0\n# modules: toml\n# sha256 ../escape.py " + "0" * 64 + "\n",
                hdr + "py-zerokit==0.1.0\n# modules: toml\n# sha256 /abs/path.py " + "0" * 64 + "\n",
                # Windows drive-relative intermediate/final segments and ADS colon paths
                hdr
                + "py-zerokit==0.1.0\n# modules: toml\n# sha256 py_zerokit/C:../C:../dummy.py "
                + "0" * 64
                + "\n",
                hdr
                + "py-zerokit==0.1.0\n# modules: toml\n# sha256 py_zerokit/C:dummy.py "
                + "0" * 64
                + "\n",
                hdr
                + "py-zerokit==0.1.0\n# modules: toml\n# sha256 py_zerokit/a.py "
                + "0" * 64
                + "\n# sha256 py_zerokit/a.py "
                + "0" * 64
                + "\n",
                # Malformed version declaration (e.g. extra '=')
                hdr + "py-zerokit===0.1.0\n# modules: toml\n" + valid_sha,
                # Duplicate version declaration
                hdr + "py-zerokit==0.1.0\npy-zerokit==0.1.0\n# modules: toml\n" + valid_sha,
                # Duplicate modules declaration
                hdr + "py-zerokit==0.1.0\n# modules: toml\n# modules: atomic_io\n" + valid_sha,
                # Malformed reserved # modules: lines (including whitespace before colon)
                hdr + "py-zerokit==0.1.0\n# modules:\n" + valid_sha,
                hdr + "py-zerokit==0.1.0\n# modules: , , \n" + valid_sha,
                hdr + "py-zerokit==0.1.0\n# modules: 123bad\n" + valid_sha,
                hdr + "py-zerokit==0.1.0\n# modules: toml, bad-name\n" + valid_sha,
                hdr + "py-zerokit==0.1.0\n# modules: toml\n# modules : file_lock\n" + valid_sha,
                # Malformed reserved # sha256 line (short / uppercase / extra token)
                hdr + "py-zerokit==0.1.0\n# modules: toml\n# sha256 py_zerokit/toml.py deadbeef\n",
                hdr
                + "py-zerokit==0.1.0\n# modules: toml\n# sha256 py_zerokit/toml.py "
                + "A" * 64
                + "\n",
                hdr
                + "py-zerokit==0.1.0\n# modules: toml\n# sha256 py_zerokit/toml.py "
                + "0" * 64
                + " extra\n",
                # Unrecognized non-comment line
                hdr + "py-zerokit==0.1.0\nrequests==2.32.0\n# modules: toml\n" + valid_sha,
            ]
            for content in bad_manifests:
                mpath.write_text(content, encoding="utf-8")
                rc_c, _, err_c = self._run_cli("check", "--dest", str(dest))
                self.assertEqual(rc_c, 1, msg=f"check unexpectedly passed for:\n{content}")
                self.assertIn("invalid manifest", err_c)
                rc_r, _, _ = self._run_cli("sync", "--dest", str(dest), "--refresh")
                self.assertEqual(rc_r, 1, msg=f"refresh unexpectedly passed for:\n{content}")

            # Empty list passed directly to _normalize_modules
            with self.assertRaises(ValueError):
                vendor._normalize_modules([])

    def test_cross_version_manifest_with_future_module_and_same_version_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "_vendor"
            rc, _, err = self._run_cli("sync", "--dest", str(dest), "--modules", "toml")
            self.assertEqual(rc, 0, msg=err)

            # Simulate a future 99.0.0 manifest that includes an unknown module "future_mod"
            future_file = dest / "py_zerokit" / "future_mod.py"
            future_bytes = b'"""Future module."""\n'
            future_file.write_bytes(future_bytes)
            future_sha = vendor._sha256_bytes(future_bytes)

            mpath = dest / "vendor.txt"
            orig_manifest = mpath.read_text(encoding="utf-8")
            future_manifest = (
                orig_manifest.replace(
                    f"py-zerokit=={py_zerokit.__version__}", "py-zerokit==99.0.0"
                ).replace("# modules: toml", "# modules: toml, future_mod, toml")
                + f"# sha256 py_zerokit/future_mod.py {future_sha}\n"
            )
            mpath.write_text(future_manifest, encoding="utf-8")

            # 1. Older CLI check succeeds offline on future cross-version manifest
            rc_chk, out_chk, err_chk = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc_chk, 0, msg=err_chk)
            self.assertIn("OK:", out_chk)
            self.assertIn("future_mod, toml", out_chk)

            # 2. --refresh on manifest with unknown module reports ERROR and exits 1
            rc_ref, _, err_ref = self._run_cli("sync", "--dest", str(dest), "--refresh")
            self.assertEqual(rc_ref, 1)
            self.assertIn("ERROR:", err_ref)
            self.assertIn("future_mod", err_ref)

            # 3. Same-version manifest tampered with unknown module fails check with ERROR and exits 1
            same_ver_manifest = future_manifest.replace(
                "py-zerokit==99.0.0", f"py-zerokit=={py_zerokit.__version__}"
            )
            mpath.write_text(same_ver_manifest, encoding="utf-8")
            rc_same, _, err_same = self._run_cli("check", "--dest", str(dest))
            self.assertEqual(rc_same, 1)
            self.assertIn("ERROR:", err_same)
            self.assertIn("future_mod", err_same)

            # 4. Same-version manifest with unknown module blocks sync without --force and preserves files
            rc_block, _, err_block = self._run_cli(
                "sync", "--dest", str(dest), "--modules", "toml"
            )
            self.assertEqual(rc_block, 1)
            self.assertIn("refusing to overwrite", err_block)
            self.assertIn("future_mod", err_block)
            self.assertEqual(mpath.read_text(encoding="utf-8"), same_ver_manifest)
            self.assertEqual(future_file.read_bytes(), future_bytes)

            # 5. Adding --force allows overwriting the corrupt same-version manifest
            rc_force, out_force, err_force = self._run_cli(
                "sync", "--dest", str(dest), "--modules", "toml", "--force"
            )
            self.assertEqual(rc_force, 0, msg=err_force)
            self.assertIn("Synced py-zerokit==", out_force)
            self.assertFalse(future_file.exists())

            # 6. Explicit sync --modules on cross-version manifest does not misclassify it as unmanaged/corrupt
            future_file.write_bytes(future_bytes)
            mpath.write_text(future_manifest, encoding="utf-8")
            rc_sync, out_sync, err_sync = self._run_cli(
                "sync", "--dest", str(dest), "--modules", "toml"
            )
            self.assertEqual(rc_sync, 0, msg=err_sync)
            self.assertIn("Synced py-zerokit==", out_sync)
            self.assertFalse(future_file.exists())

    def test_cli_disallows_abbreviated_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            dest = str(Path(tmp) / "_vendor")
            abbreviated_invocations = [
                ["sync", "--d", dest, "--modules", "toml"],
                ["sync", "--dest", dest, "--m", "toml"],
                ["sync", "--dest", dest, "--modules", "toml", "--f"],
                ["sync", "--dest", dest, "--r"],
                ["check", "--d", dest],
            ]
            for argv in abbreviated_invocations:
                out = io.StringIO()
                err = io.StringIO()
                with mock.patch.object(sys, "stdout", out), mock.patch.object(sys, "stderr", err):
                    with self.assertRaises(SystemExit) as ctx:
                        vendor.main(argv)
                self.assertEqual(ctx.exception.code, 2, msg=f"argv={argv!r}, stderr={err.getvalue()!r}")

    def test_detect_source_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Installed site-packages layout -> pypi
            site_pkg = root / "site-packages" / "py_zerokit"
            site_pkg.mkdir(parents=True)
            self.assertEqual(vendor._detect_source(site_pkg), "pypi")

            # src layout without .git -> pypi
            src_pkg = root / "repo" / "src" / "py_zerokit"
            src_pkg.mkdir(parents=True)
            self.assertEqual(vendor._detect_source(src_pkg), "pypi")

            # src layout with .git -> test clean, dirty, uncommitted, error
            (root / "repo" / ".git").mkdir()
            clean_rev = subprocess.CompletedProcess([], 0, stdout="abc1234\n", stderr="")
            clean_st = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            dirty_st = subprocess.CompletedProcess([], 0, stdout=" M a.py\n", stderr="")
            no_head = subprocess.CompletedProcess([], 128, stdout="", stderr="no head")

            with mock.patch.object(vendor.subprocess, "run", side_effect=[clean_rev, clean_st]):
                self.assertEqual(vendor._detect_source(src_pkg), "git:abc1234")
            with mock.patch.object(vendor.subprocess, "run", side_effect=[clean_rev, dirty_st]):
                self.assertEqual(vendor._detect_source(src_pkg), "git:abc1234-dirty")
            with mock.patch.object(vendor.subprocess, "run", return_value=no_head):
                self.assertEqual(vendor._detect_source(src_pkg), "git:uncommitted")
            with mock.patch.object(vendor.subprocess, "run", side_effect=OSError("no git")):
                self.assertEqual(vendor._detect_source(src_pkg), "git:unknown")

    def test_isolated_vendored_import_and_runtime_type_a_and_b(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # Type A: inside a package (mypkg/_vendor/py_zerokit)
            pkg_root = root / "mypkg"
            pkg_root.mkdir()
            (pkg_root / "__init__.py").write_text("", encoding="utf-8")
            rc, _, err = self._run_cli(
                "sync",
                "--dest",
                str(pkg_root / "_vendor"),
                "--modules",
                "toml,atomic_io,file_lock,private_fs",
            )
            self.assertEqual(rc, 0, msg=err)

            type_a_script = textwrap.dedent(
                """
                import pathlib, sys
                from mypkg._vendor.py_zerokit import atomic_io, file_lock, private_fs, toml

                assert "py_zerokit" not in sys.modules
                assert private_fs.UnsafeTargetError is atomic_io.UnsafeTargetError
                assert private_fs.DirectorySyncError is atomic_io.DirectorySyncError
                assert toml.loads("v = {k = 1,}") == {"v": {"k": 1}}
                out = pathlib.Path(sys.argv[1]) / "a.txt"
                atomic_io.atomic_write_text(out, "ok")
                assert out.read_text(encoding="utf-8") == "ok"
                priv_dir = pathlib.Path(sys.argv[1]) / "priv_dir"
                private_fs.mkdir_private(priv_dir)
                private_fs.verify_private_dir(priv_dir)
                priv_file = priv_dir / "secret.txt"
                private_fs.atomic_write_private_text(priv_file, "secret\\n")
                assert priv_file.read_text(encoding="utf-8") == "secret\\n"
                assert private_fs.is_private_path(priv_file)
                with file_lock.acquire(pathlib.Path(sys.argv[1]) / "a.lock", blocking=True):
                    pass
                """
            )
            env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
            proc_a = subprocess.run(
                [sys.executable, "-W", "error::ResourceWarning", "-c", type_a_script, str(root)],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_a.returncode, 0, msg=proc_a.stderr)

            # Type B: standalone script directory (script.py + _vendor/py_zerokit)
            script_dir = root / "standalone"
            script_dir.mkdir()
            rc_b, _, err_b = self._run_cli(
                "sync", "--dest", str(script_dir / "_vendor"), "--modules", "toml"
            )
            self.assertEqual(rc_b, 0, msg=err_b)
            script_file = script_dir / "tool.py"
            script_file.write_text(
                "import sys\n"
                "from _vendor.py_zerokit import toml\n"
                "assert 'py_zerokit' not in sys.modules\n"
                "assert toml.loads('x = {a = 2,}') == {'x': {'a': 2}}\n",
                encoding="utf-8",
            )
            proc_b = subprocess.run(
                [sys.executable, "-W", "error::ResourceWarning", str(script_file)],
                cwd=str(root),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_b.returncode, 0, msg=proc_b.stderr)


if __name__ == "__main__":
    unittest.main()
