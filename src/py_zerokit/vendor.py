"""Zero-dependency CLI to vendor selected py_zerokit modules and verify manifests."""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
from typing import Sequence

from . import __version__

_PKG_NAME = "py_zerokit"
_DIST_NAME = "py-zerokit"
_MANIFEST_NAME = "vendor.txt"
_MANAGED_HEADER_PREFIX = "# Managed by py-zerokit-vendor"

_PUBLIC_MODULES: dict[str, tuple[str, ...]] = {
    "atomic_io": (),
    "file_lock": (),
    "private_fs": ("atomic_io",),
    "toml": ("_tomli",),
}

_BASE_FILES: tuple[str, ...] = (
    "__init__.py",
    "LICENSE",
    "py.typed",
)

_MODULE_FILES: dict[str, tuple[str, ...]] = {
    "atomic_io": ("atomic_io.py",),
    "file_lock": ("file_lock.py",),
    "private_fs": ("private_fs.py",),
    "toml": ("toml.py",),
    "_tomli": (
        "THIRD_PARTY_NOTICES",
        "_tomli/LICENSE",
        "_tomli/__init__.py",
        "_tomli/_parser.py",
        "_tomli/_re.py",
        "_tomli/_types.py",
        "_tomli/py.typed",
    ),
}

_SHA256_LINE_RE = re.compile(r"^# sha256 (\S+) ([0-9a-f]{64})$")
_VERSION_LINE_RE = re.compile(r"^py-zerokit==([0-9][0-9A-Za-z._+-]*)$")
_MODULES_LINE_RE = re.compile(r"^# modules: (.+)$")
_MODULE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RESERVED_SHA256_RE = re.compile(r"^#\s*sha256(?::|\s|$)")
_RESERVED_MODULES_RE = re.compile(r"^#\s*modules\s*:")


def _pkg_root() -> Path:
    return Path(__file__).resolve().parent


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_symlink_or_junction(path: Path, st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt":  # pragma: no cover - Windows junction / reparse point check
        is_junction = getattr(os.path, "isjunction", None)
        if is_junction is not None and is_junction(path):
            return True
        if getattr(st, "st_reparse_tag", 0):
            return True
    return False


def _lstat_or_none(path: Path) -> os.stat_result | None:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _parse_modules_arg(raw: str) -> list[str]:
    parts = [item.strip() for item in raw.split(",") if item.strip()]
    if not parts:
        raise ValueError("At least one module must be specified.")
    return _normalize_modules(parts)


def _parse_manifest_modules(raw: str) -> list[str]:
    parts = [item.strip() for item in raw.split(",") if item.strip()]
    if not parts:
        raise ValueError("At least one module must be specified.")
    invalid = sorted({m for m in parts if not _MODULE_NAME_RE.match(m)})
    if invalid:
        raise ValueError(f"Invalid module name(s) in manifest: {', '.join(invalid)}")
    return sorted(set(parts))


def _normalize_modules(modules: Sequence[str]) -> list[str]:
    unknown = sorted({m for m in modules if m not in _PUBLIC_MODULES})
    if unknown:
        valid = ", ".join(sorted(_PUBLIC_MODULES))
        raise ValueError(f"Unknown module(s): {', '.join(unknown)} (available: {valid})")
    selected = sorted(set(modules))
    if not selected:
        raise ValueError("At least one module must be specified.")
    return selected


def _resolve_closure(modules: Sequence[str]) -> tuple[list[str], list[str]]:
    selected = _normalize_modules(modules)
    components: set[str] = set()
    for mod in selected:
        components.add(mod)
        components.update(_PUBLIC_MODULES[mod])
    items: list[str] = list(_BASE_FILES)
    for comp in sorted(components):
        items.extend(_MODULE_FILES[comp])
    rel_paths = sorted({f"{_PKG_NAME}/{item}" for item in items})
    return selected, rel_paths


def _detect_source(pkg_root: Path) -> str:
    if pkg_root.parent.name != "src":
        return "pypi"
    repo_root = pkg_root.parent.parent
    if not (repo_root / ".git").exists():
        return "pypi"
    try:
        rev = subprocess.run(
            ["git", "-C", str(repo_root), "rev-parse", "--short", "HEAD"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if rev.returncode != 0 or not rev.stdout.strip():
            return "git:uncommitted"
        sha = rev.stdout.strip()
        st = subprocess.run(
            ["git", "-C", str(repo_root), "status", "--porcelain"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        dirty = st.returncode != 0 or bool(st.stdout.strip())
        return f"git:{sha}-dirty" if dirty else f"git:{sha}"
    except (OSError, subprocess.SubprocessError):
        return "git:unknown"


def _validate_manifest_rel_path(rel_path: str) -> None:
    if "\\" in rel_path or ":" in rel_path or rel_path.startswith("/"):
        raise ValueError(f"Invalid manifest path: {rel_path!r}")
    parts = rel_path.split("/")
    if len(parts) < 2 or parts[0] != _PKG_NAME or any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"Invalid manifest path: {rel_path!r}")


def _has_managed_header(text: str) -> bool:
    return any(line.strip().startswith(_MANAGED_HEADER_PREFIX) for line in text.splitlines())


def _parse_manifest_text(text: str, manifest_path: Path) -> tuple[str, list[str], dict[str, str]]:
    version: str | None = None
    modules: list[str] | None = None
    hashes: dict[str, str] = {}

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        if not line.startswith("#"):
            ver_m = _VERSION_LINE_RE.match(line)
            if not ver_m:
                raise ValueError(
                    f"Unrecognized line {lineno} in manifest {manifest_path}: {line!r}"
                )
            if version is not None:
                raise ValueError(
                    f"Duplicate version entry on line {lineno} in manifest: {manifest_path}"
                )
            version = ver_m.group(1)
            continue
        if _RESERVED_MODULES_RE.match(line):
            mod_m = _MODULES_LINE_RE.match(line)
            if not mod_m:
                raise ValueError(
                    f"Malformed modules line {lineno} in manifest {manifest_path}: {line!r}"
                )
            if modules is not None:
                raise ValueError(
                    f"Duplicate modules entry on line {lineno} in manifest: {manifest_path}"
                )
            modules = _parse_manifest_modules(mod_m.group(1))
            continue
        if _RESERVED_SHA256_RE.match(line):
            sha_m = _SHA256_LINE_RE.match(line)
            if not sha_m:
                raise ValueError(
                    f"Malformed sha256 entry on line {lineno} in manifest {manifest_path}: {line!r}"
                )
            rel_path, digest = sha_m.group(1), sha_m.group(2)
            _validate_manifest_rel_path(rel_path)
            if rel_path in hashes:
                raise ValueError(f"Duplicate sha256 entry in manifest: {rel_path}")
            hashes[rel_path] = digest

    if not version:
        raise ValueError(f"Manifest missing '{_DIST_NAME}==<version>' line: {manifest_path}")
    if not modules:
        raise ValueError(f"Manifest missing '# modules: ...' line: {manifest_path}")
    if not hashes:
        raise ValueError(f"Manifest missing '# sha256 ...' entries: {manifest_path}")
    return version, modules, hashes


def _scan_pkg_files(pkg_dst: Path) -> tuple[set[str], list[str]]:
    found: set[str] = set()
    walk_errors: list[str] = []
    if _lstat_or_none(pkg_dst) is None:
        return found, walk_errors

    def _on_walk_error(exc: OSError) -> None:
        err_path = exc.filename or str(pkg_dst)
        walk_errors.append(f"unreadable directory: {err_path} ({exc.strerror or exc})")

    for root, dirs, files in os.walk(pkg_dst, followlinks=False, onerror=_on_walk_error):
        root_path = Path(root)
        for dname in list(dirs):
            dpath = root_path / dname
            try:
                dst = os.lstat(dpath)
            except OSError as exc:  # pragma: no cover - race removing entry during walk
                dirs.remove(dname)
                walk_errors.append(f"unreadable path: {dpath} ({exc.strerror or exc})")
                continue
            if _is_symlink_or_junction(dpath, dst):
                dirs.remove(dname)
                found.add(dpath.relative_to(pkg_dst.parent).as_posix())
            elif dname == "__pycache__":
                dirs.remove(dname)
        for fname in files:
            if fname.endswith((".pyc", ".pyo")):
                continue
            fpath = root_path / fname
            found.add(fpath.relative_to(pkg_dst.parent).as_posix())
    return found, walk_errors


def _verify_expected_file(dest: Path, rel_path: str, want_sha: str) -> str | None:
    parts = rel_path.split("/")
    cur = dest
    try:
        for part in parts[:-1]:
            cur = cur / part
            st = os.lstat(cur)
            if _is_symlink_or_junction(cur, st):
                return f"symlink directory: {cur.relative_to(dest).as_posix()}"
            if not stat.S_ISDIR(st.st_mode):
                return f"not a directory: {cur.relative_to(dest).as_posix()}"
        target = cur / parts[-1]
        st = os.lstat(target)
        if _is_symlink_or_junction(target, st):
            return f"symlink: {rel_path}"
        if not stat.S_ISREG(st.st_mode):
            return f"not a regular file: {rel_path}"
        data = target.read_bytes()
    except FileNotFoundError:
        return f"missing: {rel_path}"
    except OSError as exc:
        return f"unreadable: {rel_path} ({exc.strerror or exc})"
    if _sha256_bytes(data) != want_sha:
        return f"modified: {rel_path}"
    return None


def _render_manifest(
    *,
    modules: Sequence[str],
    source: str,
    version: str,
    hashes: dict[str, str],
) -> str:
    lines = [
        f"{_MANAGED_HEADER_PREFIX}; do not edit manually.",
        f"# modules: {','.join(modules)}",
        f"# source: {source}",
        f"{_DIST_NAME}=={version}",
    ]
    for rel_path in sorted(hashes):
        lines.append(f"# sha256 {rel_path} {hashes[rel_path]}")
    return "\n".join(lines) + "\n"


def _ensure_dest_init(dest: Path) -> None:
    init_file = dest / "__init__.py"
    st = _lstat_or_none(init_file)
    if st is not None:
        if _is_symlink_or_junction(init_file, st) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing symlink or non-regular __init__.py: {init_file}")
        return

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(init_file, flags, 0o666)
    except FileExistsError:  # pragma: no cover - concurrent creation race
        st = os.lstat(init_file)
        if _is_symlink_or_junction(init_file, st) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing symlink or non-regular __init__.py: {init_file}")
        return
    os.close(fd)


def _sync(
    dest: Path,
    raw_modules: str | None,
    *,
    refresh: bool,
    force: bool,
) -> int:
    manifest_path = dest / _MANIFEST_NAME
    pkg_dst = dest / _PKG_NAME

    manifest_st = _lstat_or_none(manifest_path)
    existing_manifest_modules: list[str] | None = None
    existing_manifest_hashes: set[str] | None = None
    existing_manifest_error: str | None = None

    if manifest_st is not None:
        if _is_symlink_or_junction(manifest_path, manifest_st) or not stat.S_ISREG(
            manifest_st.st_mode
        ):
            sys.stderr.write(
                f"ERROR: refusing symlink or non-regular {_MANIFEST_NAME}: {manifest_path}\n"
            )
            return 1
        try:
            manifest_raw = manifest_path.read_text(encoding="utf-8")
            parsed_version, parsed_modules, parsed_hashes = _parse_manifest_text(
                manifest_raw, manifest_path
            )
            if not _has_managed_header(manifest_raw):
                raise ValueError(
                    f"Existing {_MANIFEST_NAME} is not managed by py-zerokit-vendor: {manifest_path}"
                )
            if parsed_version == __version__:
                _normalize_modules(parsed_modules)
            existing_manifest_modules = parsed_modules
            existing_manifest_hashes = set(parsed_hashes)
        except (ValueError, OSError) as exc:
            existing_manifest_error = str(exc)

    if refresh:
        if manifest_st is None:
            sys.stderr.write(
                f"ERROR: --refresh requires an existing {_MANIFEST_NAME} at {manifest_path}\n"
            )
            return 1
        if existing_manifest_modules is None:
            sys.stderr.write(f"ERROR: {existing_manifest_error}\n")
            return 1
        target_modules = existing_manifest_modules
    else:
        try:
            target_modules = _parse_modules_arg(raw_modules or "")
        except ValueError as exc:
            sys.stderr.write(f"ERROR: {exc}\n")
            return 2
        if existing_manifest_error is not None and not force:
            sys.stderr.write(
                f"ERROR: refusing to overwrite unmanaged or corrupt {_MANIFEST_NAME} "
                f"({existing_manifest_error}); re-run with --force to replace\n"
            )
            return 1

    try:
        selected, rel_paths = _resolve_closure(target_modules)
    except ValueError as exc:
        sys.stderr.write(
            f"ERROR: {exc} (upgrade {_DIST_NAME} if this manifest targets a newer version)\n"
        )
        return 1

    pkg_st = _lstat_or_none(pkg_dst)
    if pkg_st is not None:
        if _is_symlink_or_junction(pkg_dst, pkg_st) or not stat.S_ISDIR(pkg_st.st_mode):
            sys.stderr.write(f"ERROR: target path is not a regular directory: {pkg_dst}\n")
            return 1
        if not force:
            managed = existing_manifest_hashes or set()
            scanned, scan_errors = _scan_pkg_files(pkg_dst)
            if scan_errors:
                sys.stderr.write(f"ERROR: failed to inspect {pkg_dst}:\n")
                for err in scan_errors:
                    sys.stderr.write(f"  - {err}\n")
                return 1
            unknown = sorted(scanned - managed)
            if unknown:
                sys.stderr.write(
                    "ERROR: unmanaged file(s) found under "
                    f"{pkg_dst} (re-run with --force to replace):\n"
                )
                for item in unknown:
                    sys.stderr.write(f"  - {item}\n")
                return 1

    dest.mkdir(parents=True, exist_ok=True)
    try:
        _ensure_dest_init(dest)
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    src_root = _pkg_root()
    token = f"{os.getpid()}.{secrets.token_hex(6)}"
    staging = dest / f".{_PKG_NAME}.stage.{token}"
    backup = dest / f".{_PKG_NAME}.bak.{token}"
    manifest_tmp = dest / f".{_MANIFEST_NAME}.{token}.tmp"
    hashes: dict[str, str] = {}
    moved_old = False

    try:
        staging.mkdir(parents=False, exist_ok=False)
        for rel_path in rel_paths:
            sub_rel = rel_path[len(_PKG_NAME) + 1 :]
            src_file = src_root / sub_rel
            data = src_file.read_bytes()
            dst_file = staging / sub_rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            dst_file.write_bytes(data)
            hashes[rel_path] = _sha256_bytes(data)

        manifest_text = _render_manifest(
            modules=selected,
            source=_detect_source(src_root),
            version=__version__,
            hashes=hashes,
        )
        with open(manifest_tmp, "xb") as fh:
            fh.write(manifest_text.encode("utf-8"))

        swapped_new = False
        if pkg_st is not None:
            os.replace(pkg_dst, backup)
            moved_old = True
        try:
            os.replace(staging, pkg_dst)
            swapped_new = True
            os.replace(manifest_tmp, manifest_path)
        except BaseException:
            if swapped_new:
                os.replace(pkg_dst, staging)
            if moved_old:
                os.replace(backup, pkg_dst)
            raise
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        if manifest_tmp.exists():
            try:
                manifest_tmp.unlink()
            except OSError:  # pragma: no cover - best-effort cleanup after failure
                pass

    if moved_old:
        try:
            shutil.rmtree(backup)
        except OSError as exc:
            sys.stderr.write(
                f"WARNING: synced successfully, but failed to remove backup directory "
                f"{backup}: {exc}\n"
            )

    print(
        f"Synced {_DIST_NAME}=={__version__} ({', '.join(selected)}; "
        f"{len(rel_paths)} files) -> {dest}"
    )
    return 0


def _check(dest: Path) -> int:
    manifest_path = dest / _MANIFEST_NAME
    pkg_dst = dest / _PKG_NAME

    manifest_st = _lstat_or_none(manifest_path)
    if manifest_st is None:
        sys.stderr.write(f"ERROR: missing manifest: {manifest_path}\n")
        return 1
    if _is_symlink_or_junction(manifest_path, manifest_st) or not stat.S_ISREG(manifest_st.st_mode):
        sys.stderr.write(
            f"ERROR: manifest must be a regular file (symlink refused): {manifest_path}\n"
        )
        return 1

    try:
        manifest_raw = manifest_path.read_text(encoding="utf-8")
        version, modules, expected_hashes = _parse_manifest_text(manifest_raw, manifest_path)
    except (ValueError, OSError) as exc:
        sys.stderr.write(f"ERROR: invalid manifest: {exc}\n")
        return 1

    pkg_st = _lstat_or_none(pkg_dst)
    if pkg_st is not None and (
        _is_symlink_or_junction(pkg_dst, pkg_st) or not stat.S_ISDIR(pkg_st.st_mode)
    ):
        sys.stderr.write(
            f"ERROR: target package path is not a regular directory (symlink refused): {pkg_dst}\n"
        )
        return 1

    errors: list[str] = []
    for rel_path, want_sha in sorted(expected_hashes.items()):
        err = _verify_expected_file(dest, rel_path, want_sha)
        if err is not None and err not in errors:
            errors.append(err)

    actual_files, walk_errors = _scan_pkg_files(pkg_dst)
    errors.extend(walk_errors)
    for rel_path in sorted(actual_files - set(expected_hashes)):
        errors.append(f"unexpected: {rel_path}")

    if version == __version__:
        src_root = _pkg_root()
        try:
            _, upstream_rels = _resolve_closure(modules)
        except ValueError as exc:
            sys.stderr.write(f"ERROR: {exc}\n")
            return 1
        upstream_set = set(upstream_rels)
        manifest_set = set(expected_hashes)
        for rel_path in sorted(upstream_set - manifest_set):
            errors.append(f"upstream missing from manifest: {rel_path}")
        for rel_path in sorted(manifest_set - upstream_set):
            errors.append(f"upstream extra in manifest: {rel_path}")
        for rel_path in sorted(upstream_set & manifest_set):
            sub_rel = rel_path[len(_PKG_NAME) + 1 :]
            upstream_sha = _sha256_bytes((src_root / sub_rel).read_bytes())
            if expected_hashes[rel_path] != upstream_sha:
                errors.append(f"upstream drift: {rel_path}")

    if errors:
        sys.stderr.write(f"FAILED: {len(errors)} drift issue(s) in {dest}:\n")
        for err in errors:
            sys.stderr.write(f"  - {err}\n")
        return 1

    print(
        f"OK: {_DIST_NAME}=={version} ({', '.join(modules)}; "
        f"{len(expected_hashes)} files verified) in {dest}"
    )
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="py-zerokit-vendor",
        description="Sync or verify vendored py_zerokit modules.",
        allow_abbrev=False,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sync_p = sub.add_parser(
        "sync",
        help="Copy selected modules and write vendor.txt.",
        allow_abbrev=False,
    )
    sync_p.add_argument("--dest", required=True, help="Target _vendor directory.")
    mode_grp = sync_p.add_mutually_exclusive_group(required=True)
    mode_grp.add_argument(
        "--modules",
        help="Comma-separated modules to vendor (atomic_io, file_lock, private_fs, toml).",
    )
    mode_grp.add_argument(
        "--refresh",
        action="store_true",
        help="Re-sync using the module list recorded in <dest>/vendor.txt.",
    )
    sync_p.add_argument(
        "--force",
        action="store_true",
        help=(
            "Allow replacing unmanaged files under <dest>/py_zerokit/ and "
            "unmanaged or corrupt regular <dest>/vendor.txt "
            "(symlinks and non-regular files are always refused)."
        ),
    )

    check_p = sub.add_parser(
        "check",
        help="Verify vendored files against vendor.txt.",
        allow_abbrev=False,
    )
    check_p.add_argument("--dest", required=True, help="Target _vendor directory.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point for ``py-zerokit-vendor``."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    dest = Path(args.dest)
    if args.command == "sync":
        return _sync(dest, args.modules, refresh=args.refresh, force=args.force)
    return _check(dest)


__all__ = ["main"]


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
