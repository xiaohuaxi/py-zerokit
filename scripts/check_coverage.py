#!/usr/bin/env python3
"""Statement & pure-branch coverage gate (>=95%) plus AST contract checks for py-zerokit."""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tokenize

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
PKG_DIR = SRC_DIR / "py_zerokit"
TESTS_DIR = REPO_ROOT / "tests"

OWNED_MODULES: tuple[str, ...] = (
    "__init__",
    "toml",
    "atomic_io",
    "file_lock",
    "private_fs",
    "vendor",
)
MIN_STMT_PCT = 95.0
MIN_BRANCH_PCT = 95.0

_NO_COVER_TOKEN_RE = re.compile(r"#\s*pragma:\s*no\s+cover\b", re.IGNORECASE)
_NO_COVER_WITH_REASON_RE = re.compile(
    r"#\s*pragma:\s*no\s+cover\s*[-:]\s*\S+", re.IGNORECASE
)


@dataclass(frozen=True)
class ModuleMetrics:
    name: str
    covered_stmts: int
    total_stmts: int
    covered_branches: int
    total_branches: int

    @property
    def stmt_pct(self) -> float:
        return 100.0 if self.total_stmts <= 0 else (self.covered_stmts / self.total_stmts) * 100.0

    @property
    def branch_pct(self) -> float:
        return 100.0 if self.total_branches <= 0 else (self.covered_branches / self.total_branches) * 100.0


def _build_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "").strip()
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing}" if existing else str(SRC_DIR)
    if extra:
        env.update(extra)
    return env


def check_ast_and_hygiene(repo_root: Path = REPO_ROOT) -> list[str]:
    """Verify relative-import discipline, static dep map, pragma hygiene, and license sync."""
    pkg_dir = repo_root / "src" / "py_zerokit"
    errors: list[str] = []

    discovered = sorted(p.stem for p in pkg_dir.glob("*.py"))
    if set(discovered) != set(OWNED_MODULES):
        errors.append(
            f"Owned module list mismatch: expected {sorted(OWNED_MODULES)}, found {discovered}"
        )

    # 1. Check all Python files under src/py_zerokit (including _tomli) for absolute self-imports
    for py_path in sorted(pkg_dir.rglob("*.py")):
        rel = py_path.relative_to(pkg_dir).as_posix()
        raw_bytes = py_path.read_bytes()
        tree = ast.parse(raw_bytes.decode("utf-8"), filename=str(py_path))

        if py_path.parent == pkg_dir:
            for tok in tokenize.tokenize(io.BytesIO(raw_bytes).readline):
                if tok.type == tokenize.COMMENT and _NO_COVER_TOKEN_RE.search(tok.string):
                    if not _NO_COVER_WITH_REASON_RE.search(tok.string):
                        errors.append(
                            f"{rel}:{tok.start[0]} pragma: no cover missing reason ({tok.string.strip()!r})"
                        )

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "py_zerokit" or alias.name.startswith("py_zerokit."):
                        errors.append(f"{rel}:{node.lineno} forbidden absolute import {alias.name!r}")
            elif isinstance(node, ast.ImportFrom):
                if node.level == 0 and node.module and (
                    node.module == "py_zerokit" or node.module.startswith("py_zerokit.")
                ):
                    errors.append(f"{rel}:{node.lineno} forbidden absolute from-import {node.module!r}")

        if rel == "__init__.py":
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    errors.append(f"__init__.py:{node.lineno} must not import submodules")
                elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
                    errors.append(f"__init__.py:{node.lineno} must not import from {node.module!r}")

    # 2. Verify vendor._PUBLIC_MODULES matches actual relative imports of public runtime modules
    if str(repo_root / "src") not in sys.path:
        sys.path.insert(0, str(repo_root / "src"))
    from py_zerokit import vendor as vendor_mod  # noqa: PLC0415

    public_map = getattr(vendor_mod, "_PUBLIC_MODULES")
    if "vendor" in public_map:
        errors.append("vendor.py must never appear in _PUBLIC_MODULES")

    runtime_modules = sorted(m for m in OWNED_MODULES if m not in ("__init__", "vendor"))
    if sorted(public_map) != runtime_modules:
        errors.append(
            f"vendor._PUBLIC_MODULES keys {sorted(public_map)} != runtime modules {runtime_modules}"
        )

    for mod_name in runtime_modules:
        py_path = pkg_dir / f"{mod_name}.py"
        tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
        actual_deps: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.level >= 1:
                if node.module:
                    top = node.module.split(".")[0]
                    actual_deps.add(top)
                else:
                    for alias in node.names:
                        if alias.name != "__version__":
                            actual_deps.add(alias.name)
        if "vendor" in actual_deps:
            errors.append(f"{mod_name}.py must never import vendor")
        declared_deps = set(public_map.get(mod_name, ()))
        if actual_deps != declared_deps:
            errors.append(
                f"{mod_name}.py relative deps {sorted(actual_deps)} != "
                f"vendor._PUBLIC_MODULES[{mod_name!r}] {sorted(declared_deps)}"
            )

    # 3. Verify root <-> package LICENSE and THIRD_PARTY_NOTICES byte identity
    for fname in ("LICENSE", "THIRD_PARTY_NOTICES"):
        root_f = repo_root / fname
        pkg_f = pkg_dir / fname
        if not root_f.is_file() or not pkg_f.is_file():
            errors.append(f"Missing required notice file: {fname}")
        elif root_f.read_bytes() != pkg_f.read_bytes():
            errors.append(f"Root {fname} and src/py_zerokit/{fname} differ")

    return errors


def _run_no_coverage(verbose: bool) -> int:
    cmd = [
        sys.executable,
        "-W",
        "error::ResourceWarning",
        "-m",
        "unittest",
        "discover",
        "-s",
        str(TESTS_DIR),
    ]
    if verbose:
        cmd.append("-v")
    proc = subprocess.run(cmd, cwd=str(REPO_ROOT), env=_build_env(), check=False)
    return proc.returncode


def _run_with_coverage(verbose: bool) -> int:
    if importlib.util.find_spec("coverage") is None:
        sys.stderr.write(
            "ERROR: 'coverage' package is required for --require-branch "
            "(install coverage or pass --no-coverage).\n"
        )
        return 2

    with tempfile.TemporaryDirectory(prefix="py-zerokit-cov-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        data_file = tmp_path / ".coverage"
        json_file = tmp_path / "coverage.json"
        env = _build_env({"COVERAGE_FILE": str(data_file)})

        run_cmd = [
            sys.executable,
            "-W",
            "error::ResourceWarning",
            "-m",
            "coverage",
            "run",
            "--branch",
            f"--data-file={data_file}",
            f"--source={PKG_DIR}",
            f"--omit={PKG_DIR / '_tomli' / '*'}",
            "-m",
            "unittest",
            "discover",
            "-s",
            str(TESTS_DIR),
        ]
        if verbose:
            run_cmd.append("-v")

        proc = subprocess.run(run_cmd, cwd=str(REPO_ROOT), env=env, check=False)
        if proc.returncode != 0:
            return proc.returncode

        json_cmd = [
            sys.executable,
            "-m",
            "coverage",
            "json",
            f"--data-file={data_file}",
            "-o",
            str(json_file),
        ]
        proc_json = subprocess.run(
            json_cmd, cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, check=False
        )
        if proc_json.returncode != 0:
            sys.stderr.write(proc_json.stderr or proc_json.stdout)
            return proc_json.returncode

        payload = json.loads(json_file.read_text(encoding="utf-8"))
        files_map = payload.get("files", {})

        metrics: list[ModuleMetrics] = []
        for stem in OWNED_MODULES:
            target = (PKG_DIR / f"{stem}.py").resolve()
            summary = None
            for raw_file, info in files_map.items():
                cand = (
                    Path(raw_file).resolve()
                    if os.path.isabs(raw_file)
                    else (REPO_ROOT / raw_file).resolve()
                )
                if cand == target:
                    summary = info.get("summary")
                    break
            if not isinstance(summary, dict):
                sys.stderr.write(f"ERROR: {stem}.py missing from coverage JSON report.\n")
                return 2
            metrics.append(
                ModuleMetrics(
                    name=stem,
                    covered_stmts=int(summary["covered_lines"]),
                    total_stmts=int(summary["num_statements"]),
                    covered_branches=int(summary["covered_branches"]),
                    total_branches=int(summary["num_branches"]),
                )
            )

        total = ModuleMetrics(
            name="TOTAL",
            covered_stmts=sum(m.covered_stmts for m in metrics),
            total_stmts=sum(m.total_stmts for m in metrics),
            covered_branches=sum(m.covered_branches for m in metrics),
            total_branches=sum(m.total_branches for m in metrics),
        )

        print("\n=== py-zerokit coverage report (owned modules; _tomli excluded) ===")
        print(f"{'Module':<16} {'Stmts':>12} {'Stmt %':>9} {'Branches':>12} {'Branch %':>10}")
        print("-" * 63)
        failures: list[str] = []
        for item in [*metrics, total]:
            stmt_str = f"{item.covered_stmts}/{item.total_stmts}"
            br_str = f"{item.covered_branches}/{item.total_branches}"
            print(
                f"{item.name:<16} {stmt_str:>12} {item.stmt_pct:>8.2f}% "
                f"{br_str:>12} {item.branch_pct:>9.2f}%"
            )
            if item.stmt_pct < MIN_STMT_PCT:
                failures.append(
                    f"{item.name}: statement coverage {item.stmt_pct:.2f}% < {MIN_STMT_PCT:.1f}%"
                )
            if item.branch_pct < MIN_BRANCH_PCT:
                failures.append(
                    f"{item.name}: pure branch coverage {item.branch_pct:.2f}% < {MIN_BRANCH_PCT:.1f}%"
                )

        if failures:
            sys.stderr.write("\nCOVERAGE GATE FAILED:\n")
            for msg in failures:
                sys.stderr.write(f"  - {msg}\n")
            return 1

        print(
            f"\nCOVERAGE GATE PASSED: statements >= {MIN_STMT_PCT:.1f}% and "
            f"pure branches >= {MIN_BRANCH_PCT:.1f}%."
        )
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run py-zerokit AST checks, tests, and coverage gate.")
    parser.add_argument("--require-branch", action="store_true", help="Enforce >=95% stmt and pure branch coverage.")
    parser.add_argument("--no-coverage", action="store_true", help="Run AST checks and unit tests without coverage.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output.")
    args = parser.parse_args(argv)

    hygiene_errors = check_ast_and_hygiene(REPO_ROOT)
    if hygiene_errors:
        sys.stderr.write("AST / PACKAGING HYGIENE CHECK FAILED:\n")
        for err in hygiene_errors:
            sys.stderr.write(f"  - {err}\n")
        return 1
    print("AST & packaging hygiene checks passed.")

    if args.no_coverage:
        return _run_no_coverage(args.verbose)
    if args.require_branch or importlib.util.find_spec("coverage") is not None:
        return _run_with_coverage(args.verbose)
    return _run_no_coverage(args.verbose)


if __name__ == "__main__":
    raise SystemExit(main())
