from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

import py_zerokit
from py_zerokit import toml, vendor

REPO_ROOT = Path(__file__).resolve().parents[1]
PKG_DIR = REPO_ROOT / "src" / "py_zerokit"


class TestPackagingHygiene(unittest.TestCase):
    def test_root_and_package_notices_match_byte_for_byte(self) -> None:
        for name in ("LICENSE", "THIRD_PARTY_NOTICES"):
            root_bytes = (REPO_ROOT / name).read_bytes()
            pkg_bytes = (PKG_DIR / name).read_bytes()
            self.assertEqual(root_bytes, pkg_bytes, msg=f"{name} drifted between root and package")
        self.assertTrue((PKG_DIR / "py.typed").is_file())
        self.assertTrue((PKG_DIR / "_tomli" / "LICENSE").is_file())
        self.assertTrue((PKG_DIR / "_tomli" / "py.typed").is_file())

    def test_pyproject_metadata_sync(self) -> None:
        meta = toml.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        proj = meta["project"]
        self.assertEqual(proj["name"], "py-zerokit")
        self.assertEqual(proj["version"], py_zerokit.__version__)
        self.assertEqual(proj["dependencies"], [])
        self.assertEqual(proj["requires-python"], ">=3.9")
        self.assertEqual(proj["license"], "MIT")
        self.assertEqual(proj["scripts"]["py-zerokit-vendor"], "py_zerokit.vendor:main")

    def test_init_does_not_eager_import_submodules(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src")
        code = (
            "import sys, py_zerokit\n"
            "assert py_zerokit.__all__ == ['__version__']\n"
            "for sub in ('toml', '_tomli', 'atomic_io', 'file_lock', 'private_fs', 'vendor'):\n"
            "    assert f'py_zerokit.{sub}' not in sys.modules, sub\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)

    def test_all_internal_imports_are_relative_and_match_static_dep_map(self) -> None:
        for py_path in sorted(PKG_DIR.rglob("*.py")):
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertFalse(
                            alias.name == "py_zerokit" or alias.name.startswith("py_zerokit."),
                            msg=f"{py_path}:{node.lineno} absolute import {alias.name!r}",
                        )
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    self.assertFalse(
                        node.module == "py_zerokit" or node.module.startswith("py_zerokit."),
                        msg=f"{py_path}:{node.lineno} absolute from-import {node.module!r}",
                    )

        public_map = vendor._PUBLIC_MODULES
        self.assertNotIn("vendor", public_map)
        for mod_name, declared in public_map.items():
            py_path = PKG_DIR / f"{mod_name}.py"
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            actual: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.level >= 1:
                    if node.module:
                        actual.add(node.module.split(".")[0])
                    else:
                        for alias in node.names:
                            if alias.name != "__version__":
                                actual.add(alias.name)
            self.assertNotIn("vendor", actual)
            self.assertEqual(actual, set(declared), msg=f"Dep mismatch for {mod_name}")
            # Ensure _PUBLIC_MODULES is transitively closed so 1-hop resolution is complete
            for dep in declared:
                if dep in public_map:
                    self.assertTrue(
                        set(public_map[dep]).issubset(set(declared)),
                        msg=f"Transitive dep missing for {mod_name} via {dep}",
                    )

    def test_readme_is_pypi_safe(self) -> None:
        readme_text = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        # Strip fenced code blocks before inspecting Markdown links and alerts.
        stripped = re.sub(r"(?ms)^```[^\n]*\n.*?^```[ \t]*$", "", readme_text)

        # Disallow GitHub-specific alert syntax unsupported by PyPI.
        gh_alerts = re.findall(
            r"(?mi)^\s*>\s*\[!(?:NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$",
            stripped,
        )
        self.assertEqual(gh_alerts, [], msg=f"GitHub-only alert syntax in README.md: {gh_alerts}")

        # Collect Markdown inline links/images, reference definitions, and HTML href/src targets.
        targets: list[str] = []
        targets.extend(re.findall(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+[^)]*)?\)", stripped))
        targets.extend(re.findall(r"(?m)^\s*\[[^\]]+\]:\s*(\S+)", stripped))
        targets.extend(re.findall(r'(?i)(?:href|src)\s*=\s*["\']([^"\']+)["\']', stripped))

        self.assertTrue(targets, msg="Expected at least one link in README.md")
        bad_targets = [t for t in targets if not t.startswith(("https://", "http://"))]
        self.assertEqual(
            bad_targets,
            [],
            msg=f"README.md contains non-absolute links/images that break on PyPI: {bad_targets}",
        )


if __name__ == "__main__":
    unittest.main()
