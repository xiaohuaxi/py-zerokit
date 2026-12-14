from __future__ import annotations

import datetime
from decimal import Decimal
import io
from pathlib import Path
import unittest

from py_zerokit import toml
from py_zerokit import _tomli

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestToml(unittest.TestCase):
    def test_exports_and_constants(self) -> None:
        self.assertEqual(toml.TOML_SPEC, "1.1.0")
        self.assertFalse(hasattr(toml, "TOMLI_VERSION"))
        self.assertNotIn("TOMLI_VERSION", toml.__all__)
        self.assertIs(toml.loads, _tomli.loads)
        self.assertIs(toml.load, _tomli.load)
        self.assertIs(toml.TOMLDecodeError, _tomli.TOMLDecodeError)
        self.assertTrue(issubclass(toml.TOMLDecodeError, ValueError))
        self.assertEqual(
            sorted(toml.__all__),
            ["TOMLDecodeError", "TOML_SPEC", "load", "loads"],
        )
        notices = (REPO_ROOT / "THIRD_PARTY_NOTICES").read_text(encoding="utf-8")
        self.assertIn(f"tomli {_tomli.__version__}", notices)

    def test_toml_1_0_features_and_parse_float(self) -> None:
        doc = """
        title = "py-zerokit"
        enabled = true
        ports = [8000, 8001]
        ratio = 0.25
        created = 2026-12-14T10:20:30Z

        [owner]
        name = "xiaohuaxi"
        """
        data = toml.loads(doc, parse_float=Decimal)
        self.assertEqual(data["title"], "py-zerokit")
        self.assertIs(data["enabled"], True)
        self.assertEqual(data["ports"], [8000, 8001])
        self.assertEqual(data["ratio"], Decimal("0.25"))
        self.assertEqual(
            data["created"],
            datetime.datetime(2026, 12, 14, 10, 20, 30, tzinfo=datetime.timezone.utc),
        )
        self.assertEqual(data["owner"], {"name": "xiaohuaxi"})

    def test_toml_1_1_features_consistent_across_python_versions(self) -> None:
        # Multiline inline table with trailing comma, optional seconds in time, \xNN escape
        doc = (
            'esc = "\\x41\\x42"\n'
            "t = 12:30\n"
            "inline = {\n"
            "  a = 1,\n"
            "  b = 2,\n"
            "}\n"
        )
        data = toml.loads(doc)
        self.assertEqual(data["esc"], "AB")
        self.assertEqual(data["t"], datetime.time(12, 30))
        self.assertEqual(data["inline"], {"a": 1, "b": 2})

    def test_load_binary_stream(self) -> None:
        raw = io.BytesIO(b'[section]\nkey = "value"\nnums = {x = 1, y = 2,}\n')
        data = toml.load(raw)
        self.assertEqual(data, {"section": {"key": "value", "nums": {"x": 1, "y": 2}}})

    def test_invalid_toml_raises_decode_error(self) -> None:
        with self.assertRaises(toml.TOMLDecodeError):
            toml.loads("a = [1, 2\n")
        with self.assertRaises(ValueError):
            toml.loads("= missing_key")


if __name__ == "__main__":
    unittest.main()
