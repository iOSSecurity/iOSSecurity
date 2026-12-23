#!/usr/bin/env python3
"""Unit tests for the unified CLI launcher `scripts/iossec.py`."""

from __future__ import annotations

import plistlib
import tempfile
import unittest
from pathlib import Path

import iossec


class TestIOSSecUnifiedCLI(unittest.TestCase):
    def test_help_and_unknown_command(self) -> None:
        self.assertEqual(iossec.main(["--help"]), 0)
        self.assertEqual(iossec.main(["unknown_cmd"]), 1)

    def test_all_subcommand_scripts_exist(self) -> None:
        for cmd, (path, _) in iossec.SUBCOMMANDS.items():
            self.assertTrue(path.is_file(), f"Missing script for subcommand '{cmd}': {path}")

    def test_dispatches_plist_and_sast_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Demo.plist"
            out = Path(tmp) / "out.json"
            p.write_bytes(plistlib.dumps({"Key": "Value"}, fmt=plistlib.FMT_BINARY))
            self.assertEqual(iossec.main(["plist", str(p), "-o", str(out)]), 0)
            self.assertIn("Value", out.read_text(encoding="utf-8"))

            swift_ok = iossec.REPO_ROOT / "06-iOS代码审计" / "rules" / "tests" / "secure_sample.swift"
            self.assertEqual(iossec.main(["sast", str(swift_ok), "--fail-on-error"]), 0)


if __name__ == "__main__":
    unittest.main()
