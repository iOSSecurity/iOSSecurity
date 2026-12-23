#!/usr/bin/env python3
"""Unit tests for entitlements_audit.py."""

from __future__ import annotations

import json
import plistlib
import tempfile
import unittest
from pathlib import Path

import entitlements_audit as ea


class TestEntitlementsAudit(unittest.TestCase):
    def test_detects_high_and_medium_risks_in_entitlements(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ent_file = Path(tmp) / "Risky.entitlements"
            ent_file.write_bytes(
                plistlib.dumps(
                    {
                        "get-task-allow": True,
                        "com.apple.private.tcc.allow": ["kTCCServiceCamera"],
                        "com.apple.security.cs.disable-library-validation": True,
                        "com.apple.security.app-sandbox": False,
                        "keychain-access-groups": ["TEAM123.*"],
                        "com.apple.developer.associated-domains": ["applinks:*.example.com"],
                        "aps-environment": "development",
                    },
                    fmt=plistlib.FMT_XML,
                )
            )
            out_json = Path(tmp) / "ent.json"
            rc = ea.main([str(ent_file), "--format", "json", "-o", str(out_json), "--fail-on-high"])
            self.assertEqual(rc, 2)
            rep = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(rep["summary"]["HIGH"], 4)
            self.assertEqual(rep["summary"]["MEDIUM"], 2)
            self.assertEqual(rep["summary"]["LOW"], 1)
            rule_ids = {f["rule_id"] for f in rep["findings"]}
            self.assertEqual(rule_ids, {"ENT-01", "ENT-02", "ENT-03", "ENT-04", "ENT-05", "ENT-06", "ENT-07"})

    def test_clean_mobileprovision_passes_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prov = Path(tmp) / "embedded.mobileprovision"
            inner = plistlib.dumps(
                {
                    "TeamName": "Clean Corp",
                    "Entitlements": {
                        "get-task-allow": False,
                        "aps-environment": "production",
                        "keychain-access-groups": ["TEAM123.com.clean.app"],
                        "com.apple.developer.associated-domains": ["applinks:app.clean.com"],
                    },
                },
                fmt=plistlib.FMT_XML,
            )
            prov.write_bytes(b"\x30\x82CMS" + inner + b"END")
            out_md = Path(tmp) / "clean.md"
            rc = ea.main([str(prov), "--format", "markdown", "-o", str(out_md), "--fail-on-high"])
            self.assertEqual(rc, 0)
            self.assertIn("未发现高危或过宽", out_md.read_text(encoding="utf-8"))

    def test_corrupt_file_returns_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.entitlements"
            bad.write_bytes(b"INVALID")
            self.assertEqual(ea.main([str(bad)]), 1)


if __name__ == "__main__":
    unittest.main()
