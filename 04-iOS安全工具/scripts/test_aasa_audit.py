#!/usr/bin/env python3
"""Unit tests for aasa_audit.py (Universal Links AASA auditor)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import aasa_audit as aa


class TestAASAAudit(unittest.TestCase):
    def test_detects_wildcard_paths_and_bad_appid(self) -> None:
        sample = {
            "applinks": {
                "details": [
                    {
                        "appID": "BAD_TEAM.com.example.app",
                        "paths": ["*"],
                    },
                    {
                        "appIDs": ["ABC1234567.com.example.modern"],
                        "components": [{"/": "/*"}],
                    },
                ]
            },
            "webcredentials": {"apps": ["ABC1234567.com.example.modern"]},
        }
        rep = aa.audit_aasa_bytes(json.dumps(sample).encode("utf-8"), source="sample.json")
        ids = {f["rule_id"] for f in rep["findings"]}
        self.assertIn("AASA-ID-01", ids)
        self.assertIn("AASA-FMT-01", ids)
        self.assertIn("AASA-ROUTE-01", ids)
        self.assertIn("AASA-ROUTE-02", ids)
        self.assertEqual(rep["summary"]["MEDIUM"], 3)

    def test_strict_modern_aasa_passes_cleanly(self) -> None:
        clean = {
            "applinks": {
                "details": [
                    {
                        "appIDs": ["ABC1234567.com.example.secure"],
                        "components": [
                            {"/": "/admin/*", "exclude": True},
                            {"/": "/product/*", "?": {"id": "?*"}},
                        ],
                    }
                ]
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "aasa.json"
            out_md = Path(tmp) / "aasa.md"
            p.write_text(json.dumps(clean), encoding="utf-8")
            self.assertEqual(aa.main([str(p), "--format", "markdown", "-o", str(out_md)]), 0)
            self.assertIn("符合最小化安全基线", out_md.read_text(encoding="utf-8"))

    def test_oversized_aasa_and_invalid_json(self) -> None:
        oversized = json.dumps({"applinks": {"details": []}, "pad": "A" * (130 * 1024)}).encode("utf-8")
        rep = aa.audit_aasa_bytes(oversized, source="huge.json")
        self.assertIn("AASA-SIZE-01", {f["rule_id"] for f in rep["findings"]})

        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{broken json", encoding="utf-8")
            self.assertEqual(aa.main([str(bad)]), 1)


if __name__ == "__main__":
    unittest.main()
