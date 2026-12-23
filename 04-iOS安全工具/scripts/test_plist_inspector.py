#!/usr/bin/env python3
"""Unit tests for plist_inspector.py."""

from __future__ import annotations

import datetime
import json
import plistlib
import tempfile
import unittest
from pathlib import Path

import plist_inspector as pi


class TestPlistInspector(unittest.TestCase):
    def test_decode_binary_plist_and_search(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Info.plist"
            p.write_bytes(
                plistlib.dumps(
                    {
                        "CFBundleIdentifier": "com.example.test",
                        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
                        "RawCert": b"\x30\x82\x01\x0a",
                        "BuildDate": datetime.datetime(2026, 1, 1, 12, 0, 0),
                    },
                    fmt=plistlib.FMT_BINARY,
                )
            )
            out_json = Path(tmp) / "info.json"
            self.assertEqual(pi.main([str(p), "--format", "json", "-o", str(out_json)]), 0)
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["CFBundleIdentifier"], "com.example.test")
            self.assertIn("b64=", parsed["RawCert"])

            hits = pi.search_tree(pi.load_plist_or_provision(p), "arbitrary")
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0][0], "NSAppTransportSecurity.NSAllowsArbitraryLoads")

    def test_decode_cms_mobileprovision_to_xml(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prov = Path(tmp) / "embedded.mobileprovision"
            xml_inner = plistlib.dumps(
                {"TeamName": "Acme Corp", "Entitlements": {"get-task-allow": False}},
                fmt=plistlib.FMT_XML,
            )
            prov.write_bytes(b"\x30\x82CMS_PREFIX" + xml_inner + b"CMS_SUFFIX")
            out_xml = Path(tmp) / "decoded.xml"
            self.assertEqual(pi.main([str(prov), "--format", "xml", "-o", str(out_xml)]), 0)
            self.assertIn("Acme Corp", out_xml.read_text(encoding="utf-8"))

    def test_corrupt_file_returns_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.plist"
            bad.write_bytes(b"NOT_A_VALID_PLIST")
            self.assertEqual(pi.main([str(bad)]), 1)


if __name__ == "__main__":
    unittest.main()
