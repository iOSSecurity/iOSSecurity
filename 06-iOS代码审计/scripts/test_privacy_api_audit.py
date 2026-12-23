#!/usr/bin/env python3
"""Unit tests for privacy_api_audit.py (Apple Required Reason API & PrivacyInfo.xcprivacy auditor)."""

from __future__ import annotations

import plistlib
import tempfile
import unittest
from pathlib import Path

import privacy_api_audit as pa


class TestPrivacyAPIAudit(unittest.TestCase):
    def test_detects_all_five_required_reason_categories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "App.swift").write_text(
                """
import Foundation
import UIKit

func probeAPIs(url: URL) {
    let _ = try? url.resourceValues(forKeys: [.creationDateKey, .volumeAvailableCapacityKey])
    let _ = ProcessInfo.processInfo.systemUptime
    let _ = UITextInputMode.activeInputModes
    let _ = UserDefaults.standard.string(forKey: "theme")
}
""",
                encoding="utf-8",
            )
            report = pa.run_privacy_audit(root)
            self.assertEqual(len(report["detected_categories"]), 5)
            self.assertFalse(report["compliant"])
            self.assertEqual(len(report["undeclared_categories"]), 5)

    def test_manifest_cross_check_and_starter_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Prefs.swift").write_text(
                """
let _ = UserDefaults.standard.bool(forKey: "onboarded")
let _ = ProcessInfo.processInfo.systemUptime
""",
                encoding="utf-8",
            )
            # Partial manifest declaring only UserDefaults (missing SystemBootTime)
            manifest = root / "PrivacyInfo.xcprivacy"
            manifest.write_bytes(
                plistlib.dumps(
                    {
                        "NSPrivacyTracking": False,
                        "NSPrivacyAccessedAPITypes": [
                            {
                                "NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults",
                                "NSPrivacyAccessedAPITypeReasons": ["CA92.1"],
                            }
                        ],
                    },
                    fmt=plistlib.FMT_XML,
                )
            )
            rc_fail = pa.main([str(root), "--fail-on-missing"])
            self.assertEqual(rc_fail, 2)

            # Generate full starter manifest and verify it parses & satisfies compliance
            starter_path = root / "Generated_PrivacyInfo.xcprivacy"
            rc_gen = pa.main([str(root), "--generate-manifest", str(starter_path)])
            self.assertEqual(rc_gen, 0)
            parsed = plistlib.loads(starter_path.read_bytes())
            self.assertEqual(len(parsed["NSPrivacyAccessedAPITypes"]), 2)

            rc_pass = pa.main([str(root), "--manifest", str(starter_path), "--fail-on-missing"])
            self.assertEqual(rc_pass, 0)

    def test_missing_target_returns_error(self) -> None:
        self.assertEqual(pa.main(["/nonexistent/ios_project"]), 1)


if __name__ == "__main__":
    unittest.main()
