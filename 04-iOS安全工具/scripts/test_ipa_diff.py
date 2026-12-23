#!/usr/bin/env python3
"""Unit tests for ipa_diff.py security regression detector."""

from __future__ import annotations

import json
import plistlib
import tempfile
import unittest
from pathlib import Path

import ipa_diff
import test_ipa_audit as tia


def _make_app_bundle(
    root: Path,
    name: str,
    *,
    version: str,
    ats_arbitrary: bool = False,
    permissions: dict | None = None,
    frameworks: list[str] | None = None,
    url_schemes: list[str] | None = None,
) -> Path:
    app_dir = root / f"{name}.app"
    app_dir.mkdir(parents=True, exist_ok=True)
    plist_obj = {
        "CFBundleIdentifier": "com.example.diff",
        "CFBundleDisplayName": "DiffApp",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": "10",
        "MinimumOSVersion": "16.0",
        "CFBundleExecutable": "DiffApp",
    }
    if ats_arbitrary:
        plist_obj["NSAppTransportSecurity"] = {"NSAllowsArbitraryLoads": True}
    if permissions:
        plist_obj.update(permissions)
    if url_schemes:
        plist_obj["CFBundleURLTypes"] = [{"CFBundleURLSchemes": url_schemes}]

    (app_dir / "Info.plist").write_bytes(plistlib.dumps(plist_obj))
    (app_dir / "PrivacyInfo.xcprivacy").write_bytes(plistlib.dumps({"NSPrivacyTracking": False}))
    (app_dir / "DiffApp").write_bytes(
        tia.build_synthetic_macho64(pie=True, extra_bytes=b"___stack_chk_guard\x00_objc_release\x00")
    )

    for fw_name in frameworks or []:
        fw_dir = app_dir / "Frameworks" / f"{fw_name}.framework"
        fw_dir.mkdir(parents=True, exist_ok=True)
        (fw_dir / fw_name).write_bytes(
            tia.build_synthetic_macho64(pie=True, extra_bytes=b"___stack_chk_guard\x00")
        )
        (fw_dir / "PrivacyInfo.xcprivacy").write_bytes(plistlib.dumps({"NSPrivacyTracking": False}))

    return app_dir


class TestIPADiff(unittest.TestCase):
    def test_detects_new_high_regression_permissions_and_sdk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1 = _make_app_bundle(root, "v1", version="1.0.0", frameworks=["CoreSDK"], url_schemes=["appv1"])
            v2 = _make_app_bundle(
                root,
                "v2",
                version="1.1.0",
                ats_arbitrary=True,
                permissions={"NSCameraUsageDescription": "Scan", "NSContactsUsageDescription": "Invite"},
                frameworks=["CoreSDK", "NewAnalyticsSDK"],
                url_schemes=["appv1", "appv2"],
            )

            out_json = root / "diff.json"
            rc = ipa_diff.main([str(v1), str(v2), "--format", "json", "-o", str(out_json), "--fail-on-regression"])
            self.assertEqual(rc, 2)

            diff = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertTrue(diff["has_regression"])
            self.assertEqual(diff["regression_count"], 1)
            self.assertIn("IOS-NW-01", {f["rule_id"] for f in diff["new_findings"]})
            self.assertEqual(diff["frameworks_delta"]["added"], ["NewAnalyticsSDK.framework"])
            self.assertEqual(diff["url_schemes_delta"]["added"], ["appv2"])
            self.assertEqual(len(diff["permissions_delta"]["added"]), 2)

            md = ipa_diff.format_markdown(diff)
            self.assertIn("REGRESSION", md)
            self.assertIn("NewAnalyticsSDK.framework", md)

    def test_clean_upgrade_resolving_issue_passes_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            v1 = _make_app_bundle(root, "v1", version="1.0.0", ats_arbitrary=True)
            v2 = _make_app_bundle(root, "v2", version="1.0.1", ats_arbitrary=False)

            out_md = root / "diff.md"
            rc = ipa_diff.main([str(v1), str(v2), "--format", "markdown", "-o", str(out_md), "--fail-on-regression"])
            self.assertEqual(rc, 0)
            md_text = out_md.read_text(encoding="utf-8")
            self.assertIn("PASS", md_text)
            self.assertIn("IOS-NW-01", md_text)

    def test_missing_path_returns_error(self) -> None:
        self.assertEqual(ipa_diff.main(["/no/such/v1.ipa", "/no/such/v2.ipa"]), 1)


if __name__ == "__main__":
    unittest.main()
