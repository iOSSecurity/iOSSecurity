#!/usr/bin/env python3
"""Comprehensive unit tests for ipa_audit.py (v3) using synthetic Mach-O & IPA fixtures."""

from __future__ import annotations

import os
import plistlib
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

import ipa_audit


def build_synthetic_macho64(
    *,
    cputype: int = 0x0100000C,
    cpusubtype: int = 2,
    pie: bool = True,
    crypt_id: int = 0,
    extra_bytes: bytes = b"",
) -> bytes:
    """Build a minimal valid 64-bit little-endian Mach-O binary for testing."""
    flags = ipa_audit.MH_PIE if pie else 0
    lc_enc = struct.pack(
        "<IIIIII",
        ipa_audit.LC_ENCRYPTION_INFO_64,
        24,
        0x4000,
        0x1000,
        crypt_id,
        0,
    )
    header = struct.pack(
        "<IIIIIIII",
        ipa_audit.MH_MAGIC_64,
        cputype,
        cpusubtype,
        2,  # MH_EXECUTE
        1,  # ncmds
        len(lc_enc),
        flags,
        0,
    )
    return header + lc_enc + extra_bytes


def build_synthetic_fat_binary(slices_spec: list[tuple[int, int, bytes]]) -> bytes:
    """Build a valid Universal Fat Binary (FAT_MAGIC, big-endian) containing multiple slices."""
    nfat = len(slices_spec)
    header_size = 8 + 20 * nfat
    offset = header_size
    arch_headers = bytearray()
    payload = bytearray()
    for cputype, cpusubtype, data in slices_spec:
        arch_headers.extend(struct.pack(">IIIII", cputype, cpusubtype, offset, len(data), 14))
        payload.extend(data)
        offset += len(data)
    return struct.pack(">II", ipa_audit.FAT_MAGIC, nfat) + bytes(arch_headers) + bytes(payload)


def build_synthetic_mobileprovision(
    *,
    get_task_allow: bool = False,
    enterprise: bool = False,
    adhoc: bool = False,
) -> bytes:
    data = {
        "Name": "UnitTest Profile",
        "TeamName": "Security QA Team",
        "TeamIdentifier": ["ABC1234567"],
        "Entitlements": {
            "get-task-allow": get_task_allow,
            "com.apple.security.application-groups": ["group.com.example.app"],
        },
    }
    if enterprise:
        data["ProvisionsAllDevices"] = True
    if adhoc:
        data["ProvisionedDevices"] = ["00008110-0011223344556677"]
    plist_bytes = plistlib.dumps(data, fmt=plistlib.FMT_XML)
    return b"\x30\x82\x01\x00CMS_HEADER" + plist_bytes + b"CMS_TRAILER"


class TestIPAAudit(unittest.TestCase):
    def test_shannon_entropy_bounds(self) -> None:
        self.assertEqual(ipa_audit.calculate_shannon_entropy(b""), 0.0)
        self.assertEqual(ipa_audit.calculate_shannon_entropy(b"\x00" * 512), 0.0)
        high_ent = ipa_audit.calculate_shannon_entropy(os.urandom(4096))
        self.assertGreater(high_ent, 7.5)

    def test_macho_header_parsing_hardened_and_metadata(self) -> None:
        raw = build_synthetic_macho64(
            pie=True,
            crypt_id=0,
            extra_bytes=b"___stack_chk_guard\x00_objc_release\x00__swift5_types\x00__objc_classlist\x00",
        )
        summary, findings = ipa_audit.audit_macho_binary(raw)
        self.assertEqual(len(summary["slices"]), 1)
        self.assertEqual(summary["slices"][0]["arch"], "arm64e")
        self.assertTrue(summary["slices"][0]["pie_enabled"])
        self.assertFalse(summary["slices"][0]["encrypted"])
        self.assertTrue(summary["stack_canary"])
        self.assertTrue(summary["arc_enabled"])
        self.assertTrue(summary["has_swift_metadata"])
        self.assertTrue(summary["has_objc_metadata"])
        self.assertEqual([f for f in findings if f.severity == "HIGH"], [])

    def test_macho_high_entropy_heuristic(self) -> None:
        raw = build_synthetic_macho64(pie=True, crypt_id=0, extra_bytes=os.urandom(4096))
        summary, findings = ipa_audit.audit_macho_binary(raw)
        self.assertGreaterEqual(summary["shannon_entropy"], 7.4)
        self.assertIn("IOS-RS-07", {f.rule_id for f in findings})

    def test_macho_detects_missing_pie_and_risks(self) -> None:
        raw = build_synthetic_macho64(
            pie=False,
            crypt_id=0,
            extra_bytes=(
                b"UIWebView\x00_strcpy\x00"
                b"-----BEGIN RSA PRIVATE KEY-----\x00"
                b"http://api.example-test.com/v1/login\x00"
            ),
        )
        _, findings = ipa_audit.audit_macho_binary(raw)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("IOS-CD-01", rule_ids)
        self.assertIn("IOS-CD-02", rule_ids)
        self.assertIn("IOS-PL-02", rule_ids)
        self.assertIn("IOS-CD-05", rule_ids)
        self.assertIn("IOS-CR-01", rule_ids)
        self.assertIn("IOS-NW-04", rule_ids)

    def test_macho_detects_cloud_access_keys(self) -> None:
        raw = build_synthetic_macho64(
            pie=True,
            extra_bytes=b"___stack_chk_guard\x00_objc_release\x00AKIAIOSFODNN7EXAMPLE\x00",
        )
        _, findings = ipa_audit.audit_macho_binary(raw)
        self.assertIn("IOS-CR-01", {f.rule_id for f in findings})

    def test_macho_invalid_binary_graceful(self) -> None:
        summary, findings = ipa_audit.audit_macho_binary(b"CORRUPT_HEADER_DATA")
        self.assertEqual(summary["slices"], [])
        self.assertIn("IOS-CD-00", {f.rule_id for f in findings})

    def test_universal_fat_binary_mixed_pie(self) -> None:
        slice_x86 = build_synthetic_macho64(cputype=0x01000007, cpusubtype=3, pie=False)
        slice_arm64e = build_synthetic_macho64(cputype=0x0100000C, cpusubtype=2, pie=True)
        fat = build_synthetic_fat_binary(
            [(0x01000007, 3, slice_x86), (0x0100000C, 2, slice_arm64e)]
        )
        summary, findings = ipa_audit.audit_macho_binary(fat)
        self.assertEqual([s["arch"] for s in summary["slices"]], ["x86_64", "arm64e"])
        pie_findings = [f for f in findings if f.rule_id == "IOS-CD-01"]
        self.assertEqual(len(pie_findings), 1)
        self.assertIn("x86_64", pie_findings[0].title)

    def test_encrypted_fairplay_slice_detection(self) -> None:
        raw = build_synthetic_macho64(
            pie=True,
            crypt_id=1,
            extra_bytes=b"___stack_chk_guard\x00_objc_release\x00",
        )
        summary, findings = ipa_audit.audit_macho_binary(raw)
        self.assertTrue(summary["slices"][0]["encrypted"])
        self.assertIn("IOS-RS-00", {f.rule_id for f in findings})

    def test_privacy_manifest_missing_corrupt_and_tracking_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "Test.app"
            app_dir.mkdir()
            meta, findings = ipa_audit.audit_privacy_manifest(app_dir, {})
            self.assertFalse(meta["present"])
            self.assertIn("IOS-PRIV-01", {f.rule_id for f in findings})

            (app_dir / "PrivacyInfo.xcprivacy").write_bytes(b"NOT_VALID_PLIST")
            _, findings_bad = ipa_audit.audit_privacy_manifest(app_dir, {})
            self.assertIn("IOS-PRIV-02", {f.rule_id for f in findings_bad})

            manifest = plistlib.dumps(
                {
                    "NSPrivacyTracking": True,
                    "NSPrivacyTrackingDomains": ["track.example.com"],
                    "NSPrivacyAccessedAPITypes": [
                        {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults"}
                    ],
                },
                fmt=plistlib.FMT_XML,
            )
            (app_dir / "PrivacyInfo.xcprivacy").write_bytes(manifest)
            meta2, findings2 = ipa_audit.audit_privacy_manifest(app_dir, {})
            self.assertTrue(meta2["present"])
            self.assertTrue(meta2["tracking"])
            self.assertIn("IOS-PRIV-03", {f.rule_id for f in findings2})

    def test_excessive_query_schemes_and_ats_exceptions(self) -> None:
        plist_data = {
            "CFBundleIdentifier": "com.example.sec",
            "CFBundleExecutable": "SecApp",
            "MinimumOSVersion": "12.0",
            "LSApplicationQueriesSchemes": [f"app{i}" for i in range(20)],
            "NSAppTransportSecurity": {
                "NSAllowsArbitraryLoadsInWebContent": True,
                "NSExceptionDomains": {
                    "legacy.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True}
                },
                "NSPinnedDomains": {"api.example.com": {"NSIncludesSubdomains": True}},
            },
        }
        meta, findings = ipa_audit.audit_info_plist(plist_data)
        rule_ids = {f.rule_id for f in findings}
        self.assertEqual(meta["query_schemes_count"], 20)
        self.assertEqual(meta["pinned_domains"], ["api.example.com"])
        self.assertIn("IOS-PRIV-07", rule_ids)
        self.assertIn("IOS-NW-01B", rule_ids)
        self.assertIn("IOS-NW-02", rule_ids)
        self.assertIn("IOS-CD-04", rule_ids)

    def test_provisioning_profile_types(self) -> None:
        prov_ent = ipa_audit.parse_mobileprovision(build_synthetic_mobileprovision(enterprise=True))
        assert prov_ent is not None
        meta_ent, findings_ent = ipa_audit.audit_mobileprovision(prov_ent)
        self.assertEqual(meta_ent["profile_type"], "Enterprise (In-House)")
        self.assertIn("IOS-RS-06", {f.rule_id for f in findings_ent})

        prov_adhoc = ipa_audit.parse_mobileprovision(build_synthetic_mobileprovision(adhoc=True))
        assert prov_adhoc is not None
        meta_adhoc, _ = ipa_audit.audit_mobileprovision(prov_adhoc)
        self.assertEqual(meta_adhoc["profile_type"], "Ad-Hoc")

    def test_embedded_frameworks_sdk_privacy_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "App.app"
            fw1 = app_dir / "Frameworks" / "LegacySDK.framework"
            fw2 = app_dir / "Frameworks" / "ModernSDK.framework"
            fw1.mkdir(parents=True)
            fw2.mkdir(parents=True)
            (fw1 / "LegacySDK").write_bytes(build_synthetic_macho64(pie=True, extra_bytes=b"UIWebView\x00"))
            (fw2 / "ModernSDK").write_bytes(
                build_synthetic_macho64(pie=True, extra_bytes=b"___stack_chk_guard\x00")
            )
            (fw2 / "PrivacyInfo.xcprivacy").write_bytes(plistlib.dumps({"NSPrivacyTracking": False}))

            scanned, cov, findings = ipa_audit.audit_embedded_frameworks(app_dir)
            self.assertEqual(len(scanned), 2)
            self.assertEqual(cov["total_frameworks"], 2)
            self.assertEqual(cov["with_privacy_manifest"], 1)
            self.assertEqual(cov["coverage_pct"], 50.0)
            rule_ids = {f.rule_id for f in findings}
            self.assertIn("IOS-PL-02B", rule_ids)
            self.assertIn("IOS-PRIV-04", rule_ids)

    def test_html_report_escapes_untrusted_bundle_name(self) -> None:
        report = {
            "target": "demo.ipa",
            "app_bundle": "Demo.app",
            "info_plist": {
                "bundle_name": "<script>alert(1)</script>",
                "bundle_id": "com.example.xss",
                "version": "1.0",
                "build": "1",
                "min_os_version": "16.0",
            },
            "binary": {"shannon_entropy": 5.1},
            "sdk_privacy_coverage": {"coverage_pct": 100.0},
            "summary": {"total": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
            "findings": [],
        }
        rendered = ipa_audit.format_html(report)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)

    def test_full_ipa_audit_and_all_output_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ipa_path = Path(tmp) / "DemoApp.ipa"
            info_plist = plistlib.dumps(
                {
                    "CFBundleIdentifier": "com.example.demo",
                    "CFBundleDisplayName": "DemoApp",
                    "CFBundleShortVersionString": "2.1.0",
                    "CFBundleVersion": "42",
                    "MinimumOSVersion": "15.0",
                    "CFBundleExecutable": "DemoApp",
                    "UIFileSharingEnabled": True,
                    "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
                    "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoapp"]}],
                    "NSCameraUsageDescription": "Scan QR codes",
                },
                fmt=plistlib.FMT_BINARY,
            )
            binary = build_synthetic_macho64(
                pie=True,
                crypt_id=0,
                extra_bytes=b"___stack_chk_guard\x00_objc_release\x00",
            )
            provision = build_synthetic_mobileprovision(get_task_allow=True)
            fw_bin = build_synthetic_macho64(
                pie=True, extra_bytes=b"___stack_chk_guard\x00_objc_release\x00"
            )

            with zipfile.ZipFile(ipa_path, "w") as zf:
                zf.writestr("Payload/DemoApp.app/Info.plist", info_plist)
                zf.writestr("Payload/DemoApp.app/DemoApp", binary)
                zf.writestr("Payload/DemoApp.app/embedded.mobileprovision", provision)
                zf.writestr("Payload/DemoApp.app/Frameworks/CoreKit.framework/CoreKit", fw_bin)

            report = ipa_audit.run_audit(ipa_path)
            self.assertEqual(report["info_plist"]["bundle_id"], "com.example.demo")
            self.assertEqual(report["summary"]["HIGH"], 2)
            self.assertEqual(report["summary"]["MEDIUM"], 1)

            md = ipa_audit.format_markdown(report)
            self.assertIn("Shannon Entropy", md)
            self.assertIn("CoreKit.framework", md)

            html_out = Path(tmp) / "report.html"
            rc_html = ipa_audit.main([str(ipa_path), "--format", "html", "-o", str(html_out)])
            self.assertEqual(rc_html, 0)
            self.assertIn("<!DOCTYPE html>", html_out.read_text(encoding="utf-8"))

            json_out = Path(tmp) / "report.json"
            exit_code = ipa_audit.main(
                [str(ipa_path), "--format", "json", "-o", str(json_out), "--fail-on-high"]
            )
            self.assertEqual(exit_code, 2)
            self.assertIn("com.example.demo", json_out.read_text(encoding="utf-8"))

    def test_missing_target_returns_error_code(self) -> None:
        exit_code = ipa_audit.main(["/nonexistent/path/NotFound.ipa"])
        self.assertEqual(exit_code, 1)

    def test_unpacked_app_directory_audit_direct(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "Direct.app"
            app_dir.mkdir()
            (app_dir / "Info.plist").write_bytes(
                plistlib.dumps(
                    {
                        "CFBundleIdentifier": "com.example.direct",
                        "CFBundleExecutable": "Direct",
                        "MinimumOSVersion": "16.0",
                        "UIBackgroundModes": ["fetch", "remote-notification"],
                    }
                )
            )
            (app_dir / "Direct").write_bytes(
                build_synthetic_macho64(pie=True, extra_bytes=b"___stack_chk_guard\x00_objc_release\x00")
            )
            (app_dir / "PrivacyInfo.xcprivacy").write_bytes(plistlib.dumps({"NSPrivacyTracking": False}))
            report = ipa_audit.run_audit(app_dir)
            self.assertEqual(report["info_plist"]["background_modes"], ["fetch", "remote-notification"])
            self.assertEqual(report["summary"]["HIGH"], 0)

    def test_http_url_whitelist_filters_xml_schemas(self) -> None:
        raw = build_synthetic_macho64(
            pie=True,
            extra_bytes=(
                b"___stack_chk_guard\x00_objc_release\x00"
                b"http://www.apple.com/DTDs/PropertyList-1.0.dtd\x00"
                b"http://www.w3.org/2001/XMLSchema\x00"
                b"http://localhost:8080/health\x00"
            ),
        )
        summary, findings = ipa_audit.audit_macho_binary(raw)
        self.assertEqual(summary["http_url_count"], 0)
        self.assertNotIn("IOS-NW-04", {f.rule_id for f in findings})

    def test_corrupt_mobileprovision_returns_none(self) -> None:
        self.assertIsNone(ipa_audit.parse_mobileprovision(b"NO_XML_HERE"))
        self.assertIsNone(ipa_audit.parse_mobileprovision(b"<?xml version='1.0'?><broken></plist>"))


if __name__ == "__main__":
    unittest.main()
