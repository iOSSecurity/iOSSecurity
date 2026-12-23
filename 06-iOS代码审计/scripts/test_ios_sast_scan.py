#!/usr/bin/env python3
"""Comprehensive unit tests for ios_sast_scan.py (v2) across Swift, ObjC, Plist, SBOM & suppression."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import ios_sast_scan as scanner


TESTS_DIR = Path(__file__).resolve().parent.parent / "rules" / "tests"


class TestIOSSastScanner(unittest.TestCase):
    def test_swift_vulnerable_fixture_detections(self) -> None:
        report = scanner.scan_path(TESTS_DIR / "vulnerable_sample.swift")
        found_ids = {f["rule_id"] for f in report["findings"]}
        expected = {
            "ios-weak-hash-md5-sha1",
            "ios-aes-ecb-mode",
            "ios-weak-cipher-des-rc4",
            "ios-insecure-random",
            "ios-keychain-accessible-always",
            "ios-file-protection-none",
            "ios-userdefaults-sensitive-key",
            "ios-pasteboard-global-write",
            "ios-sensitive-logging",
            "ios-deprecated-uiwebview",
            "ios-wkwebview-allow-file-access",
            "ios-wkwebview-js-interpolation",
            "ios-nspredicate-interpolation",
            "ios-biometrics-audit-reminder",
        }
        self.assertTrue(expected.issubset(found_ids), f"Missing rules: {expected - found_ids}")

    def test_swift_secure_fixture_zero_findings(self) -> None:
        report = scanner.scan_path(TESTS_DIR / "secure_sample.swift")
        self.assertEqual(report["summary"]["total"], 0, f"Unexpected findings: {report['findings']}")

    def test_objc_vulnerable_and_secure_fixtures(self) -> None:
        vuln = scanner.scan_path(TESTS_DIR / "vulnerable_sample.m")
        vuln_ids = {f["rule_id"] for f in vuln["findings"]}
        self.assertIn("ios-weak-hash-md5-sha1", vuln_ids)
        self.assertIn("ios-aes-ecb-mode", vuln_ids)
        self.assertIn("ios-weak-cipher-des-rc4", vuln_ids)
        self.assertIn("ios-unsafe-c-string-api", vuln_ids)
        self.assertIn("ios-keychain-accessible-always", vuln_ids)
        self.assertIn("ios-deprecated-uiwebview", vuln_ids)

        secure = scanner.scan_path(TESTS_DIR / "secure_sample.m")
        self.assertEqual(secure["summary"]["total"], 0, f"Unexpected ObjC findings: {secure['findings']}")

    def test_v2_new_rules_swiftui_unarchiver_cookie_urlcache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "NewRules.swift"
            sample.write_text(
                """
import Foundation
import SwiftUI
struct SettingsView: View {
    @AppStorage("user_session_token") var sessionToken: String = ""
    func risky(data: Data, trust: SecTrust) {
        let _ = NSKeyedUnarchiver.unarchiveObject(with: data)
        let _ = URLCache(memoryCapacity: 1024, diskCapacity: 50000, diskPath: nil)
        SecTrustSetAnchorCertificatesOnly(trust, false)
        let _ = [HTTPCookiePropertyKey.secure: false]
        let _ = "AKIAIOSFODNN7EXAMPLE"
    }
}
""",
                encoding="utf-8",
            )
            report = scanner.scan_path(sample)
            ids = {f["rule_id"] for f in report["findings"]}
            self.assertIn("ios-swiftui-appstorage-sensitive", ids)
            self.assertIn("ios-insecure-keyed-unarchiver", ids)
            self.assertIn("ios-urlcache-disk-capacity", ids)
            self.assertIn("ios-sectrust-anchor-only-false", ids)
            self.assertIn("ios-cookie-insecure-flags", ids)
            self.assertIn("ios-hardcoded-cloud-key", ids)

    def test_inline_suppression_comment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "Suppressed.swift"
            sample.write_text(
                """
let _ = rand() // ios-sast-ignore: ios-insecure-random
let _ = Insecure.MD5.hash(data: Data()) // ios-sast-ignore
let _ = Insecure.SHA1.hash(data: Data()) // ios-sast-ignore: other-rule-id
""",
                encoding="utf-8",
            )
            report = scanner.scan_path(sample)
            self.assertEqual(report["summary"]["total"], 1)
            self.assertEqual(report["findings"][0]["line"], 4)

    def test_podfile_lock_and_package_resolved_sbom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pod_lock = Path(tmp) / "Podfile.lock"
            pod_lock.write_text(
                """PODS:
  - AFNetworking (3.2.1):
    - AFNetworking/NSURLSession (= 3.2.1)
  - Alamofire (5.9.1)

DEPENDENCIES:
  - AFNetworking
""",
                encoding="utf-8",
            )
            spm = Path(tmp) / "Package.resolved"
            spm.write_text(
                json.dumps(
                    {
                        "pins": [
                            {
                                "identity": "swift-crypto",
                                "state": {"version": "3.8.0"},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            report = scanner.scan_path(Path(tmp))
            self.assertEqual(report["dependencies_count"], 3)
            ids = {f["rule_id"] for f in report["findings"]}
            self.assertIn("ios-dep-legacy-afnetworking", ids)

    def test_custom_exclude_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            gen_dir = Path(tmp) / "GeneratedMocks"
            gen_dir.mkdir()
            (gen_dir / "Mock.swift").write_text("let _ = UIWebView()", encoding="utf-8")
            report_default = scanner.scan_path(Path(tmp))
            self.assertEqual(report_default["summary"]["ERROR"], 1)
            report_excl = scanner.scan_path(Path(tmp), excludes={"GeneratedMocks"})
            self.assertEqual(report_excl["summary"]["total"], 0)

    def test_plist_fixture_and_sarif_export(self) -> None:
        report = scanner.scan_path(TESTS_DIR / "vulnerable_Info.plist")
        found_ids = {f["rule_id"] for f in report["findings"]}
        self.assertIn("ios-ats-allows-arbitrary-loads", found_ids)
        self.assertIn("ios-itunes-file-sharing-enabled", found_ids)

        with tempfile.TemporaryDirectory() as tmp:
            sarif_out = Path(tmp) / "results.sarif"
            rc = scanner.main([str(TESTS_DIR), "--format", "sarif", "-o", str(sarif_out), "--fail-on-error"])
            self.assertEqual(rc, 2)
            sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_data["version"], "2.1.0")
            self.assertGreaterEqual(len(sarif_data["runs"][0]["results"]), 20)

    def test_markdown_report_and_missing_target(self) -> None:
        md = scanner.format_markdown(scanner.scan_path(TESTS_DIR / "secure_sample.swift"))
        self.assertIn("未发现安全规则命中", md)
        self.assertEqual(scanner.main(["/nonexistent/path/NotFound.swift"]), 1)

    def test_comment_lines_are_not_flagged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "Comments.swift"
            f.write_text(
                """
// let _ = UIWebView()
/* let _ = kCCOptionECBMode */
 * let _ = kSecAttrAccessibleAlways
""",
                encoding="utf-8",
            )
            report = scanner.scan_path(f)
            self.assertEqual(report["summary"]["total"], 0)

    def test_objc_nslog_format_string_and_unarchiver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "ObjCExtra.m"
            f.write_text(
                """
void demo(NSString *userMsg, NSData *blob) {
    NSLog(userMsg);
    id obj = [NSKeyedUnarchiver unarchiveObjectWithData:blob];
    (void)obj;
}
""",
                encoding="utf-8",
            )
            report = scanner.scan_path(f)
            ids = {item["rule_id"] for item in report["findings"]}
            self.assertIn("ios-nslog-format-string", ids)
            self.assertIn("ios-insecure-keyed-unarchiver", ids)

    def test_single_file_podfile_lock_and_package_resolved_v1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            spm_v1 = Path(tmp) / "Package.resolved"
            spm_v1.write_text(
                json.dumps(
                    {
                        "object": {
                            "pins": [
                                {"package": "UIWebViewBridge", "state": {"version": "1.0.0"}}
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            report = scanner.scan_path(spm_v1)
            self.assertEqual(report["dependencies_count"], 1)
            self.assertIn("ios-dep-deprecated-webview", {f["rule_id"] for f in report["findings"]})

    def test_entitlements_get_task_allow_detection(self) -> None:
        report = scanner.scan_path(TESTS_DIR / "vulnerable_App.entitlements")
        self.assertIn("ios-entitlements-get-task-allow", {f["rule_id"] for f in report["findings"]})
        self.assertEqual(report["summary"]["ERROR"], 1)


if __name__ == "__main__":
    unittest.main()
