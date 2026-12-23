#!/usr/bin/env python3
"""
Apple PrivacyInfo.xcprivacy & Required Reason API Auditor (`privacy_api_audit.py`).

Zero-dependency pure Python 3 tool that scans iOS Swift / Objective-C / C
source code for Apple's 5 Required Reason API categories (preventing App Store
Connect ITMS-91053 rejections), cross-checks them against an existing
`PrivacyInfo.xcprivacy` file, and can generate a starter compliant manifest.

Categories covered:
  1. NSPrivacyAccessedAPICategoryFileTimestamp
  2. NSPrivacyAccessedAPICategorySystemBootTime
  3. NSPrivacyAccessedAPICategoryDiskSpace
  4. NSPrivacyAccessedAPICategoryActiveKeyboards
  5. NSPrivacyAccessedAPICategoryUserDefaults

Usage:
    python3 privacy_api_audit.py /path/to/ios-project
    python3 privacy_api_audit.py /path/to/ios-project --manifest path/to/PrivacyInfo.xcprivacy --fail-on-missing
    python3 privacy_api_audit.py /path/to/ios-project --generate-manifest starter_PrivacyInfo.xcprivacy
"""

from __future__ import annotations

import argparse
import json
import plistlib
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Pattern, Set, Tuple


SKIP_DIRS = {
    ".git",
    "Pods",
    "Carthage",
    "DerivedData",
    "build",
    ".build",
    "node_modules",
    "__pycache__",
}

SOURCE_EXTS = {".swift", ".m", ".mm", ".h", ".c", ".cpp"}

REQUIRED_REASON_RULES: Dict[str, Dict[str, Any]] = {
    "NSPrivacyAccessedAPICategoryFileTimestamp": {
        "label": "File Timestamp APIs",
        "default_reason": "C617.1",
        "patterns": [
            re.compile(r"\b(?:creationDateKey|contentModificationDateKey|NSFileCreationDate|NSFileModificationDate)\b"),
            re.compile(r"\b(?:getattrlist|getattrlistbulk|fgetattrlist|stat|fstat|fstatat|lstat)\s*\("),
        ],
    },
    "NSPrivacyAccessedAPICategorySystemBootTime": {
        "label": "System Boot Time APIs",
        "default_reason": "35F9.1",
        "patterns": [
            re.compile(r"\b(?:systemUptime|mach_absolute_time|mach_continuous_time)\b"),
            re.compile(r"\bKERN_BOOTTIME\b"),
        ],
    },
    "NSPrivacyAccessedAPICategoryDiskSpace": {
        "label": "Disk Space APIs",
        "default_reason": "E174.1",
        "patterns": [
            re.compile(
                r"\b(?:volumeAvailableCapacityKey|volumeAvailableCapacityForImportantUsageKey|"
                r"volumeAvailableCapacityForOpportunisticUsageKey|volumeTotalCapacityKey|"
                r"NSFileSystemFreeSize|NSFileSystemSize)\b"
            ),
            re.compile(r"\b(?:statfs|statvfs|fstatfs|fstatvfs)\s*\("),
        ],
    },
    "NSPrivacyAccessedAPICategoryActiveKeyboards": {
        "label": "Active Keyboards APIs",
        "default_reason": "54BD.1",
        "patterns": [
            re.compile(r"\bactiveInputModes\b"),
        ],
    },
    "NSPrivacyAccessedAPICategoryUserDefaults": {
        "label": "UserDefaults APIs",
        "default_reason": "CA92.1",
        "patterns": [
            re.compile(r"\b(?:UserDefaults|NSUserDefaults|@AppStorage)\b"),
        ],
    },
}


def _is_comment(line: str) -> bool:
    s = line.lstrip()
    return s.startswith(("//", "/*", "*"))


def scan_required_reason_apis(target: Path) -> Dict[str, List[Dict[str, Any]]]:
    """Scan a source tree or single file for Apple Required Reason API calls."""
    if not target.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    hits: Dict[str, List[Dict[str, Any]]] = {cat: [] for cat in REQUIRED_REASON_RULES}
    base_dir = target if target.is_dir() else target.parent

    files: List[Path]
    if target.is_file():
        files = [target] if target.suffix.lower() in SOURCE_EXTS else []
    else:
        files = [
            p
            for p in sorted(target.rglob("*"))
            if p.is_file()
            and p.suffix.lower() in SOURCE_EXTS
            and not any(part in SKIP_DIRS for part in p.parts)
        ]

    for fpath in files:
        try:
            lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        rel = str(fpath.relative_to(base_dir)) if fpath != base_dir else fpath.name
        for line_no, text in enumerate(lines, 1):
            if _is_comment(text):
                continue
            for category, spec in REQUIRED_REASON_RULES.items():
                patterns: List[Pattern[str]] = spec["patterns"]
                if any(pat.search(text) for pat in patterns):
                    hits[category].append(
                        {"file": rel, "line": line_no, "snippet": text.strip()[:120]}
                    )

    return {cat: items for cat, items in hits.items() if items}


def load_declared_categories(manifest_path: Path) -> Set[str]:
    """Read declared NSPrivacyAccessedAPIType entries from PrivacyInfo.xcprivacy."""
    with manifest_path.open("rb") as f:
        data = plistlib.load(f)
    declared: Set[str] = set()
    for entry in data.get("NSPrivacyAccessedAPITypes") or []:
        if isinstance(entry, dict) and entry.get("NSPrivacyAccessedAPIType"):
            declared.add(str(entry["NSPrivacyAccessedAPIType"]))
    return declared


def find_manifest_in_project(target: Path) -> Optional[Path]:
    if not target.is_dir():
        return None
    for p in sorted(target.rglob("PrivacyInfo.xcprivacy")):
        if not any(part in SKIP_DIRS for part in p.parts):
            return p
    return None


def build_starter_manifest(detected_categories: List[str]) -> Dict[str, Any]:
    """Build a valid starter PrivacyInfo.xcprivacy dictionary for detected categories."""
    api_entries = []
    for cat in sorted(detected_categories):
        default_reason = REQUIRED_REASON_RULES[cat]["default_reason"]
        api_entries.append(
            {
                "NSPrivacyAccessedAPIType": cat,
                "NSPrivacyAccessedAPITypeReasons": [default_reason],
            }
        )
    return {
        "NSPrivacyTracking": False,
        "NSPrivacyTrackingDomains": [],
        "NSPrivacyCollectedDataTypes": [],
        "NSPrivacyAccessedAPITypes": api_entries,
    }


def run_privacy_audit(target: Path, manifest_path: Optional[Path] = None) -> Dict[str, Any]:
    hits = scan_required_reason_apis(target)
    detected = sorted(hits.keys())

    resolved_manifest = manifest_path or find_manifest_in_project(target)
    declared: Set[str] = set()
    manifest_found = False
    if resolved_manifest and resolved_manifest.is_file():
        manifest_found = True
        declared = load_declared_categories(resolved_manifest)

    undeclared = sorted(set(detected) - declared)
    unused_declarations = sorted(declared - set(detected))

    return {
        "target": str(target),
        "manifest_path": str(resolved_manifest) if manifest_found else None,
        "detected_categories": detected,
        "declared_categories": sorted(declared),
        "undeclared_categories": undeclared,
        "unused_declarations": unused_declarations,
        "compliant": len(undeclared) == 0,
        "hits": hits,
    }


def format_text(report: Dict[str, Any]) -> str:
    lines = [
        "=" * 72,
        f"Apple Required Reason API Audit: {report['target']}",
        f"Manifest: {report['manifest_path'] or '<NOT FOUND>'}",
        f"Status  : {'COMPLIANT' if report['compliant'] else 'MISSING DECLARATIONS (ITMS-91053 RISK)'}",
        "=" * 72,
    ]
    for cat in report["detected_categories"]:
        cnt = len(report["hits"][cat])
        status = "DECLARED" if cat in report["declared_categories"] else "UNDECLARED (!)"
        lines.append(f"  - {cat} ({cnt} hit(s)) -> [{status}]")
    if report["undeclared_categories"]:
        lines.append("\n[!] Undeclared Required Reason API categories:")
        for cat in report["undeclared_categories"]:
            lines.append(f"    * {cat} (suggested starter reason: {REQUIRED_REASON_RULES[cat]['default_reason']})")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit Swift/ObjC source code for Apple Required Reason APIs & PrivacyInfo.xcprivacy compliance."
    )
    parser.add_argument("target", type=Path, help="Path to iOS source project directory or file")
    parser.add_argument("--manifest", type=Path, help="Explicit path to PrivacyInfo.xcprivacy")
    parser.add_argument("--json", action="store_true", help="Print JSON output")
    parser.add_argument(
        "--generate-manifest",
        type=Path,
        help="Write a starter PrivacyInfo.xcprivacy XML file populated with detected categories",
    )
    parser.add_argument(
        "--fail-on-missing",
        action="store_true",
        help="Exit with code 2 if any detected Required Reason API category is missing from PrivacyInfo.xcprivacy",
    )
    args = parser.parse_args(argv)

    try:
        report = run_privacy_audit(args.target, manifest_path=args.manifest)
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    if args.generate_manifest:
        starter = build_starter_manifest(report["detected_categories"])
        with args.generate_manifest.open("wb") as f:
            plistlib.dump(starter, f, fmt=plistlib.FMT_XML)
        print(f"[+] Starter PrivacyInfo.xcprivacy generated at: {args.generate_manifest}")

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(format_text(report))

    if args.fail_on_missing and not report["compliant"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
