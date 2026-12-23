#!/usr/bin/env python3
"""
iOSSecurity Unified CLI Launcher (`iossec.py`).

Single entry-point dispatcher unifying all zero-dependency iOS security
auditing, Mach-O/Plist inspection, SAST/SBOM, privacy compliance, and
repository verification tools in this project.

Subcommands:
    audit    -> 04-iOS安全工具/scripts/ipa_audit.py       (IPA/.app static security audit)
    diff     -> 04-iOS安全工具/scripts/ipa_diff.py        (Two-version IPA regression diff)
    macho    -> 04-iOS安全工具/scripts/macho_inspector.py (Cross-platform Mach-O inspector)
    plist    -> 04-iOS安全工具/scripts/plist_inspector.py (Cross-platform Plist/Provision decoder)
    sast     -> 06-iOS代码审计/scripts/ios_sast_scan.py   (Swift/ObjC/Plist SAST & SBOM scanner)
    privacy  -> 06-iOS代码审计/scripts/privacy_api_audit.py (Apple Required Reason API auditor)
    verify   -> scripts/verify_repo.py                    (Repository integrity & link validator)

Usage:
    python3 scripts/iossec.py --help
    python3 scripts/iossec.py audit App.ipa --format html -o report.html
    python3 scripts/iossec.py diff v1.ipa v2.ipa --fail-on-regression
    python3 scripts/iossec.py sast /path/to/ios-project --format sarif -o results.sarif
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent

SUBCOMMANDS: Dict[str, Tuple[Path, str]] = {
    "audit": (
        REPO_ROOT / "04-iOS安全工具" / "scripts" / "ipa_audit.py",
        "Static OWASP MASVS security & privacy audit for .ipa / .app",
    ),
    "diff": (
        REPO_ROOT / "04-iOS安全工具" / "scripts" / "ipa_diff.py",
        "Compare baseline vs candidate .ipa/.app for security regressions",
    ),
    "macho": (
        REPO_ROOT / "04-iOS安全工具" / "scripts" / "macho_inspector.py",
        "Cross-platform Fat/Thin Mach-O binary & W^X segment inspector",
    ),
    "plist": (
        REPO_ROOT / "04-iOS安全工具" / "scripts" / "plist_inspector.py",
        "Cross-platform binary/XML .plist & .mobileprovision decoder/searcher",
    ),
    "entitlements": (
        REPO_ROOT / "04-iOS安全工具" / "scripts" / "entitlements_audit.py",
        "Deep security risk auditor for .entitlements & .mobileprovision",
    ),
    "aasa": (
        REPO_ROOT / "04-iOS安全工具" / "scripts" / "aasa_audit.py",
        "Apple Universal Links (apple-app-site-association) security auditor",
    ),
    "xcode": (
        REPO_ROOT / "04-iOS安全工具" / "scripts" / "xcode_project_audit.py",
        "Xcode project.pbxproj hardening & Build Phase supply-chain auditor",
    ),
    "sast": (
        REPO_ROOT / "06-iOS代码审计" / "scripts" / "ios_sast_scan.py",
        "Zero-dependency Swift/ObjC/Plist/Entitlements SAST & SBOM scanner",
    ),
    "privacy": (
        REPO_ROOT / "06-iOS代码审计" / "scripts" / "privacy_api_audit.py",
        "Apple Required Reason API scanner & PrivacyInfo.xcprivacy generator",
    ),
    "triage": (
        REPO_ROOT / "07-iOS病毒分析" / "scripts" / "sysdiagnose_triage.py",
        "Forensic triage for iOS sysdiagnose archives (Shutdown.log & .ips)",
    ),
    "verify": (
        REPO_ROOT / "scripts" / "verify_repo.py",
        "Repository link integrity, YAML/JS/Python hygiene & stats validator",
    ),
    "search": (
        REPO_ROOT / "scripts" / "kb_search.py",
        "Full-text search across all iOS security guides, Glossary, CVEs & rules",
    ),
}


def print_help() -> None:
    print("iOSSecurity Unified CLI Suite (Zero-Dependency Python 3)")
    print("\nUsage:\n  python3 scripts/iossec.py <command> [args...]\n")
    print("Available commands:")
    for name, (_, desc) in SUBCOMMANDS.items():
        print(f"  {name:10} {desc}")
    print("\nRun `python3 scripts/iossec.py <command> --help` for command-specific options.")


def _load_module(script_path: Path, module_name: str):
    parent = str(script_path.parent)
    if parent not in sys.path:
        sys.path.insert(0, parent)
    spec = importlib.util.spec_from_file_location(module_name, script_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load script: {script_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help", "help"):
        print_help()
        return 0

    cmd = args[0]
    rest = args[1:]
    if cmd not in SUBCOMMANDS:
        print(f"[ERROR] Unknown command: '{cmd}'\n", file=sys.stderr)
        print_help()
        return 1

    script_path, _ = SUBCOMMANDS[cmd]
    mod = _load_module(script_path, f"iossec_cmd_{cmd}")
    return int(mod.main(rest))


if __name__ == "__main__":
    raise SystemExit(main())
