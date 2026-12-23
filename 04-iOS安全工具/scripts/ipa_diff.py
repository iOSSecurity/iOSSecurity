#!/usr/bin/env python3
"""
iOS IPA Security Baseline Regression Diff Tool (`ipa_diff.py`).

Compares a baseline `.ipa`/`.app` release against a new candidate release
using `ipa_audit.py` to detect security & privacy regressions before shipping:
  - Newly introduced vs resolved security findings
  - Newly added / removed sensitive privacy permissions (`NS*UsageDescription`)
  - Newly added / removed URL Schemes & `LSApplicationQueriesSchemes` growth
  - Supply-chain diff of embedded `Frameworks/` and `.dylib` binaries
  - Binary size, Shannon entropy, PIE, Stack Canary, ARC, and SDK Privacy
    Manifest coverage deltas
  - CI/CD regression gate (`--fail-on-regression`) exiting with code 2 when
    any new HIGH or MEDIUM finding is introduced in the candidate build.

Usage:
    python3 ipa_diff.py baseline_v1.ipa candidate_v2.ipa
    python3 ipa_diff.py baseline_v1.ipa candidate_v2.ipa --format markdown -o diff.md
    python3 ipa_diff.py baseline_v1.ipa candidate_v2.ipa --fail-on-regression
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import ipa_audit  # noqa: E402


def _finding_key(item: Dict[str, Any]) -> Tuple[str, str]:
    return (str(item.get("rule_id", "")), str(item.get("severity", "")))


def diff_reports(base_report: Dict[str, Any], cand_report: Dict[str, Any]) -> Dict[str, Any]:
    """Compute security, privacy, binary, and supply-chain deltas between two audit reports."""
    base_findings = {_finding_key(f): f for f in base_report.get("findings", [])}
    cand_findings = {_finding_key(f): f for f in cand_report.get("findings", [])}

    new_findings = [f for k, f in cand_findings.items() if k not in base_findings]
    resolved_findings = [f for k, f in base_findings.items() if k not in cand_findings]
    new_findings.sort(key=lambda f: (ipa_audit.SEVERITY_ORDER.get(f["severity"], 9), f["rule_id"]))
    resolved_findings.sort(key=lambda f: (ipa_audit.SEVERITY_ORDER.get(f["severity"], 9), f["rule_id"]))

    base_info = base_report.get("info_plist", {})
    cand_info = cand_report.get("info_plist", {})

    base_perms = set(base_info.get("permissions", []))
    cand_perms = set(cand_info.get("permissions", []))

    base_schemes = set(base_info.get("url_schemes", []))
    cand_schemes = set(cand_info.get("url_schemes", []))

    base_fws = {fw["name"] for fw in base_report.get("frameworks", [])}
    cand_fws = {fw["name"] for fw in cand_report.get("frameworks", [])}

    base_bin = base_report.get("binary", {})
    cand_bin = cand_report.get("binary", {})

    base_cov = base_report.get("sdk_privacy_coverage", {})
    cand_cov = cand_report.get("sdk_privacy_coverage", {})

    regressions_high_med = [f for f in new_findings if f["severity"] in ("HIGH", "MEDIUM")]

    return {
        "baseline": {
            "target": base_report.get("target"),
            "bundle_id": base_info.get("bundle_id"),
            "version": f"{base_info.get('version')} ({base_info.get('build')})",
            "summary": base_report.get("summary", {}),
        },
        "candidate": {
            "target": cand_report.get("target"),
            "bundle_id": cand_info.get("bundle_id"),
            "version": f"{cand_info.get('version')} ({cand_info.get('build')})",
            "summary": cand_report.get("summary", {}),
        },
        "has_regression": len(regressions_high_med) > 0,
        "regression_count": len(regressions_high_med),
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "permissions_delta": {
            "added": sorted(cand_perms - base_perms),
            "removed": sorted(base_perms - cand_perms),
        },
        "url_schemes_delta": {
            "added": sorted(cand_schemes - base_schemes),
            "removed": sorted(base_schemes - cand_schemes),
            "query_schemes_delta": int(cand_info.get("query_schemes_count", 0))
            - int(base_info.get("query_schemes_count", 0)),
        },
        "frameworks_delta": {
            "added": sorted(cand_fws - base_fws),
            "removed": sorted(base_fws - cand_fws),
        },
        "binary_delta": {
            "size_bytes_delta": int(cand_bin.get("size_bytes", 0)) - int(base_bin.get("size_bytes", 0)),
            "entropy_baseline": base_bin.get("shannon_entropy", 0.0),
            "entropy_candidate": cand_bin.get("shannon_entropy", 0.0),
            "stack_canary_changed": base_bin.get("stack_canary") != cand_bin.get("stack_canary"),
            "arc_changed": base_bin.get("arc_enabled") != cand_bin.get("arc_enabled"),
            "sdk_privacy_coverage_baseline": base_cov.get("coverage_pct", 100.0),
            "sdk_privacy_coverage_candidate": cand_cov.get("coverage_pct", 100.0),
        },
    }


def format_markdown(diff: Dict[str, Any]) -> str:
    b = diff["baseline"]
    c = diff["candidate"]
    bd = diff["binary_delta"]
    status = "🔴 检测到中高危安全回退 (REGRESSION)" if diff["has_regression"] else "✅ 未发现中高危安全回退 (PASS)"

    lines = [
        "# iOS IPA 双版本安全基线回归对比报告",
        "",
        f"> **评估结论**：{status}",
        "",
        "## 1. 版本基线对比",
        "",
        "| 维度 | 基线版本 (Baseline) | 待发布版本 (Candidate) |",
        "| :--- | :--- | :--- |",
        f"| **目标包** | `{b['target']}` | `{c['target']}` |",
        f"| **版本号** | `{b['version']}` | `{c['version']}` |",
        f"| **风险统计 (H/M/L/I)** | `{b['summary'].get('HIGH',0)} / {b['summary'].get('MEDIUM',0)} / {b['summary'].get('LOW',0)} / {b['summary'].get('INFO',0)}` | `{c['summary'].get('HIGH',0)} / {c['summary'].get('MEDIUM',0)} / {c['summary'].get('LOW',0)} / {c['summary'].get('INFO',0)}` |",
        f"| **二进制熵值** | `{bd['entropy_baseline']}` | `{bd['entropy_candidate']}` |",
        f"| **SDK 隐私清单覆盖率** | `{bd['sdk_privacy_coverage_baseline']}%` | `{bd['sdk_privacy_coverage_candidate']}%` |",
        "",
        f"## 2. 新增安全风险 ({len(diff['new_findings'])})",
        "",
    ]

    if not diff["new_findings"]:
        lines.append("✅ 新版本未引入新的静态安全告警。")
    else:
        for f in diff["new_findings"]:
            lines.append(f"- **[{f['severity']}] `{f['rule_id']}` ({f['masvs']})** — {f['title']}")

    lines.extend(["", f"## 3. 已修复/消除的风险 ({len(diff['resolved_findings'])})", ""])
    if not diff["resolved_findings"]:
        lines.append("— 无变动")
    else:
        for f in diff["resolved_findings"]:
            lines.append(f"- ~~**[{f['severity']}] `{f['rule_id']}`** — {f['title']}~~")

    lines.extend(["", "## 4. 隐私权限、URL Scheme 与供应链变更", ""])
    pd = diff["permissions_delta"]
    sd = diff["url_schemes_delta"]
    fd = diff["frameworks_delta"]
    lines.append(f"- **新增隐私权限**：`{', '.join(pd['added']) if pd['added'] else '无'}`")
    lines.append(f"- **移除隐私权限**：`{', '.join(pd['removed']) if pd['removed'] else '无'}`")
    lines.append(f"- **新增 URL Scheme**：`{', '.join(sd['added']) if sd['added'] else '无'}`")
    lines.append(f"- **新增嵌入式动态库/SDK**：`{', '.join(fd['added']) if fd['added'] else '无'}`")
    lines.append(f"- **移除嵌入式动态库/SDK**：`{', '.join(fd['removed']) if fd['removed'] else '无'}`")
    lines.append(f"- **主二进制体积变化**：`{bd['size_bytes_delta']:+d} bytes`")
    return "\n".join(lines)


def format_text(diff: Dict[str, Any]) -> str:
    b = diff["baseline"]
    c = diff["candidate"]
    lines = [
        "=" * 72,
        f"iOS IPA Security Regression Diff: {b['version']} -> {c['version']}",
        f"Status: {'REGRESSION DETECTED' if diff['has_regression'] else 'CLEAN (NO HIGH/MEDIUM REGRESSION)'}",
        f"New findings: {len(diff['new_findings'])} | Resolved: {len(diff['resolved_findings'])} | "
        f"Added Perms: {len(diff['permissions_delta']['added'])} | Added Frameworks: {len(diff['frameworks_delta']['added'])}",
        "=" * 72,
    ]
    for f in diff["new_findings"]:
        lines.append(f"  + [{f['severity']:6}] {f['rule_id']} - {f['title']}")
    for f in diff["resolved_findings"]:
        lines.append(f"  - [{f['severity']:6}] {f['rule_id']} - {f['title']}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Compare two iOS IPA/.app builds for security regressions.")
    parser.add_argument("baseline", type=Path, help="Path to baseline .ipa or .app")
    parser.add_argument("candidate", type=Path, help="Path to candidate .ipa or .app")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    parser.add_argument("-o", "--output", type=Path, help="Write diff report to a file")
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 if candidate introduces any new HIGH or MEDIUM finding",
    )
    args = parser.parse_args(argv)

    try:
        base_rep = ipa_audit.run_audit(args.baseline)
        cand_rep = ipa_audit.run_audit(args.candidate)
    except Exception as exc:
        print(f"[ERROR] Diff failed: {exc}", file=sys.stderr)
        return 1

    diff = diff_reports(base_rep, cand_rep)
    if args.format == "json":
        rendered = json.dumps(diff, ensure_ascii=False, indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(diff)
    else:
        rendered = format_text(diff)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"[+] Regression diff written to: {args.output}")
    else:
        print(rendered)

    if args.fail_on_regression and diff["has_regression"]:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
