#!/usr/bin/env python3
"""
Cross-Platform Zero-Dependency Apple Entitlements Security Auditor (`entitlements_audit.py`).

Audits `.entitlements` (XML/Binary Plist) or CMS-signed `embedded.mobileprovision`
files for dangerous, private, wildcard, or misconfigured Apple entitlements:
  - Debugger attach (`get-task-allow` / `com.apple.security.get-task-allow`)
  - Private Apple entitlements (`com.apple.private.*`)
  - Code-signing & W^X weakenings (`dynamic-codesigning`, `disable-library-validation`,
    `allow-unsigned-executable-memory`, `allow-dyld-environment-variables`)
  - Wildcard Keychain access groups (`*`) & wildcard Associated Domains (`applinks:*`)
  - Development push environment (`aps-environment = development`) in release artifacts
  - Privileged capability inventory (App Groups, NetworkExtension, HealthKit, NFC, iCloud)

Usage:
    python3 entitlements_audit.py App.entitlements
    python3 entitlements_audit.py embedded.mobileprovision --format markdown -o ent.md
    python3 entitlements_audit.py App.entitlements --fail-on-high
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import plistlib
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional


SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

PRIVILEGED_CAPABILITIES = {
    "com.apple.security.application-groups": "App Groups Shared Container",
    "keychain-access-groups": "Keychain Access Groups",
    "com.apple.developer.associated-domains": "Associated Domains (Universal Links / WebCredentials)",
    "com.apple.developer.networking.networkextension": "Network Extension (VPN / Packet Tunnel)",
    "com.apple.developer.healthkit": "HealthKit Sensitive Health Data",
    "com.apple.developer.nfc.readersession.formats": "NFC Tag Reader Session",
    "com.apple.developer.icloud-container-identifiers": "iCloud Container Storage",
    "com.apple.developer.applesignin": "Sign in with Apple",
}


@dataclasses.dataclass
class EntFinding:
    rule_id: str
    severity: str  # HIGH, MEDIUM, LOW, INFO
    key: str
    title: str
    detail: str
    remediation: str


def load_entitlements_dict(path: Path) -> Dict[str, Any]:
    """Load entitlements from `.entitlements` or extract from `embedded.mobileprovision`."""
    raw = path.read_bytes()
    if path.suffix.lower() == ".mobileprovision" or (
        b"<?xml" in raw and not raw.lstrip().startswith((b"<?xml", b"bplist"))
    ):
        start = raw.find(b"<?xml")
        end = raw.find(b"</plist>")
        if start == -1 or end == -1 or end <= start:
            raise ValueError("Could not locate embedded XML plist inside provisioning profile")
        raw = raw[start : end + len(b"</plist>")]

    parsed = plistlib.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Entitlements root object must be a dictionary")

    # If this is a mobileprovision wrapper, unwrap Entitlements sub-dict
    if "Entitlements" in parsed and isinstance(parsed["Entitlements"], dict):
        return parsed["Entitlements"]
    return parsed


def audit_entitlements(ent: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[EntFinding] = []
    capabilities: List[str] = []

    for key, val in sorted(ent.items()):
        if key in PRIVILEGED_CAPABILITIES:
            capabilities.append(f"{PRIVILEGED_CAPABILITIES[key]} ({key})")

        # 1. Debug attach
        if key in ("get-task-allow", "com.apple.security.get-task-allow") and val is True:
            findings.append(
                EntFinding(
                    rule_id="ENT-01",
                    severity="HIGH",
                    key=key,
                    title="启用了调试附加权限 (get-task-allow = true)",
                    detail="允许外部调试器附加进程与读写运行时内存，生产发布包严禁开启。",
                    remediation="使用 Distribution 签名描述文件并确保该键为 false 或移除。",
                )
            )

        # 2. Private Apple entitlements
        if key.startswith("com.apple.private."):
            findings.append(
                EntFinding(
                    rule_id="ENT-02",
                    severity="HIGH",
                    key=key,
                    title=f"包含 Apple 私有系统权限 ({key})",
                    detail="第三方应用包含 com.apple.private.* 权限将在 App Store 提审时被直接拒审，或意味着高危系统提权边界。",
                    remediation="第三方应用必须移除私有权限声明；系统守护进程需严格审计其 XPC 与沙盒边界。",
                )
            )

        # 3. Code signing / W^X / Library Validation weakening
        if key in (
            "dynamic-codesigning",
            "com.apple.security.cs.allow-unsigned-executable-memory",
            "com.apple.security.cs.disable-library-validation",
            "com.apple.security.cs.allow-dyld-environment-variables",
            "com.apple.security.cs.allow-jit",
        ) and val is True:
            findings.append(
                EntFinding(
                    rule_id="ENT-03",
                    severity="HIGH",
                    key=key,
                    title=f"弱化了代码签名 / 内存 W^X 保护 ({key} = true)",
                    detail="该权限放宽了动态库签名校验、DYLD 环境变量或可执行内存限制，显著扩大代码注入攻击面。",
                    remediation="除明确需要 JIT 或第三方插件的特殊场景外，严禁启用此类运行时弱化权限。",
                )
            )

        # 4. Sandbox disabled
        if key == "com.apple.security.app-sandbox" and val is False:
            findings.append(
                EntFinding(
                    rule_id="ENT-04",
                    severity="HIGH",
                    key=key,
                    title="显式关闭了应用沙盒隔离 (app-sandbox = false)",
                    detail="关闭 App Sandbox 将使进程失去容器访问隔离约束。",
                    remediation="开启 com.apple.security.app-sandbox = true 并仅申请最小必要临时例外。",
                )
            )

        # 5. Overly broad Keychain access groups
        if key == "keychain-access-groups" and isinstance(val, list):
            wildcards = [str(g) for g in val if str(g).endswith(".*") or str(g) == "*"]
            if wildcards:
                findings.append(
                    EntFinding(
                        rule_id="ENT-05",
                        severity="MEDIUM",
                        key=key,
                        title="Keychain Access Groups 包含通配符共享组",
                        detail=f"通配符项: {', '.join(wildcards)}。同一 Team 下其他应用可能借此跨应用读取共享钥匙串凭据。",
                        remediation="收敛为精确的 `<TeamID>.<BundleID>` 或专用最小化共享组名。",
                    )
                )

        # 6. Associated Domains wildcard check
        if key == "com.apple.developer.associated-domains" and isinstance(val, list):
            broad = [str(d) for d in val if "*" in str(d)]
            if broad:
                findings.append(
                    EntFinding(
                        rule_id="ENT-06",
                        severity="MEDIUM",
                        key=key,
                        title="Associated Domains 包含通配符域名声明",
                        detail=f"涉及项: {', '.join(broad)}。泛域名配置可能扩大 Universal Links / WebCredentials 信任边界至非预期子域。",
                        remediation="尽量指定明确受控的生产域名并定期审计服务端 apple-app-site-association 配置。",
                    )
                )

        # 7. Development APS environment
        if key == "aps-environment" and str(val).lower() == "development":
            findings.append(
                EntFinding(
                    rule_id="ENT-07",
                    severity="LOW",
                    key=key,
                    title="推送环境配置为 development (aps-environment = development)",
                    detail="当前描述文件指向 APNs 沙盒测试环境，若用于生产分发将导致推送不可达且暗示误用了开发证书。",
                    remediation="生产发布包应确保 aps-environment 为 production。",
                )
            )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.key))
    return {
        "entitlement_count": len(ent),
        "keys": sorted(ent.keys()),
        "privileged_capabilities": capabilities,
        "summary": {
            "total": len(findings),
            "HIGH": sum(1 for f in findings if f.severity == "HIGH"),
            "MEDIUM": sum(1 for f in findings if f.severity == "MEDIUM"),
            "LOW": sum(1 for f in findings if f.severity == "LOW"),
            "INFO": sum(1 for f in findings if f.severity == "INFO"),
        },
        "findings": [dataclasses.asdict(f) for f in findings],
    }


def format_markdown(report: Dict[str, Any], source: str) -> str:
    s = report["summary"]
    lines = [
        "# Apple Entitlements 权限安全审计报告",
        "",
        f"- **目标文件**：`{source}`",
        f"- **声明权限总数**：`{report['entitlement_count']}`",
        f"- **风险统计**：🔴 HIGH: `{s['HIGH']}` | 🟠 MEDIUM: `{s['MEDIUM']}` | 🟡 LOW: `{s['LOW']}` | 🔵 INFO: `{s['INFO']}`",
        "",
        "## 1. 安全风险发现",
        "",
    ]
    if not report["findings"]:
        lines.append("✅ 未发现高危或过宽的 Entitlements 权限配置。")
    else:
        for idx, f in enumerate(report["findings"], 1):
            lines.append(f"{idx}. **[{f['severity']}] `{f['rule_id']}` (`{f['key']}`)** — {f['title']}")
            lines.append(f"   - 风险说明：{f['detail']}")
            lines.append(f"   - 修复建议：{f['remediation']}")

    if report["privileged_capabilities"]:
        lines.extend(["", "## 2. 敏感能力清单", ""])
        for cap in report["privileged_capabilities"]:
            lines.append(f"- {cap}")
    return "\n".join(lines)


def format_text(report: Dict[str, Any], source: str) -> str:
    s = report["summary"]
    lines = [
        "=" * 72,
        f"Apple Entitlements Security Audit: {source} ({report['entitlement_count']} key(s))",
        f"Findings -> HIGH: {s['HIGH']} | MEDIUM: {s['MEDIUM']} | LOW: {s['LOW']} | INFO: {s['INFO']}",
        "=" * 72,
    ]
    for f in report["findings"]:
        lines.append(f"[{f['severity']:6}] {f['rule_id']} ({f['key']}) - {f['title']}")
        lines.append(f"         {f['detail']}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency Apple .entitlements and .mobileprovision security auditor."
    )
    parser.add_argument("file", type=Path, help="Path to .entitlements or embedded.mobileprovision")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    parser.add_argument("-o", "--output", type=Path, help="Write report to a file")
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit with code 2 if any HIGH severity entitlement risk is detected",
    )
    args = parser.parse_args(argv)

    try:
        ent = load_entitlements_dict(args.file)
        report = audit_entitlements(ent)
    except Exception as exc:
        print(f"[ERROR] Audit failed: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = json.dumps(report, ensure_ascii=False, indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(report, str(args.file))
    else:
        rendered = format_text(report, str(args.file))

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"[+] Entitlements report written to: {args.output}")
    else:
        print(rendered)

    if args.fail_on_high and report["summary"]["HIGH"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
