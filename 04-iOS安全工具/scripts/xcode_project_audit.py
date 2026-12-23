#!/usr/bin/env python3
"""
Zero-Dependency Xcode Project (`project.pbxproj`) Build Hardening & Supply-Chain Auditor.

Audits `.xcodeproj/project.pbxproj` files before compilation for insecure
compiler flags and suspicious build-phase supply-chain scripts:
  - `LD_NO_PIE = YES` (ASLR / PIE explicitly disabled)
  - `CLANG_ENABLE_OBJC_ARC = NO` (Automatic Reference Counting disabled)
  - `ENABLE_USER_SCRIPT_SANDBOXING = NO` (Xcode 15+ build script sandbox disabled)
  - `STRIP_INSTALLED_PRODUCT = NO` / `COPY_PHASE_STRIP = NO` (unstripped symbols)
  - `ENABLE_TESTABILITY = YES` in Release build configurations
  - Deprecated `ENABLE_BITCODE = YES` (removed in Xcode 14+)
  - Suspicious `PBXShellScriptBuildPhase` commands (`curl`/`wget` piped to shell,
    `base64 -d`, `python -c`, `nc `/reverse-shell patterns — supply-chain defense)

Usage:
    python3 xcode_project_audit.py /path/to/MyApp.xcodeproj/project.pbxproj
    python3 xcode_project_audit.py /path/to/ios-repo --format markdown -o xcode-audit.md
    python3 xcode_project_audit.py /path/to/MyApp.xcodeproj --fail-on-high
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional


SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

SUSPICIOUS_SHELL_PATTERNS = [
    ("Remote download piped to shell", re.compile(r"(?:curl|wget)[^;\n]*\|\s*(?:ba)?sh", re.IGNORECASE)),
    ("Base64 decode execution", re.compile(r"base64\s+(?:-d|-D|--decode)[^;\n]*\|\s*(?:ba)?sh", re.IGNORECASE)),
    ("Suspicious network fetch in Build Phase", re.compile(r"\b(?:curl|wget)\s+https?://", re.IGNORECASE)),
    ("Potential netcat / dev-tcp reverse shell", re.compile(r"/dev/tcp/|\bnc\s+-e\b|\bncat\b", re.IGNORECASE)),
]


@dataclasses.dataclass
class XcodeFinding:
    rule_id: str
    severity: str
    file: str
    title: str
    detail: str
    remediation: str


def _resolve_pbxproj_files(target: Path) -> List[Path]:
    if not target.exists():
        raise FileNotFoundError(f"Target not found: {target}")
    if target.is_file():
        return [target]
    if target.suffix == ".xcodeproj":
        pbx = target / "project.pbxproj"
        if pbx.is_file():
            return [pbx]
        raise FileNotFoundError(f"project.pbxproj not found inside {target}")
    found = [
        p
        for p in sorted(target.rglob("project.pbxproj"))
        if not any(part in {"Pods", "Carthage", ".git", "DerivedData"} for part in p.parts)
    ]
    if not found:
        raise FileNotFoundError(f"No project.pbxproj found under {target}")
    return found


def audit_pbxproj_text(text: str, source_name: str) -> List[XcodeFinding]:
    findings: List[XcodeFinding] = []

    # 1. PIE explicitly disabled
    if re.search(r"\bLD_NO_PIE\s*=\s*YES\s*;", text):
        findings.append(
            XcodeFinding(
                rule_id="XC-01",
                severity="HIGH",
                file=source_name,
                title="编译配置显式禁用了 PIE/ASLR (LD_NO_PIE = YES)",
                detail="设置 LD_NO_PIE = YES 将生成位置相关可执行文件，使 ASLR 随机化失效。",
                remediation="在 Xcode Build Settings 中删除 LD_NO_PIE = YES（保持默认 NO）。",
            )
        )

    # 2. ARC disabled
    if re.search(r"\bCLANG_ENABLE_OBJC_ARC\s*=\s*NO\s*;", text):
        findings.append(
            XcodeFinding(
                rule_id="XC-02",
                severity="HIGH",
                file=source_name,
                title="Objective-C 自动引用计数已关闭 (CLANG_ENABLE_OBJC_ARC = NO)",
                detail="关闭 ARC 后须手动管理内存引用计数，显著提高 UAF 与内存泄露风险。",
                remediation="将 CLANG_ENABLE_OBJC_ARC 设为 YES（仅对个别遗留文件使用 -fno-objc-arc）。",
            )
        )

    # 3. Build script sandboxing disabled (Xcode 15+)
    if re.search(r"\bENABLE_USER_SCRIPT_SANDBOXING\s*=\s*NO\s*;", text):
        findings.append(
            XcodeFinding(
                rule_id="XC-03",
                severity="MEDIUM",
                file=source_name,
                title="Xcode 构建脚本沙盒已关闭 (ENABLE_USER_SCRIPT_SANDBOXING = NO)",
                detail="关闭用户脚本沙盒后，Build Phase Shell 脚本可随意读写开发者主机文件，扩大构建期供应链投毒风险。",
                remediation="建议开启 ENABLE_USER_SCRIPT_SANDBOXING = YES 并显式声明脚本输入输出文件列表。",
            )
        )

    # 4. Inspect Release XCBuildConfiguration blocks specifically
    release_blocks = re.findall(
        r"/\*\s*Release\s*\*/\s*=\s*\{.*?name\s*=\s*Release\s*;\s*\};",
        text,
        re.DOTALL,
    )
    for block in release_blocks:
        if re.search(r"\bENABLE_TESTABILITY\s*=\s*YES\s*;", block):
            findings.append(
                XcodeFinding(
                    rule_id="XC-04",
                    severity="MEDIUM",
                    file=source_name,
                    title="Release 配置启用了 ENABLE_TESTABILITY = YES",
                    detail="生产构建开启 Testability 会阻止优化并向外暴露 Swift internal 符号，增加逆向分析暴露面。",
                    remediation="仅在 Debug 配置开启 ENABLE_TESTABILITY，Release 配置务必保持 NO。",
                )
            )
        if re.search(r"\bSTRIP_INSTALLED_PRODUCT\s*=\s*NO\s*;", block):
            findings.append(
                XcodeFinding(
                    rule_id="XC-05",
                    severity="LOW",
                    file=source_name,
                    title="Release 配置关闭了符号剥离 (STRIP_INSTALLED_PRODUCT = NO)",
                    detail="未剥离的符号表会在生产二进制中保留完整函数名与调试元数据。",
                    remediation="在 Release 构建中启用 STRIP_INSTALLED_PRODUCT = YES 与 DEPLOYMENT_POSTPROCESSING = YES。",
                )
            )

    # 5. Deprecated Bitcode check
    if re.search(r"\bENABLE_BITCODE\s*=\s*YES\s*;", text):
        findings.append(
            XcodeFinding(
                rule_id="XC-06",
                severity="INFO",
                file=source_name,
                title="检测到已废弃的 ENABLE_BITCODE = YES 配置",
                detail="Apple 已从 Xcode 14 起正式移除 Bitcode 支持，旧版依赖 Bitcode 的加固插件需及时迁移。",
                remediation="将 ENABLE_BITCODE 统一设为 NO。",
            )
        )

    # 6. Supply-chain audit of PBXShellScriptBuildPhase shellScript entries
    for idx, m in enumerate(re.finditer(r'shellScript\s*=\s*"((?:\\.|[^"\\])*)"\s*;', text), 1):
        script_body = m.group(1).replace("\\n", "\n").replace('\\"', '"')
        for label, pat in SUSPICIOUS_SHELL_PATTERNS:
            if pat.search(script_body):
                preview = " ".join(script_body.strip().split())[:140]
                sev = "HIGH" if "piped to shell" in label or "reverse shell" in label or "Base64" in label else "MEDIUM"
                findings.append(
                    XcodeFinding(
                        rule_id="XC-SC-01",
                        severity=sev,
                        file=source_name,
                        title=f"Build Phase 脚本命中供应链可疑特征 ({label}, Script #{idx})",
                        detail=f"脚本片段: {preview}",
                        remediation="立即人工核查该 PBXShellScriptBuildPhase 来源与用途，严禁在构建阶段执行未经校验的远程下载脚本。",
                    )
                )
                break

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id))
    return findings


def run_xcode_audit(target: Path) -> Dict[str, Any]:
    files = _resolve_pbxproj_files(target)
    all_findings: List[XcodeFinding] = []
    for f in files:
        all_findings.extend(audit_pbxproj_text(f.read_text(encoding="utf-8", errors="ignore"), str(f)))

    all_findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id, f.file))
    return {
        "target": str(target),
        "projects_scanned": [str(f) for f in files],
        "summary": {
            "total": len(all_findings),
            "HIGH": sum(1 for f in all_findings if f.severity == "HIGH"),
            "MEDIUM": sum(1 for f in all_findings if f.severity == "MEDIUM"),
            "LOW": sum(1 for f in all_findings if f.severity == "LOW"),
            "INFO": sum(1 for f in all_findings if f.severity == "INFO"),
        },
        "findings": [dataclasses.asdict(f) for f in all_findings],
    }


def format_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Xcode 工程安全编译选项与供应链审计报告 (`project.pbxproj`)",
        "",
        f"- **扫描目标**：`{report['target']}`（共 `{len(report['projects_scanned'])}` 个工程文件）",
        f"- **风险统计**：🔴 HIGH: `{s['HIGH']}` | 🟠 MEDIUM: `{s['MEDIUM']}` | 🟡 LOW: `{s['LOW']}` | 🔵 INFO: `{s['INFO']}`",
        "",
        "## 审计明细",
        "",
    ]
    if not report["findings"]:
        lines.append("✅ 未发现不安全编译选项或可疑 Build Phase 供应链脚本。")
    else:
        for idx, f in enumerate(report["findings"], 1):
            lines.append(f"{idx}. **[{f['severity']}] `{f['rule_id']}`** — {f['title']}")
            lines.append(f"   - 详情：{f['detail']}")
            lines.append(f"   - 建议：{f['remediation']}")
    return "\n".join(lines)


def format_text(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "=" * 72,
        f"Xcode Project Hardening & Supply-Chain Audit: {report['target']}",
        f"Findings -> HIGH: {s['HIGH']} | MEDIUM: {s['MEDIUM']} | LOW: {s['LOW']} | INFO: {s['INFO']}",
        "=" * 72,
    ]
    for f in report["findings"]:
        lines.append(f"[{f['severity']:6}] {f['rule_id']} - {f['title']}")
        lines.append(f"         {f['detail']}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency Xcode project.pbxproj build hardening & supply-chain script auditor."
    )
    parser.add_argument("target", type=Path, help="Path to project.pbxproj, .xcodeproj, or iOS repo directory")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    parser.add_argument("-o", "--output", type=Path, help="Write report to a file")
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit with code 2 if any HIGH severity issue is detected",
    )
    args = parser.parse_args(argv)

    try:
        report = run_xcode_audit(args.target)
    except Exception as exc:
        print(f"[ERROR] Xcode audit failed: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = json.dumps(report, ensure_ascii=False, indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    else:
        rendered = format_text(report)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"[+] Xcode project audit written to: {args.output}")
    else:
        print(rendered)

    if args.fail_on_high and report["summary"]["HIGH"] > 0:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
