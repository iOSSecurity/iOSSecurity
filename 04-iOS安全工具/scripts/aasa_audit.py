#!/usr/bin/env python3
"""
Apple Universal Links (`apple-app-site-association` / AASA) Security Auditor (`aasa_audit.py`).

Zero-dependency pure Python 3 tool to audit local AASA JSON files or live HTTPS
`/.well-known/apple-app-site-association` endpoints for common misconfigurations:
  - Apple 128 KB max uncompressed file-size enforcement
  - Catch-all wildcard path rules (`*`, `/*`) exposing unintended web paths
  - Invalid `<TeamID>.<BundleID>` formatting in `appID` / `appIDs`
  - Legacy `paths`-only rules vs modern `components` rules
  - Live HTTPS checks (`--live`): verifies HTTP 200 without 301/302 redirect and
    proper `application/json` Content-Type

Usage:
    python3 aasa_audit.py apple-app-site-association.json
    python3 aasa_audit.py example.com --live
    python3 aasa_audit.py apple-app-site-association.json --format markdown -o aasa.md
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import ssl
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


APP_ID_RE = re.compile(r"^[A-Z0-9]{10}\.[A-Za-z0-9._-]+$")
MAX_AASA_BYTES = 128 * 1024
SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}


@dataclasses.dataclass
class AASAFinding:
    rule_id: str
    severity: str
    title: str
    detail: str
    remediation: str


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_live_aasa(domain: str, timeout: float = 10.0) -> Tuple[bytes, List[AASAFinding]]:
    """Fetch https://<domain>/.well-known/apple-app-site-association without following redirects."""
    clean_domain = domain.replace("https://", "").replace("http://", "").strip("/")
    url = f"https://{clean_domain}/.well-known/apple-app-site-association"
    findings: List[AASAFinding] = []

    opener = urllib.request.build_opener(
        _NoRedirectHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    req = urllib.request.Request(url, headers={"User-Agent": "iOSSecurity-AASA-Auditor/1.0"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            ctype = resp.headers.get("Content-Type", "")
            raw = resp.read(MAX_AASA_BYTES + 4096)
            if "json" not in ctype.lower():
                findings.append(
                    AASAFinding(
                        rule_id="AASA-HTTP-02",
                        severity="MEDIUM",
                        title=f"响应 Content-Type 非 application/json ({ctype or 'empty'})",
                        detail="Apple CDN 抓取与解析 AASA 要求返回 application/json，错误的 MIME 类型可能导致 Universal Links 失效。",
                        remediation="在 Web 服务器/CDN 显式配置 Content-Type: application/json。",
                    )
                )
            return raw, findings
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 307, 308):
            raise RuntimeError(
                f"AASA endpoint returned HTTP {exc.code} redirect to {exc.headers.get('Location')}; "
                "Apple requires direct HTTP 200 without redirects."
            ) from exc
        raise RuntimeError(f"HTTP {exc.code} fetching {url}") from exc


def audit_aasa_bytes(raw: bytes, source: str) -> Dict[str, Any]:
    findings: List[AASAFinding] = []
    size_bytes = len(raw)

    if size_bytes > MAX_AASA_BYTES:
        findings.append(
            AASAFinding(
                rule_id="AASA-SIZE-01",
                severity="HIGH",
                title=f"AASA 文件体积超过 Apple 128KB 硬性上限 ({size_bytes} bytes)",
                detail="Apple 明确限制未压缩的 apple-app-site-association 不得超过 128 KB，超限会导致全部 Universal Links 失效。",
                remediation="精简冗余路径规则，合并同类路由模式并将文件体积控制在 128 KB 以内。",
            )
        )

    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("AASA JSON root must be an object")

    sections_present = [k for k in ("applinks", "webcredentials", "appclips", "activitycontinuation") if k in data]
    app_ids: List[str] = []

    applinks = data.get("applinks")
    if isinstance(applinks, dict):
        details = applinks.get("details")
        if isinstance(details, list):
            for entry in details:
                if not isinstance(entry, dict):
                    continue
                entry_ids: List[str] = []
                if isinstance(entry.get("appID"), str):
                    entry_ids.append(entry["appID"])
                if isinstance(entry.get("appIDs"), list):
                    entry_ids.extend(str(x) for x in entry["appIDs"])
                app_ids.extend(entry_ids)

                for aid in entry_ids:
                    if not APP_ID_RE.match(aid):
                        findings.append(
                            AASAFinding(
                                rule_id="AASA-ID-01",
                                severity="MEDIUM",
                                title=f"appID 格式疑似不符合 `<TeamID>.<BundleID>` 规范: {aid}",
                                detail="合法的 appID 应为 10 位大写字母数字 TeamID 加点号和 Bundle Identifier。",
                                remediation="核对 Apple Developer 后台 TeamID 与工程 CFBundleIdentifier。",
                            )
                        )

                # Inspect legacy paths vs modern components
                paths = entry.get("paths")
                components = entry.get("components")

                if isinstance(paths, list) and not components:
                    findings.append(
                        AASAFinding(
                            rule_id="AASA-FMT-01",
                            severity="INFO",
                            title="使用了旧版 `paths` 路由语法（未采用 iOS 13+ `components` 语法）",
                            detail="旧版 `paths` 无法精细过滤 query 参数与 fragment 锚点。",
                            remediation="推荐升级至现代 `components` 语法，精细控制路径、查询参数与排除规则。",
                        )
                    )
                    has_catch_all = any(str(p).strip() in ("*", "/*") for p in paths)
                    has_not = any(str(p).strip().startswith("NOT ") for p in paths)
                    if has_catch_all:
                        findings.append(
                            AASAFinding(
                                rule_id="AASA-ROUTE-01",
                                severity="MEDIUM" if not has_not else "LOW",
                                title="AASA `paths` 包含全局通配符 (`*` / `/*`)",
                                detail=f"关联应用: {', '.join(entry_ids[:3])}。全局通配符可能将管理后台、OAuth 回调或营销页面意外路由入客户端。",
                                remediation="仅显式放行客户端需要处理的最小路径白名单，并使用 `NOT` 明确排除敏感 Web 路径。",
                            )
                        )

                if isinstance(components, list):
                    catch_all_comps = [
                        c
                        for c in components
                        if isinstance(c, dict)
                        and str(c.get("/", "")).strip() in ("*", "/*")
                        and not c.get("exclude")
                    ]
                    has_exclude = any(isinstance(c, dict) and c.get("exclude") is True for c in components)
                    if catch_all_comps:
                        findings.append(
                            AASAFinding(
                                rule_id="AASA-ROUTE-02",
                                severity="MEDIUM" if not has_exclude else "LOW",
                                title="AASA `components` 包含全局通配符路径 (`/` = `*`)",
                                detail=f"关联应用: {', '.join(entry_ids[:3])}。过宽的通配符匹配会扩大深度链接攻击面。",
                                remediation="将 `/` 收敛为精确路径前缀（如 `/app/product/*`），对登录/支付/管理端路径添加 `exclude: true`。",
                            )
                        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.rule_id))
    return {
        "source": source,
        "size_bytes": size_bytes,
        "sections": sections_present,
        "app_ids": sorted(set(app_ids)),
        "summary": {
            "total": len(findings),
            "HIGH": sum(1 for f in findings if f.severity == "HIGH"),
            "MEDIUM": sum(1 for f in findings if f.severity == "MEDIUM"),
            "LOW": sum(1 for f in findings if f.severity == "LOW"),
            "INFO": sum(1 for f in findings if f.severity == "INFO"),
        },
        "findings": [dataclasses.asdict(f) for f in findings],
    }


def format_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# Apple Universal Links (AASA) 安全审计报告",
        "",
        f"- **目标**：`{report['source']}` | **体积**：`{report['size_bytes']} bytes`",
        f"- **已配置能力段**：`{', '.join(report['sections']) or '无'}`",
        f"- **绑定 App ID**：`{', '.join(report['app_ids']) or '无'}`",
        f"- **风险统计**：🔴 HIGH: `{s['HIGH']}` | 🟠 MEDIUM: `{s['MEDIUM']}` | 🟡 LOW: `{s['LOW']}` | 🔵 INFO: `{s['INFO']}`",
        "",
        "## 审计明细",
        "",
    ]
    if not report["findings"]:
        lines.append("✅ AASA 路由与格式配置符合最小化安全基线。")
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
        f"Apple AASA Audit: {report['source']} ({report['size_bytes']}B, apps={len(report['app_ids'])})",
        f"Findings -> HIGH: {s['HIGH']} | MEDIUM: {s['MEDIUM']} | LOW: {s['LOW']} | INFO: {s['INFO']}",
        "=" * 72,
    ]
    for f in report["findings"]:
        lines.append(f"[{f['severity']:6}] {f['rule_id']} - {f['title']}")
        lines.append(f"         {f['detail']}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency Apple Universal Links (apple-app-site-association) security auditor."
    )
    parser.add_argument("target", help="Path to local AASA JSON file, or domain name when --live is passed")
    parser.add_argument("--live", action="store_true", help="Fetch AASA directly from https://<domain>/.well-known/apple-app-site-association")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    parser.add_argument("-o", "--output", type=Path, help="Write report to a file")
    args = parser.parse_args(argv)

    extra_findings: List[AASAFinding] = []
    try:
        if args.live:
            raw, extra_findings = fetch_live_aasa(args.target)
        else:
            raw = Path(args.target).read_bytes()
        report = audit_aasa_bytes(raw, source=args.target)
        if extra_findings:
            report["findings"].extend(dataclasses.asdict(f) for f in extra_findings)
            report["summary"]["total"] += len(extra_findings)
            for f in extra_findings:
                report["summary"][f.severity] += 1
    except Exception as exc:
        print(f"[ERROR] AASA audit failed: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = json.dumps(report, ensure_ascii=False, indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    else:
        rendered = format_text(report)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"[+] AASA audit report written to: {args.output}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
