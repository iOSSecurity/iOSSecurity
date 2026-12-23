#!/usr/bin/env python3
"""
Zero-Dependency iOS `sysdiagnose` Forensic Triage Analyzer (`sysdiagnose_triage.py`).

Quickly triages an unpacked `sysdiagnose` directory or `.tar.gz`/`.tgz` archive
for common spyware/exploitation anomaly indicators without requiring external
dependencies (Python 3 standard library only):
  1. `Shutdown.log` process termination path analysis: flags executables running
     from suspicious writable paths (`/private/var/tmp/`, `/tmp/`, `/private/var/db/`,
     `/private/var/root/`, etc.) outside standard Apple system/app bundle prefixes.
  2. `.ips` / `.crash` CrashReporter analysis: detects repeated crashes in
     high-value zero-click parser processes (`IMTranscoderAgent`, `BlastDoor`,
     `WebContent`, `AudioConverterService`, `CoreAudio`, `ImageIO`) and
     PAC authentication failure signatures (`EXC_BAD_ACCESS`, `PAC` traps).
  3. Produces structured CLI text, Markdown, or JSON triage reports to guide
     deeper forensic investigation with MVT / iLEAPP.

Usage:
    python3 sysdiagnose_triage.py sysdiagnose_2026.tar.gz
    python3 sysdiagnose_triage.py /path/to/unpacked_sysdiagnose --format markdown -o triage.md
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
import tarfile
import tempfile
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SUSPICIOUS_PATH_PATTERNS = [
    re.compile(r"(?<![A-Za-z0-9_/-])(?:/private)?/var/tmp/[^\s,;)\"']+"),
    re.compile(r"(?<![A-Za-z0-9_/-])(?:/private)?/tmp/[^\s,;)\"']+"),
    re.compile(r"(?<![A-Za-z0-9_/-])(?:/private)?/var/db/[^\s,;)\"']+"),
    re.compile(r"(?<![A-Za-z0-9_/-])(?:/private)?/var/root/[^\s,;)\"']+"),
    re.compile(r"(?<![A-Za-z0-9_/-])(?:/private)?/var/mobile/Library/Caches/[^\s,;)\"']+"),
]

HIGH_RISK_CRASH_PROCESSES = {
    "imtranscoderagent",
    "blastdoor",
    "com.apple.webkit.webcontent",
    "webcontent",
    "audioconverterservice",
    "mediaserverd",
    "coreaudiod",
    "imagetranscoder",
    "springboard",
    "nsurlsessiond",
}

CRASH_SIGNAL_RE = re.compile(
    r"(EXC_BAD_ACCESS|EXC_BREAKPOINT|PAC\s*failure|Pointer Authentication|SIGSEGV|SIGBUS)",
    re.IGNORECASE,
)


@dataclasses.dataclass
class TriageAlert:
    alert_id: str
    severity: str  # HIGH, MEDIUM, INFO
    source: str
    title: str
    detail: str


def analyze_shutdown_log(text: str, source_name: str) -> Tuple[List[str], List[TriageAlert]]:
    """Inspect Shutdown.log text for processes terminating from suspicious paths."""
    suspicious_paths: List[str] = []
    alerts: List[TriageAlert] = []
    seen = set()

    for line_no, line in enumerate(text.splitlines(), 1):
        for pat in SUSPICIOUS_PATH_PATTERNS:
            for m in pat.finditer(line):
                path = m.group(0)
                if path not in seen:
                    seen.add(path)
                    suspicious_paths.append(path)
                    alerts.append(
                        TriageAlert(
                            alert_id="IR-SHUTDOWN-01",
                            severity="HIGH",
                            source=f"{source_name}:{line_no}",
                            title=f"Shutdown.log 发现非常规可写路径进程痕迹: {path}",
                            detail=line.strip()[:180],
                        )
                    )
    return suspicious_paths, alerts


def analyze_crash_report(path: Path, rel_name: str) -> Optional[Dict[str, Any]]:
    """Parse an `.ips` (JSON-lines or legacy) / `.crash` report for high-risk parser crashes."""
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None

    proc_name = ""
    first_line = raw.splitlines()[0].strip() if raw else ""
    if first_line.startswith("{"):
        try:
            header = json.loads(first_line)
            proc_name = str(header.get("app_name") or header.get("name") or "")
        except Exception:
            pass

    if not proc_name:
        m = re.search(r"Process:\s+([^\[\n]+)", raw)
        if m:
            proc_name = m.group(1).strip()
        else:
            proc_name = path.stem.split("-")[0]

    signals = sorted({m.group(1) for m in CRASH_SIGNAL_RE.finditer(raw)})
    is_high_risk_proc = any(k in proc_name.lower() for k in HIGH_RISK_CRASH_PROCESSES)
    return {
        "file": rel_name,
        "process": proc_name,
        "high_risk_parser": is_high_risk_proc,
        "signals": signals,
    }


def _safe_extract_tar(tar_path: Path, dest: Path) -> None:
    """Safely extract tar archive guarding against Zip-Slip / path traversal."""
    dest_resolved = dest.resolve()
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf.getmembers():
            if not (member.isfile() or member.isdir()):
                continue
            member_dest = (dest / member.name).resolve()
            if not str(member_dest).startswith(str(dest_resolved)):
                continue
            tf.extract(member, dest)


def run_triage(target: Path) -> Dict[str, Any]:
    """Run triage analysis on an unpacked sysdiagnose directory or `.tar.gz` archive."""
    if not target.exists():
        raise FileNotFoundError(f"Target not found: {target}")

    temp_dir: Optional[tempfile.TemporaryDirectory[str]] = None
    try:
        if target.is_file():
            temp_dir = tempfile.TemporaryDirectory(prefix="sysdiag_triage_")
            _safe_extract_tar(target, Path(temp_dir.name))
            root_dir = Path(temp_dir.name)
        else:
            root_dir = target

        alerts: List[TriageAlert] = []
        shutdown_logs_scanned = 0
        suspicious_paths: List[str] = []
        crash_summaries: List[Dict[str, Any]] = []

        for fpath in sorted(root_dir.rglob("*")):
            if not fpath.is_file():
                continue
            rel = str(fpath.relative_to(root_dir))
            lower_name = fpath.name.lower()

            if lower_name == "shutdown.log":
                shutdown_logs_scanned += 1
                spaths, s_alerts = analyze_shutdown_log(
                    fpath.read_text(encoding="utf-8", errors="ignore"), rel
                )
                suspicious_paths.extend(spaths)
                alerts.extend(s_alerts)
            elif fpath.suffix.lower() in (".ips", ".crash"):
                info = analyze_crash_report(fpath, rel)
                if info:
                    crash_summaries.append(info)

        # Aggregate high-risk parser crashes
        risky_crashes = [c for c in crash_summaries if c["high_risk_parser"]]
        proc_counts = Counter(c["process"] for c in risky_crashes)
        for proc, count in proc_counts.items():
            has_mem_sig = any(c["signals"] for c in risky_crashes if c["process"] == proc)
            sev = "HIGH" if (count >= 2 and has_mem_sig) else "MEDIUM"
            alerts.append(
                TriageAlert(
                    alert_id="IR-CRASH-01",
                    severity=sev,
                    source="CrashReporter",
                    title=f"高敏感解析/系统进程发生异常崩溃: {proc} ({count} 次)",
                    detail=f"该进程属于零点击常见解析攻击面；检测到内存/异常信号={has_mem_sig}，建议结合 MVT 时间线深度核查。",
                )
            )

        sev_rank = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
        alerts.sort(key=lambda a: (sev_rank.get(a.severity, 9), a.alert_id, a.source))
        return {
            "target": str(target),
            "shutdown_logs_scanned": shutdown_logs_scanned,
            "crash_reports_scanned": len(crash_summaries),
            "high_risk_crashes": len(risky_crashes),
            "suspicious_shutdown_paths": suspicious_paths,
            "summary": {
                "total_alerts": len(alerts),
                "HIGH": sum(1 for a in alerts if a.severity == "HIGH"),
                "MEDIUM": sum(1 for a in alerts if a.severity == "MEDIUM"),
                "INFO": sum(1 for a in alerts if a.severity == "INFO"),
            },
            "alerts": [dataclasses.asdict(a) for a in alerts],
            "crashes": crash_summaries,
        }
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()


def format_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "# iOS `sysdiagnose` 应急取证快速初筛报告",
        "",
        f"- **目标对象**：`{report['target']}`",
        f"- **已扫描 `Shutdown.log`**：`{report['shutdown_logs_scanned']}` | **崩溃报告 (`.ips`/`.crash`)**：`{report['crash_reports_scanned']}`（高敏进程：`{report['high_risk_crashes']}`）",
        f"- **告警统计**：🔴 HIGH: `{s['HIGH']}` | 🟠 MEDIUM: `{s['MEDIUM']}` | 🔵 INFO: `{s['INFO']}`",
        "",
        "## 异常告警明细",
        "",
    ]
    if not report["alerts"]:
        lines.append("✅ 初筛未发现典型可疑关机路径或高敏解析进程崩溃痕迹（深度排查建议配合 MVT + STIX2 IOC 指标库）。")
    else:
        for idx, a in enumerate(report["alerts"], 1):
            lines.append(f"{idx}. **[{a['severity']}] `{a['alert_id']}`** (`{a['source']}`) — {a['title']}")
            lines.append(f"   - 详情：`{a['detail']}`")
    return "\n".join(lines)


def format_text(report: Dict[str, Any]) -> str:
    s = report["summary"]
    lines = [
        "=" * 72,
        f"iOS sysdiagnose Forensic Triage: {report['target']}",
        f"Shutdown.log: {report['shutdown_logs_scanned']} | Crashes: {report['crash_reports_scanned']} (High-Risk: {report['high_risk_crashes']})",
        f"Alerts -> HIGH: {s['HIGH']} | MEDIUM: {s['MEDIUM']} | INFO: {s['INFO']}",
        "=" * 72,
    ]
    for a in report["alerts"]:
        lines.append(f"[{a['severity']:6}] {a['alert_id']} ({a['source']}) - {a['title']}")
        lines.append(f"         {a['detail']}")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency iOS sysdiagnose forensic triage analyzer (Shutdown.log & .ips crashes)."
    )
    parser.add_argument("target", type=Path, help="Path to sysdiagnose .tar.gz archive or unpacked directory")
    parser.add_argument("--format", choices=("text", "markdown", "json"), default="text")
    parser.add_argument("-o", "--output", type=Path, help="Write triage report to a file")
    args = parser.parse_args(argv)

    try:
        report = run_triage(args.target)
    except Exception as exc:
        print(f"[ERROR] Triage failed: {exc}", file=sys.stderr)
        return 1

    if args.format == "json":
        rendered = json.dumps(report, ensure_ascii=False, indent=2)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    else:
        rendered = format_text(report)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"[+] Forensic triage report written to: {args.output}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
