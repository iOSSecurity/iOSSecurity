#!/usr/bin/env python3
"""
Repository Quality, Link Integrity, Statistics & Hygiene Validator (v2).

Checks all Markdown documents, helper scripts, YAML configs, and Frida JS scripts:
  1. Verifies every local relative link (files & images) resolves to an existing path.
  2. Flags empty Markdown link targets like `[text]()`.
  3. Flags duplicate external URLs within the same Markdown document.
  4. Compiles all Python scripts to verify zero syntax errors.
  5. Validates Semgrep & SwiftLint YAML structure and unique rule IDs.
  6. Optional `--stats` mode: outputs quantitative repository dashboard metrics.
  7. Optional `--check-external` mode: concurrently checks HTTP status & GitHub
     archive/redirect status for all external URLs across Markdown files.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import py_compile
import re
import shutil
import ssl
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent

MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]*)\)")
CODE_BLOCK_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`]+`")

USER_AGENT = "iOSSecurity-Repo-Validator/2.0 (+https://github.com/iOSSecurity/iOSSecurity)"


def strip_code(markdown_text: str) -> str:
    text = CODE_BLOCK_RE.sub("", markdown_text)
    return INLINE_CODE_RE.sub("", text)


def validate_markdown_file(md_path: Path) -> Tuple[List[str], Set[str], int]:
    errors: List[str] = []
    raw = md_path.read_text(encoding="utf-8")
    cleaned = strip_code(raw)
    rel_display = md_path.relative_to(REPO_ROOT)

    external_urls: List[str] = []

    for match in MD_LINK_RE.finditer(cleaned):
        target = match.group(1).strip()

        if not target:
            errors.append(f"[{rel_display}] Empty link target found: {match.group(0)}")
            continue

        if target.startswith(("http://", "https://", "mailto:")):
            if target.startswith(("http://", "https://")):
                normalized = target.rstrip("/")
                external_urls.append(normalized)
                if "//" in target.split("://", 1)[1]:
                    errors.append(f"[{rel_display}] Double slash in URL path: {target}")
            continue

        if target.startswith("#"):
            continue

        path_part = target.split("#", 1)[0].split("?", 1)[0]
        path_part = urllib.parse.unquote(path_part)
        resolved = (md_path.parent / path_part).resolve()
        if not resolved.exists():
            errors.append(
                f"[{rel_display}] Broken local link: '{target}' -> {resolved} does not exist"
            )

    url_counts = Counter(external_urls)
    for url, count in url_counts.items():
        if (
            count > 1
            and "starchart.cc" not in url
            and "shields.io" not in url
            and "iOSSecurity/iOSSecurity" not in url
        ):
            errors.append(f"[{rel_display}] Duplicate external URL ({count}x): {url}")

    return errors, set(external_urls), len(raw.splitlines())


def validate_python_files() -> Tuple[List[str], int, int]:
    errors: List[str] = []
    tool_count = 0
    test_count = 0
    for py_file in sorted(REPO_ROOT.rglob("*.py")):
        if ".git" in py_file.parts:
            continue
        if py_file.name.startswith("test_"):
            content = py_file.read_text(encoding="utf-8", errors="ignore")
            test_count += len(re.findall(r"^\s*def\s+test_", content, re.MULTILINE))
        else:
            tool_count += 1
        try:
            py_compile.compile(str(py_file), doraise=True)
        except py_compile.PyCompileError as exc:
            errors.append(f"[Python Syntax] {py_file.relative_to(REPO_ROOT)}: {exc}")
    return errors, tool_count, test_count


def validate_yaml_and_rules() -> Tuple[List[str], int, int]:
    errors: List[str] = []
    semgrep_count = 0
    swiftlint_count = 0

    rule_file = REPO_ROOT / "06-iOS代码审计" / "rules" / "ios-security.semgrep.yml"
    if not rule_file.is_file():
        errors.append("Missing Semgrep rule file: 06-iOS代码审计/rules/ios-security.semgrep.yml")
    else:
        content = rule_file.read_text(encoding="utf-8")
        if not content.startswith("rules:"):
            errors.append("Semgrep rule file must start with 'rules:'")
        rule_ids = re.findall(r"^\s*-\s+id:\s+([a-z0-9-]+)\s*$", content, re.MULTILINE)
        semgrep_count = len(rule_ids)
        if semgrep_count < 10:
            errors.append(f"Expected >= 10 Semgrep rules, found {semgrep_count}")
        dup_ids = [rid for rid, c in Counter(rule_ids).items() if c > 1]
        if dup_ids:
            errors.append(f"Duplicate Semgrep rule IDs: {dup_ids}")

    sl_file = REPO_ROOT / "06-iOS代码审计" / "rules" / ".swiftlint.security.yml"
    if sl_file.is_file():
        sl_text = sl_file.read_text(encoding="utf-8")
        swiftlint_count = len(re.findall(r"^\s{2}([a-z0-9_]+):\s*$", sl_text, re.MULTILINE))

    # Optional real YAML parser check (via ruby or PyYAML if installed)
    yml_files = [p for p in sorted(REPO_ROOT.rglob("*.yml")) if ".git" not in p.parts]
    try:
        import yaml  # type: ignore

        for yf in yml_files:
            try:
                yaml.safe_load(yf.read_text(encoding="utf-8"))
            except Exception as exc:
                errors.append(f"[YAML Syntax] {yf.relative_to(REPO_ROOT)}: {exc}")
    except ImportError:
        if shutil.which("ruby"):
            for yf in yml_files:
                proc = subprocess.run(
                    ["ruby", "-ryaml", "-e", "YAML.load_file(ARGV[0])", str(yf)],
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    errors.append(f"[YAML Syntax] {yf.relative_to(REPO_ROOT)}: {proc.stderr.strip()}")

    return errors, semgrep_count, swiftlint_count


def validate_js_files() -> Tuple[List[str], int]:
    errors: List[str] = []
    js_files = [p for p in sorted(REPO_ROOT.rglob("*.js")) if ".git" not in p.parts]
    if shutil.which("node"):
        for jf in js_files:
            proc = subprocess.run(["node", "--check", str(jf)], capture_output=True, text=True)
            if proc.returncode != 0:
                errors.append(f"[JS Syntax] {jf.relative_to(REPO_ROOT)}: {proc.stderr.strip()}")
    return errors, len(js_files)


def check_single_url(url: str, timeout: float = 10.0) -> Dict[str, object]:
    """Perform a lightweight HTTP check against an external URL."""
    ctx = ssl.create_default_context()
    headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*"}

    is_github_repo = bool(re.match(r"^https://github\.com/[^/]+/[^/]+$", url))
    methods = ["GET"] if is_github_repo else ["HEAD", "GET"]

    last_err = ""
    for method in methods:
        req = urllib.request.Request(url, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                status = resp.status
                final_url = resp.geturl()
                archived = False
                if is_github_repo and method == "GET":
                    body = resp.read(65536).decode("utf-8", errors="ignore")
                    archived = "This repository has been archived by the owner" in body
                return {
                    "url": url,
                    "status": status,
                    "final_url": final_url,
                    "archived": archived,
                    "ok": 200 <= status < 400,
                    "error": "",
                }
        except urllib.error.HTTPError as exc:
            if method == "HEAD" and exc.code in (400, 403, 405, 429):
                last_err = f"HTTP {exc.code}"
                continue
            return {
                "url": url,
                "status": exc.code,
                "final_url": exc.geturl() or url,
                "archived": False,
                "ok": False,
                "error": f"HTTP {exc.code}",
            }
        except Exception as exc:
            last_err = str(exc)
            continue

    return {
        "url": url,
        "status": 0,
        "final_url": url,
        "archived": False,
        "ok": False,
        "error": last_err,
    }


def run_external_checks(
    urls: Set[str], workers: int = 12, report_path: Optional[Path] = None
) -> List[Dict[str, object]]:
    filtered = sorted(
        u
        for u in urls
        if not any(
            skip in u for skip in ("socialify.git.ci", "starchart.cc", "img.shields.io", "awesome.re/badge")
        )
    )
    print(f"[*] Checking {len(filtered)} unique external URLs with {workers} workers...")
    results: List[Dict[str, object]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(check_single_url, url): url for url in filtered}
        for fut in concurrent.futures.as_completed(future_map):
            results.append(fut.result())

    results.sort(key=lambda r: (bool(r["ok"]), str(r["status"]), str(r["url"])))
    if report_path:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[+] External link audit saved to: {report_path}")

    dead = [r for r in results if r["status"] == 404]
    archived = [r for r in results if r["archived"]]
    other_fail = [r for r in results if not r["ok"] and r["status"] != 404]
    redirected_gh = [
        r
        for r in results
        if r["ok"]
        and str(r["url"]).startswith("https://github.com/")
        and str(r["final_url"]).rstrip("/").lower() != str(r["url"]).rstrip("/").lower()
    ]

    print(
        f"[*] External link summary: total={len(results)}, ok={len(results)-len(dead)-len(other_fail)}, "
        f"404={len(dead)}, archived_gh={len(archived)}, other_errors={len(other_fail)}, "
        f"redirected_gh={len(redirected_gh)}"
    )
    return results


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate repository Markdown links, YAML/JS/Python syntax, rules, and stats."
    )
    parser.add_argument("--stats", action="store_true", help="Print repository statistics dashboard")
    parser.add_argument(
        "--check-external",
        action="store_true",
        help="Concurrently check live HTTP status and GitHub archived status for external URLs",
    )
    parser.add_argument(
        "--external-report",
        type=Path,
        help="Optional JSON path to dump detailed external URL check results",
    )
    args = parser.parse_args(argv)

    all_errors: List[str] = []
    all_external_urls: Set[str] = set()
    total_md_lines = 0

    md_files = [p for p in sorted(REPO_ROOT.rglob("*.md")) if ".git" not in p.parts]
    print(f"[*] Scanning {len(md_files)} Markdown files...")
    for md_file in md_files:
        errs, ext_urls, line_cnt = validate_markdown_file(md_file)
        all_errors.extend(errs)
        all_external_urls.update(ext_urls)
        total_md_lines += line_cnt

    print("[*] Checking Python scripts syntax...")
    py_errs, py_tools, py_tests = validate_python_files()
    all_errors.extend(py_errs)

    print("[*] Checking YAML configs, Semgrep & SwiftLint rules...")
    yml_errs, semgrep_cnt, swiftlint_cnt = validate_yaml_and_rules()
    all_errors.extend(yml_errs)

    print("[*] Checking Frida JS audit scripts...")
    js_errs, js_cnt = validate_js_files()
    all_errors.extend(js_errs)

    if args.stats:
        glossary_path = REPO_ROOT / "GLOSSARY.md"
        glossary_terms = 0
        if glossary_path.is_file():
            glossary_terms = len(
                re.findall(r"^\|\s*\*\*[^*]+\*\*\s*\|", glossary_path.read_text(encoding="utf-8"), re.MULTILINE)
            )
        print("\n" + "=" * 64)
        print("  iOSSecurity Repository Quantitative Dashboard")
        print("=" * 64)
        print(f"  Markdown Documents   : {len(md_files)} files ({total_md_lines} lines)")
        print(f"  Glossary Terms       : {glossary_terms} terms")
        print(f"  Unique External URLs : {len(all_external_urls)}")
        print(f"  Python CLI Tools     : {py_tools} scripts")
        print(f"  Python Unit Tests    : {py_tests} test cases")
        print(f"  Semgrep SAST Rules   : {semgrep_cnt} rules")
        print(f"  SwiftLint Sec Rules  : {swiftlint_cnt} rules")
        print(f"  Frida Audit Scripts  : {js_cnt} scripts")
        print("=" * 64 + "\n")

    if args.check_external:
        run_external_checks(all_external_urls, report_path=args.external_report)

    if all_errors:
        print(f"\n[FAIL] Found {len(all_errors)} issue(s):", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("[PASS] All Markdown links, YAML/JS/Python checks, and security rules passed!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
