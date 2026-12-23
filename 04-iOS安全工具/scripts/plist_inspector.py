#!/usr/bin/env python3
"""
Cross-Platform Zero-Dependency Plist & MobileProvision Inspector (`plist_inspector.py`).

Replaces macOS-only `plutil -p` and `security cms -D` on Linux/Windows/macOS
using Python 3 standard library only:
  - Decodes binary or XML `.plist` and `PrivacyInfo.xcprivacy` files
  - Extracts and decodes the embedded XML Plist inside CMS-signed
    `embedded.mobileprovision` files
  - Supports exporting pretty-printed JSON or XML
  - Supports recursive key/value keyword search (`--search`) for auditing
    URLs, secrets, ATS settings, or entitlements

Usage:
    python3 plist_inspector.py Payload/App.app/Info.plist
    python3 plist_inspector.py Payload/App.app/embedded.mobileprovision --format json
    python3 plist_inspector.py Payload/App.app/Info.plist --search http
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import plistlib
import sys
from pathlib import Path
from typing import Any, List, Optional, Tuple


def load_plist_or_provision(path: Path) -> Any:
    """Load a binary/XML plist or CMS-signed .mobileprovision file."""
    raw = path.read_bytes()
    if path.suffix.lower() == ".mobileprovision" or (b"<?xml" in raw and not raw.lstrip().startswith((b"<?xml", b"bplist"))):
        start = raw.find(b"<?xml")
        end = raw.find(b"</plist>")
        if start != -1 and end != -1 and end > start:
            raw = raw[start : end + len(b"</plist>")]
    return plistlib.loads(raw)


def _json_default(obj: Any) -> Any:
    if isinstance(obj, bytes):
        return f"<bytes len={len(obj)} b64={base64.b64encode(obj[:48]).decode('ascii')}>"
    if isinstance(obj, (datetime.datetime, datetime.date)):
        return obj.isoformat()
    return str(obj)


def search_tree(obj: Any, keyword: str, prefix: str = "") -> List[Tuple[str, str]]:
    """Recursively search keys and leaf values containing `keyword` (case-insensitive)."""
    matches: List[Tuple[str, str]] = []
    kw = keyword.lower()
    if isinstance(obj, dict):
        for k, v in obj.items():
            path = f"{prefix}.{k}" if prefix else str(k)
            if kw in str(k).lower():
                matches.append((path, str(v)[:140]))
            matches.extend(search_tree(v, keyword, path))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            matches.extend(search_tree(item, keyword, f"{prefix}[{idx}]"))
    else:
        val_str = _json_default(obj) if isinstance(obj, (bytes, datetime.datetime, datetime.date)) else str(obj)
        if kw in val_str.lower():
            matches.append((prefix or "<root>", val_str[:140]))
    return matches


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Cross-platform binary/XML plist and .mobileprovision decoder & searcher."
    )
    parser.add_argument("file", type=Path, help="Path to .plist, .xcprivacy, or .mobileprovision file")
    parser.add_argument("--format", choices=("json", "xml"), default="json", help="Output format (default: json)")
    parser.add_argument("--search", help="Case-insensitive keyword search across all keys and values")
    parser.add_argument("-o", "--output", type=Path, help="Write output to a file")
    args = parser.parse_args(argv)

    try:
        data = load_plist_or_provision(args.file)
    except Exception as exc:
        print(f"[ERROR] Failed to decode {args.file}: {exc}", file=sys.stderr)
        return 1

    if args.search:
        hits = search_tree(data, args.search)
        lines = [f"[+] Found {len(hits)} match(es) for '{args.search}' in {args.file}:"]
        for path, val in hits:
            lines.append(f"  - {path} = {val}")
        rendered = "\n".join(lines)
    elif args.format == "xml":
        rendered = plistlib.dumps(data, fmt=plistlib.FMT_XML).decode("utf-8")
    else:
        rendered = json.dumps(data, ensure_ascii=False, indent=2, default=_json_default)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"[+] Output written to: {args.output}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
