#!/usr/bin/env python3
"""
Zero-Dependency Full-Text Knowledge Base Search Engine (`kb_search.py`).

Searches across all Markdown technical guides, Glossary entries, CVE records,
and Semgrep rule definitions in the `iOSSecurity` repository with heading
context, line numbers, relevance ranking, and optional JSON output.

Usage:
    python3 scripts/kb_search.py SPTM
    python3 scripts/kb_search.py WKWebView --limit 15
    python3 scripts/kb_search.py "audit_token_t" --json
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path
from typing import List, Optional


REPO_ROOT = Path(__file__).resolve().parent.parent


@dataclasses.dataclass
class SearchHit:
    file: str
    line: int
    heading: str
    snippet: str
    score: int


def search_knowledge_base(
    query: str,
    *,
    root: Path = REPO_ROOT,
    limit: int = 20,
    include_rules: bool = True,
) -> List[SearchHit]:
    """Perform case-insensitive ranked full-text search across repository knowledge files."""
    terms = [t.lower() for t in query.strip().split() if t.strip()]
    if not terms:
        return []

    target_files: List[Path] = [
        p for p in sorted(root.rglob("*.md")) if ".git" not in p.parts
    ]
    if include_rules:
        rules_dir = root / "06-iOS代码审计" / "rules"
        if rules_dir.is_dir():
            target_files.extend(sorted(rules_dir.glob("*.yml")))

    hits: List[SearchHit] = []
    for fpath in target_files:
        try:
            lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue

        rel = str(fpath.relative_to(root))
        current_heading = "(Top)"
        for line_no, raw_line in enumerate(lines, 1):
            stripped = raw_line.strip()
            if stripped.startswith("#"):
                current_heading = stripped.lstrip("#").strip()

            lower_line = stripped.lower()
            if all(t in lower_line for t in terms):
                score = 1
                if stripped.startswith("#"):
                    score += 5
                if any(t in rel.lower() for t in terms):
                    score += 3
                if any(t in current_heading.lower() for t in terms):
                    score += 2
                if rel == "GLOSSARY.md":
                    score += 2
                hits.append(
                    SearchHit(
                        file=rel,
                        line=line_no,
                        heading=current_heading[:80],
                        snippet=stripped[:150],
                        score=score,
                    )
                )

    hits.sort(key=lambda h: (-h.score, h.file, h.line))
    return hits[:limit]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fast zero-dependency full-text search across the iOSSecurity knowledge base."
    )
    parser.add_argument("query", nargs="+", help="Search keywords (all terms must match a line)")
    parser.add_argument("--limit", type=int, default=20, help="Maximum results to return (default: 20)")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    args = parser.parse_args(argv)

    query_str = " ".join(args.query)
    hits = search_knowledge_base(query_str, limit=args.limit)

    if args.json:
        print(json.dumps([dataclasses.asdict(h) for h in hits], ensure_ascii=False, indent=2))
        return 0

    print(f"[*] Knowledge Base Search: '{query_str}' -> {len(hits)} hit(s) shown")
    if not hits:
        print("  (No matching entries found)")
        return 0

    for idx, h in enumerate(hits, 1):
        print(f"  {idx:2}. {h.file}:{h.line}  [{h.heading}]")
        print(f"      {h.snippet}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
