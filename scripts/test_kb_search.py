#!/usr/bin/env python3
"""Unit tests for the knowledge base search engine `scripts/kb_search.py`."""

from __future__ import annotations

import unittest

import kb_search


class TestKBSearch(unittest.TestCase):
    def test_finds_core_security_terms_with_ranking(self) -> None:
        hits = kb_search.search_knowledge_base("SPTM", limit=10)
        self.assertGreater(len(hits), 0)
        files = {h.file for h in hits}
        self.assertTrue(any("GLOSSARY.md" == f or "security-mitigations" in f for f in files))

    def test_multi_term_search_and_empty_query(self) -> None:
        hits = kb_search.search_knowledge_base("audit_token_t XPC", limit=10)
        self.assertGreater(len(hits), 0)
        self.assertEqual(kb_search.search_knowledge_base("   "), [])

    def test_cli_json_mode(self) -> None:
        self.assertEqual(kb_search.main(["PrivacyInfo.xcprivacy", "--limit", "3", "--json"]), 0)


if __name__ == "__main__":
    unittest.main()
