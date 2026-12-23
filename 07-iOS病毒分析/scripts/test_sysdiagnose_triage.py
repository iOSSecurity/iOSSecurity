#!/usr/bin/env python3
"""Unit tests for sysdiagnose_triage.py using synthetic sysdiagnose archives."""

from __future__ import annotations

import io
import json
import tarfile
import tempfile
import unittest
from pathlib import Path

import sysdiagnose_triage as st


def _add_tar_file(tf: tarfile.TarFile, arcname: str, content: str) -> None:
    data = content.encode("utf-8")
    ti = tarfile.TarInfo(name=arcname)
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))


class TestSysdiagnoseTriage(unittest.TestCase):
    def test_detects_suspicious_shutdown_path_and_repeated_parser_crashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tgz = Path(tmp) / "sysdiagnose_sample.tar.gz"
            with tarfile.open(tgz, "w:gz") as tf:
                _add_tar_file(
                    tf,
                    "sysdiagnose/logs/Shutdown/Shutdown.log",
                    "sigterm sent to /usr/libexec/SpringBoard\n"
                    "remaining client pid: 412 (/private/var/tmp/roleaccountd)\n",
                )
                ips_header = json.dumps({"app_name": "IMTranscoderAgent", "bug_type": "309"})
                _add_tar_file(
                    tf,
                    "sysdiagnose/crashes/IMTranscoderAgent-2026-01-01.ips",
                    f"{ips_header}\nException Type: EXC_BAD_ACCESS (SIGSEGV) PAC failure\n",
                )
                _add_tar_file(
                    tf,
                    "sysdiagnose/crashes/IMTranscoderAgent-2026-01-02.ips",
                    f"{ips_header}\nException Type: EXC_BAD_ACCESS (SIGSEGV)\n",
                )

            out_md = Path(tmp) / "triage.md"
            self.assertEqual(st.main([str(tgz), "--format", "markdown", "-o", str(out_md)]), 0)
            rep = st.run_triage(tgz)
            self.assertEqual(rep["shutdown_logs_scanned"], 1)
            self.assertEqual(rep["crash_reports_scanned"], 2)
            self.assertEqual(rep["summary"]["HIGH"], 2)
            self.assertIn("/private/var/tmp/roleaccountd", rep["suspicious_shutdown_paths"])
            self.assertIn("IR-SHUTDOWN-01", out_md.read_text(encoding="utf-8"))

    def test_clean_sysdiagnose_directory_zero_alerts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Shutdown.log").write_text("clean shutdown /usr/sbin/mDNSResponder\n", encoding="utf-8")
            rep = st.run_triage(root)
            self.assertEqual(rep["summary"]["total_alerts"], 0)
            self.assertIn("未发现典型可疑", st.format_markdown(rep))

    def test_missing_target_returns_error(self) -> None:
        self.assertEqual(st.main(["/nonexistent/sysdiagnose.tar.gz"]), 1)


if __name__ == "__main__":
    unittest.main()
