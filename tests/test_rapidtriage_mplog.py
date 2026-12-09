from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog import WindowsEventLogProvider

SYNTHETIC_MPLOG = (
    "2026-05-01T09:10:11.000Z Beginning scan of system\r\n"
    "2026-05-01T09:10:12.000Z Threat Name: Trojan:Win32/SyntheticSample\r\n"
    "2026-05-01T09:10:13.000Z Remediation action: Quarantine C:\\Fixtures\\sample.exe\r\n"
    "2026-05-01T09:10:14.000Z Exclusion path observed: C:\\Fixtures\\ExcludedDir\r\n"
)


class MplogParsingTests(unittest.TestCase):
    def _write_fixture(self, root: Path) -> Path:
        support_dir = root / "ProgramData" / "Microsoft" / "Windows Defender" / "Support"
        support_dir.mkdir(parents=True)
        mplog_path = support_dir / "MPLog-20260501.log"
        mplog_path.write_bytes(SYNTHETIC_MPLOG.encode("utf-16-le"))
        return mplog_path

    def test_mplog_rows_cover_scan_detection_and_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_fixture(root)
            provider = WindowsEventLogProvider()
            rows = [record for record in provider.collect(root) if record.artifact_type == "defender-mplog-event"]

        self.assertEqual(len(rows), 4)
        kinds = {row.details["event_kind"] for row in rows}
        self.assertEqual(kinds, {"scan", "detection", "exclusion"})

        detection_rows = [row for row in rows if row.details["event_kind"] == "detection"]
        self.assertTrue(any("sample.exe" in row.details["path"] for row in detection_rows))

        exclusion_rows = [row for row in rows if row.details["event_kind"] == "exclusion"]
        self.assertEqual(len(exclusion_rows), 1)
        self.assertIn("ExcludedDir", exclusion_rows[0].details["path"])

        for row in rows:
            self.assertTrue(row.details["time"].startswith("2026-05-01"))
            self.assertEqual(row.details["parser"], "windows-defender-mplog")

    def test_malformed_mplog_file_does_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            support_dir = root / "ProgramData" / "Microsoft" / "Windows Defender" / "Support"
            support_dir.mkdir(parents=True)
            (support_dir / "MPLog-bad.log").write_bytes(b"\x00\x01garbage-not-a-log-line\x00")
            provider = WindowsEventLogProvider()
            rows = [record for record in provider.collect(root) if record.artifact_type == "defender-mplog-event"]

        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
