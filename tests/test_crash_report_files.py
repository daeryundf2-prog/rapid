"""Local crash reports: the newest are kept, a foreign file is never touched, and secrets are masked."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.core import crash


class CrashReportFileTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def old(self, day: int, text: str = "{}") -> str:
        name = f"crash-202001{day:02d}T000000Z-{day:08x}.json"
        (self.root / name).write_text(text, encoding="utf-8")
        return name

    def test_oldest_reports_go_first_whatever_their_file_time(self) -> None:
        names = [self.old(day) for day in range(1, 7)]
        os.utime(self.root / names[0], (2_000_000_000, 2_000_000_000))
        others = ["crash-notes.json", "crash-20200101T000000Z-0000000g.json", "crash-20200101T000000Z-00000001.json.bak"]
        for name in others:
            (self.root / name).write_text("x", encoding="utf-8")
        with mock.patch.object(crash, "MAX_CRASH_REPORTS", 4):
            written = crash.write_crash_report(ValueError("boom"), output_dir=self.root)
        kept = {path.name for path in self.root.iterdir()}
        self.assertEqual(kept, {*names[3:], *others, f"{written['crash_id']}.json"})

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_folder_and_reports_become_owner_only(self) -> None:
        folder = self.root / "reports"
        folder.mkdir()
        folder.chmod(0o755)
        old = folder / "crash-20200101T000000Z-00000001.json"
        old.write_text("{}", encoding="utf-8")
        old.chmod(0o644)
        written = crash.write_crash_report(ValueError("boom"), output_dir=folder)
        self.assertEqual([path.stat().st_mode & 0o777 for path in (folder, old, Path(written["path"]))], [0o700, 0o600, 0o600])

    def test_list_is_newest_first_and_skips_a_cut_report(self) -> None:
        for day, kind in ((1, "KeyError"), (2, "OSError"), (3, "KeyError")):
            name = self.old(day, json.dumps({"exception": {"type": kind}, "context": {"path": f"/api/{day}"}, "local_only": True}))
            os.utime(self.root / name, (1_600_000_000 + day, 1_600_000_000 + day))
        os.utime(self.root / self.old(4, '{"exception": {"ty'), (1_700_000_000, 1_700_000_000))
        listed = crash.list_crash_reports(output_dir=self.root)
        self.assertEqual([report["api_path"] for report in listed["reports"]], ["/api/3", "/api/2", "/api/1"])
        self.assertEqual((listed["summary"]["report_count"], listed["summary"]["exception_type_counts"]), (3, {"KeyError": 2, "OSError": 1}))
        limited = crash.list_crash_reports(output_dir=self.root, limit=2)
        self.assertEqual([report["api_path"] for report in limited["reports"]], ["/api/3", "/api/2"])

    def test_a_damaged_report_does_not_hide_the_others(self) -> None:
        written = crash.write_crash_report(ValueError("x"), output_dir=self.root)
        for data in (b'{"a": "\xff"}', b"[1]", b'{"cut'):
            (self.root / "crash-20240101T000000Z-00000000.json").write_bytes(data)
            with self.subTest(data=data):
                self.assertEqual([report["crash_id"] for report in crash.list_crash_reports(output_dir=self.root)["reports"]], [written["crash_id"]])
                with self.assertRaises(FileNotFoundError):
                    crash.read_crash_report("crash-20240101T000000Z-00000000", output_dir=self.root)

    def test_only_a_report_id_opens_a_file(self) -> None:
        self.old(1)
        (self.root / "crash-20200102T000000Z-00000002.json").write_text("{cut", encoding="utf-8")
        (self.root / "secret.json").write_text("{}", encoding="utf-8")
        for crash_id in ("secret", "../crash-20200101T000000Z-00000001", "crash-20200101T000000Z-00000001.json", "crash-20200101T000000Z-0000000G",
                         "crash-20200109T000000Z-00000009", "crash-20200102T000000Z-00000002", ""):
            with self.subTest(crash_id=crash_id), self.assertRaises(FileNotFoundError):
                crash.read_crash_report(crash_id, output_dir=self.root)
        self.assertEqual(crash.read_crash_report("crash-20200101T000000Z-00000001", output_dir=self.root)["payload"], {})

    def test_secrets_are_masked_in_the_report_and_its_export(self) -> None:
        deep: dict[str, object] = {"value": "end"}
        for _ in range(12):
            deep = {"next": deep}
        context = {
            "path": "/api/run", "Session_Token": "s3cr3t-a", "headers": {"Cookie": "s3cr3t-b", "Accept": "json"},
            "attempts": [{"db_password": "s3cr3t-c", "n": 1}], "credentials": ["s3cr3t-d"], "note": "x" * 501, "deep": deep,
        }
        written = crash.write_crash_report(ValueError("boom"), context=context, output_dir=self.root)
        saved = json.loads(Path(written["path"]).read_text(encoding="utf-8"))["context"]
        self.assertEqual((saved["path"], saved["headers"], saved["attempts"]),
                         ("/api/run", {"Cookie": "<redacted>", "Accept": "json"}, [{"db_password": "<redacted>", "n": 1}]))
        self.assertEqual(saved["note"], "x" * 500 + "...<truncated>")
        self.assertIn("<truncated-depth>", json.dumps(saved["deep"]))
        bundle = crash.export_crash_report_bundle(written["crash_id"], output_dir=self.root)
        with zipfile.ZipFile(bundle["bundle_path"]) as archive:
            text = b"".join(archive.read(name) for name in archive.namelist())
            self.assertEqual(archive.read(f"{written['crash_id']}.json"), Path(written["path"]).read_bytes())
        self.assertNotIn(b"s3cr3t", text)


if __name__ == "__main__":
    unittest.main()
