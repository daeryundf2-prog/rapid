"""AhnLab files outside a product folder, log clock formats and row budgets.

The log format itself is not published, so the expectations rest on what is: the 12-hour clock
(12 AM = 00:00, 12 PM = 12:00), Unix time (POSIX.1 4.16), the SQLite magic (file format 1.3.1), the ESE
signature 0x89ABCDEF at offset 4 (libesedb format documentation) and Windows known-folder layout.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from rapidtriage.artifacts.windows import av_ahnlab as av
from rapidtriage.core.placeholder_files import PLACEHOLDER_TAG
from tests.test_r6_s2_ahnlab import PROVIDER, rows_of

INSTANT = "2023-11-14T22:13:20"
LINE = "2023-11-14 22:13:20 탐지 - 진단명: Trojan/Win32.Test, 경로: C:\\Temp\\a.exe"


class _Temp(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, relative: str, data: bytes | str) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
        return path

    def collect(self) -> list:
        return list(av.collect_ahnlab_v3(self.root, PROVIDER))


class LooseFileTests(_Temp):
    def test_logs_and_quarantine_directly_under_the_vendor_folder(self) -> None:
        """A log in ``AhnLab`` itself belongs to no product, but its detections must not be lost; a quarantine
        folder there is counted and never read."""
        self.write("ProgramData/AhnLab/detect.log", LINE)
        self.write("ProgramData/AhnLab/readme.md", "탐지")
        self.write("ProgramData/AhnLab/Vault/one.bin", b"12345")
        self.write("ProgramData/AhnLab/Vault/deep/two.bin", b"123")
        rows = self.collect()
        (detection,) = rows_of(rows, av.DETECTION_TYPE)
        self.assertEqual((detection["threat_name"], detection["object_path"], detection["timestamp"]), ("Trojan/Win32.Test", "C:\\Temp\\a.exe", INSTANT))
        self.assertEqual((detection["av_product"], detection["timestamp_timezone"]), ("ahnlab-other", "local-unknown"))
        (vault,) = rows_of(rows, av.PRESENCE_TYPE, presence_kind="quarantine-folder")
        self.assertEqual((vault["file_count"], vault["total_size"], vault["contents_opened"], vault["relative_path"]), (2, 8, False, "Vault"))
        self.assertEqual([r["file_name"] for r in rows_of(rows, av.PRESENCE_TYPE, presence_kind="log-candidate")], ["detect.log"])
        self.assertEqual({r["user"] for r in rows_of(rows, av.PRESENCE_TYPE)}, {""})

    def test_a_file_whose_content_is_read_on_demand_is_no_link(self) -> None:
        """Windows marks such a file, one of OneDrive for example, as a reparse point, and its tag says that it stands for no other name."""
        log = self.write("ProgramData/AhnLab/detect.log", LINE)
        link = self.write("ProgramData/AhnLab/link.log", LINE)
        real = os.lstat

        def lstat(path: object, **options: object) -> object:
            found = real(path, **options)  # type: ignore[call-overload]
            tag = {str(log): PLACEHOLDER_TAG, str(link): 0xA000000C}.get(os.fspath(path))  # type: ignore[call-overload]
            return found if tag is None else SimpleNamespace(
                st_mode=found.st_mode, st_size=found.st_size, st_mtime=found.st_mtime, st_mtime_ns=found.st_mtime_ns, st_file_attributes=0x420, st_reparse_tag=tag
            )

        with mock.patch.object(os, "lstat", lstat), mock.patch.object(Path, "lstat", lambda path: lstat(path)):
            rows = self.collect()
        self.assertEqual([r["file_name"] for r in rows_of(rows, av.PRESENCE_TYPE, presence_kind="log-candidate")], ["detect.log"])
        self.assertEqual(len(rows_of(rows, av.DETECTION_TYPE)), 1)

    def test_per_user_folder_names_its_user_and_look_alikes_are_ignored(self) -> None:
        self.write("Users/kim/AppData/Roaming/AhnLab/V3Lite/history.txt", LINE)
        self.write("Users/lee/Roaming/AhnLab/V3Lite/history.txt", LINE)
        self.write("Users/lee/Desktop/AhnLab/V3Lite/history.txt", LINE)
        rows = self.collect()
        self.assertEqual({(r["user"], r["install_scope"]) for r in rows_of(rows, av.PRESENCE_TYPE)}, {("kim", "user-roaming-appdata")})
        self.assertEqual(len(rows_of(rows, av.DETECTION_TYPE)), 1)

    def test_a_spent_budget_stops_the_rows_but_reports_the_file(self) -> None:
        folder = self.write("ProgramData/AhnLab/detect.log", "\n".join([LINE] * 3)).parent
        budget = av.RowBudget(2)
        rows = list(av._ahnlab_root_records(folder, self.root, PROVIDER, budget))
        self.assertEqual([r.artifact_type for r in rows], [av.DETECTION_TYPE] * 2 + [av.PRESENCE_TYPE])
        self.write("ProgramData/AhnLab/event.log", LINE)
        rows = list(av._ahnlab_root_records(folder, self.root, PROVIDER, budget))
        self.assertEqual([(r.artifact_type, r.details["parse_outcome"]) for r in rows], [(av.PRESENCE_TYPE, "skipped-row-cap")])


class ValueTests(_Temp):
    def test_twelve_hour_clock(self) -> None:
        for raw, expected in (
            ("2023.11.14 오전 12:05:06", "2023-11-14T00:05:06"),
            ("2023.11.14 오후 12:05:06", "2023-11-14T12:05:06"),
            ("[2023/11/14 1:05:06 PM]", "2023-11-14T13:05:06"),
            ("2023-11-14 11:05:06 am", "2023-11-14T11:05:06"),
            ("2023-11-14 22:05:06,25", "2023-11-14T22:05:06.25"),
            ("2023-13-14 22:05:06", ""),
            ("2023-11-14 25:05:06", ""),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(av.line_time_text(av.LINE_TIME.match(raw)), expected)

    def test_detection_with_an_impossible_date_is_kept_without_a_time(self) -> None:
        path = self.write("a.log", "2023-13-40 22:13:20 Detected C:\\Temp\\a.exe\n" + LINE)
        context = {"product": av.OTHER_PRODUCT}
        rows = [r.details for r in av.text_detection_records(path, PROVIDER, context)]
        self.assertEqual([(r["timestamp"], r["timestamp_kind"], r["source_offset"]) for r in rows], [("", "", 1), (INSTANT, "event", 2)])

    def test_sql_times(self) -> None:
        """Unix seconds and milliseconds are UTC, a date text has no zone; small numbers are not dates."""
        for value, expected in (
            (1_700_000_000, (INSTANT, "UTC")),
            (1_700_000_000_500, ("2023-11-14T22:13:20.500000", "UTC")),
            ("2023-11-14 22:13:20", (INSTANT, "local-unknown")),
            (17, ("", "")),
            (True, ("", "")),
            (None, ("", "")),
            ("soon", ("", "")),
        ):
            with self.subTest(value=value):
                self.assertEqual(av.sql_time_value(value), expected)

    def test_database_tables_are_chosen_by_meaning_and_share_the_limit(self) -> None:
        path = self.root / "history.db"
        with closing(sqlite3.connect(path)) as db:
            db.executescript(
                """
                CREATE TABLE a_threat (virus_name TEXT, file_path TEXT, scan_time INTEGER, result TEXT, note BLOB);
                INSERT INTO a_threat VALUES ('X/One', 'C:\\1', 1700000000, 'blocked', x'0011'), ('X/Two', 'C:\\2', 17, 'odd', NULL);
                CREATE TABLE b_detect (threat TEXT, path TEXT);
                INSERT INTO b_detect VALUES ('X/Three', 'C:\\3'), ('X/Four', 'C:\\4');
                CREATE TABLE detect_flags (enabled INTEGER);
                INSERT INTO detect_flags VALUES (1);
                CREATE TABLE colours (path TEXT);
                INSERT INTO colours VALUES ('C:\\no');
                """
            )
            db.commit()
        context = {"product": av.OTHER_PRODUCT}
        rows, matched = av.sqlite_detection_records(path, PROVIDER, context)
        self.assertEqual(matched, 2)
        self.assertEqual(
            [(r.details["source_table"], r.details["source_rowid"], r.details["threat_name"], r.details["object_path"], r.details["timestamp"], r.details["action"]) for r in rows],
            [
                ("a_threat", 1, "X/One", "C:\\1", INSTANT, "blocked"),
                ("a_threat", 2, "X/Two", "C:\\2", "", ""),
                ("b_detect", 1, "X/Three", "C:\\3", "", ""),
                ("b_detect", 2, "X/Four", "C:\\4", "", ""),
            ],
        )
        self.assertEqual((rows[1].details["detected_at_raw"], rows[1].details["action_label"]), ("17", "odd"))
        limited, _matched = av.sqlite_detection_records(path, PROVIDER, context, limit=3)
        self.assertEqual([r.details["threat_name"] for r in limited], ["X/One", "X/Two", "X/Three"])

    def test_format_sniffing(self) -> None:
        for head, expected in (
            (b"SQLite format 3\x00" + bytes(8), "sqlite"),
            (bytes(4) + b"\xef\xcd\xab\x89" + bytes(8), "ese"),
            ("Detected".encode("utf-16"), "text"),
            ("Detected one".encode("utf-16-le"), "text"),
            ("Detected one".encode("utf-16-be"), "unknown"),
            ("탐지".encode("cp949"), "text"),
            (bytes(range(1, 32)) * 4, "unknown"),
            (b"MZ\x90\x00\x03", "unknown"),
            (b"", "text"),
        ):
            with self.subTest(head=head[:12]):
                self.assertEqual(av.sniff_format(head), expected)

    def test_version_comes_from_the_shallowest_ini(self) -> None:
        folder = self.root / "V3"
        deep = self.write("V3/update/old/version.ini", "Version=1.0")
        near = self.write("V3/versioninfo.ini", "; Version=0\nProductVersion = 9.1.2 \nVersion=8")
        empty = self.write("V3/version.ini", "[Info]\nVersion=\n")
        self.assertEqual(av.read_version([deep, near, empty], folder), ("9.1.2", "versioninfo.ini"))
        self.assertEqual(av.read_version([empty], folder), ("", ""))


if __name__ == "__main__":
    unittest.main()
