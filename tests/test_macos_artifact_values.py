"""Values of macOS artifacts.

Sources: libyal dtformats "MacOS File System Events Disk Log Stream format"; launchd.plist(5).
"""

from __future__ import annotations

import gzip
import plistlib
import sqlite3
import struct
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import macos
from rapidtriage.artifacts.fsevents import MAX_RECORD_SAMPLES, decode_fsevents
from rapidtriage.artifacts.macos import MacOsSystemArtifactsProvider
from tests.test_export_row_readers import TemporaryRoot


def page(version: int, *records: tuple) -> bytes:
    layout = "<QI" if version == 1 else "<QIQ"
    body = b"".join(path.encode() + b"\0" + struct.pack(layout, *values) for path, *values in records)
    return b"%dSLD" % version + bytes(4) + struct.pack("<I", 12 + len(body)) + body


class FseventsTests(TemporaryRoot):
    def test_records_of_both_versions(self) -> None:
        data = page(1, ("Users/kim/a.txt", 100, 0x00800001)) + page(2, ("Users/kim/비밀.txt", 205, 0x00800002 | 0x10, 77), ("Volumes/USB", 206, 0x03000000 | 0x80000000, 2))
        self.write(".fseventsd/00000000000000ce", gzip.compress(data))
        (self.root / "System/Library").mkdir(parents=True)
        [row] = [record.details for record in MacOsSystemArtifactsProvider().collect(self.root) if record.artifact_type == "macos-fsevents-file"]
        self.assertEqual((row["coverage_status"], row["fsevents_status"], row["fsevents_version"]), ("fsevents-records", "parsed", "1,2"))
        self.assertEqual((row["fsevents_record_count"], row["fsevents_first_event_id"], row["fsevents_last_event_id"]), (3, 100, 206))
        self.assertEqual(
            [(item["path"], item["event_id"], item["flag_names"], item["node_id"]) for item in row["fsevents_records"]],
            [
                ("Users/kim/a.txt", 100, ["Created", "IsFile"], None),
                ("Users/kim/비밀.txt", 205, ["Removed", "Modified", "IsFile"], 77),
                ("Volumes/USB", 206, ["IsDirectory", "Mount", "unknown:0x80000000"], 2),
            ],
        )
        self.assertIn("/Users/kim/비밀.txt", row["path_candidates"])

    def test_damaged_and_long_logs(self) -> None:
        whole = page(2, *((f"p{number}", number, 1, 1) for number in range(MAX_RECORD_SAMPLES + 5)))
        fields, _paths = decode_fsevents(gzip.compress(whole), limit=1 << 20)
        self.assertEqual((fields["fsevents_record_count"], fields["fsevents_records_listed"]), (MAX_RECORD_SAMPLES + 5, MAX_RECORD_SAMPLES))
        cases = {
            "truncated-page": gzip.compress(whole[:-3]),
            "damaged-compression": gzip.compress(whole)[:-8],
            "unsupported-page": gzip.compress(whole + b"4SLD" + bytes(12)),
        }
        for status, data in cases.items():
            fields, _paths = decode_fsevents(data, limit=1 << 20)
            self.assertEqual(fields["fsevents_status"], status)
            self.assertGreater(fields["fsevents_record_count"], 0)
        self.assertEqual(decode_fsevents(gzip.compress(whole), limit=1000)[0]["fsevents_status"], "size-limit")
        self.assertIsNone(decode_fsevents(b"plain text", limit=1000))

    def test_truncated_page_ending_exactly_after_a_record(self) -> None:
        first = ("kept", 12, 1)
        data = page(1, first, ("missing", 13, 2))[:len(page(1, first))]
        fields, paths = decode_fsevents(gzip.compress(data), limit=1 << 20)
        self.assertEqual(fields["fsevents_status"], "truncated-page")
        self.assertEqual((fields["fsevents_record_count"], paths), (1, ["/kept"]))


class MacHomeTests(TemporaryRoot):
    def rows(self, artifact_type: str) -> list[dict]:
        return [record.details for record in MacOsSystemArtifactsProvider().collect(self.root) if record.artifact_type == artifact_type]

    def test_a_job_that_starts_without_run_at_load(self) -> None:
        """launchd.plist(5): KeepAlive true starts the job at once and again after each exit."""
        job = {"Label": "a", "KeepAlive": True, "WatchPaths": ["/tmp/x"], "RunAtLoad": False, "UserName": "root"}
        self.write("Library/LaunchDaemons/a.plist", plistlib.dumps(job))
        self.write("Library/LaunchDaemons/b.plist", plistlib.dumps({"Label": "b", "Disabled": True, "RunAtLoad": True}))
        (self.root / "Users/kim").mkdir(parents=True)
        (self.root / "System/Library").mkdir(parents=True)
        rows = self.rows("macos-launch-agent")
        self.assertEqual(
            [(row["label"], row["start_conditions"], row["disabled"], row["run_as_user"]) for row in rows],
            [("a", ["KeepAlive", "WatchPaths"], False, "root"), ("b", ["RunAtLoad"], True, "")],
        )

    def test_the_guest_home_is_read(self) -> None:
        for name in ("Guest", "Shared", "kim"):
            (self.root / "Users" / name / "Library").mkdir(parents=True)
        self.assertEqual([row["user_name"] for row in self.rows("macos-user-profile")], ["Guest", "kim"])

    def test_a_failing_home_does_not_stop_the_others(self) -> None:
        for user in ("a", "b", "c"):
            path = self.write(f"Users/{user}/Library/Application Support/com.apple.TCC/TCC.db", "")
            with closing(sqlite3.connect(path)) as db:
                db.executescript("CREATE TABLE access (service TEXT, client TEXT, auth_value INTEGER); INSERT INTO access VALUES ('s', 'c', 2);")
        read = macos.extract_tcc_rows

        def rows_of(path: Path, **options: object) -> list[dict]:
            if "b" in path.parts:
                raise PermissionError(13, "Permission denied")
            return read(path, **options)

        with mock.patch.object(macos, "extract_tcc_rows", rows_of):
            records = list(MacOsSystemArtifactsProvider().collect(self.root))
        self.assertEqual([record.details["owner"] for record in records if record.artifact_type == "macos-tcc-permission"], ["a", "c"])
        self.assertEqual([Path(record.path).name for record in records if record.artifact_type == "collection-error"], ["b"])


if __name__ == "__main__":
    unittest.main()
