"""Extraction gap recovery: which listed files count as present, and what the sidecar files hand on.

Listing rows follow ``tsk_fs_name_print_long`` of The Sleuth Kit (``tsk/fs/fs_name.c``):
``type/type inode-attrtype-attrid:<TAB>path<TAB>mtime<TAB>atime<TAB>ctime<TAB>crtime<TAB>size<TAB>gid<TAB>uid``.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch

from rapidtriage.artifacts.windows.filesystem.ads import (
    collect_recovered_ads_artifacts,
)
from rapidtriage.core.extraction_failures import (
    ADS_SOURCE_ID,
    E01_STAGE_STATUS_NAME,
    LONG_PATH_MAP_NAME,
    LONG_PATH_SOURCE_ID,
    ZERO_BYTE_SOURCE_ID,
    classify_listing_entry,
    parse_fls_listing_bytes,
    recover_long_path_files,
)
from rapidtriage.core.extraction_failures.recovery import (
    _resolve_failure_inodes,
    default_stream_runner,
    exists_in_extraction,
    run_extraction_gap_recovery,
)
from rapidtriage.core.extraction_failures.sidecars import (
    iso_to_epoch,
    iter_extraction_sidecar_files,
    iter_recovered_ads_rows,
    load_extraction_inode_index,
)
from rapidtriage.core.extraction_failures.stage_files import (
    ADS_MAP_NAME,
    EXTRACTION_FAILURES_NAME,
    EXTRACTION_INODE_MAP_NAME,
    GAP_RECOVERY_SUMMARY_NAME,
    ZERO_BYTE_LISTING_NAME,
)
from rapidtriage.core.files.candidates import build_sidecar_file_candidate
from rapidtriage.core.files.categories import DEFAULT_FILE_CATEGORIES
from tests.test_rapidtriage_extraction_gaps import LONG_REL, fls_row


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.stage = Path(temp.name) / "_e01"
        self.root = self.stage / "fs"
        self.root.mkdir(parents=True)


class ListingClassTests(unittest.TestCase):
    def test_a_stream_on_a_directory_is_a_stream(self) -> None:
        """tsk_fs_name_print: a $DATA attribute of a directory is printed as ``d/r``, the directory itself as ``d/d``."""
        for meta, name, expected in (
            ("d/r 45-128-6", "Users/dir:hidden.exe", "ads"),
            ("d/r * 45-128-6", "Users/dir:hidden.exe", "deleted"),
            ("d/r 11-128-6", "$Extend/$RmMetadata:x", "metafile"),
            ("d/d 45-144-1", "Users/dir", "directory"),
            ("d/d 45-160-4", "Users/dir:other", "directory"),
            ("d/r 45", "Users/reused", "directory"),
            ("r/r 45-128-1", "Users/x.doc", "content"),
        ):
            with self.subTest(meta=meta, name=name):
                (entry,) = parse_fls_listing_bytes(fls_row(meta, name, 9))
                self.assertEqual(classify_listing_entry(entry), expected)


class LossyNameTests(TempCase):
    """TSK on Windows prints ``?`` for each character its code page lacks."""

    def put(self, relative: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")

    def test_question_marks_stand_for_exactly_one_character_each(self) -> None:
        self.put("Users/\uae40\ucca0\uc218/\ubcf4\uace0\uc11c 1.docx")
        case_insensitive = (self.root / "users").exists()
        for hint, present in (
            ("Users/???/??? 1.docx", True),
            ("users/???/??? 1.DOCX", case_insensitive),
            ("Users/???", True),
            ("Users/\uae40??/??? 1.docx", True),
            ("Users/??/??? 1.docx", False),
            ("Users/???/???? 1.docx", False),
            ("Users/???/??? 1.doc", False),
            ("Users/???/??? 1.docx.bak", False),
            ("Users/???/other ?.docx", False),
            ("Missing/???", False),
            ("Users/???/??? 1.docx/?", False),
        ):
            with self.subTest(hint=hint):
                self.assertIs(exists_in_extraction(self.root, hint), present)

    def test_a_lossy_path_needs_a_file_of_the_listed_size(self) -> None:
        self.put("Users/\uac00\ub098/a.txt")
        self.put("Users/\ub2e4\ub77c/a.txt")
        (self.root / "Users" / "\ub2e4\ub77c" / "a.txt").write_bytes(b"12345")
        for hint, size, present in (("Users/??/a.txt", 5, True), ("Users/??/a.txt", 1, True), ("Users/??/a.txt", 0, False), ("Users/??/?.txt", 2, False)):
            with self.subTest(hint=hint, size=size):
                self.assertIs(exists_in_extraction(self.root, hint, size), present)

    def test_a_listed_file_is_not_taken_for_another_one_with_a_similar_name(self) -> None:
        """tsk_recover (TskRecover::processFile) writes no file for size 0, so the file on disk is inode 100."""
        self.put("U/\uac00\ub098.txt")
        (self.root / "U" / "\uac00\ub098.txt").write_bytes(b"0123456789")
        listing = fls_row("r/r 100-128-1", "U/??.txt", 10) + fls_row("r/r 101-128-1", "U/??.txt", 0)

        def runner(command, dest: Path) -> subprocess.CompletedProcess:
            Path(dest).parent.mkdir(parents=True, exist_ok=True)
            Path(dest).write_bytes(listing)
            return subprocess.CompletedProcess(command, 0, b"", "")

        run_extraction_gap_recovery(stage=self.stage, extract_dir=self.root, image="x", offset_sector=0, stream_runner=runner)
        zero = json.loads((self.stage / ZERO_BYTE_LISTING_NAME).read_text(encoding="utf-8"))
        self.assertEqual([row["inode"] for row in zero["files"]], [101])

    def test_brackets_in_names_are_literal(self) -> None:
        self.put("[ab]\uac00.txt")
        self.put("c\ub098.log")
        self.assertTrue(exists_in_extraction(self.root, "[ab]?.txt"))
        self.assertFalse(exists_in_extraction(self.root, "a?.txt"))
        self.assertFalse(exists_in_extraction(self.root, "[c]?.log"))

    def test_decomposed_file_names_count_as_the_same_name(self) -> None:
        # WHY: volumes written by macOS store Hangul names in the NFD encoding (separate jamo).
        self.put(unicodedata.normalize("NFD", "\ud55c\uae00.txt"))
        self.assertTrue(exists_in_extraction(self.root, "??.txt"))

    def test_plain_names(self) -> None:
        self.put("a/b.txt")
        self.assertTrue(exists_in_extraction(self.root, "a/b.txt"))
        self.assertFalse(exists_in_extraction(self.root, "a/c.txt"))
        self.assertFalse(exists_in_extraction(self.root, ""))


class GapRecoverySidecarTests(TempCase):
    CONTENT: ClassVar[dict[str, bytes]] = {"70": b"long!", "64-128-5": b"[ZoneTransfer]\r\nZoneId=3\r\n", "72": b"cut", "64-128-9": b"partial", "30-128-7": b"in a folder"}
    FAILED: ClassVar[set[str]] = {"64-128-9"}

    def run_recovery(self) -> dict[str, object]:
        times = "2024-10-07 22:23:30 (UTC)"
        listing = b"".join((
            fls_row("d/d 30-144-1", "Users", 56),
            fls_row("r/r 64-128-4", "Users/evidence.txt", 13, ts=times),
            fls_row("r/r 64-128-5", "Users/evidence.txt:Zone.Identifier", 26),
            fls_row("r/r 64-128-9", "Users/evidence.txt:damaged", 700),
            fls_row("d/r 30-128-7", "Users:payload", 11),
            fls_row("r/r 70-128-4", LONG_REL, 5),
            fls_row("r/r 71-128-4", "Users/empty.docx", 0),
            fls_row("r/r 72-128-4", LONG_REL.replace("report", "shorter"), 9),
            fls_row("r/r * 73-128-4", "Users/deleted-empty.docx", 0),
        ))
        (self.root / "Users").mkdir()
        (self.root / "Users" / "evidence.txt").write_bytes(b"evidence body")
        (self.stage / E01_STAGE_STATUS_NAME).write_text("{}", encoding="utf-8")

        def runner(command, dest: Path) -> subprocess.CompletedProcess:
            dest = Path(dest)
            dest.parent.mkdir(parents=True, exist_ok=True)
            address = command[-1]
            dest.write_bytes(listing if command[0] == "fls" else self.CONTENT[address])
            return subprocess.CompletedProcess(command, 1 if address in self.FAILED else 0, b"", "read error")

        return run_extraction_gap_recovery(stage=self.stage, extract_dir=self.root, image="case.E01", offset_sector=2048, stream_runner=runner)

    def test_recovered_objects_keep_name_inode_time_and_content(self) -> None:
        self.run_recovery()
        rows = {(row.source_id, row.relative_path): row for row in iter_extraction_sidecar_files(self.root)}
        self.assertEqual(
            {key: (row.inode, row.size) for key, row in rows.items()},
            {
                (LONG_PATH_SOURCE_ID, LONG_REL): (70, 5),
                (LONG_PATH_SOURCE_ID, LONG_REL.replace("report", "shorter")): (72, 3),
                (ZERO_BYTE_SOURCE_ID, "Users/empty.docx"): (71, 0),
                (ADS_SOURCE_ID, "Users/evidence.txt:Zone.Identifier"): (64, 26),
                (ADS_SOURCE_ID, "Users:payload"): (30, 11),
            },
        )
        for key, address in (((LONG_PATH_SOURCE_ID, LONG_REL), "70"), ((ADS_SOURCE_ID, "Users/evidence.txt:Zone.Identifier"), "64-128-5")):
            row = rows[key]
            self.assertEqual(row.sha256, hashlib.sha256(self.CONTENT[address]).hexdigest())
            self.assertEqual(Path(row.content_path).read_bytes(), self.CONTENT[address])
            self.assertEqual(row.modified_at, "2024-10-07T22:23:30+00:00")
        self.assertEqual([row["stream_name"] for row in iter_recovered_ads_rows(self.root)], ["Zone.Identifier", "payload"])
        self.assertEqual(load_extraction_inode_index(self.root), {"users/evidence.txt": 64})

    def test_content_of_another_size_than_listed_is_not_recovered(self) -> None:
        """tsk_fs_name_print_long prints the size of the attribute; icat stops at the first byte it cannot read."""
        with patch.dict(self.CONTENT, {"30-128-7": b"in a", "72": b"cut"}):
            summary = self.run_recovery()
        ads = {row["stream_name"]: row["status"] for row in json.loads((self.stage / ADS_MAP_NAME).read_text(encoding="utf-8"))["streams"]}
        self.assertEqual(ads, {"Zone.Identifier": "recovered", "damaged": "icat-failed", "payload": "size-mismatch"})
        self.assertEqual((summary["ads"]["recovered_count"], summary["ads"]["size_mismatch_count"]), (1, 1))
        self.assertEqual([summary["long_path"][key] for key in ("recovered_count", "size_mismatch_count", "failed_count")], [1, 1, 0])
        self.assertTrue([text for text in summary["warnings"] if "1 alternate data streams were read with another size" in text])
        rows = {row.relative_path: row for row in iter_extraction_sidecar_files(self.root)}
        for path, sizes in (("Users:payload", (4, 11)), (LONG_REL.replace("report", "shorter"), (3, 9))):
            with self.subTest(path=path):
                self.assertEqual((rows[path].size, rows[path].listing_size, rows[path].size_matches), (*sizes, False))
                recovery = build_sidecar_file_candidate(self.root, rows[path], DEFAULT_FILE_CATEGORIES + ("executables",)).recovery
                self.assertEqual((recovery["confidence"], recovery["listing_size"]), ("medium", sizes[1]))
                self.assertIn(f"The copy has {sizes[0]} bytes, the file system lists {sizes[1]}", " ".join(recovery["limitations"]))
        details = {row.details["stream_name"]: row.details for row in collect_recovered_ads_artifacts(self.root)}
        self.assertEqual((details["payload"]["content_status"], details["payload"]["listing_size"]), ("size-mismatch", 11))
        self.assertEqual(details["Zone.Identifier"]["content_status"], "recovered")

    def test_a_name_without_metadata_is_reported_and_is_no_zero_byte_file(self) -> None:
        """tsk_fs_name_print_long: without metadata it prints ``-`` as inode type, zero times and size 0."""
        no_time = "0000-00-00 00:00:00 (UTC)"
        listing = fls_row("r/- 45", "U/x.doc", 0, ts=no_time) + fls_row("r/r 46-128-1", "U/y.doc", 0, ts=no_time)

        def runner(command, dest: Path) -> subprocess.CompletedProcess:
            Path(dest).write_bytes(listing)
            return subprocess.CompletedProcess(command, 0, b"", "")

        summary = run_extraction_gap_recovery(stage=self.stage, extract_dir=self.root, image="x", offset_sector=0, stream_runner=runner)
        zero = json.loads((self.stage / ZERO_BYTE_LISTING_NAME).read_text(encoding="utf-8"))
        self.assertEqual([row["inode"] for row in zero["files"]], [46])
        failures = json.loads((self.stage / EXTRACTION_FAILURES_NAME).read_text(encoding="utf-8"))["failures"]
        self.assertEqual([(row["inode"], row["relative_path"], row["reason"]) for row in failures], [(45, "U/x.doc", "metadata-unavailable")])
        self.assertEqual(summary["listing_class_counts"], {"size-unknown": 1, "zero-byte": 1})
        self.assertIn("1 listed file names have no readable metadata", summary["warnings"][0])

    def test_damaged_sidecar_files_keep_the_readable_rows(self) -> None:
        self.run_recovery()
        inode_map = self.stage / EXTRACTION_INODE_MAP_NAME
        self.assertTrue(inode_map.is_file())
        good = json.dumps({"relative_path": "Users/later.txt", "inode": 99})
        inode_map.write_text('{"relative_path": "Users/cut\n' + good + "\n", encoding="utf-8")
        self.assertEqual(load_extraction_inode_index(self.root), {"users/later.txt": 99})
        (self.stage / LONG_PATH_MAP_NAME).write_text('{"files": [', encoding="utf-8")
        self.assertEqual({row.source_id for row in iter_extraction_sidecar_files(self.root)}, {ZERO_BYTE_SOURCE_ID, ADS_SOURCE_ID})

    def test_a_folder_named_fs_without_stage_files_has_no_sidecars(self) -> None:
        self.run_recovery()
        (self.stage / E01_STAGE_STATUS_NAME).unlink()
        (self.stage / GAP_RECOVERY_SUMMARY_NAME).unlink()
        (self.stage / ADS_MAP_NAME).unlink()
        self.assertEqual(list(iter_extraction_sidecar_files(self.root)), [])


class RecoveryLimitTests(TempCase):
    def entries(self, *sizes: int):
        return parse_fls_listing_bytes(b"".join(fls_row(f"r/r {100 + i}-128-1", f"{LONG_REL}{i}", size) for i, size in enumerate(sizes)))

    @staticmethod
    def runner(returncode: int = 0):
        def run(command, dest: Path) -> subprocess.CompletedProcess:
            Path(dest).parent.mkdir(parents=True, exist_ok=True)
            Path(dest).write_bytes(b"12345")
            return subprocess.CompletedProcess(command, returncode, b"", "timed out")

        return run

    def test_byte_limit_counts_what_is_left_out(self) -> None:
        payload = recover_long_path_files(
            self.entries(5, 5, 5), stage=self.stage, image="x", offset_sector=0, stream_runner=self.runner(), max_bytes=10
        )
        self.assertEqual((payload["target_count"], payload["attempted_count"], payload["recovered_bytes"]), (3, 2, 10))
        self.assertIn("1 files not recovered", payload["warnings"][0])

    def test_a_timed_out_read_is_a_failure_even_with_the_listed_size(self) -> None:
        payload = recover_long_path_files(
            self.entries(5), stage=self.stage, image="x", offset_sector=0, stream_runner=self.runner(returncode=124)
        )
        self.assertEqual((payload["recovered_count"], payload["failed_count"]), (0, 1))
        self.assertEqual(payload["files"][0]["status"], "icat-failed")

    def test_parallel_recovery_keeps_each_file_with_its_inode(self) -> None:
        def run(command, dest: Path) -> subprocess.CompletedProcess:
            Path(dest).parent.mkdir(parents=True, exist_ok=True)
            Path(dest).write_bytes(command[-1].encode())
            return subprocess.CompletedProcess(command, 0, b"", "")

        payload = recover_long_path_files(
            self.entries(*[3] * 20), stage=self.stage, image="x", offset_sector=0, stream_runner=run, workers=4
        )
        for number, row in enumerate(payload["files"]):
            self.assertEqual(row["inode"], 100 + number)
            self.assertEqual(row["sha256"], hashlib.sha256(str(100 + number).encode()).hexdigest())
            self.assertEqual(row["original_relative_path"], f"{LONG_REL}{number}")

    def test_stream_runner_reports_timeouts_and_missing_tools(self) -> None:
        target = self.stage / "out" / "x.bin"
        script = "import sys,time;sys.stdout.write('part');sys.stdout.flush();time.sleep(30)"
        self.assertEqual(default_stream_runner([sys.executable, "-c", script], target, timeout_seconds=0.3).returncode, 124)
        self.assertEqual(default_stream_runner([str(self.stage / "no-such-icat")], target).returncode, 127)
        done = default_stream_runner([sys.executable, "-c", "import sys;sys.stdout.buffer.write(bytes(range(256)));sys.exit(3)"], target)
        self.assertEqual((done.returncode, target.read_bytes()), (3, bytes(range(256))))


class FailureInodeTests(unittest.TestCase):
    def test_a_cut_logged_path_names_one_inode_or_the_candidates(self) -> None:
        """tsk_recover cuts the path at MAX_PATH, so the logged path is only a prefix."""
        entries = parse_fls_listing_bytes(b"".join((
            fls_row("r/r 10-128-1", "Dir/Alpha-report.docx", 5),
            fls_row("r/r 11-128-1", "Dir/beta-1.docx", 6),
            fls_row("r/r 12-128-1", "Dir/beta-2.docx", 7),
            fls_row("r/r 13-128-1", "Dir/beta-3.docx", 0),
            fls_row("r/r 14-128-1", "Dir/betb.docx", 7),
        )))
        failures = [
            {"reason": "create-failed", "relative_path": "dir/ALPHA-rep", "inode": None},
            {"reason": "create-failed", "relative_path": "Dir/beta-", "inode": None},
            {"reason": "create-failed", "relative_path": "Dir/gamma", "inode": None},
            {"reason": "write-failed", "relative_path": "Dir/alpha", "inode": None},
        ]
        _resolve_failure_inodes(failures, entries)
        self.assertEqual((failures[0]["inode"], failures[0]["listing_size"]), (10, 5))
        self.assertEqual((failures[1]["inode"], failures[1]["candidate_inodes"]), (None, [11, 12]))
        self.assertIsNone(failures[2]["inode"])
        self.assertIsNone(failures[3]["inode"])


class SidecarTimeTests(unittest.TestCase):
    def test_offsets_and_unusable_values(self) -> None:
        # WHY: 2024-10-07T22:23:30 UTC is 1728339810 seconds after 1970-01-01T00:00:00 UTC.
        self.assertEqual(iso_to_epoch("2024-10-07T22:23:30+00:00"), 1728339810.0)
        self.assertEqual(iso_to_epoch("2024-10-08T07:23:30+09:00"), 1728339810.0)
        self.assertEqual(iso_to_epoch("2024-10-07T22:23:30"), 1728339810.0)
        self.assertEqual(iso_to_epoch("1969-12-31T23:59:59+00:00"), -1.0)
        for value in (None, "", "not a time", "2024-13-01T00:00:00"):
            self.assertEqual(iso_to_epoch(value), 0.0)


if __name__ == "__main__":
    unittest.main()
