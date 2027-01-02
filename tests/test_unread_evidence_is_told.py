"""A run that lost its evidence, or could not open a part of it, never reads as a complete one."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.api.app import case_workspace
from rapidtriage.api.app.dashboard import _normalize_partitions
from rapidtriage.api.app.unanalyzed import build_unanalyzed_summary
from rapidtriage.core import audit
from rapidtriage.core.case import load_source_payload
from rapidtriage.core.docs import document_search
from rapidtriage.core.e01 import segments
from rapidtriage.core.e01.damage_warnings import read_error_notes
from rapidtriage.core.e01_native import extraction
from rapidtriage.core.e01_native.media import (
    EwfMediaHandle,
    NativeImageError,
    RawMediaHandle,
    ReadFailures,
)
from rapidtriage.core.e01_native.partitions import default_native_partition
from rapidtriage.core.failures import DRIVE_MISSING, explain_failure
from rapidtriage.core.run import run_triage_mode, stages
from rapidtriage.core.run.steps import collect_cap_disclosures
from tests.fat_volume_gen import FatBuilder
from tests.ntfs_volume_gen import build_disk_image


class UnreadEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.root = self.base / "증거"
        self.root.mkdir()
        for name in ("가.txt", "나.txt", "다.txt"):
            (self.root / name).write_text(name, encoding="utf-8")

    def outcome(self) -> tuple[str, dict[str, object]]:
        summary = run_triage_mode(self.root, mode="fraud", output_dir=self.base / "out")
        return str(summary["plan"]["outcome"]), summary

    def test_evidence_that_vanishes_while_its_documents_are_read_ends_the_run(self) -> None:
        read = document_search._extract_candidate_text

        def pulled(*args: object, **named: object) -> object:
            shutil.rmtree(self.root, ignore_errors=True)
            return read(*args, **named)

        with patch.object(document_search, "_extract_candidate_text", pulled), self.assertRaises(OSError) as raised:
            self.outcome()
        self.assertEqual(explain_failure(raised.exception)["code"], DRIVE_MISSING)

    def test_a_document_that_cannot_be_opened_leaves_the_run_partial_and_is_counted(self) -> None:
        read = document_search.extract_document_text

        def refused(path: Path, *args: object, **named: object) -> object:
            if path.name == "나.txt":
                raise PermissionError(13, "denied", str(path))
            return read(path, *args, **named)

        with patch.object(document_search, "extract_document_text", refused):
            outcome, summary = self.outcome()
        self.assertEqual(outcome, "partial")
        groups = {row["reason_id"]: row["count"] for row in build_unanalyzed_summary([], run_summary=summary)["groups"]}
        self.assertEqual(groups.get("file-not-read"), 1)
        unread = {"truncated": True, "truncation_reasons": ["read_error"]}
        self.assertEqual(collect_cap_disclosures({"profile": unread}), [])
        self.assertEqual(collect_cap_disclosures({"profile": {**unread, "truncation_reasons": ["read_error", "max_files"]}}), ["profile.truncated"])

    def test_a_damaged_document_is_no_unread_evidence(self) -> None:
        (self.root / "라.docx").write_bytes(b"PK\x03\x04 cut")
        outcome, summary = self.outcome()
        self.assertEqual(outcome, "complete")
        docs = load_source_payload(Path(summary["outputs"]["docs"]))
        self.assertEqual(len(docs["extraction_errors"]), 1)

    def test_evidence_that_vanishes_after_its_files_were_listed_ends_the_run(self) -> None:
        extract = stages._run_extract_stage

        def pulled(*args: object) -> object:
            shutil.rmtree(self.root)
            return extract(*args)

        with patch.object(stages, "_run_extract_stage", pulled), self.assertRaises(OSError) as raised:
            self.outcome()
        self.assertEqual(explain_failure(raised.exception)["code"], DRIVE_MISSING)

    def test_an_empty_folder_is_not_a_complete_result(self) -> None:
        for path in self.root.iterdir():
            path.unlink()
        outcome, summary = self.outcome()
        self.assertEqual(outcome, "partial")
        self.assertIn("파일이 하나도 없음", json.dumps(summary["plan"], ensure_ascii=False))

    def test_folders_and_damage_are_counted(self) -> None:
        recorded = {"unopened_folders": {"count": 2}, "image_damage_notes": ["섹터 10개를 읽지 못했습니다."], "documents": {"unread_files": {"count": 0}}}
        found = build_unanalyzed_summary([], run_summary={"disclosures": recorded})
        self.assertEqual({row["reason_id"]: row["count"] for row in found["groups"]}, {"folder-not-opened": 2, "image-damaged": 1})



class _Failing:
    """An open image of which every read that touches ``bad`` fails."""

    def __init__(self, path: Path, bad: range, buffering: int = -1) -> None:
        self._file, self._bad = path.open("rb", buffering), bad

    def seek(self, offset: int) -> int:
        return self._file.seek(offset)

    def read(self, size: int) -> bytes:
        start = self._file.tell()
        if start < self._bad.stop and start + size > self._bad.start:
            raise OSError(5, "cannot be read")
        return self._file.read(size)

    def fileno(self) -> int:
        return self._file.fileno()

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> _Failing:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class UnreadImageTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)
        self.image = self.base / "a.dd"

    def fat_image(self) -> int:
        """Forty files; the offset of the content of the one that begins with ``M``."""
        volume = FatBuilder(16, 6000)
        for number in range(40):
            volume.add(volume.root, f"m{number}.txt", (f"{number:05}" * 4000).encode())
        self.image.write_bytes(volume.image())
        return self.image.read_bytes().index(b"00020" * 100)

    def extract(self, *opened: range) -> dict[str, object]:
        """The extraction when the image fails to be read at ``opened[n]`` the n-th time it is opened, the last one from then on."""
        ranges = iter(opened)
        last = opened[-1]
        with patch.object(RawMediaHandle, "_open", lambda _self, part, buffering=-1: _Failing(part, next(ranges, last), buffering)), patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_READER": "python"}):
            return extraction.extract_e01_native(self.image, [self.image], self.base / "fs", raw=True)

    def test_a_bad_spot_costs_the_files_on_it(self) -> None:
        at = self.fat_image() + 6000
        found = self.extract(range(at, at + 100))
        self.assertEqual(found["stats"]["files"], 39)
        errors = found["image_read_errors"]
        self.assertEqual((errors["count"], errors["lost_file_count"], errors["lost_list_count"]), (1, 1, 0))
        self.assertLessEqual(errors["byte_count"], 1024)

    def test_a_bad_spot_of_an_ntfs_image_costs_the_files_on_it(self) -> None:
        build_disk_image(self.image, bulk_files=60, bulk_dirs=2, seed=3)
        whole = self.extract(range(0))["stats"]["files"]
        shutil.rmtree(self.base / "fs")
        at = self.image.stat().st_size // 2
        found = self.extract(range(at, at + 100))
        self.assertGreaterEqual(found["stats"]["files"], whole - found["image_read_errors"]["lost_file_count"])
        self.assertEqual(found["image_read_errors"]["count"], 1)

    def test_the_files_of_an_unreadable_folder_are_not_given_a_number(self) -> None:
        volume = FatBuilder(16, 6000)
        folder = volume.mkdir(volume.root, "secret")
        for number in range(20):
            volume.add(folder, f"n{number}.txt", b"inside" * 90)
        volume.add(volume.root, "whole.txt", b"beside" * 90)
        self.image.write_bytes(volume.image())
        at = self.image.read_bytes().index("n0.tx".encode("utf-16-le"))
        found = self.extract(range(at, at + 100))
        self.assertEqual(found["image_read_errors"]["lost_list_count"], 1)
        [note] = read_error_notes(found["image_read_errors"])
        self.assertIn("그 수는 알 수 없습니다", note)
        self.assertNotIn("걸친 파일 1개", note)

    def test_one_unreadable_part_of_a_split_image_costs_only_what_is_on_it(self) -> None:
        self.fat_image()
        data = self.image.read_bytes()
        first, second = self.base / "s.001", self.base / "s.002"
        first.write_bytes(data[: len(data) // 8])
        second.write_bytes(data[len(data) // 8 :])

        def opened(_self: object, part: Path, buffering: int = -1) -> object:
            return _Failing(part, range(10**9) if part == second else range(0), buffering)

        with patch.object(RawMediaHandle, "_open", opened):
            handle = RawMediaHandle(first, second)
            handle.seek(len(data) // 2)
            with self.assertRaises(OSError):
                handle.read(4096)
            handle.close()
        self.assertIsNone(handle.failures.gone)
        self.assertEqual(sum(length for _offset, length in handle.failures.ranges), 4096)

    def test_a_block_that_is_known_to_be_bad_is_not_looked_for_again(self) -> None:
        asked: list[int] = []

        def read_at(offset: int, length: int) -> bytes:
            asked.append(offset)
            if offset < 70_100 < offset + length:
                raise OSError(5, "cannot be read")
            return b"x"

        failures = ReadFailures(read_at, 10**6, smallest=512)
        failures.note(65_536, 65_536, OSError(5, "cannot be read"))
        self.assertEqual(failures.ranges, [(70_100 // 512 * 512, 512)])
        asked.clear()
        failures.note(69_632, 8192, OSError(5, "cannot be read"))
        self.assertEqual(asked, [])
        self.assertFalse(failures.at_most)

    def test_an_e01_that_cannot_be_read_everywhere_is_told_too(self) -> None:
        class Library:
            position = 0

            def seek(self, offset: int) -> None:
                self.position = offset

            def tell(self) -> int:
                return self.position

            def read(self, size: int) -> bytes:
                if self.position < 100_000 < self.position + size:
                    raise OSError("libewf cannot read the segment file")
                return b"x" * size

            def get_media_size(self) -> int:
                return 10**6

            def get_chunk_size(self) -> int:
                return 32_768

            def get_bytes_per_sector(self) -> int:
                return 512

        handle = EwfMediaHandle(Library(), [self.image])
        handle.seek(65_536)
        with self.assertRaises(OSError):
            handle.read(65_536)
        self.assertEqual(handle.failures.ranges, [(98_304, 32_768)])

    def test_a_drive_that_comes_back_costs_nothing(self) -> None:
        self.fat_image()
        found = self.extract(range(200_000, 10**9), range(0))
        self.assertEqual(found["stats"]["files"], 40)
        self.assertNotIn("image_read_errors", found)

    def test_an_image_that_can_no_longer_be_read_ends_the_extraction(self) -> None:
        self.fat_image()
        with self.assertRaises(NativeImageError) as raised:
            self.extract(range(200_000, 10**9), range(10**9))
        self.assertIn("드라이브의 연결", str(raised.exception))

    @patch("rapidtriage.core.disk_image.extraction.missing_raw_image_tools", new=lambda _: ["mmls", "tsk_recover"])
    def test_the_run_is_partial_and_says_what_is_missing(self) -> None:
        at = self.fat_image() + 6000
        # WHY: An external tsk_recover process would read the intact evidence without the simulated failure.
        with (
            patch("rapidtriage.core.disk_image.extraction.missing_raw_image_tools", return_value=["mmls", "tsk_recover"]),
            patch.object(RawMediaHandle, "_open", lambda _self, part, buffering=-1: _Failing(part, range(at, at + 100), buffering)),
            patch.object(segments, "compute_sha256", side_effect=OSError(5, "cannot be read")),
        ):
            summary = run_triage_mode(self.image, mode="seizure", output_dir=self.base / "out", memory_residue=False)
        self.assertEqual(summary["plan"]["outcome"], "partial")
        self.assertIn("파일 1개는 결과에 없거나", json.dumps(summary["disclosures"], ensure_ascii=False))
        self.assertEqual(summary["source"]["source_integrity"][0]["hash_status"], "unreadable-source")

    def test_an_input_that_cannot_be_read_to_its_end_is_recorded_without_a_hash(self) -> None:
        self.image.write_bytes(b"x")
        with patch.object(audit, "update_digests", side_effect=OSError(5, "cannot be read")):
            [row] = audit.describe_files([("image-source", self.image)], evidence=True)
            with self.assertRaises(OSError):
                audit.describe_files([("report", self.image)])
        self.assertIsNone(row["sha256"])

    def test_a_readable_partition_is_taken_before_a_larger_one_of_an_encrypted_type(self) -> None:
        readable = {"start_sector": 2048, "sector_count": 100, "filesystem_guess": "fat16", "filesystem_verified": True}
        locked = {"start_sector": 4096, "sector_count": 900, "filesystem_guess": "luks"}
        self.assertEqual(default_native_partition([readable, locked]), 2048)
        self.assertEqual(default_native_partition([locked]), 4096)
        self.assertEqual(default_native_partition([readable, {**locked, "description": "Basic data partition"}]), 4096)

    def test_an_image_that_cannot_be_opened_is_not_called_another_file(self) -> None:
        image = self.base / "a.E01"
        image.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + bytes(100))
        with patch.object(case_workspace, "starts_as_ewf", side_effect=PermissionError(13, "denied")):
            runnable, reason = case_workspace.run_readiness(image)
        self.assertFalse(runnable)
        self.assertIn("읽을 수 없습니다", reason)

    def test_only_a_partition_with_a_file_system_gets_the_button(self) -> None:
        rows = [{"start_sector": 1, "filesystem_guess": "ntfs", "filesystem_recognized": known} for known in (True, False)]
        self.assertEqual([row["readable"] for row in _normalize_partitions({"partition_table": rows})], [True, False])


if __name__ == "__main__":
    unittest.main()
