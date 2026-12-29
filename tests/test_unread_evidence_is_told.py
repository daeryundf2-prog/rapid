"""A run that lost its evidence, or could not open a part of it, never reads as a complete one."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import BinaryIO
from unittest.mock import patch

from rapidtriage.api.app import case_workspace
from rapidtriage.api.app.dashboard import _normalize_partitions
from rapidtriage.api.app.unanalyzed import build_unanalyzed_summary
from rapidtriage.core.case import load_source_payload
from rapidtriage.core.docs import document_search
from rapidtriage.core.e01_native import extraction
from rapidtriage.core.e01_native.media import NativeImageError, RawMediaHandle
from rapidtriage.core.e01_native.partitions import default_native_partition
from rapidtriage.core.failures import DRIVE_MISSING, explain_failure
from rapidtriage.core.run import run_triage_mode, stages
from rapidtriage.core.run.steps import collect_cap_disclosures
from tests.fat_volume_gen import FatBuilder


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
    """An open image whose drive goes away: every read past ``after`` fails."""

    def __init__(self, file: BinaryIO, after: int) -> None:
        self._file, self._after = file, after

    def seek(self, offset: int) -> int:
        return self._file.seek(offset)

    def read(self, size: int) -> bytes:
        if self._file.tell() + size > self._after:
            raise OSError(5, "device is gone")
        return self._file.read(size)

    def close(self) -> None:
        self._file.close()


class UnreadImageTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)

    def test_a_raw_image_that_stops_being_readable_ends_the_extraction(self) -> None:
        volume = FatBuilder(16, 6000)
        for number in range(40):
            volume.add(volume.root, f"m{number}.txt", bytes([65 + number % 26]) * 20_000)
        image = self.base / "a.dd"
        image.write_bytes(volume.image())

        def opened(*parts: Path) -> RawMediaHandle:
            handle = RawMediaHandle(*parts)
            handle._files[0] = _Failing(handle._files[0], 400_000)
            return handle

        def extract(name: str) -> dict[str, object]:
            (self.base / name).mkdir()
            return extraction.extract_e01_native(image, [image], self.base / name / "fs", raw=True)["stats"]

        self.assertEqual(extract("whole")["files"], 40)
        with patch.object(extraction, "RawMediaHandle", opened), self.assertRaises(NativeImageError) as raised:
            extract("cut")
        self.assertIn("드라이브의 연결", str(raised.exception))

    def test_a_readable_partition_is_taken_before_a_larger_encrypted_one(self) -> None:
        readable = {"start_sector": 2048, "sector_count": 100, "filesystem_guess": "fat16", "filesystem_verified": True}
        locked = {"start_sector": 4096, "sector_count": 900, "filesystem_guess": "luks"}
        self.assertEqual(default_native_partition([readable, locked]), 2048)
        self.assertEqual(default_native_partition([locked]), 4096)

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
