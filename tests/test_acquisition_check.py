"""Digests stored for an image, compared with digests computed from it again, and what the report says of it."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import random
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from rapidtriage.cli import main
from rapidtriage.core import acquisition_check, e01_hash
from rapidtriage.core.acquisition_check import CheckCancelled, check_acquisition_hash
from rapidtriage.core.disk_image import (
    DiskImageExtractionResult,
    discover_split_image_parts,
)
from rapidtriage.core.e01.segments import stored_acquisition_hashes
from rapidtriage.core.report_disclosures import collect_disclosures
from rapidtriage.core.report_evidence import evidence_facts
from rapidtriage.core.run.input_preparation import check_image_hash
from tests import ntfs_volume_gen as gen
from tests.ewf_writer import CHUNK, ewf_segments

MEDIA = random.Random(5).randbytes(CHUNK * 9 + 512 * 7)


def ftk_log(data: bytes, **wrong: str) -> str:
    digests = {"md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(), **wrong}
    return (
        "Created By AccessData® FTK® Imager 4.2.0.13 \r\n\r\nCase Information: \r\nNotes: MD5 checksum\r\n\r\n"
        "[Computed Hashes]\r\n"
        f" MD5 checksum:    {digests['md5']}\r\n SHA1 checksum:   {digests['sha1']}\r\n\r\n"
        "Image Verification Results:\r\n"
        f" MD5 checksum:    {'0' * 32} : mismatch\r\n"
    )


class AcquisitionCheckTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def raw(self, log: str | bytes | None) -> list[Path]:
        parts = [self.root / "disk.001", self.root / "disk.002"]
        parts[0].write_bytes(MEDIA[:100_000])
        parts[1].write_bytes(MEDIA[100_000:])
        if log is not None:
            (self.root / "disk.001.txt").write_bytes(log.encode() if isinstance(log, str) else log)
        return parts

    def check(self, parts: list[Path], **options: object) -> dict[str, object]:
        return check_acquisition_hash(parts, **{"embedded": None, "is_ewf": False, "requested": False, **options})

    def shown(self, check: dict[str, object], kind: str = "raw-image", **intake: object) -> str:
        summary = {"root": "x", "source": {"type": kind, "source_path": "disk.001", "acquisition_hash_check": check}}
        return dict(evidence_facts(summary, None, intake))["해시 확인"]

    def test_a_split_image_is_compared_with_the_ftk_imager_file(self) -> None:
        for log in (ftk_log(MEDIA), ftk_log(MEDIA).encode("utf-16")):
            check = self.check(self.raw(log))
            self.assertEqual(check["status"], "matched")
            self.assertEqual({row["algorithm"] for row in check["compared"]}, {"md5", "sha1"})
            self.assertIn("같습니다", self.shown(check))
            self.assertIn("disk.001.txt", self.shown(check))

    def test_one_different_digest_is_a_mismatch_and_a_limit_of_the_result(self) -> None:
        check = self.check(self.raw(ftk_log(MEDIA, sha1="1" * 40)))
        self.assertEqual(check["status"], "mismatched")
        text = self.shown(check)
        self.assertIn("(SHA-1)와 다릅니다", text)
        self.assertIn("(MD5)와 같습니다", text)
        limits = collect_disclosures({"source": {"acquisition_hash_check": check}}).affecting
        self.assertIn("다릅니다", limits[0].text)
        intake = {"hash_status": "matched", "hash_compared_algorithm": "md5", "hash_reference": "user_expected"}
        self.assertIn("(SHA-1)와 다릅니다", self.shown(check, **intake))

    def test_a_text_file_of_another_program_is_no_reference(self) -> None:
        check = self.check(self.raw(f"MD5 checksum: {'a' * 32}"))
        self.assertEqual((check["status"], check["references"]), ("no-stored-hash", []))
        self.assertIn("비교하지 못했습니다", self.shown(check))

    def test_the_computed_hashes_are_told_from_the_notes(self) -> None:
        noted = ftk_log(MEDIA).replace("Notes: MD5 checksum\r\n", f"Notes: first\r\nMD5 checksum: {'a' * 32}\r\n")
        self.assertEqual(self.check(self.raw(noted))["status"], "matched")

    def test_the_text_file_is_found_in_any_letter_case(self) -> None:
        parts = self.raw(None)
        (self.root / "DISK.001.TXT").write_text(ftk_log(MEDIA), encoding="utf-8")
        self.assertEqual(self.check(parts)["status"], "matched")

    def test_a_file_that_is_no_part_of_the_set_is_not_hashed(self) -> None:
        parts = self.raw(ftk_log(MEDIA))
        (self.root / "disk.2024").write_bytes(b"other")
        image = Mock(spec=DiskImageExtractionResult, source_path=parts[0], image_paths=tuple(discover_split_image_parts(parts[0])))
        progress = MagicMock()
        progress.task_cancel_requested.return_value = False
        check = check_image_hash(image, progress, requested=False, earlier=None)
        self.assertEqual(check["status"], "matched")

    @unittest.skipIf(e01_hash.pyewf is None, "pyewf is not installed")
    def test_a_cut_e01_is_not_said_to_store_no_hash(self) -> None:
        for name, segments in {"one": ewf_segments(MEDIA), "split": ewf_segments(MEDIA, chunks_per_segment=5)}.items():
            for left in (len(segments[-1]) // 2, len(segments[-1]) - 700):
                with self.subTest(name, left=left):
                    parts = [self.root / f"{name}.E{number:02d}" for number in range(1, len(segments) + 1)]
                    for path, data in zip(parts, segments, strict=True):
                        path.write_bytes(data)
                    parts[-1].write_bytes(segments[-1][:left])
                    check = self.check(parts, embedded=stored_acquisition_hashes(parts[0]), is_ewf=True)
                    self.assertEqual(check["status"], "unreadable")
                    self.assertIn("잘렸", self.shown(check, "e01"))
                    self.assertIn("잘렸", collect_disclosures({"source": {"acquisition_hash_check": check}}).affecting[0].text)

    def test_a_large_image_is_read_only_on_request(self) -> None:
        parts = self.raw(ftk_log(MEDIA))
        with patch.object(acquisition_check, "DIRECT_IMAGE_HASH_LIMIT_BYTES", len(MEDIA) - 1):
            check = self.check(parts)
            self.assertEqual((check["status"], "computed" in check), ("not-checked", False))
            self.assertIn("비교하지 않았습니다", self.shown(check))
            self.assertIn("--verify-image-hash", self.shown(check))
            asked = self.check(parts, requested=True)
            self.assertEqual(asked["status"], "matched")
            self.assertEqual(self.check(parts, earlier=asked), asked)
            parts[1].write_bytes(b"changed")
            self.assertEqual(self.check(parts, requested=True, earlier=asked)["status"], "mismatched")

    def test_a_stopped_check_is_not_a_result(self) -> None:
        def stop(_part: float) -> None:
            raise CheckCancelled

        check = self.check(self.raw(ftk_log(MEDIA)), on_progress=stop)
        self.assertEqual(check["status"], "not-checked")
        self.assertIn("멈췄습니다", self.shown(check))

    @unittest.skipIf(e01_hash.pyewf is None, "pyewf is not installed")
    def test_an_e01_is_compared_by_its_media(self) -> None:
        segments = ewf_segments(MEDIA, chunks_per_segment=3)
        parts = [self.root / f"disk.E{number:02d}" for number in range(1, len(segments) + 1)]
        for path, data in zip(parts, segments, strict=True):
            path.write_bytes(data)
        (self.root / "disk.E01.txt").write_text(ftk_log(MEDIA, md5="2" * 32), encoding="utf-8")
        check = self.check(parts, embedded=stored_acquisition_hashes(parts[0]), is_ewf=True)
        self.assertEqual(check["media_size_bytes"], len(MEDIA))
        verdicts = {(row["source"], row["algorithm"]): row["matched"] for row in check["compared"]}
        self.assertEqual(
            verdicts,
            {("ewf", "md5"): True, ("ewf", "sha1"): True, ("ftk-imager-log", "md5"): False, ("ftk-imager-log", "sha1"): True},
        )
        parts[-1].unlink()
        cut = self.check(parts[:-1], embedded=None, is_ewf=True, requested=True)
        self.assertEqual(cut["status"], "unreadable")
        self.assertIn("비교하지 못했습니다", self.shown(cut, "e01"))


class RunTests(unittest.TestCase):
    def test_a_run_compares_and_its_report_says_so(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            image, output = Path(folder) / "kim.dd", Path(folder) / "out"
            gen.build_disk_image(image, bulk_files=2, bulk_dirs=1)
            (Path(folder) / "kim.dd.txt").write_text(ftk_log(image.read_bytes()), encoding="utf-8")
            printed = io.StringIO()
            with contextlib.redirect_stdout(printed):
                code = main(["run", str(image), "--mode", "fraud", "--output-dir", str(output), "--verify-image-hash"])
            self.assertEqual(code, 0)
            summary = json.loads((output / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
            self.assertEqual(summary["source"]["acquisition_hash_check"]["status"], "matched")
            self.assertTrue(summary["safety"]["verify_image_hash"])
            self.assertIn("kim.dd.txt의 취득 해시(MD5, SHA-1)", (output / "rapidtriage-run-report.md").read_text(encoding="utf-8").replace("\\", ""))
            self.assertIn("취득 해시 확인: ", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
