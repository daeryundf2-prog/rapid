"""A carve says which part of a file it searched, stays inside the evidence, and reads a ZIP once."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from rapidtriage.cli import main
from rapidtriage.core.carving import CarvingError, run_bounded_carving

JPEG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffda0008010100003f00") + b"\x11" * 200 + b"\xff\xd9"


class CarveTestCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.root = self.base / "evidence"
        self.root.mkdir()

    def carve(self, **options):
        return run_bounded_carving(self.root, self.base / "out", **options)


class CarveCoverageTests(CarveTestCase):
    def test_a_file_past_the_scan_cap_is_partly_searched(self) -> None:
        source = self.root / "pagefile.sys"
        source.write_bytes(bytes(5_000) + JPEG + bytes(100_000) + JPEG)
        (self.root / "small.bin").write_bytes(JPEG)

        report = self.carve(max_scan_bytes=50_000)

        self.assertEqual((report["status"], report["search_coverage"]), ("complete", "partial"))
        [row] = report["partly_searched"]
        self.assertEqual((row["path"], row["searched_bytes"], row["size"]), (str(source), 50_000, source.stat().st_size))
        self.assertIn("일부만 봄", row["reason_ko"])
        self.assertEqual(self.carve(max_scan_bytes=50_000, resume=True)["partly_searched"], [row])

    def test_a_file_that_reached_the_candidate_cap_is_partly_searched(self) -> None:
        (self.root / "dump.bin").write_bytes((bytes(50) + JPEG) * 5)

        report = self.carve(max_candidates=2)

        [row] = report["partly_searched"]
        self.assertEqual((row["reason"], row["searched_bytes"]), ("candidate-cap-reached", report["entries"][-1]["offset"] + 1))

    def test_a_whole_search_says_so(self) -> None:
        (self.root / "dump.bin").write_bytes(JPEG)
        report = self.carve()
        self.assertEqual((report["search_coverage"], report["partly_searched"], report["skipped_links"]), ("complete", [], []))

    def test_the_run_report_names_the_searched_range(self) -> None:
        (self.root / "dump.bin").write_bytes((bytes(50) + JPEG) * 260)
        output = self.base / "run"
        self.assertEqual(main(["run", str(self.root), "--mode", "recovery", "--carve", "--no-case-db", "--output-dir", str(output)]), 0)
        carving = json.loads((output / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))["carving"]
        self.assertEqual(carving["search_coverage"], "partial")
        report = (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        self.assertIn("카빙에서 일부만 본 파일", report)
        self.assertIn(f"앞 {carving['partly_searched'][0]['searched_bytes']:,}바이트", report)

    def test_links_that_leave_the_evidence_are_not_carved(self) -> None:
        outside = self.base / "outside.jpg"
        outside.write_bytes(JPEG)
        inside = self.root / "inside.jpg"
        inside.write_bytes(JPEG)
        try:
            (self.root / "alias.jpg").symlink_to(inside)
            (self.root / "leak.jpg").symlink_to(outside)
        except OSError:
            self.skipTest("this account cannot create symbolic links")

        report = self.carve(extract=True)

        self.assertEqual({Path(entry["source_path"]).name for entry in report["entries"]}, {"inside.jpg", "alias.jpg"})
        self.assertEqual(report["skipped_links"], [str(self.root / "leak.jpg")])
        self.assertEqual(report["summary"]["skipped_link_count"], 1)
        (self.root / "leak.jpg").unlink()
        (self.root / "leak.jpg").symlink_to(self.base)
        with self.assertRaisesRegex(CarvingError, "cannot resume"):
            self.carve(extract=True, resume=True)


class ZipCarveTests(CarveTestCase):
    def archive(self, name: str, members: dict[str, bytes], *, streamed: bool = False) -> Path:
        path = self.root / name

        class Unseekable:
            def __init__(self, handle) -> None:
                self.write, self.flush = handle.write, handle.flush

        with path.open("wb") as handle, zipfile.ZipFile(Unseekable(handle) if streamed else handle, "w") as archive:
            for member, data in members.items():
                archive.writestr(member, data)
        return path

    def docx(self) -> bytes:
        path = self.archive(
            "inner.docx",
            {
                "[Content_Types].xml": b"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml",
                "word/document.xml": b"<w/>",
            },
        )
        data = path.read_bytes()
        path.unlink()
        return data

    def test_an_archive_of_many_files_is_one_candidate(self) -> None:
        files = {f"{number}.bin": b"\1" * 4_000 for number in range(600)}
        for streamed in (False, True):
            with self.subTest(streamed=streamed):
                self.archive("a.zip", files, streamed=streamed)
                (self.root / "b.bin").write_bytes(JPEG)
                started = time.process_time()
                report = run_bounded_carving(self.root, self.base / f"out-{streamed}")
                self.assertEqual(report["summary"]["kind_counts"], {"zip": 1, "jpeg": 1})
                self.assertLess(time.process_time() - started, 4)

    def test_a_document_stored_inside_or_behind_an_archive_is_still_found(self) -> None:
        inner = self.docx()
        path = self.archive("outer.zip", {"one.txt": b"1", "report.docx": inner, "two.txt": b"2"})
        data = path.read_bytes()
        cut = data[: data.index(b"PK\x01\x02", data.index(b"two.txt"))]
        path.write_bytes(cut + inner)

        report = self.carve()

        self.assertEqual(report["summary"]["kind_counts"], {"zip": 1, "docx": 2})


if __name__ == "__main__":
    unittest.main()
