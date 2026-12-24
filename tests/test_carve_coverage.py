"""A carve says which part of a file it searched, stays inside the evidence, and reads a ZIP once."""

from __future__ import annotations

import json
import os
import tempfile
import time
import unittest
import zipfile
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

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

    def test_the_run_report_names_the_links_that_were_not_followed(self) -> None:
        outside = self.base / "outside.jpg"
        outside.write_bytes(JPEG)
        (self.root / "inside.jpg").write_bytes(JPEG)
        try:
            (self.root / "leak.jpg").symlink_to(outside)
        except OSError:
            self.skipTest("this account cannot create symbolic links")
        output = self.base / "run"
        self.assertEqual(main(["run", str(self.root), "--mode", "recovery", "--carve", "--no-case-db", "--output-dir", str(output)]), 0)
        carving = json.loads((output / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))["carving"]
        self.assertEqual([Path(path).name for path in carving["skipped_links"]], ["leak.jpg"])
        report = (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        self.assertIn("입력 폴더 밖을 가리키는 링크 1개는 따라가지 않아", report)
        self.assertIn("leak.jpg", report.split("### 카빙에서 따라가지 않은 링크")[1])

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


    def test_a_junction_that_leaves_the_evidence_is_not_entered(self) -> None:
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "secret.jpg").write_bytes(JPEG)
        (self.root / "inside.jpg").write_bytes(JPEG)
        try:
            (self.root / "junction").symlink_to(outside, target_is_directory=True)
        except OSError:
            self.skipTest("this account cannot create symbolic links")

        class JunctionEntry:
            def __init__(self, entry: os.DirEntry) -> None:
                self.entry, self.name, self.path = entry, entry.name, entry.path

            def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                return self.name == "junction" or self.entry.is_dir(follow_symlinks=follow_symlinks)

            def __getattr__(self, name: str):
                return getattr(self.entry, name)

        scandir = os.scandir

        @contextmanager
        def scan(path):
            with scandir(path) as listing:
                yield [JunctionEntry(entry) for entry in listing]

        # WHY: Windows calls a junction a directory and no symbolic link, so the walk went through it out of the evidence.
        with (
            patch("rapidtriage.core.carving.sources.os.path.islink", return_value=False),
            patch("rapidtriage.core.carving.sources.os.scandir", scan),
        ):
            report = self.carve()

        self.assertEqual([Path(entry["source_path"]).name for entry in report["entries"]], ["inside.jpg"])
        self.assertEqual((report["skipped_links"], report["summary"]["skipped_link_count"]), ([str(self.root / "junction")], 1))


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

    def test_an_archive_longer_than_the_carving_limit_is_covered_to_its_end(self) -> None:
        path = self.archive("a.zip", {f"{number}.bin": bytes([number]) * 9_000 for number in range(40)})
        size = path.stat().st_size

        report = self.carve(max_carve_bytes=100_000)

        ranges = [(entry["offset"], entry["end_offset"]) for entry in report["entries"]]
        self.assertEqual(ranges[0][0], 0)
        for (_start, end), (start, _end) in zip(ranges, ranges[1:]):
            self.assertLessEqual(start, end)
        self.assertEqual(ranges[-1][1], size)
        self.assertLess(len(ranges), 7)

    def test_an_archive_cut_off_in_a_member_is_one_candidate(self) -> None:
        path = self.archive("a.zip", {f"{number}.bin": b"\1" * 3_000 for number in range(9)})
        path.write_bytes(path.read_bytes()[:20_000])
        self.assertEqual(self.carve()["summary"]["kind_counts"], {"zip": 1})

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
