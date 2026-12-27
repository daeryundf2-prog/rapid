"""A collector that skips a file it cannot read does not leave a step that looks complete."""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
import unittest
import zipfile
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace

from rapidtriage.artifacts import collect_rows
from rapidtriage.artifacts._coverage import unreadable_path_record
from rapidtriage.core.e01.damage_warnings import container_damage_notes
from rapidtriage.core.hash_cache import compute_hashes_cached
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.read_ahead import read_ahead
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.run.plan import REASON_DAMAGED_IMAGE, build_run_plan, iter_tasks
from rapidtriage.core.run.source import extraction_left_out


@contextlib.contextmanager
def unreadable(path: Path, *, start: int = 0) -> Iterator[None]:
    """The file cannot be read from ``start`` on, as when another program locks it; on POSIX not at all."""
    if os.name != "nt":
        path.chmod(0)
        try:
            yield
        finally:
            path.chmod(0o600)
        return
    import msvcrt

    with path.open("r+b") as stream:
        size = path.stat().st_size - start
        stream.seek(start)
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, size)
        try:
            yield
        finally:
            stream.seek(start)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, size)


class _Collector:
    """Reads the files it is given in its own way and yields one row for each that it could read."""

    name = "synthetic"

    def __init__(self, read, paths: list[Path], *, names_failures: bool = False) -> None:
        self._read, self._paths, self._names_failures = read, paths, names_failures

    def collect(self, _root: Path) -> Iterator[ArtifactRecord]:
        for path in self._paths:
            try:
                self._read(path)
            except OSError as exc:
                if self._names_failures:
                    yield unreadable_path_record(self.name, path, exc)
                continue
            yield ArtifactRecord(self.name, "file", str(path), True, {})


@unittest.skipIf(os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0, "the superuser reads every file")
class CollectorTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve() / "evidence"
        self.root.mkdir()
        self.paths = [self.root / name for name in ("read.bin", "refused.bin")]
        for number, path in enumerate(self.paths):
            path.write_bytes(bytes([number + 1]) * 9000)
        self.read, self.refused = self.paths

    def rows(self, read, **options: bool) -> list[tuple[str, str]]:
        return [(row.artifact_type, Path(row.path).name) for row in collect_rows(_Collector(read, self.paths, **options), self.root)]

    def test_a_file_that_a_collector_skipped_is_named(self) -> None:
        def ahead(path: Path) -> None:
            for _row, error in read_ahead([path], attempt):
                if error:
                    raise error

        def attempt(path: Path) -> OSError | None:
            try:
                path.read_bytes()
            except OSError as exc:
                return exc
            return None

        for read in (Path.read_bytes, compute_hashes_cached, ahead):
            with self.subTest(read=getattr(read, "__name__", "")), unreadable(self.refused):
                self.assertEqual(self.rows(read), [("file", "read.bin"), ("collection-error", "refused.bin")])
        self.assertEqual(self.rows(Path.read_bytes), [("file", "read.bin"), ("file", "refused.bin")])

    def test_a_file_that_the_collector_names_is_named_once(self) -> None:
        with unreadable(self.refused):
            self.assertEqual(
                self.rows(Path.read_bytes, names_failures=True), [("file", "read.bin"), ("collection-error", "refused.bin")]
            )

    @unittest.skipUnless(os.name == "nt", "a file that is readable in part")
    def test_a_file_whose_end_cannot_be_read_is_named(self) -> None:
        with unreadable(self.refused, start=8000):
            self.assertEqual(self.rows(compute_hashes_cached), [("file", "read.bin"), ("collection-error", "refused.bin")])

    def test_files_outside_the_evidence_and_missing_ones_are_not_named(self) -> None:
        outside = self.root.parent / "outside.bin"
        outside.write_bytes(b"x" * 100)
        self.paths = [self.read, outside, self.root / "missing.bin"]
        with unreadable(outside):
            self.assertEqual(self.rows(Path.read_bytes), [("file", "read.bin")])

    def test_the_step_of_a_run_is_partial(self) -> None:
        archive = self.root / "letters.zip"
        with zipfile.ZipFile(archive, "w") as stream:
            stream.writestr("letter.txt", "text")
        skipped = [task["id"] for task in iter_tasks(build_run_plan(mode="fraud")) if task.get("type") == "provider" and task["id"] != "generic-documents"]
        for name, outcome, listed in (("readable", "complete", []), ("refused", "partial", ["letters.zip"])):
            output = self.root.parent / name
            with self.subTest(name), unreadable(archive) if listed else contextlib.nullcontext():
                summary = run_triage_mode(self.root, mode="fraud", output_dir=output, skip_tasks=[*skipped, "docs", "files"], case_db=False)
            task = next(task for task in iter_tasks(summary["plan"]) if task["id"] == "generic-documents")
            self.assertEqual(task["status"], "partial" if listed else "completed")
            payload = json.loads(Path(task["output"]["path"]).read_text(encoding="utf-8"))
            self.assertEqual([Path(error["path"]).name for error in payload["parser_errors"]], listed)


_REPORT = {
    "damaged_sector_count": 64,
    "affected_streams": [
        {"cause": "chunk-checksum", "path": f"Users/a/{number}.db", "mft_segment": number, "stream": "$DATA", "deleted": number == 1}
        for number in range(7)
    ],
}


class DamagedImageTests(unittest.TestCase):
    def test_the_files_that_hold_zeros_are_named(self) -> None:
        (note,) = container_damage_notes(_REPORT)
        self.assertIn("64개 섹터가 손상", note)
        self.assertIn("파일 7개: Users/a/0.db, Users/a/1.db (삭제된 파일)", note)
        self.assertIn("외 2개", note)
        (note,) = container_damage_notes({"acquisition_error_sector_count": 3, "affected_stream_count": 0, "affected_streams": []})
        self.assertIn("3개 섹터를 읽지 못해", note)
        self.assertIn("파일은 찾지 못했습니다", note)

    def test_the_extraction_is_partial_when_a_sector_holds_zeros(self) -> None:
        for report, reason in ((_REPORT, REASON_DAMAGED_IMAGE), ({"acquisition_error_sector_count": 3}, REASON_DAMAGED_IMAGE), ({"damaged_sector_count": 0}, None)):
            manifest = {"container_damage": report}
            self.assertEqual(extraction_left_out(SimpleNamespace(recovered_root_manifest=manifest)), reason)


if __name__ == "__main__":
    unittest.main()
