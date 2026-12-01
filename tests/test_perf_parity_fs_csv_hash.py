from __future__ import annotations

import csv
import dataclasses
import json
import os
import tempfile
import unittest
from collections.abc import Iterable, Mapping
from pathlib import Path

from rapidtriage.artifacts.windows import filesystem as fs


def _old_import_records(root: Path) -> Iterable[object]:
    """Verbatim copy of the pre-change CSV/JSON import loop in WindowsFilesystemProvider.collect.

    The old build_filesystem_record computed ``file_hashes(path)`` per row; calling it without
    ``source_hashes`` reproduces exactly that path.
    """
    for path in fs.sorted_evidence_files(root):
        if path.suffix.lower() not in fs.SUPPORTED_SUFFIXES:
            continue
        family = fs.artifact_family(path)
        if not family:
            continue
        rows = fs.iter_csv_rows(path) if path.suffix.lower() == ".csv" else fs.iter_json_rows(path)
        for index, row in enumerate(rows):
            if not isinstance(row, Mapping):
                continue
            yield fs.build_filesystem_record(path, family, row, index)


def _new_import_records(root: Path) -> list[object]:
    return [
        record
        for record in fs.WindowsFilesystemProvider().collect(root)
        if record.details.get("parser") == "windows-filesystem-import"
    ]


def _dump(records: Iterable[object]) -> str:
    return json.dumps([dataclasses.asdict(r) for r in records], sort_keys=True, default=str)


class FilesystemCsvHashParityTest(unittest.TestCase):
    def _build(self, root: Path) -> None:
        with (root / "MFTECmd_$MFT_Output.csv").open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(["EntryNumber", "ParentEntryNumber", "FullPath", "InUse", "Created0x10"])
            for i in range(25):
                writer.writerow([i, 5, f"C:\\Users\\a\\f{i}.txt", "True" if i % 2 else "False", "2024-01-01T00:00:00Z"])
        (root / "sub").mkdir()
        (root / "sub" / "USNJrnl_out.JSONL").write_text(
            "\n".join(
                json.dumps({"UpdateSequenceNumber": i, "Name": f"x{i}", "Reason": "FileCreate", "UpdateTimestamp": "2024"})
                for i in range(10)
            ),
            encoding="utf-8",
        )
        (root / "mft_empty.csv").write_text("", encoding="utf-8")
        (root / "usn_list.json").write_text(json.dumps([1, "x", {"Name": "only"}]), encoding="utf-8")
        (root / "unrelated.csv").write_text("a,b\n1,2\n", encoding="utf-8")

    def test_parity_old_vs_new(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._build(root)
            old = list(_old_import_records(root))
            new = _new_import_records(root)
            self.assertGreater(len(new), 30)
            self.assertEqual(_dump(old), _dump(new))
            # Each record must own an independent hashes dict (no shared aliasing).
            self.assertIsNot(new[0].details["source_hashes"], new[1].details["source_hashes"])

    def test_parity_symlinked_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            root = Path(tmp)
            target = Path(outside) / "real.csv"
            target.write_text("EntryNumber,FullPath\n1,C:\\a\n2,C:\\b\n", encoding="utf-8")
            try:
                os.symlink(target, root / "MFT_link.csv")
            except OSError:
                self.skipTest("symlinks unsupported")
            self.assertEqual(_dump(_old_import_records(root)), _dump(_new_import_records(root)))

    def test_explicit_source_hashes_matches_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mft.csv"
            path.write_text("EntryNumber\n1\n", encoding="utf-8")
            row = {"EntryNumber": "1"}
            a = fs.build_filesystem_record(path, "mft", row, 0)
            b = fs.build_filesystem_record(path, "mft", row, 0, source_hashes=fs.file_hashes(path))
            self.assertEqual(_dump([a]), _dump([b]))


if __name__ == "__main__":
    unittest.main()
