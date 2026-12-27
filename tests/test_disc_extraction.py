"""UDF and ISO 9660 discs without external tools, on synthetic discs (tests/disc_volume_gen.py)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import random
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from rapidtriage.core import e01_native
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.e01 import extract_e01_to_directory
from rapidtriage.core.e01_native import NativeImageError
from rapidtriage.core.evidence import identify_evidence
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.run.input_preparation import prepare_run_input_root
from tests.disc_volume_gen import BLOCK, STAMP, START, IsoDisc, UdfDisc
from tests.ewf_writer import write_e01

PLAN = b"plan " * 900
MEMO = b"memo"


def no_tools(_name: str) -> None:
    return None


class DiscCase(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)

    def extract(self, image: bytes) -> dict[str, Any]:
        source = self.base / "disc.raw"
        source.write_bytes(image)
        self.out = Path(tempfile.mkdtemp(dir=self.base))
        return e01_native.extract_e01_native(source, [source], self.out / "fs", system_dir=self.out / "_system", raw=True)

    def files(self) -> dict[str, bytes]:
        tree = self.out / "fs"
        return {path.relative_to(tree).as_posix(): path.read_bytes() for path in tree.rglob("*") if path.is_file()}

    def rows(self) -> list[dict[str, Any]]:
        return [json.loads(line) for line in (self.out / "_system" / "fat_entries.jsonl").read_text(encoding="utf-8").splitlines()]

    def assert_deleted_and_renamed(self, result: dict[str, Any]) -> None:
        rows = {(row["status"], row["source_path"]): row for row in self.rows()}
        gone = rows["deleted-earlier-state", "자료/계획.pptx"]
        self.assertEqual(self.files()[gone["output_path"]], PLAN)
        self.assertEqual(gone["certainty"], "recorded")
        self.assertEqual(rows["deleted-moved", "원래 폴더/계획.pptx"]["current_path"], "자료/계획.pptx")
        self.assertEqual((result["stats"]["files"], result["stats"]["deleted_files"], result["stats"]["errors"]), (2, 1, 0))
        notes = "\n".join(e01_native.fat_extraction_notes(result["fat_extraction"], result["stats"]))
        self.assertIn("이전 상태의 기록에서", notes)
        self.assertNotIn("가정", notes)


class UdfTests(DiscCase):
    def disc(self) -> UdfDisc:
        disc = UdfDisc("내 CD")
        disc.session({"원래 폴더": {"계획.pptx": PLAN}})
        disc.session({"자료": {"계획.pptx": PLAN}, "memo.txt": MEMO})
        disc.session({"memo.txt": MEMO})
        return disc

    def test_a_cd_r_gives_its_files_and_those_deleted_from_it(self) -> None:
        result = self.extract(self.disc().image())
        self.assertEqual((result["volume_name"], result["reader_tool"]), ("내 CD", "rapid-disc(python)"))
        self.assertEqual(self.files()["memo.txt"], MEMO)
        self.assert_deleted_and_renamed(result)
        memo = next(row for row in self.rows() if row["source_path"] == "memo.txt")
        self.assertEqual(memo["modified"], STAMP.isoformat())
        self.assertEqual(memo["created"], (STAMP - dt.timedelta(days=1)).isoformat())

    def test_udf_versions_with_same_fid_keep_distinct_copies(self) -> None:
        disc = UdfDisc("Versions")
        disc.session({"memo.txt": b"first"})
        disc.rewrite_file("/memo.txt", b"later", remap=b"final")
        disc.session({})
        result = self.extract(disc.image())
        rows = self.rows()
        self.assertEqual((result["stats"]["deleted_files"], len(rows)), (3, 3))
        self.assertEqual(rows, result["fat_extraction"]["deleted_recovery"]["files"])
        self.assertEqual(len({row["directory_entry_offset"] for row in rows}), 1)
        self.assertNotEqual(rows[1]["first_cluster"], rows[2]["first_cluster"])
        self.assertEqual(rows[0]["first_cluster"], rows[1]["first_cluster"])
        self.assertEqual(len({row["output_path"] for row in rows}), 3)
        files = self.files()
        self.assertEqual(set(files), {row["output_path"] for row in rows})
        # WHY: the scan resolves symlinks in evidence paths (macOS /var -> /private/var).
        root = (self.out / "fs").resolve()
        candidates = run_files_scan(root, inventory_all_files=True)["candidates"]
        scanned = {Path(item["path"]).relative_to(root).as_posix(): item for item in candidates}
        for row, expected in zip(rows, (b"final", b"later", b"first"), strict=True):
            path = row["output_path"]
            self.assertEqual((row["status"], row["source_path"]), ("deleted-earlier-state", "memo.txt"))
            self.assertEqual((row["size"], row["recovered_bytes"]), (len(expected), len(expected)))
            self.assertEqual(files[path], expected)
            self.assertEqual(scanned[path]["hashes"]["sha256"], hashlib.sha256(expected).hexdigest())

    def test_the_run_marks_them_deleted_on_the_e01_route(self) -> None:
        if not e01_native.native_e01_available():
            self.skipTest("pyewf or an NTFS engine is not usable in this environment")
        source = self.base / "disc.E01"
        write_e01(source, self.disc().image())
        result = extract_e01_to_directory(source, self.base / "stage", tool_resolver=no_tools)
        self.assertEqual(result.recovered_root_manifest["engine"], "pyewf+rapid-disc(python)")
        rows = run_files_scan(result.extract_dir, inventory_all_files=True)["candidates"]
        gone = next(row for row in rows if row["path"].endswith("계획.pptx"))
        self.assertEqual((gone["is_deleted"], gone["recovery"]["confidence"]), (True, "high"))
        self.assertEqual(gone["recovery"]["original_relative_path"], "자료/계획.pptx")
        self.assertEqual(gone["fs_modified_at"], STAMP.astimezone(dt.timezone.utc).isoformat())

    def test_a_disc_without_its_end_is_refused_with_the_reason(self) -> None:
        disc = UdfDisc("cut")
        disc.session({"memo.txt": MEMO})
        with self.assertRaises(NativeImageError) as raised:
            self.extract(disc.image()[:-BLOCK])
        self.assertIn("VAT", str(raised.exception))

    def test_random_damage_ends_in_a_result_or_a_refusal(self) -> None:
        clean = self.disc().image()
        rng = random.Random(20261223)
        outcomes = {"read": 0, "refused": 0}
        for _ in range(80):
            image = bytearray(clean)
            for _ in range(rng.choice((1, 6, 40))):
                image[rng.choice((rng.randrange(32 * BLOCK, 36 * BLOCK), rng.randrange(START * BLOCK, len(image))))] = rng.randrange(256)
            try:
                self.extract(bytes(image))
            except (NativeImageError, ValueError):
                outcomes["refused"] += 1
            else:
                outcomes["read"] += 1
        self.assertGreater(min(outcomes.values()), 5)


class IsoTests(DiscCase):
    def test_a_multisession_disc_gives_its_last_session_and_what_was_dropped(self) -> None:
        disc = IsoDisc("CCTV 반출")
        disc.session({"원래 폴더": {"계획.pptx": PLAN}})
        disc.session({"자료": {"계획.pptx": PLAN}, "memo.txt": MEMO})
        disc.session({"memo.txt": MEMO})
        result = self.extract(disc.image())
        self.assertEqual((result["fat_extraction"]["filesystem"], result["volume_name"]), ("ISO9660", "CCTV 반출"))
        self.assertEqual(self.files()["memo.txt"], MEMO)
        self.assert_deleted_and_renamed(result)
        self.assertEqual(self.rows()[0]["modified"], STAMP.replace(microsecond=0).isoformat())

    def test_an_iso_file_stored_on_the_disc_is_not_taken_for_a_session(self) -> None:
        inner = IsoDisc("INNER")
        inner.session({"inner.txt": b"inner"})
        disc = IsoDisc("OUTER")
        disc.session({"setup.iso": inner.image()})
        result = self.extract(disc.image())
        self.assertEqual((list(self.files()), result["volume_name"]), (["setup.iso"], "OUTER"))

    def test_content_starts_behind_its_extended_attribute_record(self) -> None:
        disc = IsoDisc("DISC", attribute_blocks=2)
        disc.session({"자료": {"계획.pptx": PLAN}, "memo.txt": MEMO})
        self.extract(disc.image())
        self.assertEqual(self.files(), {"자료/계획.pptx": PLAN, "memo.txt": MEMO})

    def test_a_damaged_directory_record_costs_only_its_sector(self) -> None:
        names = [f"file {number:02d} of the folder.txt" for number in range(40)]
        disc = IsoDisc("DISC")
        disc.session({name: name.encode() for name in names})
        clean = disc.image()
        second = clean.index("file 01".encode("utf-16-be"))
        image = bytearray(clean)
        image[second - 1] = 0xFF
        result = self.extract(bytes(image))
        kept = self.files()
        self.assertEqual({name: name.encode() for name in kept}, kept)
        self.assertEqual((names[0] in kept, names[1] in kept, names[-1] in kept), (True, False, True))
        self.assertEqual(result["stats"]["errors"], 1)

    def test_a_raw_disc_runs_without_external_tools(self) -> None:
        disc = IsoDisc("DISC")
        disc.session({"memo.txt": MEMO})
        source = self.base / "disc.dd"
        source.write_bytes(disc.image())
        result = extract_raw_image_to_directory(source, self.base / "stage", tool_resolver=no_tools)
        self.assertEqual((result.extract_dir / "memo.txt").read_bytes(), MEMO)
        self.assertEqual(result.recovered_root_manifest["engine"], "raw+rapid-disc(python)")

    def test_an_iso_file_needs_no_archive_tool(self) -> None:
        disc = IsoDisc("DISC")
        disc.session({"memo.txt": MEMO, "gone.txt": PLAN})
        disc.session({"memo.txt": MEMO})
        source = self.base / "disc.iso"
        source.write_bytes(disc.image())
        with patch("shutil.which", no_tools):
            self.assertTrue(identify_evidence(source).to_dict()["can_extract"])
            prepared, result = prepare_run_input_root(source, input_kind=None, output_dir=self.base / "run")
        self.assertEqual((prepared.root_path / "memo.txt").read_bytes(), MEMO)
        self.assertEqual(result.recovered_root_manifest["native_extraction_stats"]["deleted_files"], 1)


if __name__ == "__main__":
    unittest.main()
