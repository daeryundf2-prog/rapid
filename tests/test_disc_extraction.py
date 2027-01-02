"""UDF and ISO 9660 discs without external tools, on synthetic discs (tests/disc_volume_gen.py)."""

from __future__ import annotations

import binascii
import datetime as dt
import json
import random
import struct
import tempfile
import unittest
from pathlib import Path
from typing import Any, ClassVar
from unittest.mock import patch

from rapidtriage.core import e01_native
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.e01 import extract_e01_to_directory
from rapidtriage.core.e01.native_extraction import native_recovered_manifest
from rapidtriage.core.e01_native import NativeImageError
from rapidtriage.core.e01_native.disc_sessions import open_udf_disc
from rapidtriage.core.e01_native.iso_volume import IsoVolume
from rapidtriage.core.e01_native.media import RawMediaHandle
from rapidtriage.core.evidence import identify_evidence
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.run.input_preparation import prepare_run_input_root
from tests.disc_volume_gen import (
    BLOCK,
    LINK,
    STAMP,
    START,
    BridgeDisc,
    IsoDisc,
    UdfDisc,
)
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

    def end_of(self, image: bytes) -> str:
        """``problem`` or ``doubt`` for an image that seems to lack the end of its disc, else an empty text."""
        manifest = native_recovered_manifest(self.base, self.extract(image), [])
        if manifest["image_parts_problem"]:
            self.assertIn(manifest["image_parts_problem"], manifest["extraction_notes_ko"])
            return "problem"
        return "doubt" if any("확정할 수 없습니다" in note for note in manifest["extraction_reading_notes_ko"]) else ""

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

    def test_records_behind_the_last_file_table_are_told(self) -> None:
        disc, ends = UdfDisc("cut"), []
        for files in ({"gone.txt": PLAN}, {"new.txt": PLAN + MEMO, "memo.txt": MEMO}, {"memo.txt": MEMO, "last.txt": PLAN * 9}):
            disc.session(files)
            ends.append(len(disc.image()) // BLOCK)
        whole = disc.image()
        for blocks in range(ends[0], ends[-1] + 1):
            with self.subTest(blocks):
                blank = min(blocks - end for end in ends if end <= blocks) <= LINK
                self.assertEqual(self.end_of(whole[: blocks * BLOCK]), "" if blank else "problem")
                state = [["gone.txt"], ["memo.txt", "new.txt"], ["last.txt", "memo.txt"]][sum(blocks >= end for end in ends[1:])]
                self.assertEqual(sorted(name for name in self.files() if "/" not in name), state)

    def test_what_a_drive_returns_behind_the_last_packet_is_no_record(self) -> None:
        whole = self.disc().image()
        for tail in (bytes(40 * BLOCK), b"\xaa" * (40 * BLOCK), random.Random(1).randbytes(7 * BLOCK) + bytes(9 * BLOCK)):
            self.assertEqual(self.end_of(whole + tail), "")

    def test_a_rewritable_disc_is_compared_with_its_partition(self) -> None:
        disc = UdfDisc("RW", rewritable=True)
        disc.stored[PLAN] = 20
        disc.session({"plan.pptx": PLAN, "memo.txt": MEMO})
        disc.blocks += [bytes(BLOCK)] * (20 - len(disc.blocks)) + [PLAN[at : at + BLOCK] for at in range(0, len(PLAN), BLOCK)]
        disc.blocks[-1] = disc.blocks[-1].ljust(BLOCK, b"\0")
        used = len(disc.image())
        disc.blocks += [bytes(BLOCK)] * 9
        whole = disc.image()
        both = {"plan.pptx": PLAN, "memo.txt": MEMO}
        for size, found, files in ((len(whole), "", both), (used, "doubt", both), (used - BLOCK, "problem", {"memo.txt": MEMO})):
            with self.subTest(found):
                self.assertEqual(self.end_of(whole[:size]), found)
                self.assertEqual(self.files(), files)

    def test_a_file_that_ends_behind_its_partition_is_kept_and_marked(self) -> None:
        disc = UdfDisc("RW", rewritable=True)
        body = b"A" * BLOCK + b"old"
        disc.stored[body] = 20
        disc.session({"끝.txt": body, "메모.txt": MEMO})
        disc.blocks += [bytes(BLOCK)] * (20 - len(disc.blocks)) + [body[:BLOCK]]
        image = disc.image() + b"old".ljust(BLOCK, b"\0")
        result = self.extract(image)
        self.assertEqual(self.files(), {"끝.txt": body, "메모.txt": MEMO})
        self.assertEqual(result["stats"]["fat_out_of_volume"], 0)
        self.assertEqual({row["source_path"]: row.get("content_past_partition", False) for row in self.rows()}, {"끝.txt": True, "메모.txt": False})
        notes = e01_native.fat_extraction_notes(result["fat_extraction"], result["stats"])
        self.assertTrue(any("파일 1개는 끝부분이 디스크에 적힌 파티션 밖" in note for note in notes))

        second = bytearray(image)
        descriptor = bytearray(image[32 * BLOCK : 33 * BLOCK])
        struct.pack_into("<H", descriptor, 22, 2)
        struct.pack_into("<II", descriptor, 188, START + len(disc.blocks), 1)
        struct.pack_into("<I", descriptor, 12, 34)
        struct.pack_into("<H", descriptor, 8, binascii.crc_hqx(bytes(descriptor[16 : 16 + struct.unpack_from("<H", descriptor, 10)[0]]), 0))
        descriptor[4] = (sum(descriptor[:16]) - descriptor[4]) & 0xFF
        second[34 * BLOCK : 35 * BLOCK] = descriptor
        result = self.extract(bytes(second))
        self.assertEqual(self.files(), {"메모.txt": MEMO})
        self.assertEqual(result["stats"]["fat_out_of_volume"], 1)

        self.extract(image[:-BLOCK])
        self.assertEqual(self.files(), {"메모.txt": MEMO})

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


class SessionTests(DiscCase):
    """Discs whose sessions have UDF structures of their own, of which the reader finds the first by itself."""

    KEEP, OLD, NEW, GONE, LAST = b"keep " * 700, b"old " * 900, b"new " * 1100, b"gone " * 1300, b"last " * 1500
    KINDS: ClassVar[dict[str, dict[str, bool]]] = {
        "mkisofs": {}, "whole UDF folders": {"one_partition": True}, "UDF only": {"one_partition": True, "iso": False},
    }

    def disc(self, sessions: int, **kind: bool) -> BridgeDisc:
        disc = BridgeDisc(**kind)
        for number, files in enumerate((
            {"keep.txt": self.KEEP, "report.txt": self.OLD, "gone.txt": self.GONE, "before.txt": MEMO, "empty.txt": b""},
            {"keep.txt": self.KEEP, "report.txt": self.NEW, "after.txt": MEMO, "empty.txt": b""},
            {"keep.txt": self.KEEP, "last.txt": self.LAST, "report.txt": self.NEW},
        )[:sessions]):
            disc.session(files, written=STAMP + dt.timedelta(days=number))
        return disc

    def by_status(self, status: str) -> dict[str, dict[str, Any]]:
        return {row["source_path"]: row for row in self.rows() if row["status"] == status}

    def test_the_last_session_is_read_and_nothing_of_the_others_is_lost(self) -> None:
        for name, kind in self.KINDS.items():
            with self.subTest(name):
                self.assertEqual(self.end_of(self.disc(2, **kind).image()), "")
                files = self.files()
                live = {path: data for path, data in files.items() if "/" not in path}
                self.assertEqual(live, {"keep.txt": self.KEEP, "report.txt": self.NEW, "after.txt": MEMO, "empty.txt": b""})
                gone = {path: files[row["output_path"]] for path, row in self.by_status("deleted-earlier-state").items()}
                self.assertEqual(gone, {"gone.txt": self.GONE, "report.txt": self.OLD})
                self.assertEqual({path: row["current_path"] for path, row in self.by_status("deleted-moved").items()}, {"before.txt": "after.txt"})

                self.assertEqual(self.end_of(self.disc(3, **kind).image()), "")
                files = self.files()
                live = {path: data for path, data in files.items() if "/" not in path}
                self.assertEqual(live, {"keep.txt": self.KEEP, "report.txt": self.NEW, "last.txt": self.LAST})
                gone = {path: files[row["output_path"]] for path, row in self.by_status("deleted-earlier-state").items()}
                self.assertEqual({key: value for key, value in gone.items() if value}, {"gone.txt": self.GONE, "report.txt": self.OLD, "after.txt": MEMO})

    def test_a_disc_of_one_session_is_read_as_before(self) -> None:
        for name, kind in self.KINDS.items():
            for tail in (b"", bytes(150 * BLOCK), b"\xaa" * (300 * BLOCK), random.Random(2).randbytes(300 * BLOCK)):
                with self.subTest(name, tail=tail[:2]):
                    self.assertEqual(self.end_of(self.disc(1, **kind).image() + tail), "")
                    self.assertEqual(len(self.files()), 5)
                    self.assertFalse(any(row["status"].startswith("deleted") for row in self.rows()))

    def test_a_session_that_does_not_follow_the_first_is_told_and_takes_nothing_away(self) -> None:
        early = STAMP - dt.timedelta(days=9)

        def unrelated(disc: BridgeDisc) -> None:
            disc.session({"other.txt": self.LAST})

        def of_an_earlier_use(disc: BridgeDisc) -> None:
            disc.session({"keep.txt": self.KEEP, "other.txt": self.LAST}, written=early)

        def of_other_files(disc: BridgeDisc) -> None:
            disc.stored[self.NEW] = 300
            disc.session({"keep.txt": self.KEEP, "report.txt": self.NEW, "other.txt": self.LAST})

        for name, kind in self.KINDS.items():
            for add in (unrelated, of_an_earlier_use, of_other_files):
                with self.subTest(name, add=add.__name__):
                    disc = self.disc(1, **kind)
                    add(disc)
                    self.assertEqual(self.end_of(disc.image()), "problem")
                    self.assertEqual(sorted(self.files()), ["before.txt", "empty.txt", "gone.txt", "keep.txt", "report.txt"])

    def test_a_disc_cut_in_a_later_session_is_told(self) -> None:
        for name, kind in self.KINDS.items():
            one, disc = len(self.disc(1, **kind).blocks), self.disc(2, **kind)
            start = one + BridgeDisc.GAP
            for blocks in (start + 21, start + 40, start + 257, start + 260, len(disc.blocks) - 3):
                with self.subTest(name, blocks=blocks - start):
                    found = self.end_of(disc.image()[: blocks * BLOCK])
                    content = set(self.files().values())
                    self.assertLessEqual({self.KEEP, self.OLD, self.GONE, MEMO}, content)
                    self.assertEqual(found, "problem")

    def test_a_third_session_without_its_folders_is_told_beside_the_second(self) -> None:
        for name, kind in self.KINDS.items():
            start = len(self.disc(2, **kind).blocks) + BridgeDisc.GAP
            for blocks in (21, 40, 200):
                with self.subTest(name, blocks=blocks):
                    self.assertEqual(self.end_of(self.disc(3, **kind).image()[: (start + blocks) * BLOCK]), "problem")
                    self.assertEqual({path for path in self.files() if "/" not in path}, {"keep.txt", "report.txt", "after.txt", "empty.txt"})

    def test_names_and_sizes_are_those_of_the_udf_folders(self) -> None:
        disc = BridgeDisc(joliet=False)
        for files in ({"보고서 최종.hwp": self.KEEP, "빈 파일.txt": b""}, {"보고서 최종.hwp": self.KEEP, "빈 파일.txt": b"", "새 문서.txt": MEMO}):
            disc.session(files)
        self.assertEqual(self.end_of(disc.image()), "")
        self.assertEqual(self.files(), {"보고서 최종.hwp": self.KEEP, "빈 파일.txt": b"", "새 문서.txt": MEMO})
        self.assertFalse(any(row["status"].startswith("deleted") for row in self.rows()))

        for size in ((1 << 32) + len(self.KEEP), 1 << 32, 2 << 32):
            with self.subTest(size=size):
                disc = BridgeDisc()
                disc.extra = {"large.bin": size - len(self.KEEP)}
                disc.session({"empty.txt": b"", "large.bin": self.KEEP})
                disc.session({"empty.txt": b"", "large.bin": self.KEEP, "last.txt": self.LAST})
                source = self.base / "large.raw"
                source.write_bytes(disc.image())
                with e01_native.open_image_media(source) as (handle, _kind):
                    volume = open_udf_disc(handle, 0, handle.get_media_size())
                    sizes = {path: node.size for path, node in volume._tree()}
                    self.assertEqual(sizes, {"large.bin": size, "empty.txt": 0, "last.txt": len(self.LAST)})
                    self.assertEqual(list(volume.earlier_entries()), [])

    def test_a_file_that_was_emptied_does_not_get_the_content_of_another(self) -> None:
        cases = {
            "one of two names": ({"a.txt": self.OLD, "link.txt": self.OLD}, {"a.txt": b"", "link.txt": self.OLD}),
            "renamed, and a new empty one": ({"log": self.OLD, "keep.txt": self.KEEP}, {"log": b"", "log.1": self.OLD, "keep.txt": self.KEEP}),
            "exchanged": ({"a.txt": self.OLD, "b.txt": b"", "keep.txt": self.KEEP}, {"a.txt": b"", "b.txt": self.OLD, "keep.txt": self.KEEP}),
        }
        for name, (before, now) in cases.items():
            for joliet in (True, False):
                with self.subTest(name, joliet=joliet):
                    disc = BridgeDisc(joliet=joliet)
                    disc.session(before)
                    disc.session(now)
                    found = self.end_of(disc.image())
                    live = {path: data for path, data in self.files().items() if "/" not in path}
                    if joliet:
                        self.assertEqual(found, "")
                    self.assertEqual(live, before if found else now)

    def test_a_second_name_that_cannot_be_told_from_its_short_one_is_not_shown_as_empty(self) -> None:
        for second in ("가abcd.txt", "naïve résumé.txt", "x+y.txt"):
            with self.subTest(second):
                disc = BridgeDisc(joliet=False)
                disc.session({"p3.txt": self.KEEP, second: self.KEEP})
                disc.session({"p3.txt": self.KEEP, second: self.KEEP, "last.txt": self.LAST})
                found = self.end_of(disc.image())
                self.assertEqual({path: data for path, data in self.files().items() if path != "last.txt"}, {"p3.txt": self.KEEP, second: self.KEEP})
                self.assertEqual("last.txt" in self.files(), not found)

    def test_a_new_empty_file_beside_the_old_one_under_its_short_name(self) -> None:
        disc = BridgeDisc(joliet=False)
        disc.session({"keep.txt": self.KEEP, "monthly_report.txt": self.OLD})
        disc.session({"keep.txt": self.KEEP, "MONTHLY_.TXT": self.OLD, "monthly_report.txt": b""})
        self.assertEqual(self.end_of(disc.image()), "problem")
        self.assertEqual(self.files(), {"keep.txt": self.KEEP, "monthly_report.txt": self.OLD})

    def test_a_damaged_first_anchor_does_not_hide_a_session(self) -> None:
        for name, kind in self.KINDS.items():
            with self.subTest(name):
                start = len(self.disc(1, **kind).blocks) + BridgeDisc.GAP
                disc = self.disc(2, **kind)
                disc.blocks[start + 256] = bytes(BLOCK)
                found = self.end_of(disc.image())
                self.assertEqual("after.txt" in self.files(), not found)
                if kind.get("iso", True):
                    self.assertEqual(found, "")

    def test_a_time_that_no_disc_can_have_does_not_stop_the_reading(self) -> None:
        for year in (1, 9999):
            for name, kind in self.KINDS.items():
                with self.subTest(name, year=year):
                    disc = BridgeDisc(**kind)
                    disc.session({"keep.txt": self.KEEP}, written=dt.datetime(year, 1, 1, 12, tzinfo=dt.timezone.utc))
                    disc.session({"keep.txt": self.KEEP, "last.txt": self.LAST})
                    self.assertEqual(self.end_of(disc.image()), "")
                    self.assertEqual(self.files(), {"keep.txt": self.KEEP, "last.txt": self.LAST})

    def test_two_names_of_one_content_are_no_renaming(self) -> None:
        both = {"contract.txt": self.KEEP, "link.txt": self.KEEP}
        for name, kind in self.KINDS.items():
            with self.subTest(name):
                disc = BridgeDisc(**kind)
                disc.session(both)
                disc.session({**both, "last.txt": self.LAST})
                self.assertEqual(self.end_of(disc.image()), "")
                self.assertFalse(any(row["status"].startswith("deleted") for row in self.rows()))

    def test_content_in_the_file_entry_is_kept_when_it_was_replaced(self) -> None:
        disc = BridgeDisc(iso=False, one_partition=True, embed=True)
        disc.session({"keep.txt": self.KEEP, "note.txt": b"first"})
        disc.session({"keep.txt": self.KEEP, "note.txt": b"second"})
        self.assertEqual(self.end_of(disc.image()), "")
        self.assertEqual(self.files()["note.txt"], b"second")
        self.assertEqual(self.files()[self.by_status("deleted-earlier-state")["note.txt"]["output_path"]], b"first")

    def test_short_inline_content_is_not_padded_and_reported_as_recorded(self) -> None:
        disc = BridgeDisc(iso=False, one_partition=True, embed=True)
        disc.extra = {"메모.txt": 17}
        disc.session({"keep.txt": PLAN, "메모.txt": b"head"})
        for deleted in (False, True):
            with self.subTest(deleted=deleted):
                if deleted:
                    disc.session({"keep.txt": PLAN})
                result = self.extract(disc.image())
                self.assertEqual(self.files(), {"keep.txt": PLAN})
                self.assertEqual(result["stats"]["fat_broken_chains"], 1)
                self.assertEqual(result["stats"]["deleted_recorded_files"], 0)
                skipped = self.by_status("skipped")["메모.txt"]
                self.assertEqual((skipped["size"], skipped["deleted"]), (21, deleted))

    def test_a_disc_image_in_a_file_is_no_session(self) -> None:
        inner, disc = self.disc(2).image(), BridgeDisc()
        disc.session({"backup.iso": inner, "memo.txt": MEMO})
        self.assertEqual(self.end_of(disc.image()), "")
        self.assertEqual(self.files(), {"backup.iso": inner, "memo.txt": MEMO})
        disc.session({"backup.iso": inner, "last.txt": self.LAST})
        self.assertEqual(self.end_of(disc.image()), "")
        self.assertEqual({path for path in self.files() if "/" not in path}, {"backup.iso", "last.txt"})

        disc = self.disc(1)
        disc.session({"keep.txt": self.KEEP, "backup.iso": inner})
        self.assertEqual(self.end_of(disc.image()), "")
        self.assertEqual({path for path in self.files() if "/" not in path}, {"backup.iso", "keep.txt"})


class IsoTests(DiscCase):
    def test_a_whole_disc_is_not_called_cut(self) -> None:
        inner = IsoDisc("INNER")
        inner.session({"inner.txt": PLAN})
        for size_of_disc in (False, True):
            disc = IsoDisc("DISC", size_of_disc=size_of_disc, padding=3)
            for number, files in enumerate(({"a.bin": PLAN * 40}, {"b.txt": MEMO}, {"cut.iso": inner.image()[: -2 * BLOCK]}, {"c.bin": PLAN * 90})):
                disc.session(files)
                for tail in (b"", bytes(150 * BLOCK)):
                    with self.subTest(size_of_disc=size_of_disc, sessions=number + 1, tail=len(tail)):
                        self.assertEqual(self.end_of(disc.image() + tail), "")

    def test_a_disc_without_its_end_is_told(self) -> None:
        for size_of_disc in (False, True):
            disc = IsoDisc("DISC", size_of_disc=size_of_disc, padding=3)
            disc.session({"gone.txt": PLAN, "memo.txt": MEMO})
            before = len(disc.data) // BLOCK
            disc.session({"memo.txt": MEMO, "new.txt": PLAN * 9})
            whole = disc.image()
            blocks = len(whole) // BLOCK
            for cut, found, names in (
                (before + 16, "", ["gone.txt", "memo.txt"]),
                (before + 19, "problem", ["gone.txt", "memo.txt"]),
                (blocks - 4, "problem", ["gone.txt", "memo.txt"]),
                (blocks - 1, "problem", ["memo.txt", "new.txt"]),
            ):
                with self.subTest(size_of_disc=size_of_disc, cut=cut):
                    self.assertEqual(self.end_of(whole[: cut * BLOCK]), found)
                    self.assertEqual(sorted(name for name in self.files() if "/" not in name), names)

    def test_descriptors_in_a_stored_file_are_not_those_of_the_disc(self) -> None:
        large = IsoDisc("LARGE", root_first=True)
        large.session({"inner.bin": PLAN * 30})
        for stored in (large.image()[: 30 * BLOCK], self.session_image()):
            disc = IsoDisc("DISC", root_first=True)
            disc.session({"stored.iso": stored, "plan.pptx": PLAN})
            whole = disc.image()
            self.assertEqual(self.end_of(whole), "")
            self.assertEqual(self.files(), {"stored.iso": stored, "plan.pptx": PLAN})
            self.assertEqual(self.end_of(whole[:-BLOCK]), "problem")
            self.assertEqual(self.files(), {"stored.iso": stored})
            disc.session({"plan.pptx": PLAN})
            self.assertEqual(self.end_of(disc.image()), "")
            self.assertEqual(self.files()["plan.pptx"], PLAN)

    def test_an_iso_file_in_a_later_session_does_not_bring_back_the_first(self) -> None:
        inner = IsoDisc("INNER", root_first=True)
        inner.session({"inner.txt": b"inner"})
        disc = IsoDisc("OUTER", root_first=True)
        disc.session({"gone.txt": PLAN, "memo.txt": MEMO})
        disc.session({"memo.txt": MEMO, "setup.iso": inner.image()})
        result = self.extract(disc.image())
        rows = {(row["status"], row["source_path"]) for row in self.rows()}
        self.assertEqual(rows, {("allocated", "memo.txt"), ("allocated", "setup.iso"), ("deleted-earlier-state", "gone.txt")})
        self.assertEqual(result["volume_name"], "OUTER")

    def test_an_iso_file_does_not_make_a_folder_the_root(self) -> None:
        disc = IsoDisc("OUTER")
        disc.session({"docs": {"plan.pptx": PLAN}, "setup.iso": b""})
        folder = self.folder_block(disc.image())
        inner = IsoDisc("INNER")
        inner.session({"inner.bin": PLAN * (folder // 3)})
        stored = bytearray(inner.image()[: 19 * BLOCK])
        for descriptor in (16, 17):
            stored[descriptor * BLOCK + 158 : descriptor * BLOCK + 166] = struct.pack("<I", folder) + struct.pack(">I", folder)
        disc = IsoDisc("OUTER")
        disc.session({"docs": {"plan.pptx": PLAN}, "setup.iso": bytes(stored)})
        self.extract(disc.image())
        self.assertEqual({(row["status"], row["source_path"]) for row in self.rows()}, {("allocated", "docs/plan.pptx"), ("allocated", "setup.iso")})

    @staticmethod
    def folder_block(image: bytes) -> int:
        """Block of the folder ``docs``, whose own record is the first in it."""
        name = "docs".encode("utf-16-be")
        record = image.index(bytes((len(name),)) + name) - 32
        return int(struct.unpack_from("<I", image, record + 2)[0])

    @staticmethod
    def session_image() -> bytes:
        """The second session of another disc alone, with its size counted from the start of that disc."""
        other = IsoDisc("OTHER", size_of_disc=True, root_first=True)
        other.session({"first.bin": PLAN * 30})
        begin = len(other.data)
        other.session({"second.bin": MEMO})
        return other.image()[begin:]

    def test_a_cut_session_larger_than_all_before_it_is_told(self) -> None:
        disc = IsoDisc("DISC", root_first=True)
        disc.session({"memo.txt": MEMO})
        before = len(disc.data) // BLOCK
        disc.session({"memo.txt": MEMO, "large.bin": PLAN * 40})
        self.assertGreater(len(disc.data) // BLOCK - before, before)
        self.assertEqual(self.end_of(disc.image()), "")
        self.assertEqual(self.end_of(disc.image()[:-BLOCK]), "problem")
        self.assertEqual(self.files(), {"memo.txt": MEMO})

    def test_a_rewritten_first_descriptor_tells_of_a_later_session(self) -> None:
        disc = IsoDisc("DISC")
        ends = [0]
        for files in ({"gone.txt": PLAN}, {"memo.txt": MEMO}, {"last.txt": PLAN}):
            disc.session(files)
            ends.append(len(disc.data) // BLOCK)
        image = bytearray(disc.image())
        last = (ends[2] + 16) * BLOCK
        image[16 * BLOCK : 19 * BLOCK] = image[last : last + 3 * BLOCK]
        self.assertEqual(self.end_of(bytes(image)), "")
        self.assertIn("last.txt", self.files())
        self.assertEqual(self.end_of(bytes(image[: ends[2] * BLOCK])), "problem")
        self.assertIn("memo.txt", self.files())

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

    def test_broken_continuation_does_not_hide_an_intact_earlier_file(self) -> None:
        disc = IsoDisc("DISC")
        disc.session({"data": PLAN})
        disc.session({"data": PLAN})
        at = disc.data.rindex("data;1".encode("utf-16-be")) - 33
        disc.data[at + 25] |= 0x80
        self.extract(disc.image())
        skipped, older = self.rows()
        self.assertEqual(skipped["reason"], "fat_broken_chains")
        self.assertEqual(older["status"], "deleted-earlier-state")
        self.assertEqual(self.files()[older["output_path"]], PLAN)

    def test_middle_session_cannot_read_into_the_next_session(self) -> None:
        disc = IsoDisc("DISC", size_of_disc=True, root_first=True)
        disc.session({"other": MEMO})
        disc.session({"data": b"A" * BLOCK})
        at = disc.data.index("data;1".encode("utf-16-be")) - 33
        disc.data[at + 10 : at + 18] = struct.pack("<I", BLOCK + 3) + struct.pack(">I", BLOCK + 3)
        disc.session({"other": MEMO})
        self.extract(disc.image())
        self.assertEqual(self.files(), {"other": MEMO})
        row = next(row for row in self.rows() if row["source_path"] == "data")
        self.assertEqual(row["reason"], "fat_out_of_volume")

    def test_an_empty_file_needs_no_data_block(self) -> None:
        disc = IsoDisc("DISC")
        disc.session({"empty": b""})
        at = disc.data.index("empty;1".encode("utf-16-be")) - 33
        disc.data[at + 2 : at + 10] = b"\xff" * 8
        self.extract(disc.image())
        self.assertEqual(self.files(), {"empty": b""})

    def test_a_large_interleaved_file_is_listed_without_expanding_every_unit(self) -> None:
        disc = IsoDisc("DISC", root_first=True)
        disc.session({"data": b"A" * BLOCK + b"B" * BLOCK + b"C" * BLOCK})
        at = disc.data.index("data;1".encode("utf-16-be")) - 33
        size = (1 << 31) + 1
        disc.data[at + 10 : at + 18] = struct.pack("<I", size) + struct.pack(">I", size)
        disc.data[at + 26 : at + 28] = bytes((1, 1))
        blocks = (1 << 21) + 21
        disc.data[16 * BLOCK + 80 : 16 * BLOCK + 88] = struct.pack("<I", blocks) + struct.pack(">I", blocks)
        source = self.base / "head.iso"
        source.write_bytes(disc.image())
        handle = RawMediaHandle(source)
        self.addCleanup(handle.close)
        with patch.object(handle, "get_media_size", return_value=blocks * BLOCK), patch.object(
            IsoVolume, "readable_blocks", return_value=[(0, disc.image())]
        ):
            volume = IsoVolume(handle, 0, blocks * BLOCK)
            node = volume.files_by_session()[0]["data"]
            self.assertEqual((node.size, node.content_error), (size, ""))
            self.assertEqual(len(node.extents), 1)
            pieces = volume._content(node)
            self.assertEqual((next(pieces), next(pieces)), (b"A" * BLOCK, b"C" * BLOCK))

    def test_interleaved_sections_skip_the_other_files_blocks(self) -> None:
        disc = IsoDisc("DISC")
        head = b"A" * BLOCK
        disc.session({"data": head + b"B" * BLOCK + b"END", "tail": MEMO})
        at = disc.data.index("data;1".encode("utf-16-be")) - 33
        disc.data[at + 10 : at + 18] = struct.pack("<I", BLOCK + 3) + struct.pack(">I", BLOCK + 3)
        disc.data[at + 26 : at + 28] = bytes((1, 1))
        self.extract(disc.image())
        self.assertEqual(self.files(), {"data": head + b"END", "tail": MEMO})
        disc.data[at + 25] |= 0x80
        tail = disc.data.index("tail;1".encode("utf-16-be"))
        disc.data[tail : tail + 8] = "data".encode("utf-16-be")
        self.extract(disc.image())
        self.assertEqual(self.files(), {"data": head + b"END" + MEMO})

    def test_short_volume_size_does_not_hide_complete_files(self) -> None:
        files = {"one": b"A" * (10 * BLOCK), "two": b"B" * (20 * BLOCK), "three": b"C" * (21 * BLOCK)}
        disc = IsoDisc("DISC", root_first=True)
        disc.session(files)
        self.assertEqual(len(disc.data), 71 * BLOCK)
        for number in (16, 17):
            at = number * BLOCK + 80
            disc.data[at : at + 8] = struct.pack("<I", 40) + struct.pack(">I", 40)
        result = self.extract(disc.image())
        self.assertEqual(self.files(), files)
        self.assertEqual(result["stats"]["errors"], 0)
        manifest = native_recovered_manifest(self.base, result, [])
        self.assertFalse(manifest["image_parts_problem"])
        self.assertTrue(any("적힌 크기" in note for note in manifest["extraction_reading_notes_ko"]))

        disc.session({"one": files["one"]})
        self.extract(disc.image())
        self.assertEqual({row["source_path"]: self.files()[row["output_path"]] for row in self.rows()}, files)

    def test_the_image_or_next_session_bounds_an_extent_even_when_the_size_is_too_large(self) -> None:
        for earlier in (False, True):
            with self.subTest(earlier=earlier):
                disc = IsoDisc("DISC", root_first=True)
                disc.session({"other": MEMO, "data": b"A" * BLOCK})
                at = disc.data.index("data;1".encode("utf-16-be")) - 33
                disc.data[at + 10 : at + 18] = struct.pack("<I", BLOCK + 3) + struct.pack(">I", BLOCK + 3)
                at = 16 * BLOCK + 80
                disc.data[at : at + 8] = struct.pack("<I", 100) + struct.pack(">I", 100)
                if earlier:
                    disc.session({"other": MEMO})
                self.extract(disc.image())
                self.assertEqual(self.files(), {"other": MEMO})
                row = next(row for row in self.rows() if row["source_path"] == "data")
                self.assertEqual((row["status"], row["reason"]), ("skipped", "fat_out_of_volume"))

    def test_an_unfinished_multi_extent_file_is_named_even_in_an_earlier_session(self) -> None:
        for last, earlier, length in ((False, False, BLOCK), (True, False, BLOCK), (False, True, BLOCK), (False, True, 0)):
            with self.subTest(last=last, earlier=earlier, length=length):
                disc = IsoDisc("DISC")
                files = {"data": b"A" * length, "other": MEMO}
                disc.session(dict(reversed(files.items())) if last else files)
                at = disc.data.index("data;1".encode("utf-16-be")) - 33
                disc.data[at + 25] |= 0x80
                if earlier:
                    disc.session({"other": MEMO})
                result = self.extract(disc.image())
                self.assertEqual(self.files(), {"other": MEMO})
                self.assertEqual(result["stats"]["errors"], 1)
                row = next(row for row in self.rows() if row["source_path"] == "data")
                self.assertEqual((row["status"], row["reason"]), ("skipped", "fat_broken_chains"))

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


class IsoNameTests(DiscCase):
    def test_a_semicolon_in_a_name_is_kept_and_the_version_is_not(self) -> None:
        disc = IsoDisc("NAMES")
        files = {"예산;초안.xlsx": b"draft", "예산;확정.xlsx": b"final", "plain.txt": b"text", "폴더;2": {"안.txt": b"inner"}}
        disc.session(files)
        self.extract(disc.image())
        self.assertEqual(self.files(), {"예산;초안.xlsx": b"draft", "예산;확정.xlsx": b"final", "plain.txt": b"text", "폴더;2/안.txt": b"inner"})


if __name__ == "__main__":
    unittest.main()
