"""FAT12/16/32 and exFAT extraction from raw and E01 images (volumes from ``tests/fat_volume_gen.py``)."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import random
import struct
import tempfile
import unittest
import uuid
from pathlib import Path
from typing import Any
from unittest.mock import patch

from rapidtriage.artifacts.media import build_image_record
from rapidtriage.core import e01_native
from rapidtriage.core.disk_image import (
    DiskImageExtractionError,
    extract_raw_image_to_directory,
)
from rapidtriage.core.e01 import extract_e01_to_directory
from rapidtriage.core.e01.native_extraction import native_recovered_manifest
from rapidtriage.core.e01_native import NativeImageError, RawMediaHandle
from rapidtriage.core.e01_native.fat_volume import SKIP_REASONS, ClusterMap
from rapidtriage.core.evidence import identify_evidence
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.timeline.file_events import extract_file_events
from tests import ntfs_volume_gen
from tests.ewf_writer import write_e01
from tests.fat_volume_gen import (
    STAMP,
    ExfatBuilder,
    FatBuilder,
    extended_mbr,
    mbr,
    quick_format,
)

KOREAN = "블랙박스 영상_2024년 5월 1일 오전 (전방 카메라).mp4"
KST = dt.timezone(dt.timedelta(hours=9))


def content(size: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(size)


def local_time(path: Path) -> dt.datetime:
    """The file time as this PC's wall clock."""
    return dt.datetime.fromtimestamp(path.stat().st_mtime, dt.timezone.utc).astimezone().replace(tzinfo=None)


def no_tools(_name: str) -> None:
    return None


class ExtractionCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)

    def extract(self, image: bytes, **options: Any) -> dict[str, Any]:
        source = self.base / "disk.raw"
        source.write_bytes(image)
        self.out = Path(tempfile.mkdtemp(dir=self.base))
        self.tree = self.out / "tree"
        return e01_native.extract_e01_native(
            source, [source], self.tree, system_dir=self.out / "_system", raw=True, **options
        )

    def files(self) -> dict[str, bytes]:
        return {path.relative_to(self.tree).as_posix(): path.read_bytes() for path in self.tree.rglob("*") if path.is_file()}

    def log(self) -> dict[str, dict[str, Any]]:
        lines = (self.out / "_system" / "fat_entries.jsonl").read_text(encoding="utf-8").splitlines()
        return {row["source_path"]: row for row in map(json.loads, lines)}

    def possibly_reused(self, image: bytes) -> dict[str, tuple[int, bool]]:
        """``(clusters another file may have written, whether the first is one of them)`` by file name."""
        result = self.extract(image)
        reused = result["deleted_reused"]
        self.assertEqual(reused.get("files", []), [])
        if reused:
            self.assertIn("확인되지 않습니다", native_recovered_manifest(self.tree, result, [])["extraction_notes_ko"][-1])
        return {
            row["name"].partition("-")[2]: (row["possibly_reused_clusters"], row["start_reused"])
            for row in reused.get("possible_files", [])
        }


class FatTests(ExtractionCase):
    def test_every_fat_width_gives_names_content_and_zone_less_times(self) -> None:
        for bits, clusters in ((12, 4000), (16, 5000), (32, 66_000)):
            with self.subTest(bits=bits):
                volume = FatBuilder(bits, clusters, label=b"DASHCAM CAR")
                folder = volume.mkdir(volume.root, "녹화")
                far = volume.take(40)
                fragmented = content(5 * 512 - 7, 1)
                expected = {
                    f"녹화/{KOREAN}": content(3000, 2),
                    "녹화/조각.bin": fragmented,
                    "한글.TXT": b"cp949 short name",
                    "empty.dat": b"",
                }
                volume.add(folder, KOREAN, expected[f"녹화/{KOREAN}"])
                volume.add(folder, "조각.bin", fragmented, clusters=[far[30], far[3], far[4], far[20], far[0]])
                volume.add(volume.root, "한글".encode("cp949").ljust(8) + b"TXT", expected["한글.TXT"])
                volume.add(volume.root, "empty.dat")
                result = self.extract(volume.image())
                self.assertEqual(self.files(), expected)
                self.assertEqual(result["volume_name"], "DASHCAM CAR")
                self.assertEqual(result["serial"], 0x1234ABCD)
                self.assertEqual(result["fat_extraction"]["filesystem"], f"FAT{bits}")
                self.assertEqual((result["stats"]["files"], result["stats"]["errors"]), (4, 0))
                # WHY: a FAT timestamp is a wall clock; read in this PC's zone it must come back unchanged.
                self.assertEqual(local_time(self.tree / "한글.TXT"), STAMP)
                row = self.log()[f"녹화/{KOREAN}"]
                self.assertEqual(
                    (row["modified"], row["accessed"], row["time_zone_recorded"]), ("2024-05-01T12:34:56", "2024-05-01", False)
                )
                self.assertFalse(result["fat_extraction"]["time_basis"]["utc_verified"])
                self.assertEqual(result["stats"]["fat_zoneless_time_files"], 4)

    def test_a_bitlocker_to_go_stick_is_not_presented_as_its_files(self) -> None:
        volume = FatBuilder(32, 66_000)
        volume.add(volume.root, "ReadMe.url", b"reader")
        image = bytearray(volume.image())
        image[424:440] = uuid.UUID("4967d63b-2e29-4ad8-8399-f6a339e3d001").bytes_le
        result = self.extract(bytes(image))
        self.assertIn("BitLocker To Go", e01_native.fat_extraction_notes(result["fat_extraction"], result["stats"])[0])

    def test_deleted_folders_that_cannot_be_listed_whole_are_stated(self) -> None:
        volume = FatBuilder(16, 5000)
        full = volume.mkdir(volume.root, "full", deleted=True)
        for number in range(20):
            volume.add(full, f"F{number:<10}".encode(), b"x", deleted=True)
        reused = volume.mkdir(volume.root, "reused", deleted=True)
        image = volume.image()
        volume.folders.remove(reused)
        volume.add(volume.root, "new.bin", b"N" * 512, clusters=reused.clusters[:1])
        self.assertEqual(self.extract(image)["stats"]["deleted_folders_incomplete"], 1)
        result = self.extract(volume.image())
        self.assertEqual(result["stats"]["deleted_folders_incomplete"], 2)
        notes = "\n".join(e01_native.fat_extraction_notes(result["fat_extraction"], result["stats"]))
        self.assertIn("삭제 폴더 2개", notes)

    def test_a_long_name_whose_checksum_does_not_match_is_not_used(self) -> None:
        volume = FatBuilder(16, 5000)
        placed = volume.add(volume.root, "secret.txt", b"x")
        volume.root.entries[placed.entry + 7] = ord("9")
        self.extract(volume.image())
        self.assertEqual(list(self.files()), ["FILE~1 9.TXT"])

    def test_deleted_files_are_recovered_as_an_assumption(self) -> None:
        volume = FatBuilder(32, 66_000)
        whole, half, lost, inner = (content(4 * 512, seed) for seed in range(4))
        volume.add(volume.root, "지운 영상.mp4", whole, deleted=True)
        partial = volume.add(volume.root, "half.bin", half, deleted=True)
        gone = volume.add(volume.root, "gone.bin", lost, deleted=True)
        later = STAMP + dt.timedelta(hours=1)
        volume.add(volume.root, "new.bin", b"N" * 512, clusters=[partial.clusters[2]], moment=later)
        volume.add(volume.root, "newer.bin", b"M" * 512, clusters=[gone.clusters[0]], moment=later)
        folder = volume.mkdir(volume.root, "지운 폴더", deleted=True)
        volume.add(folder, "안쪽.txt", inner, clusters=volume.take(4))
        for cluster in range(volume._next - 4, volume._next):
            volume.table[cluster] = 0
        image = volume.image()
        result = self.extract(image)
        deleted = {name.partition("-")[2]: body for name, body in self.files().items() if name.startswith("_deleted_mft/")}
        self.assertEqual(deleted, {"지운 영상.mp4": whole, "half.bin": half[:1024], "안쪽.txt": inner})
        stats = result["stats"]
        self.assertEqual(
            (stats["deleted_files"], stats["deleted_partial_files"], stats["deleted_overwritten"], stats["errors"]), (3, 1, 1, 0)
        )
        rows = {row["source_path"]: row for row in result["fat_extraction"]["deleted_recovery"]["files"]}
        self.assertEqual(set(rows), {"지운 영상.mp4", "half.bin", "지운 폴더/안쪽.txt"})
        self.assertEqual({row["certainty"] for row in rows.values()}, {"assumed"})
        # WHY: a FAT volume past 65,535 clusters needs the high word, so a zero one may have been erased.
        self.assertTrue(rows["half.bin"]["start_cluster_doubtful"])
        notes = "\n".join(e01_native.fat_extraction_notes(result["fat_extraction"], stats))
        self.assertIn("확인되지 않았습니다", notes)
        self.extract(image, include_deleted=False)
        self.assertEqual(set(self.files()), {"new.bin", "newer.bin"})

    def test_a_place_that_a_later_deleted_file_took_may_not_hold_the_first_one(self) -> None:
        volume = FatBuilder(16, 5000)
        minute = dt.timedelta(minutes=1)
        first = volume.add(volume.root, "photo.png", content(1500, 1), deleted=True)
        # WHY: renaming leaves a second deleted entry with the same start and times; nothing was overwritten.
        for name in ("later.db", "later-old-name.db"):
            volume.add(volume.root, name, content(700, 2), clusters=first.clusters[:2], moment=STAMP + minute, deleted=True)
        volume.add(volume.root, "alone.png", content(700, 3), deleted=True)
        self.assertEqual(self.possibly_reused(volume.image()), {"photo.png": (2, True)})

    def test_files_of_a_device_without_a_clock_are_not_taken_for_one_renamed_file(self) -> None:
        volume = FatBuilder(16, 5000)
        first = volume.add(volume.root, "one.jpg", content(1500, 1), deleted=True)
        volume.add(volume.root, "two.jpg", content(700, 2), clusters=first.clusters[:2], deleted=True)
        self.assertEqual(self.possibly_reused(volume.image()), {"one.jpg": (2, True), "two.jpg": (2, True)})

    def test_a_later_file_that_started_elsewhere_reaches_into_the_first_one(self) -> None:
        minute = dt.timedelta(minutes=1)
        for case, place, expected in (("before it", slice(0, 3), (1, True)), ("in the middle", slice(3, 5), (2, False))):
            with self.subTest(case):
                volume = FatBuilder(16, 5000)
                clusters = volume.take(8)
                volume.add(volume.root, "photo.png", content(1500, 1), clusters=clusters[2:5], deleted=True)
                later = clusters[place]
                volume.add(volume.root, "later.db", content(512 * len(later), 2), clusters=later, moment=STAMP + minute, deleted=True)
                self.assertEqual(self.possibly_reused(volume.image()), {"photo.png": expected})

    def test_a_cluster_an_older_file_holds_is_passed_over(self) -> None:
        volume = FatBuilder(16, 5000)
        around = volume.take(6)
        volume.add(volume.root, "older.bin", b"O" * 1024, clusters=around[2:4], moment=STAMP - dt.timedelta(days=1))
        body = content(4 * 512, 1)
        volume.add(volume.root, "gone.bin", body, clusters=[*around[:2], *around[4:]], deleted=True)
        result = self.extract(volume.image())
        row = self.log()["gone.bin"]
        self.assertEqual(self.files()[row["output_path"]], body)
        self.assertEqual((row["method"], result["stats"]["deleted_gap_files"]), ("next-free-assumed", 1))

    def test_a_quick_formatted_card_still_gives_its_folders(self) -> None:
        volume = FatBuilder(32, 66_000)
        top = volume.mkdir(volume.root, "secret")
        inner = volume.mkdir(top, "설계 도면")
        body = content(3000, 5)
        volume.add(inner, "도면.pptx", body)
        volume.add(top, "notes.txt", b"note")
        earlier = volume.mkdir(volume.root, "earlier")
        volume.add(earlier, "old.jpg", content(700, 6))
        # WHY: the "." entry of a folder of another format carries a cluster number of that format.
        struct.pack_into("<H", earlier.entries, 26, 9999)
        quick_format(volume)
        stats = self.extract(volume.image())["stats"]
        rows = self.log()
        orphan = f"(이름 없는 삭제 폴더 {top.clusters[0]})"
        drawing = rows[f"{orphan}/설계 도면/도면.pptx"]
        self.assertEqual(self.files()[drawing["output_path"]], body)
        self.assertEqual((drawing["orphan"], drawing["start_cluster_doubtful"]), (True, False))
        self.assertEqual(self.files()[rows[f"{orphan}/notes.txt"]["output_path"]], b"note")
        foreign = rows[f"(이전 포맷의 폴더 {earlier.clusters[0]})/old.jpg"]
        self.assertEqual((foreign["status"], foreign["size"], foreign.get("output_path")), ("deleted-earlier-format", 700, None))
        self.assertEqual((stats["fat_orphan_folders"], stats["fat_foreign_folders"], stats["deleted_files"]), (1, 1, 2))

    def test_an_entry_left_by_a_rename_is_not_a_deleted_file(self) -> None:
        volume = FatBuilder(16, 5000)
        body = content(900, 1)
        placed = volume.add(volume.root, "계약서.hwp", body)
        volume.add(volume.root, "이전 이름.hwp", body, clusters=placed.clusters, deleted=True)
        result = self.extract(volume.image())
        self.assertEqual(self.files(), {"계약서.hwp": body})
        self.assertEqual(self.log()["이전 이름.hwp"]["current_path"], "계약서.hwp")
        self.assertEqual((result["stats"]["deleted_moved"], result["stats"]["deleted_overwritten"]), (1, 0))

    def test_content_behind_a_volume_label_entry_is_extracted(self) -> None:
        volume = FatBuilder(16, 5000)
        folder = volume.mkdir(volume.root, "sub")
        for place, name in ((volume.root, b"MY CARD    "), (folder, b"HIDDEN  DLL")):
            volume.add(place, name, b"hidden " + name).patch(11, "<B", 0x08)
        result = self.extract(volume.image())
        self.assertEqual(result["volume_name"], "MY CARD")
        self.assertEqual(self.files(), {"MY CARD": b"hidden MY CARD    ", "sub/HIDDEN.DLL": b"hidden HIDDEN  DLL"})
        self.assertIn("볼륨 이름 항목 2개", "\n".join(e01_native.fat_extraction_notes(result["fat_extraction"], result["stats"])))

    def test_short_names_keep_the_case_their_entry_records(self) -> None:
        volume = FatBuilder(16, 5000)
        for flags, name in ((0x18, b"SUMMER  TXT"), (0x08, b"WINTER  TXT"), (0x10, b"SPRING  TXT")):
            volume.add(volume.root, name, b"x").patch(12, "<B", flags)
        self.extract(volume.image())
        self.assertEqual(set(self.files()), {"summer.txt", "winter.TXT", "SPRING.txt"})

    def test_damaged_chains_cost_their_entry_only(self) -> None:
        volume = FatBuilder(16, 5000)
        body = content(4 * 512, 9)
        loop = volume.add(volume.root, "loop.bin", body)
        volume.table[loop.clusters[2]] = loop.clusters[0]
        first = volume.add(volume.root, "first.bin", body)
        volume.add(volume.root, "crossed.bin", body, clusters=volume.take(4))
        volume.table[volume._next - 4] = first.clusters[1]
        broken = volume.add(volume.root, "broken.bin", body)
        volume.table[broken.clusters[1]] = 0
        volume.add(volume.root, "huge.bin", body).patch(28, "<I", 0xFFFF_FFF0)
        volume.add(volume.root, "far.bin", body).patch(26, "<H", 0xFFF0)
        volume.mkdir(volume.root, "again")
        folder = volume.mkdir(volume.root, "self")
        volume._entry(folder, "back", 0x10, folder.clusters[0], 0, STAMP, False)
        volume.root.entries += b"\x01BADNAME   \x20" + bytes(20)
        volume.add(folder, "good.bin", body)
        result = self.extract(volume.image())
        self.assertEqual(self.files(), {"first.bin": body, "self/good.bin": body})
        self.assertEqual(
            {reason: result["stats"][reason] for reason in SKIP_REASONS},
            {
                "fat_chain_loops": 1, "fat_cross_linked": 2, "fat_broken_chains": 1, "fat_out_of_volume": 2,
                "fat_unreadable": 0, "fat_invalid_entries": 1,
            },
        )
        self.assertEqual(result["stats"]["errors"], 7)
        self.assertEqual(
            {row["source_path"] for row in result["fat_extraction"]["skipped_entries"]},
            {"loop.bin", "crossed.bin", "broken.bin", "huge.bin", "far.bin", "self/back", ""},
        )
        notes = "\n".join(e01_native.fat_extraction_notes(result["fat_extraction"], result["stats"]))
        for text in ("끝나지 않는 항목 1개", "같은 클러스터를 가리키는 항목 2개", "끊긴 항목 1개", "벗어난 항목 2개", "맞지 않는 항목 1개"):
            self.assertIn(text, notes)

    def test_unreadable_sectors_cost_the_file_and_a_second_fat_copy_is_used(self) -> None:
        volume = FatBuilder(16, 5000)
        bad = volume.add(volume.root, "bad.bin", content(3000, 1))
        volume.add(volume.root, "good.bin", content(3000, 2))
        image = volume.image()
        heap = len(image) - len(volume.heap)
        broken = {12, heap // 512 + bad.clusters[2] - 2}
        read = RawMediaHandle.read

        def failing(handle: RawMediaHandle, size: int = -1) -> bytes:
            start = handle._position
            if any(start <= sector * 512 < start + size for sector in broken):
                raise OSError("synthetic unreadable sector")
            return read(handle, size)

        with patch.object(RawMediaHandle, "read", failing):
            result = self.extract(image)
        self.assertEqual(self.files(), {"good.bin": content(3000, 2)})
        self.assertEqual((result["stats"]["fat_unreadable"], result["stats"]["errors"]), (1, 1))

    def test_file_cap_and_space_reserve_are_stated(self) -> None:
        volume = FatBuilder(16, 5000)
        for number in range(4):
            volume.add(volume.root, f"{number}.bin", b"x")
        with patch.dict(os.environ, {e01_native.NATIVE_MAX_EXTRACT_FILES_ENV: "3"}):
            capped = self.extract(volume.image())
        self.assertEqual((capped["stats"]["files"], capped["stats"]["truncated"]), (3, 1))
        with patch.dict(os.environ, {e01_native.NATIVE_MIN_FREE_GB_ENV: "99999999"}):
            full = self.extract(volume.image())
        self.assertEqual((full["stats"]["files"], full["stats"]["disk_space_skips"]), (0, 4))
        for result, text in ((capped, "상한(3개)"), (full, "여유 공간이 예약치")):
            self.assertIn(text, "\n".join(e01_native.fat_extraction_notes(result["fat_extraction"], result["stats"])))

    def test_a_cancelled_copy_leaves_no_partial_file(self) -> None:
        volume = FatBuilder(16, 5000)
        placed = volume.add(volume.root, "a.bin", content(3 * 512, 1), clusters=[20, 10, 30])
        image = volume.image()
        stop = len(image) - len(volume.heap) + (placed.clusters[1] - 2) * 512
        read = RawMediaHandle.read

        def cancelled(handle: RawMediaHandle, size: int = -1) -> bytes:
            if handle._position == stop:
                raise KeyboardInterrupt
            return read(handle, size)

        with patch.object(RawMediaHandle, "read", cancelled), self.assertRaises(KeyboardInterrupt):
            self.extract(image)
        self.assertEqual(self.files(), {})


class ExfatTests(ExtractionCase):
    def test_names_content_recorded_offsets_and_unwritten_tail(self) -> None:
        volume = ExfatBuilder(600, label="블랙박스")
        folder = volume.mkdir(volume.root, "주행 기록")
        far = volume.take(20)
        fragmented = content(3 * 4096 - 5, 1)
        volume.add(folder, KOREAN, content(20_000, 2))
        volume.add(folder, "조각.bin", fragmented, clusters=[far[9], far[2], far[15]])
        volume.add(volume.root, "tail.bin", b"A" * 6000, valid=1000)
        volume.add(volume.root, "nozone.txt", b"n", offset_minutes=None)
        volume.add(volume.root, "west.txt", b"w", offset_minutes=-210)
        result = self.extract(volume.image())
        self.assertEqual(
            self.files(),
            {
                f"주행 기록/{KOREAN}": content(20_000, 2),
                "주행 기록/조각.bin": fragmented,
                "tail.bin": b"A" * 1000 + bytes(5000),
                "nozone.txt": b"n",
                "west.txt": b"w",
            },
        )
        self.assertEqual((result["volume_name"], result["serial"], result["stats"]["errors"]), ("블랙박스", 0x5678CDEF, 0))
        tails = [(row["source_path"], row["size"], row["valid_data_length"]) for row in result["uninitialized_tails"]]
        self.assertEqual((tails, result["stats"]["uninitialized_tail_files"]), ([("tail.bin", 6000, 1000)], 1))
        moment = STAMP + dt.timedelta(milliseconds=500)
        self.assertEqual((self.tree / "tail.bin").stat().st_mtime, moment.replace(tzinfo=KST).timestamp())
        west = dt.timezone(-dt.timedelta(minutes=210))
        self.assertEqual((self.tree / "west.txt").stat().st_mtime, moment.replace(tzinfo=west).timestamp())
        self.assertEqual(local_time(self.tree / "nozone.txt"), moment)
        rows = self.log()
        self.assertEqual(rows["tail.bin"]["modified"], "2024-05-01T12:34:56.500000+09:00")
        self.assertEqual(rows["nozone.txt"]["modified"], "2024-05-01T12:34:56.500000")
        self.assertEqual(result["stats"]["fat_zoneless_time_files"], 1)

    def test_an_order_between_two_clocks_is_not_stated_and_unwritten_space_does_not_count(self) -> None:
        hour = dt.timedelta(hours=1)
        volume = ExfatBuilder(600)
        camera = volume.add(volume.root, "camera.jpg", content(6000, 1), offset_minutes=None, deleted=True)
        volume.add(volume.root, "computer.db", content(6000, 2), clusters=camera.clusters, moment=STAMP + hour, deleted=True)
        self.assertEqual(self.possibly_reused(volume.image()), {"camera.jpg": (2, True), "computer.db": (2, True)})
        volume = ExfatBuilder(600)
        photo = volume.add(volume.root, "photo.jpg", content(6000, 1), deleted=True)
        volume.add(volume.root, "reserved.bin", content(6000, 1), clusters=photo.clusters, valid=0, moment=STAMP + hour, deleted=True)
        self.assertEqual(self.possibly_reused(volume.image()), {})

    def test_deleted_entries_need_a_valid_checksum_or_name_hash(self) -> None:
        volume = ExfatBuilder(600)
        body = content(9000, 3)
        volume.add(volume.root, "지운 사진.jpg", body, deleted=True)
        far = volume.take(12)
        chained = content(3 * 4096, 4)
        volume.add(volume.root, "chained.bin", chained, clusters=[far[8], far[1], far[5]], deleted=True)
        damaged = volume.add(volume.root, "damaged.bin", b"d", deleted=True)
        damaged.patch(32 + 4, "<H", 0)
        folder = volume.mkdir(volume.root, "지운 폴더", deleted=True)
        volume.add(folder, "안쪽.txt", b"inner", deleted=True)
        result = self.extract(volume.image())
        self.assertEqual(
            {name.partition("-")[2]: data for name, data in self.files().items()},
            {"지운 사진.jpg": body, "chained.bin": chained, "안쪽.txt": b"inner"},
        )
        methods = {row["source_path"]: row["method"] for row in result["fat_extraction"]["deleted_recovery"]["files"]}
        self.assertEqual(
            methods,
            {
                "지운 사진.jpg": "contiguous-recorded",
                "chained.bin": "leftover-fat-chain-assumed",
                "지운 폴더/안쪽.txt": "contiguous-recorded",
            },
        )

    def test_a_deleted_set_changed_after_its_checksum_keeps_its_name_and_times(self) -> None:
        volume = ExfatBuilder(600, label="Authorized USB")
        lock = volume.add(volume.root, "~$보고서 Draft.docx", b"owner" * 33, deleted=True)
        lock.patch(32 + 20, "<I", 0)
        result = self.extract(volume.image())
        row = self.log()["~$보고서 Draft.docx"]
        self.assertEqual((row["status"], row["size"]), ("deleted-location-lost", 165))
        self.assertEqual(row["modified"], "2024-05-01T12:34:56.500000+09:00")
        self.assertEqual((result["volume_name"], result["stats"]["errors"]), ("Authorized USB", 0))

    def test_a_folder_no_entry_leads_to_is_found_by_its_checksums(self) -> None:
        volume = ExfatBuilder(600)
        folder = volume.mkdir(volume.root, "사진", deleted=True)
        volume.add(folder, "a.jpg", content(9000, 3), deleted=True)
        del volume.root.entries[96:]
        self.extract(volume.image())
        row = self.log()[f"(이름 없는 삭제 폴더 {folder.clusters[0]})/a.jpg"]
        self.assertEqual(self.files()[row["output_path"]], content(9000, 3))

    def test_damaged_entries_cost_themselves_only(self) -> None:
        volume = ExfatBuilder(600)
        far = volume.take(10)
        body = content(3 * 4096, 5)
        loop = volume.add(volume.root, "loop.bin", body, clusters=[far[0], far[4], far[2]])
        volume.table[loop.clusters[1]] = loop.clusters[0]
        huge = volume.add(volume.root, "huge.bin", body)
        huge.patch(32 + 8, "<Q", 1 << 62)
        huge.patch(32 + 24, "<Q", 1 << 62)
        volume.reseal(huge)
        volume.add(volume.root, "bad checksum.bin", body).patch(2, "<H", 0)
        volume.add(volume.root, "good.bin", body)
        folder = volume.mkdir(volume.root, "cut")
        while len(folder.entries) + 96 <= 2 * volume.cluster_size:
            volume.add(folder, f"{len(folder.entries):05d}")
        volume.add(folder, "cut off by the end of the folder")
        del folder.entries[2 * volume.cluster_size :]
        result = self.extract(volume.image())
        files = self.files()
        self.assertEqual(files.pop("good.bin"), body)
        self.assertEqual((len(files), set(files.values())), (85, {b""}))
        stats = result["stats"]
        self.assertEqual((stats["fat_chain_loops"], stats["fat_out_of_volume"], stats["fat_invalid_entries"], stats["errors"]), (1, 1, 2, 4))


class HostileInputTests(ExtractionCase):
    def test_random_damage_ends_in_a_result_or_a_refusal(self) -> None:
        small = FatBuilder(12, 300)
        folder = small.mkdir(small.root, "폴더")
        small.add(folder, KOREAN, content(2000, 1))
        small.add(small.root, "gone.bin", content(900, 2), deleted=True)
        exfat = ExfatBuilder(120, per_cluster_shift=1)
        folder = exfat.mkdir(exfat.root, "폴더")
        exfat.add(folder, KOREAN, content(2000, 1))
        exfat.add(exfat.root, "gone.bin", content(900, 2), deleted=True)
        rng = random.Random(20261223)
        outcomes = {"read": 0, "refused": 0}
        for volume in (small, exfat):
            clean = volume.image()
            metadata = len(clean) - len(volume.heap) + 12 * volume.cluster_size
            for _ in range(60):
                image = bytearray(clean)
                for _ in range(rng.choice((1, 4, 40))):
                    image[rng.randrange(11, rng.choice((120, metadata)))] = rng.choice((0, 1, 0x7F, 0xE5, 0xFF, rng.randrange(256)))
                try:
                    result = self.extract(bytes(image))
                except (NativeImageError, ValueError):
                    outcomes["refused"] += 1
                else:
                    outcomes["read"] += 1
                    self.assertLessEqual(sum(map(len, self.files().values())), 4 * len(image))
                    self.assertGreaterEqual(result["stats"]["errors"], sum(result["stats"][reason] for reason in SKIP_REASONS))
        self.assertGreater(min(outcomes.values()), 5)

    def test_cluster_map_agrees_with_a_set(self) -> None:
        rng = random.Random(7)
        for _ in range(300):
            claims, model = ClusterMap(70), set()
            for _ in range(8):
                start = rng.randrange(2, 70)
                run = set(range(start, rng.randrange(start, 71) + 1))
                self.assertEqual(claims.claim(start, len(run)), not run & model)
                if not run & model:
                    model |= run


class ImageRouteTests(ExtractionCase):
    def fat_volume(self) -> FatBuilder:
        volume = FatBuilder(16, 5000)
        volume.add(volume.root, "보고서.txt", b"report")
        return volume

    def test_e01_superfloppy_runs_without_external_tools(self) -> None:
        if not e01_native.native_e01_available():
            self.skipTest("pyewf or an NTFS engine is not usable in this environment")
        volume = ExfatBuilder(600)
        volume.add(volume.root, KOREAN, content(20_000, 2))
        image = volume.image()
        source = self.base / "card.E01"
        write_e01(source, image)
        progress: list[int] = []
        result = extract_e01_to_directory(
            source, self.base / "stage", tool_resolver=no_tools, on_progress=lambda stats: progress.append(stats["files"])
        )
        self.assertEqual((result.extract_dir / KOREAN).read_bytes(), content(20_000, 2))
        self.assertEqual(set(progress), {1})
        manifest = result.recovered_root_manifest
        self.assertEqual(manifest["engine"], "pyewf+rapid-fat(python)")
        self.assertEqual(manifest["native_extraction_stats"]["files"], 1)
        self.assertTrue(Path(manifest["system_artifacts"]["fat_entries"]).is_file())
        self.assertEqual(result.partition_selection["selected_filesystem_guess"], "exfat")
        self.assertEqual(result.partition_selection["recommended_start_sector"], 0)
        self.assertTrue(result.partition_table[0]["selected_for_recovery"])
        self.assertIn("exFAT 파티션의 파일을 추출했습니다", result.warnings[0])
        self.assertFalse(result.to_dict()["commercial_grade_ready"])

    def test_split_raw_image_runs_without_external_tools(self) -> None:
        image = self.fat_volume().image()
        cut = 100 * 512
        for number, part in enumerate((image[:cut], image[cut : 3 * cut], image[3 * cut :]), start=1):
            (self.base / f"card.{number:03d}").write_bytes(part)
        source = self.base / "card.001"
        self.assertTrue(identify_evidence(source).to_dict()["can_extract"])
        result = extract_raw_image_to_directory(source, self.base / "stage", tool_resolver=no_tools)
        self.assertEqual((result.extract_dir / "보고서.txt").read_bytes(), b"report")
        payload = result.to_dict()
        self.assertEqual((payload["recovery_mode"], payload["partition_start_sector"]), ("whole-image", 0))
        self.assertEqual(payload["recovered_root_manifest"]["engine"], "raw+rapid-fat(python)")
        stages = {stage["id"]: stage["status"] for stage in payload["raw_split_workflow_manifest"]["stages"]}
        self.assertEqual((stages["dependency-preflight"], stages["filesystem-extraction"]), ("complete", "complete"))

    def test_bytes_after_a_missing_split_part_are_not_read_as_those_before_it(self) -> None:
        volume = FatBuilder(16, 5000)
        lost = content(9 * 512, 4)
        volume.add(volume.root, "kept.bin", b"k" * 600)
        volume.add(volume.root, "lost.bin", lost)
        volume.add(volume.root, "later.bin", content(40 * 512, 5))
        image = volume.image()
        start = image.index(lost)
        for number, part in ((1, image[:start]), (3, image[start + len(lost) :])):
            (self.base / f"card.{number:03d}").write_bytes(part)
        result = extract_raw_image_to_directory(self.base / "card.001", self.base / "stage", tool_resolver=no_tools)
        self.assertEqual([path.name for path in result.extract_dir.iterdir()], ["kept.bin"])
        self.assertTrue(any("벗어난 항목 2개" in warning for warning in result.warnings))
        self.assertTrue(result.split_part_warnings)

    def test_logical_drives_of_an_extended_partition_can_be_extracted(self) -> None:
        volumes = []
        for number in range(3):
            volume = FatBuilder(16, 5000)
            volume.add(volume.root, f"drive {number}.txt", b"x")
            volumes.append(volume.image())
        source = self.base / "disk.raw"
        source.write_bytes(extended_mbr(volumes[0], volumes[1:]))
        with contextlib.closing(RawMediaHandle(source)) as handle:
            rows, _size = e01_native.native_partition_table(handle)
        sectors = len(volumes[0]) // 512
        self.assertEqual([row["start_sector"] for row in rows], [64, 128 + sectors, 192 + 2 * sectors])
        for number, row in enumerate(rows):
            result = extract_raw_image_to_directory(
                source, self.base / f"stage{number}", partition_start_sector=row["start_sector"], tool_resolver=no_tools
            )
            self.assertEqual([path.name for path in result.extract_dir.iterdir()], [f"drive {number}.txt"])

    def test_the_run_lists_deleted_files_as_deleted_with_their_times(self) -> None:
        volume = FatBuilder(16, 5000)
        folder = volume.mkdir(volume.root, b"DCIM".ljust(11))
        volume.add(folder, "지금.jpg", b"now")
        volume.add(folder, "지운 사진.jpg", content(900, 2), deleted=True)
        lost = volume.add(folder, "덮인 문서.docx", content(900, 3), deleted=True)
        volume.add(folder, "새 파일.docx", b"new", clusters=lost.clusters[:1], moment=STAMP + dt.timedelta(hours=1))
        source = self.base / "card.raw"
        source.write_bytes(volume.image())
        root = extract_raw_image_to_directory(source, self.base / "stage", tool_resolver=no_tools).extract_dir
        payload = run_files_scan(root, inventory_all_files=True)
        rows = {Path(row["path"]).name.partition("-")[2] or Path(row["path"]).name: row for row in payload["candidates"]}
        self.assertEqual(
            {name: (row["is_deleted"], row["recovery"]["deletion_state"], row["recovery"]["candidate_kind"]) for name, row in rows.items()},
            {
                "지금.jpg": (False, "allocated", "existing"),
                "새 파일.docx": (False, "allocated", "existing"),
                "지운 사진.jpg": (True, "deleted", "deleted-entry"),
                "덮인 문서.docx": (True, "deleted", "partial-corrupt"),
            },
        )
        for name in ("지운 사진.jpg", "덮인 문서.docx"):
            row = rows[name]
            self.assertEqual(row["recovery"]["original_relative_path"], f"DCIM/{name}")
            self.assertEqual(
                (row["fs_modified_at"], row["fs_accessed_at"], row["fs_timezone"], row["size"]),
                ("2024-05-01T12:34:56", "2024-05-01", "local-unknown", 900),
            )
        events = [event for event in extract_file_events(payload, root) if "지운 사진" in event["path"]]
        self.assertEqual({(event["timezone"], event["details"]["is_deleted"]) for event in events}, {("local-unknown", True)})
        self.assertIn("날짜만 기록됨", next(event["summary"] for event in events if event["timestamp_kind"] == "accessed"))

    def test_a_deleted_photo_that_a_later_photo_replaced_does_not_lend_it_its_content(self) -> None:
        volume = FatBuilder(16, 5000)
        first = volume.add(volume.root, "지운 사진.jpg", content(900, 2), deleted=True)
        volume.add(volume.root, "나중 사진.jpg", content(900, 3), clusters=first.clusters, moment=STAMP + dt.timedelta(hours=1), deleted=True)
        source = self.base / "card.raw"
        source.write_bytes(volume.image())
        root = extract_raw_image_to_directory(source, self.base / "stage", tool_resolver=no_tools).extract_dir
        found = {}
        for row in run_files_scan(root)["candidates"]:
            media = build_image_record(Path(row["path"])).details
            found[row["name"].partition("-")[2]] = (
                row["recovery"]["confidence"], "확인되지 않습니다" in row["recovery"]["limitations"][0],
                "deleted_storage_note" in media, "deleted-storage-possibly-reused" in media["risk_flags"],
            )
        self.assertEqual(found, {"지운 사진.jpg": ("low", True, True, True), "나중 사진.jpg": ("medium", False, False, False)})

    def test_a_deleted_ntfs_file_is_listed_as_deleted(self) -> None:
        volume = ntfs_volume_gen.VolumeBuilder()
        volume.add_file(volume.root, "live.txt", b"live" * 400)
        gone = volume.add_file(volume.root, "gone.txt", b"gone", deleted=True)
        other = volume.add_file(volume.root, "gone.xyz", b"gone", deleted=True)
        source = self.base / "disk.raw"
        source.write_bytes(volume.build_volume())
        root = extract_raw_image_to_directory(source, self.base / "stage", tool_resolver=no_tools).extract_dir
        payload = run_files_scan(root, categories=["documents"], inventory_all_files=True)
        rows = {row["name"]: row for row in (*payload["candidates"], *payload["inventory"])}
        for name, record in ((f"{gone}-gone.txt", gone), (f"{other}-gone.xyz", other)):
            recovery = rows[name]["recovery"]
            self.assertEqual((rows[name]["is_deleted"], recovery["deletion_state"], recovery["candidate_kind"]), (True, "deleted", "deleted-entry"))
            self.assertEqual(recovery["mft_ref"], record)
            self.assertNotIn("Allocated", " ".join(recovery["limitations"]))
        self.assertIsNot(rows["live.txt"]["is_deleted"], True)

    def test_raw_ntfs_runs_without_sleuth_kit(self) -> None:
        if e01_native.ntfs_engine_choice()[0] is None:
            self.skipTest("no NTFS engine in this environment")
        source = self.base / "disk.raw"
        ntfs_volume_gen.build_disk_image(source, bulk_files=20, bulk_dirs=2, seed=7)
        result = extract_raw_image_to_directory(source, self.base / "stage", tool_resolver=no_tools)
        manifest = result.recovered_root_manifest
        self.assertGreater(manifest["native_extraction_stats"]["files"], 20)
        self.assertIn(manifest["engine"], {"raw+rapid-extract(rust)", "raw+dissect.ntfs"})
        self.assertTrue((self.base / "stage" / "_system" / "MFT.bin").is_file())
        self.assertEqual(result.recovery_mode, "partition-offset")

    def test_an_image_without_a_readable_filesystem_still_asks_for_the_tools(self) -> None:
        source = self.base / "noise.raw"
        source.write_bytes(content(1 << 20, 1))
        with self.assertRaises(DiskImageExtractionError) as raised:
            extract_raw_image_to_directory(source, self.base / "stage", tool_resolver=no_tools)
        self.assertIn("mmls, tsk_recover", str(raised.exception))

    def test_ntfs_stays_the_default_and_the_other_partition_is_named(self) -> None:
        ntfs = bytearray(100 * 512)
        ntfs[3:11] = b"NTFS    "
        ntfs[510:] = b"\x55\xaa" + bytes(99 * 512)
        fat = self.fat_volume().image()
        disk = mbr([(0x0C, fat), (0x07, bytes(ntfs))])
        source = self.base / "disk.raw"
        source.write_bytes(disk)
        with contextlib.closing(RawMediaHandle(source)) as handle:
            rows, _size = e01_native.native_partition_table(handle)
            e01_native.identify_partition_filesystems(handle, rows)
        self.assertEqual([row["filesystem_guess"] for row in rows], ["fat16", "ntfs"])
        self.assertEqual(e01_native.default_native_partition(rows), rows[1]["start_sector"])
        result = extract_raw_image_to_directory(source, self.base / "stage", partition_start_sector=64, tool_resolver=no_tools)
        self.assertEqual((result.extract_dir / "보고서.txt").read_bytes(), b"report")
        note = next(warning for warning in result.warnings if "추출하지 않은 파티션" in warning)
        self.assertIn(f"시작 섹터 {rows[1]['start_sector']} (ntfs", note)
        self.assertIn(note, result.recovered_root_manifest["extraction_notes_ko"])


if __name__ == "__main__":
    unittest.main()
