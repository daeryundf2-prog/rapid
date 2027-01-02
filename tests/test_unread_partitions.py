"""A run over an image with several partitions says which of them it did not process, wherever its result is shown.

Only the size from which a partition counts is smaller here, so that the images stay small."""

from __future__ import annotations

import contextlib
import io
import json
import struct
import subprocess
import tempfile
import unittest
import uuid
import zlib
from collections.abc import Iterator, Sequence
from pathlib import Path
from unittest import mock

from rapidtriage.api.app.run_problems import build_run_problems
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.disk_image import (
    DiskImageExtractionResult,
    extract_raw_image_to_directory,
)
from rapidtriage.core.e01 import E01ExtractionResult
from rapidtriage.core.e01_native import native_e01_available
from rapidtriage.core.e01_native import partitions as native_partitions
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.unread_partitions import (
    unread_partitions,
    unread_partitions_sentence,
)
from rapidtriage.core.virtual_disk import (
    VirtualDiskExtractionResult,
    extract_virtual_disk_to_directory,
)
from tests.ewf_writer import CHUNK, ewf_segments
from tests.fat_volume_gen import FatBuilder

SECTOR = 512
START = 64
NTFS_TYPE, FAT_TYPE, RECOVERY_TYPE, EXTENDED_TYPE = 0x07, 0x0E, 0x27, 0x05
BASIC_DATA, EFI = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
RESERVED, RECOVERY = "e3c9e316-0b5c-4db8-817d-f92df00215ae", "de94bba4-06d1-4d40-a16a-bfd50179d6ac"
Part = tuple[int, bytes]


def volume(name: str, clusters: int) -> bytes:
    fat = FatBuilder(16, clusters)
    fat.add(fat.root, name, b"synthetic " + name.encode())
    return fat.image()


def marked(place: int, signature: bytes, size: int = 4 << 20) -> bytes:
    data = bytearray(size)
    data[place : place + len(signature)] = signature
    return bytes(data)


def entry(kind: int, first: int, count: int) -> bytes:
    return struct.pack("<4xB3xII", kind, first, count)


def mbr(parts: Sequence[Part], logical: Sequence[Part] = ()) -> bytes:
    """A disk with the primary partitions ``parts`` and, in an extended one, the drives ``logical``."""
    table, body, at = [], bytearray(), START
    for kind, data in parts:
        table.append(entry(kind, at, len(data) // SECTOR))
        body += data
        at += len(data) // SECTOR
    base, records = at, bytearray()
    for index, (kind, data) in enumerate(logical):
        sector = bytearray(SECTOR)
        sector[446:462] = entry(kind, 1, len(data) // SECTOR)
        if index + 1 < len(logical):
            sector[462:478] = entry(EXTENDED_TYPE, (len(records) + SECTOR + len(data)) // SECTOR, 1 + len(logical[index + 1][1]) // SECTOR)
        sector[510:] = b"\x55\xaa"
        records += bytes(sector) + data
    if logical:
        table.append(entry(EXTENDED_TYPE, base, len(records) // SECTOR))
    head = bytearray(START * SECTOR)
    head[446 : 446 + 16 * len(table)] = b"".join(table)
    head[510:512] = b"\x55\xaa"
    return bytes(head + body + records)


def gpt(parts: Sequence[tuple[str, bytes]]) -> bytes:
    entries, body, at = bytearray(), bytearray(), START
    for kind, data in parts:
        count = len(data) // SECTOR
        entries += uuid.UUID(kind).bytes_le + uuid.uuid5(uuid.NAMESPACE_OID, str(at)).bytes_le + struct.pack("<QQQ", at, at + count - 1, 0) + bytes(72)
        body += data
        at += count
    entries += bytes(128 * 128 - len(entries))
    last = at + 33

    def header(crc: int) -> bytes:
        return b"EFI PART" + struct.pack("<IIIIQQQQ16sQIII", 0x10000, 92, crc, 0, 1, last, 34, at - 1, bytes(16), 2, 128, 128, zlib.crc32(entries))

    head = bytearray(START * SECTOR)
    head[446:462] = entry(0xEE, 1, last)
    head[510:512] = b"\x55\xaa"
    head[SECTOR : SECTOR + 92] = header(zlib.crc32(header(0)))
    head[2 * SECTOR : 2 * SECTOR + len(entries)] = entries
    return bytes(head + body) + bytes((last + 1 - at) * SECTOR)


class UnreadPartitionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.small, cls.medium, cls.big = volume("BOOT.TXT", 4100), volume("C.TXT", 8000), volume("D.TXT", 12000)

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        # WHY: format: FAT16 allows no smaller volume than the boot volume here.
        for patch in (
            mock.patch.object(native_partitions, "DATA_PARTITION_BYTES", len(self.small) + SECTOR),
            mock.patch("shutil.which", return_value=None),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def run_image(self, disk: bytes, *, name: str = "disk.dd", **options: object) -> dict[str, object]:
        image = self.base / name
        if not image.exists():
            image.write_bytes(disk)
        with contextlib.redirect_stderr(io.StringIO()):
            return run_triage_mode(image, mode="fraud", output_dir=self.base / f"out-{name}", **options)  # type: ignore[arg-type]

    def seen(self, summary: dict[str, object]) -> dict[str, object]:
        """What the list, 처리 문제, 분석 못 한 데이터 and both reports say."""
        store, out = RunJobStore(), Path(str(summary["output_dir"]))
        self.addCleanup(store._executor.shutdown)
        job = store.import_completed_run(out)
        problems = build_run_problems(store, job.run_id, limit=100)
        messages = [item["message"] for group in problems["groups"] for item in group["items"]]
        unanalyzed = [item for item in problems["unanalyzed"]["groups"] if item["reason_id"] == "partition-not-processed"]
        report = build_case_report_markdown(run_summary=summary, case_payload={}, submission_manifest={})
        automatic = (out / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        named = "처리하지 않은 파티션 "
        return {
            "outcome": job.plan_outcome,
            "cause": (job.stated_failure or {}).get("cause", ""),
            "problems": [text for text in messages if text.startswith(named)],
            "unanalyzed": [detail for item in unanalyzed for detail in item["detail_ko"]],
            "limits": named in report.split("## 3. 한계")[1].split("## 4.")[0],
            "check": next(line for line in automatic.splitlines() if line.startswith("| 누락 위험 점검 |")),
        }

    def assertLeftOut(self, disk: bytes, expected: Sequence[str], *, name: str = "disk.dd", start: int | None = None) -> None:
        summary = self.run_image(disk, name=name)
        seen = self.seen(summary)
        self.assertEqual(seen["outcome"], "partial")
        self.assertIn("처리하지 않은 파티션이 있어", str(seen["cause"]))
        self.assertEqual(len(seen["problems"]), 1)  # type: ignore[arg-type]
        self.assertEqual([detail.split(" (")[0] + " " + detail.split("(", 1)[1].split(",")[0] for detail in seen["unanalyzed"]], list(expected))  # type: ignore[attr-defined]
        for detail in seen["unanalyzed"]:  # type: ignore[attr-defined]
            self.assertIn(detail, seen["problems"][0])  # type: ignore[index]
        self.assertTrue(seen["limits"])
        self.assertIn("확인 필요", str(seen["check"]))
        if start is not None:
            self.assertEqual(summary["source"]["partition_start_sector"], start)  # type: ignore[index]

    def assertWhole(self, disk: bytes, *, name: str) -> None:
        summary = self.run_image(disk, name=name)
        seen = self.seen(summary)
        self.assertEqual((seen["outcome"], seen["cause"], seen["problems"], seen["unanalyzed"]), ("complete", "", [], []))
        self.assertFalse(seen["limits"])

    def test_an_image_whose_data_is_in_one_partition_is_complete(self) -> None:
        for name, disk in {
            "volume.dd": self.big,
            "one.dd": mbr([(FAT_TYPE, self.big)]),
            "boot.dd": mbr([(FAT_TYPE, self.small), (FAT_TYPE, self.big)]),
            "unformatted.dd": mbr([(FAT_TYPE, self.big), (NTFS_TYPE, bytes(len(self.medium)))]),
            "recovery.dd": mbr([(FAT_TYPE, self.big), (RECOVERY_TYPE, self.medium)]),
            "system.dd": gpt([(EFI, self.medium), (RESERVED, self.medium), (BASIC_DATA, self.big), (RECOVERY, self.medium)]),
        }.items():
            with self.subTest(name):
                self.assertWhole(disk, name=name)

    def test_a_second_data_partition_makes_the_run_partial(self) -> None:
        boot, c, d = (FAT_TYPE, self.small), (FAT_TYPE, self.medium), (FAT_TYPE, self.big)
        for name, (disk, expected) in {
            "c-smaller": (mbr([boot, c, d]), ["파티션 2 FAT16"]),
            "c-larger": (mbr([boot, d, c]), ["파티션 3 FAT16"]),
            "three": (mbr([c, d, c]), ["파티션 1 FAT16", "파티션 3 FAT16"]),
            "logical": (mbr([d], [c, c]), ["파티션 2 FAT16", "파티션 3 FAT16"]),
            "gpt": (gpt([(EFI, self.small), (BASIC_DATA, self.big), (BASIC_DATA, self.medium)]), ["파티션 3 FAT16"]),
        }.items():
            with self.subTest(name):
                self.assertLeftOut(disk, expected, name=f"{name}.dd")

    @unittest.skipUnless(native_e01_available(), "needs pyewf and an NTFS engine")
    def test_a_second_data_partition_of_an_e01_makes_the_run_partial(self) -> None:
        first = len(self.small) // SECTOR + START
        image = mbr([(FAT_TYPE, self.small), (FAT_TYPE, self.big), (FAT_TYPE, self.medium)])
        self.assertLeftOut(b"".join(ewf_segments(image + bytes(-len(image) % CHUNK), chunks_per_segment=1 << 20)), ["파티션 3 FAT16"], name="disk.E01", start=first)

    def test_a_volume_that_no_reader_opens_is_named(self) -> None:
        for name, data in {
            "BitLocker(암호화)": marked(3, b"-FVE-FS-"),
            "LUKS(암호화)": marked(0, b"LUKS\xba\xbe"),
            "ReFS": marked(3, b"ReFS\0\0\0\0"),
            "ext": marked(1080, b"\x53\xef"),
            "HFS+": marked(1024, b"H+"),
            "APFS": marked(32, b"NXSB"),
        }.items():
            with self.subTest(name):
                self.assertLeftOut(mbr([(FAT_TYPE, self.big), (NTFS_TYPE, data)]), [f"파티션 2 {name}"], name=f"{name[:4]}.dd", start=START)

    def test_the_examiner_who_names_the_partition_gets_a_complete_run_with_the_limit(self) -> None:
        summary = self.run_image(mbr([(FAT_TYPE, self.medium), (FAT_TYPE, self.big)]), e01_partition_start_sector=START)
        seen = self.seen(summary)
        self.assertEqual((seen["outcome"], seen["cause"], seen["limits"], len(seen["unanalyzed"])), ("complete", "", True, 1))  # type: ignore[arg-type]
        self.assertNotIn("확인 필요", str(seen["check"]))

    def test_the_start_sector_of_the_examiner_is_used_for_a_virtual_disk(self) -> None:
        """qemu-img is a copy without the footer of a fixed VHD (Microsoft, VHD Image Format Specification 1.0), Sleuth Kit its table."""
        disk = mbr([(FAT_TYPE, self.medium), (FAT_TYPE, self.big)])
        footer = bytearray(b"conectix" + bytes(504))
        struct.pack_into(">I", footer, 60, 2)
        second, larger = START + len(self.medium) // SECTOR, len(self.big) // SECTOR

        def runner(command: list[str], **_options: object) -> subprocess.CompletedProcess[str]:
            output = "{}"
            if command[:2] == ["qemu-img", "convert"]:
                Path(command[-1]).write_bytes(disk)
            if command[0] == "mmls":
                output = f"002: 000:000 {START:010} {second - 1:010} {second - START:010} NTFS\n003: 000:001 {second:010} {second + larger - 1:010} {larger:010} NTFS\n"
            if command[0] == "tsk_recover":
                (Path(command[-1]) / "a.txt").write_text("synthetic", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, output, "")

        def extract(*args: object, **options: object) -> VirtualDiskExtractionResult:
            return extract_virtual_disk_to_directory(*args, **options, runner=runner, tool_resolver=lambda name: name)  # type: ignore[arg-type]

        with mock.patch("rapidtriage.core.run.input_preparation.extract_virtual_disk_to_directory", extract):
            for name, sector, outcome, processed in (("auto", None, "partial", second), ("first", START, "complete", START), ("second", second, "complete", second)):
                with self.subTest(name):
                    summary = self.run_image(disk + bytes(footer), name=f"{name}.vhd", e01_partition_start_sector=sector)
                    self.assertEqual((self.seen(summary)["outcome"], summary["source"]["partition_start_sector"]), (outcome, processed))  # type: ignore[index]

    def test_a_resumed_run_says_the_same_and_reuses_what_was_built(self) -> None:
        disk = mbr([(FAT_TYPE, self.medium), (FAT_TYPE, self.big)])
        first = self.seen(self.run_image(disk))
        again = self.run_image(disk, resume=True)
        self.assertEqual(self.seen(again), first)
        self.assertIn("docs", again["safety"]["reused_outputs"])  # type: ignore[index]

    def test_the_result_of_an_earlier_version_keeps_its_status(self) -> None:
        disk = mbr([(FAT_TYPE, self.medium), (FAT_TYPE, self.big)])
        with mock.patch("rapidtriage.core.run.pipeline.unread_partitions", return_value={"rows": []}):
            self.run_image(disk)
        path = self.base / "out-disk.dd" / "rapidtriage-run-summary.json"
        summary = json.loads(path.read_text(encoding="utf-8"))
        del summary["disclosures"]["unread_partitions"]
        path.write_text(json.dumps(summary), encoding="utf-8")
        seen = self.seen(summary)
        self.assertEqual((seen["outcome"], seen["cause"], seen["problems"], seen["unanalyzed"]), ("complete", "", [], []))

    def damaged_starts(self) -> Iterator[tuple[Path, int]]:
        """E01 sets whose second partition starts in a damaged or a missing segment, and the sector where it starts."""
        disk = mbr([(FAT_TYPE, self.big), (FAT_TYPE, self.medium)])
        disk += bytes(-len(disk) % CHUNK)
        second = START + len(self.big) // SECTOR
        segments = ewf_segments(disk, chunks_per_segment=second * SECTOR // CHUNK)
        damaged = bytearray(segments[1])
        sectors = damaged.index(b"sectors\0") + 76
        damaged[sectors : sectors + 64] = bytes(byte ^ 0x5A for byte in damaged[sectors : sectors + 64])
        for name, files in (("damaged", [segments[0], bytes(damaged), *segments[2:]]), ("missing", segments[:1])):
            folder = self.base / name
            folder.mkdir()
            for number, data in enumerate(files, start=1):
                (folder / f"disk.E{number:02d}").write_bytes(data)
            yield folder / "disk.E01", second

    @unittest.skipUnless(native_e01_available(), "needs pyewf and an NTFS engine")
    def test_a_partition_whose_start_is_damaged_or_missing_is_told_beside_the_damage(self) -> None:
        """Such sectors read as zeros or not at all, as those of a partition that was never formatted do."""
        for image, second in self.damaged_starts():
            with self.subTest(image.parent.name):
                with contextlib.redirect_stderr(io.StringIO()):
                    summary = run_triage_mode(image, mode="fraud", output_dir=image.parent / "out")
                seen = self.seen(summary)
                self.assertEqual((seen["outcome"], seen["limits"], len(seen["problems"])), ("partial", True, 1))  # type: ignore[arg-type]
                self.assertRegex(str(seen["unanalyzed"]), rf"파티션 2 \(파일 시스템 확인 못 함, .*시작 섹터 {second}")
                self.assertRegex(str(seen["cause"]), "손상|이미지의 파일 일부")

    def test_sleuth_kit_that_finds_a_partition_with_a_damaged_start_gives_the_same_judgement(self) -> None:
        """Its table names the type only. Where no reader opens an E01, the partition cannot be looked at either."""
        for image, second in self.damaged_starts():
            with self.subTest(image.parent.name):
                table = tuple(
                    {"start_sector": first, "size_bytes": len(data), "byte_offset": first * SECTOR, "description": "Win95 FAT16 (0x0e)"}
                    for first, data in ((START, self.big), (second, self.medium))
                )
                folder = image.parent
                result = E01ExtractionResult(image, folder, folder, folder, folder, START, partition_table=table)
                self.assertEqual(
                    [(row["start_sector"], row["filesystem"]) for row in unread_partitions(result, None)["rows"]],  # type: ignore[attr-defined]
                    [(second, "unknown")],
                )

    def test_a_fresh_sleuth_kit_result_uses_gpt_types_even_with_filesystems_already_identified(self) -> None:
        image = self.base / "disk.dd"
        image.write_bytes(gpt([(RECOVERY, self.medium), (BASIC_DATA, self.medium), (BASIC_DATA, self.big)]))
        size = len(self.medium) // SECTOR

        def runner(command):
            text = ""
            if command[0] == "mmls":
                for number, label in enumerate(("Basic data partition", "Linux swap", "Basic data partition")):
                    first = START + size * number
                    count = size if number < 2 else len(self.big) // SECTOR
                    text += f"{number + 1:03}: {number:03} {first:010} {first + count - 1:010} {count:010} {label}\n"
            if command[0] == "tsk_recover" and command[1:] != ["--version"]:
                (Path(command[-1]) / "D.TXT").write_bytes(b"synthetic")
            return subprocess.CompletedProcess(command, 0, text, "")

        result = extract_raw_image_to_directory(
            image, self.base / "out", runner=runner, tool_resolver=lambda name: name, partition_start_sector=START + 2 * size,
        )
        found = unread_partitions(result, None)
        self.assertEqual([(row["number"], row["filesystem"]) for row in found["rows"]], [(2, "fat16")])
        checkpoint = self.base / "out" / "rapidtriage-raw-image-stage-status.json"
        saved = json.loads(checkpoint.read_bytes())
        for row in saved["partition_table"]:
            row.pop("partition_type", None)
            row.pop(native_partitions.RECOGNIZED_KEY, None)
            row["filesystem_guess"] = "ntfs"
        checkpoint.write_text(json.dumps(saved), encoding="utf-8")
        before = checkpoint.read_bytes()
        resumed = extract_raw_image_to_directory(
            image, self.base / "out", runner=runner, tool_resolver=lambda name: name, partition_start_sector=START + 2 * size,
        )
        self.assertEqual(resumed.partition_table[2]["filesystem_guess"], "fat16")
        self.assertEqual(unread_partitions(resumed, None), found)
        self.assertEqual(checkpoint.read_bytes(), before)

    def test_sleuth_kit_that_prints_the_name_of_a_partition_gives_the_same_judgement(self) -> None:
        """mmls (Sleuth Kit 4.15) prints the name of a GPT partition and not its type."""
        disk = gpt([(RECOVERY, self.medium), (BASIC_DATA, self.medium), (BASIC_DATA, self.big)])
        image = self.base / "disk.dd"
        image.write_bytes(disk)
        size, first = len(self.medium) // SECTOR, START
        table = [
            {"start_sector": first, "size_bytes": len(self.medium), "byte_offset": first * SECTOR, "description": "Basic data partition"},
            {"start_sector": first + size, "size_bytes": len(self.medium), "byte_offset": (first + size) * SECTOR, "description": "Linux swap"},
            {"start_sector": first + 2 * size, "size_bytes": len(self.big), "byte_offset": (first + 2 * size) * SECTOR, "description": "data"},
        ]
        result = DiskImageExtractionResult(image, self.base, self.base, (image,), first + 2 * size, "partition-offset", partition_table=table)
        found = unread_partitions(result, None)
        self.assertEqual([(row["number"], row["filesystem"]) for row in found["rows"]], [(2, "fat16")])  # type: ignore[attr-defined]
        self.assertFalse(found["examiner_chose"])
        with self.subTest("an image that cannot be opened again"), self.assertLogs("rapidtriage.core.unread_partitions", "WARNING"):
            image.unlink()
            found = unread_partitions(result, None)
            self.assertEqual([(row["number"], row["filesystem"]) for row in found["rows"]], [(1, "unknown"), (2, "unknown")])  # type: ignore[attr-defined]
            self.assertIn("파일 시스템 확인 못 함", unread_partitions_sentence(found["rows"]))  # type: ignore[arg-type]

    @mock.patch("rapidtriage.core.disk_image.extraction.missing_raw_image_tools", new=lambda _: ["mmls", "tsk_recover"])
    def test_a_table_without_the_look_at_each_partition_is_looked_at_again(self) -> None:
        """Sleuth Kit and the checkpoint of an earlier version record the type of a partition only."""
        disk = mbr([(FAT_TYPE, self.medium), (FAT_TYPE, self.big), (NTFS_TYPE, bytes(len(self.medium)))])
        with mock.patch("rapidtriage.core.run.pipeline.unread_partitions", return_value={"rows": []}):
            self.run_image(disk)
        path = self.base / "out-disk.dd" / "_disk_image" / "rapidtriage-raw-image-stage-status.json"
        stage = json.loads(path.read_text(encoding="utf-8"))
        for row in stage["partition_table"]:
            row.pop("filesystem_recognized"), row.pop("filesystem_verified", None)
        path.write_text(json.dumps(stage), encoding="utf-8")
        seen = self.seen(self.run_image(disk, resume=True))
        self.assertEqual((seen["outcome"], len(seen["unanalyzed"])), ("partial", 1))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
