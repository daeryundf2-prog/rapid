"""A split image with a file missing or not whole: nothing behind the gap is read as if the files were adjacent.

Every sector of the test media is different, so a byte given from a wrong place cannot look right by chance.
"""

from __future__ import annotations

import random
import struct
import subprocess
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest import mock

from rapidtriage.api.app.helpers import _approved_image_blocker
from rapidtriage.api.app.run_problems import summary_problem_items
from rapidtriage.core.approved_inputs import approve_path
from rapidtriage.core.archive_image import extract_archive_image_to_directory
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.disk_image import (
    extract_raw_image_to_directory,
)
from rapidtriage.core.e01 import E01ExtractionError, extract_e01_to_directory
from rapidtriage.core.e01.segments import e01_source_signature
from rapidtriage.core.e01_hash import run_e01_streaming_hash
from rapidtriage.core.e01_native import (
    NativeImageError,
    native_e01_available,
    open_image_media,
)
from rapidtriage.core.e01_native.media import image_parts, later_part_refusal
from rapidtriage.core.evidence import identify_evidence
from rapidtriage.core.failures import (
    ENCRYPTED_VOLUME,
    INCOMPLETE_IMAGE,
    UNSUPPORTED_FILESYSTEM,
    explain_failure,
)
from rapidtriage.core.image_parts import (
    ewf_image_parts,
    ewf_segment_number,
    ewf_segment_suffixes,
    raw_image_parts,
)
from rapidtriage.core.ntfs_metadata import (
    extract_ntfs_metadata,
    partition_has_ntfs_oem_id,
)
from rapidtriage.core.ntfs_unalloc import NtfsUnallocError, open_unallocated_image
from rapidtriage.core.run import RunModeError, run_triage_mode
from rapidtriage.core.run.input_preparation import prepare_run_input_root
from rapidtriage.core.run.source import image_incomplete
from rapidtriage.core.virtual_disk_references import disk_references
from tests import ntfs_volume_gen
from tests.ewf_writer import CHUNK, ewf_segments
from tests.fat_volume_gen import FatBuilder, mbr

SECTOR = 512
PART = 100 * SECTOR


def stamped(sectors: int) -> bytes:
    return b"".join(b"%08d" % number * 64 for number in range(sectors))


def no_tools(_name: str) -> None:
    return None


class SleuthKit:
    """What Sleuth Kit does with the names it gets: one name is completed with the next numbers, any list is joined.

    Its ``tsk_recover`` writes the joined media itself, so a test sees which byte came from where."""

    def __init__(self) -> None:
        self.commands: list[list[str]] = []

    def resolve(self, name: str) -> str | None:
        return None if name in ("fls", "icat", "fsstat") else f"/usr/bin/{name}"

    def __call__(self, command: Sequence[str]) -> subprocess.CompletedProcess[str]:
        command = [str(part) for part in command]
        self.commands.append(command)
        if command[0] == "tsk_recover":
            names = [Path(part) for part in command[1:-1] if Path(part).is_file()]
            if len(names) == 1:
                number = int(names[0].suffix[1:])
                while (following := names[0].with_suffix(f".{number + 1:03d}")).is_file():
                    names.append(following)
                    number += 1
            (Path(command[-1]) / "media.bin").write_bytes(b"".join(name.read_bytes() for name in names))
        return subprocess.CompletedProcess(command, 1 if command[0] == "mmls" else 0, "", "")

    def recovered(self) -> bool:
        return any(command[0] == "tsk_recover" and len(command) > 2 for command in self.commands)


class SetCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()

    def write(self, data: bytes, *, size: int = PART, without: Sequence[int] = (), sizes: dict[int, int] | None = None) -> Path:
        """``data`` as disk.001, disk.002, ...: parts ``without`` are left out, ``sizes`` cuts a part or adds zeros to it."""
        for number, start in enumerate(range(0, len(data), size), start=1):
            if number not in without:
                part = data[start : start + size]
                wanted = (sizes or {}).get(number, len(part))
                (self.base / f"disk.{number:03d}").write_bytes(part[:wanted].ljust(wanted, b"\0"))
        return self.base / "disk.001"

    def assertInPlace(self, read: bytes, whole: bytes, sectors: int) -> None:
        """``read`` is the start of ``whole``, ``sectors`` long."""
        self.assertEqual(len(read), sectors * SECTOR)
        self.assertEqual(read, whole[: len(read)])


class RawSetTests(SetCase):
    def read(self, source: Path) -> tuple[bytes, str]:
        with open_image_media(source) as (handle, _kind):
            handle.seek(0)
            return handle.read(), handle.parts_problem or handle.parts_doubt

    def test_only_the_bytes_before_the_gap_are_read_and_the_file_is_named(self) -> None:
        whole = stamped(450)
        cases: list[tuple[str, dict[str, object], int, str]] = [
            ("whole set", {}, 450, ""),
            ("middle part missing", {"without": [2]}, 100, "disk.002"),
            ("later part missing", {"without": [3]}, 200, "disk.003"),
        ]
        for name, change, sectors, named in cases:
            with self.subTest(name):
                for old in self.base.iterdir():
                    old.unlink()
                read, problem = self.read(self.write(whole, **change))  # type: ignore[arg-type]
                self.assertInPlace(read, whole, sectors)
                self.assertIn(named, problem)
                self.assertEqual(bool(problem), bool(named))

    def test_a_whole_set_whose_last_part_is_longer_is_read(self) -> None:
        """``split -n`` gives the remainder to the last part, a newer version one byte of it to each of the first ones."""
        whole = stamped(450)
        size, rest = divmod(len(whole) - 1, 4)
        for name, sizes in (
            ("remainder at the end", [size] * 3 + [size + rest]), ("remainder at the start", [size + 1] * rest + [size] * (4 - rest)),
            ("two halves", [size, size + 1]), ("larger last part", [size, size, size + 9 * SECTOR]),
        ):
            with self.subTest(name):
                start = 0
                for number, part in enumerate(sizes, start=1):
                    (self.base / f"cut{len(sizes)}.{number:03d}").write_bytes(whole[start : start + part])
                    start += part
                source = self.base / f"cut{len(sizes)}.001"
                read, problem = self.read(source)
                self.assertEqual(read, whole[:start])
                # WHY: format: a first of two parts that lost one byte has the same sizes, and this image records no place.
                self.assertEqual("확정할 수 없어" in problem, name == "two halves")
        (self.base / "two.001").write_bytes(whole[: 10 * SECTOR])
        (self.base / "two.002").write_bytes(whole[PART : 2 * PART])
        self.assertIn("확정할 수 없어", raw_image_parts([self.base / "two.001", self.base / "two.002"]).doubt)

    def test_without_the_first_part_nothing_is_read(self) -> None:
        self.write(stamped(450), without=[1])
        with self.assertRaisesRegex(NativeImageError, r"disk\.001"):
            self.read(self.base / "disk.002")

    def test_a_cut_part_before_a_missing_one_is_said(self) -> None:
        read, problem = self.read(self.write(stamped(450), without=[4], sizes={2: 10 * SECTOR}))
        self.assertEqual(len(read), 210 * SECTOR)
        self.assertIn("disk.004", problem)
        self.assertIn("내용이 틀릴 수 있습니다", problem)

    def test_a_set_can_start_at_0_and_grow_past_999(self) -> None:
        for first in (0, 1):
            names = [Path(f"disk.{number:03d}") for number in range(first, 1003)]
            with mock.patch.object(Path, "stat", return_value=mock.Mock(st_size=5)):
                self.assertEqual(raw_image_parts(names).readable, tuple(names))
                self.assertIn("disk.1000", raw_image_parts([path for path in names if path.name != "disk.1000"]).problem)

    def test_a_file_of_another_numbering_is_no_part_of_the_set(self) -> None:
        whole = stamped(200)
        source = self.write(whole)
        for other in ("disk.1", "disk.0002", "disk.2024"):
            (self.base / other).write_bytes(b"other")
        (self.base / "disk.2024").unlink()
        self.assertInPlace(self.read(source)[0], whole, 200)


class RawExtractionTests(SetCase):
    def volume(self) -> bytes:
        """A FAT16 volume of 5 parts and a rest, of which the first holds the whole folder and one small file."""
        volume = FatBuilder(16, 5000)
        volume.add(volume.root, "kept.bin", b"k" * 600)
        volume.add(volume.root, "long.bin", random.Random(3).randbytes(400 * SECTOR))
        image = volume.image()
        self.part = (image.index(b"k" * 600) // SECTOR + 40) * SECTOR
        return image

    def test_sleuth_kit_gets_only_the_parts_before_the_gap(self) -> None:
        image, tools = self.volume(), SleuthKit()
        source = self.write(image, size=self.part, without=[3])
        result = extract_raw_image_to_directory(source, self.base / "stage", runner=tools, tool_resolver=tools.resolve)
        self.assertInPlace((result.extract_dir / "media.bin").read_bytes(), image, 2 * self.part // SECTOR)
        self.assertIn("disk.003", result.recovered_root_manifest["extraction_notes_ko"][0])
        self.assertIn("disk.003", result.split_part_warnings[0])
        self.assertFalse(result.split_set_profile["contiguous"])

    def test_a_result_of_a_version_that_joined_the_parts_is_not_reused(self) -> None:
        tools = SleuthKit()
        source = self.write(self.volume(), size=self.part, without=[3])
        first = extract_raw_image_to_directory(source, self.base / "stage", runner=tools, tool_resolver=tools.resolve)
        status = first.stage_dir / "rapidtriage-raw-image-stage-status.json"
        status.write_text(status.read_text(encoding="utf-8").replace('"incomplete_set": true', '"other": 1'), encoding="utf-8")
        (first.extract_dir / "media.bin").write_bytes(b"joined")
        again = extract_raw_image_to_directory(source, self.base / "stage", runner=tools, tool_resolver=tools.resolve)
        self.assertNotEqual((again.extract_dir / "media.bin").read_bytes(), b"joined")

    def test_an_image_that_ends_before_its_volume_is_named_as_cut(self) -> None:
        image = self.volume()
        parts = -(-len(image) // self.part)
        source = self.write(image, size=self.part, without=[parts])
        notes = extract_raw_image_to_directory(source, self.base / "stage", tool_resolver=no_tools).recovered_root_manifest["extraction_notes_ko"]
        self.assertIn(f"{len(image):,}바이트까지", notes[0])
        self.assertIn(f"{(parts - 1) * self.part:,}바이트에서", notes[0])
        self.write(image, size=self.part)
        whole = extract_raw_image_to_directory(source, self.base / "whole", tool_resolver=no_tools).recovered_root_manifest
        self.assertFalse([note for note in whole["extraction_notes_ko"] if "이미지는" in note])
        self.assertEqual(whole["image_parts_problem"], "")

    def test_the_support_check_and_the_run_request_name_the_part(self) -> None:
        source = self.write(self.volume(), size=self.part, without=[3])
        found = identify_evidence(source).to_dict()
        self.assertTrue(any("disk.003" in warning for warning in found["warnings"]))
        source.unlink()
        source = source.with_name("disk.002")
        found = identify_evidence(source).to_dict()
        self.assertFalse(found["can_extract"])
        self.assertIn("disk.001", found["message"])
        identities = {str(path): approve_path(path) for path in self.base.iterdir()}
        self.assertIn("disk.001", _approved_image_blocker(source, identities))

    def test_a_later_part_is_no_input_of_its_own(self) -> None:
        self.write(stamped(450), without=[1])
        other = self.base / "report.2024"
        other.write_bytes(b"text")
        for named, change in (("disk.001", None), ("첫 조각 disk.001", b"1" * PART)):
            if change is not None:
                (self.base / "disk.001").write_bytes(change)
            with self.subTest(named):
                source = self.base / "disk.002"
                self.assertIn(named, identify_evidence(source).to_dict()["message"])
                with self.assertRaisesRegex(RunModeError, named):
                    prepare_run_input_root(source, input_kind=None, output_dir=self.base / "out")
        self.assertEqual(later_part_refusal(other), "")
        if native_e01_available():
            for number, data in enumerate(ewf_segments(bytes(2 * CHUNK), chunks_per_segment=1), start=1):
                (self.base / f"case.E{number:02d}").write_bytes(data)
            self.assertIn("첫 조각 case.E01", later_part_refusal(self.base / "case.E02"))
            self.assertEqual(later_part_refusal(self.base / "case.E01"), "")

    def test_the_run_report_and_the_problem_list_name_the_part(self) -> None:
        source = self.write(self.volume(), size=self.part, without=[2])
        with mock.patch("shutil.which", no_tools):
            summary = run_triage_mode(source, mode="recovery", output_dir=self.base / "out")
        self.assertIn("image-parts", [check["id"] for check in summary["silent_failure_detection"]["checks"]])
        self.assertTrue(any("disk.002" in item["message"] for item in summary_problem_items(summary)))
        report = (self.base / "out" / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        self.assertIn("disk.002", report)
        self.assertNotIn("전부 완료", report)


@unittest.skipUnless(native_e01_available(), "needs pyewf and an NTFS engine")
class EwfSetTests(SetCase):
    MEDIA = stamped(8 * CHUNK // SECTOR)

    def segments(self) -> list[bytes]:
        return ewf_segments(self.MEDIA, chunks_per_segment=2)

    def write_set(self, segments: Sequence[bytes | None]) -> Path:
        for old in self.base.glob("disk.E*"):
            old.unlink()
        for number, data in enumerate(segments, start=1):
            if data is not None:
                (self.base / f"disk.E{number:02d}").write_bytes(data)
        return self.base / "disk.E01"

    @staticmethod
    def damaged(segment: bytes, kind: bytes) -> bytes:
        """``segment`` with one changed byte in the descriptor of its first ``kind`` section."""
        offset = 13
        while segment[offset : offset + 16].rstrip(b"\0") != kind:
            offset = struct.unpack_from("<Q", segment, offset + 16)[0]
        return segment[: offset + 3] + bytes([segment[offset + 3] ^ 1]) + segment[offset + 4 :]

    def sectors(self, source: Path) -> tuple[dict[int, bytes], str]:
        """Every sector that can be read, by number."""
        found = {}
        with open_image_media(source) as (handle, _kind):
            for number in range(handle.get_media_size() // SECTOR):
                handle.seek(number * SECTOR)
                try:
                    found[number] = handle.read(SECTOR)
                except OSError:
                    continue
            return found, handle.parts_problem

    def test_no_sector_comes_from_another_place(self) -> None:
        one, two, three, four = self.segments()
        each = 2 * CHUNK // SECTOR
        cases = (
            ("whole set", [one, two, three, four], 4 * each, ""),
            ("middle missing", [one, None, three, four], each, "disk.E02"),
            ("last missing", [one, two, three], 3 * each, "disk.E04"),
            ("middle cut behind its tables", [one, two[:-76], three, four], 4 * each, ""),
            ("last cut", [one, two, three, four[: len(four) // 3]], 3 * each, "disk.E04"),
        )
        for name, segments, sectors, named in cases:
            with self.subTest(name):
                found, problem = self.sectors(self.write_set(segments))
                self.assertEqual([number for number, data in found.items() if data != self.MEDIA[number * SECTOR : (number + 1) * SECTOR]], [])
                self.assertEqual(sorted(found), list(range(sectors)))
                self.assertIn(named, problem)
                self.assertEqual(bool(problem), bool(named))

    def test_a_damaged_middle_segment_is_named_and_its_content_warned_of(self) -> None:
        one, two, three, four = self.segments()
        for name, changed in (("cut", two[: len(two) // 2]), ("damaged table", self.damaged(two, b"table"))):
            with self.subTest(name):
                self.write_set([one, changed, three, four])
                parts = ewf_image_parts(sorted(self.base.glob("disk.E*")))
                self.assertEqual(len(parts.readable), 4)
                self.assertRegex(parts.problem, r"disk\.E02.*내용이 틀릴 수 있습니다")

    @staticmethod
    def with_bad_checksum(segment: bytes, kind: bytes) -> bytes:
        """``segment`` with one changed byte in the checksum that closes the descriptor of its first ``kind`` section."""
        offset = 13
        while segment[offset : offset + 16].rstrip(b"\0") != kind:
            offset = struct.unpack_from("<Q", segment, offset + 16)[0]
        return segment[: offset + 75] + bytes([segment[offset + 75] ^ 1]) + segment[offset + 76 :]

    def test_damage_behind_the_tables_moves_nothing(self) -> None:
        segments = self.segments()
        for index, kind in ((0, b"table2"), (0, b"next"), (1, b"table2"), (1, b"next"), (3, b"digest"), (3, b"hash"), (3, b"done")):
            with self.subTest(segment=index + 1, kind=kind):
                changed = [self.with_bad_checksum(data, kind) if number == index else data for number, data in enumerate(segments)]
                found, problem = self.sectors(self.write_set(changed))
                self.assertEqual(b"".join(found[number] for number in sorted(found)), self.MEDIA)
                self.assertEqual(problem, "")
                self.assertIn(f"disk.E0{index + 1}", ewf_image_parts(sorted(self.base.glob("disk.E*"))).doubt)

    def test_renamed_files_are_read_in_the_order_they_state(self) -> None:
        one, two, three, four = self.segments()
        for name, files in (("exchanged", [one, three, two, four]), ("a number left out", [one, two, None, three, four])):
            with self.subTest(name):
                source = self.write_set(files)
                found, problem = self.sectors(source)
                self.assertEqual(b"".join(found[number] for number in sorted(found)), self.MEDIA)
                self.assertIn("조각 안에 적힌 번호", ewf_image_parts(sorted(self.base.glob("disk.E*"))).doubt)
                self.assertEqual(problem, "")

    def test_a_file_behind_the_last_segment_is_named(self) -> None:
        segments = self.segments()
        source = self.write_set([*segments, segments[1]])
        found, problem = self.sectors(source)
        self.assertEqual(b"".join(found[number] for number in sorted(found)), self.MEDIA)
        self.assertIn("같은 번호가 적힌 조각이 있습니다: disk.E02, disk.E05", problem)
        self.assertIn("조각이 더 있습니다: disk.E05", problem)

    def test_the_tools_that_say_nothing_about_a_gap_are_not_used(self) -> None:
        one, _two, three, four = self.segments()
        source = self.write_set([one, None, three, four])
        tools = SleuthKit()
        with self.assertRaisesRegex(E01ExtractionError, r"disk\.E02"):
            extract_e01_to_directory(source, self.base / "stage", engine="external", runner=tools, tool_resolver=tools.resolve)
        self.assertEqual({command[0] for command in tools.commands if command[1] not in ("--version", "-V")}, set())
        with mock.patch("rapidtriage.core.evidence.ewf.missing_e01_tools", return_value=[]), \
                mock.patch("rapidtriage.core.e01_native.native_e01_available", return_value=False):
            found = identify_evidence(source).to_dict()
        self.assertFalse(found["can_extract"])
        self.assertTrue(any("disk.E02" in warning for warning in found["warnings"]))

    def test_the_other_tools_copy_and_errors_come_with_the_warning(self) -> None:
        one, two, three, four = self.segments()
        listing = "Units are in 512-byte sectors\n002:  000:000   0000002048   0000206847   0000204800   NTFS / exFAT (0x07)\n"
        for name, segments, word in (("cut", [one, two[: len(two) // 2], three, four], "disk.E02"), ("one more", [one, two, three, four, two], "disk.E05")):
            source = self.write_set(segments)
            for failing in ("", "tsk_recover", "mmls"):

                def tool(command: list[str], failing: str = failing) -> subprocess.CompletedProcess[str]:
                    if command[0] in (failing, "fsstat") and command[1:] not in (["--version"], ["-V"]):
                        return subprocess.CompletedProcess(command, 1, "", "Cannot determine file system type")
                    return subprocess.CompletedProcess(command, 0, listing if command[0] == "mmls" else "", "")

                stage = self.base / f"{name}-{failing or 'read'}"
                with self.subTest(name, failing=failing):
                    options = {"engine": "external", "runner": tool, "tool_resolver": lambda name: None if name == "ewfmount" else name}
                    if failing:
                        with self.assertRaisesRegex(E01ExtractionError, word):
                            extract_e01_to_directory(source, stage, **options)
                        continue
                    result = extract_e01_to_directory(source, stage, **options)
                    self.assertIn(word, result.recovered_root_manifest["image_parts_problem"])
                    self.assertTrue(any("내용이 틀릴 수 있습니다" in text for text in result.warnings))
                    self.assertTrue(image_incomplete(result))

    def test_a_note_on_the_files_is_not_the_cause_of_a_damaged_image(self) -> None:
        image = mbr([(6, bytes(700 * SECTOR))])
        image += bytes(-len(image) % CHUNK)
        one, two, *rest = ewf_segments(image, chunks_per_segment=2)
        segments = self.write_set([two, one, *rest])
        for number, (start, end) in enumerate(((0, 100), (100, 380), (380, 500), (500, len(image) // SECTOR)), start=1):
            (self.base / f"disk.{number:03d}").write_bytes(image[start * SECTOR : end * SECTOR])
        for source in (segments, self.base / "disk.001"):
            with self.subTest(source.name), self.assertRaisesRegex(RunModeError, "확인할 수 없습니다.*증거에 파일이 없다는 뜻이 아닙니다"):
                self.assertTrue(image_parts(source).doubt)
                prepare_run_input_root(source, input_kind=None, output_dir=self.base / f"out{source.suffix}")

    def test_the_built_in_extraction_names_the_segment(self) -> None:
        volume = FatBuilder(16, 5000)
        volume.add(volume.root, "kept.bin", b"k" * 600)
        volume.add(volume.root, "long.bin", random.Random(4).randbytes(2000 * SECTOR))
        image = volume.image()
        segments = ewf_segments(image + bytes(-len(image) % CHUNK), chunks_per_segment=5)
        source = self.write_set([*segments[:2], None, *segments[3:]])
        result = extract_e01_to_directory(source, self.base / "stage", tool_resolver=no_tools)
        self.assertEqual([path.name for path in result.extract_dir.iterdir()], ["kept.bin"])
        self.assertIn("disk.E03", result.recovered_root_manifest["extraction_notes_ko"][0])
        self.assertTrue(e01_source_signature(source)["segments"][0]["incomplete_set"])

    def test_the_media_hash_is_not_given_for_a_part_of_the_media(self) -> None:
        one, two, three, four = self.segments()
        source = self.write_set([one, two[: len(two) // 2], three, four])
        media_hash = run_e01_streaming_hash(source_path=source, output_dir=self.base / "hash")["media"]
        self.assertEqual((media_hash["available"], media_hash["digests"]), (False, {}))
        self.assertIn("disk.E02", media_hash["reason"])


class StatedCauseTests(SetCase):
    def cause(self, source: Path) -> str:
        with self.assertRaises(RunModeError) as raised:
            run_triage_mode(source, mode="fraud", output_dir=self.base / "out")
        return explain_failure(raised.exception)["code"]

    def needs_reader(self, image: str) -> None:
        if image.endswith(".E01") and not native_e01_available():
            self.skipTest("needs pyewf and an NTFS engine")

    def test_a_run_that_fails_for_a_missing_or_cut_part_says_so(self) -> None:
        media = stamped(4 * CHUNK // SECTOR)
        (whole,), (part, _missing) = ewf_segments(media, chunks_per_segment=4), ewf_segments(media, chunks_per_segment=2)
        for name, data in (("whole", whole), ("cut", whole[: len(whole) * 2 // 3]), ("part", part)):
            (self.base / f"{name}.E01").write_bytes(data)
        self.write(stamped(450)).rename(self.base / "other.001")
        (self.base / "other.003").write_bytes(stamped(100))
        for name, code in (
            ("cut.E01", INCOMPLETE_IMAGE), ("part.E01", INCOMPLETE_IMAGE), ("other.001", INCOMPLETE_IMAGE), ("whole.E01", UNSUPPORTED_FILESYSTEM),
        ):
            with self.subTest(name), mock.patch("shutil.which", return_value=None):
                self.needs_reader(name)
                self.assertEqual(self.cause(self.base / name), code)

    def test_an_encrypted_volume_is_named_and_not_called_cut_or_ntfs(self) -> None:
        fat = FatBuilder(16, 5000)
        fat.add(fat.root, "memo.txt", b"synthetic")
        readable = fat.image()
        # WHY: format: such a boot sector ends like a partition table, with other bytes where the partitions would be.
        for name, start in (("BitLocker", b"\xeb\x58\x90-FVE-FS-"), ("LUKS", b"LUKS\xba\xbe")):
            volume = bytearray(random.Random(3).randbytes(len(readable) * 2))
            volume[: len(start)], volume[510:512] = start, b"\x55\xaa"
            table = bytearray(2048 * SECTOR)
            for slot, (first, data) in enumerate(((2048, readable), (2048 + len(readable) // SECTOR, volume))):
                table[446 + 16 * slot : 462 + 16 * slot] = struct.pack("<4xB3xII", 7, first, len(data) // SECTOR)
            table[510:512] = b"\x55\xaa"
            disk = bytes(table) + readable + bytes(volume)
            for image, data in (("volume.dd", bytes(volume)), ("disk.dd", disk), ("disk.E01", ewf_segments(disk + bytes(-len(disk) % CHUNK), chunks_per_segment=4096)[0])):
                with self.subTest(name, image=image), mock.patch("shutil.which", return_value=None):
                    self.needs_reader(image)
                    (self.base / image).write_bytes(data)
                    self.assertEqual(self.cause(self.base / image), ENCRYPTED_VOLUME)
            with mock.patch("shutil.which", return_value=None):
                summary = run_triage_mode(self.base / "disk.dd", mode="fraud", output_dir=self.base / f"out-{name}", e01_partition_start_sector=2048)
            self.assertIn(f"{name}(암호화)", build_case_report_markdown(run_summary=summary, case_payload={}, submission_manifest={}))


class EwfNameTests(unittest.TestCase):
    def test_the_list_of_names_and_their_numbers_agree(self) -> None:
        for first in (".E01", ".Ex01"):
            suffixes = list(ewf_segment_suffixes(first))
            wrong = [suffix for number, suffix in enumerate(suffixes, start=1) if ewf_segment_number(Path(f"a{suffix}")) != number]
            self.assertEqual(wrong[:3], [])

    def test_an_ewf_file_with_a_raw_name_is_a_whole_image(self) -> None:
        found = [Path("disk.raw")]
        self.assertEqual(ewf_image_parts(found).readable, tuple(found))

    def test_a_segment_that_cannot_be_opened_is_named(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            paths = [Path(folder) / f"disk.E{number:02d}" for number in (1, 2, 3)]
            for path, data in zip(paths, ewf_segments(bytes(3 * CHUNK), chunks_per_segment=1), strict=True):
                path.write_bytes(data)
            paths[1].unlink()
            paths[1].mkdir()
            parts = ewf_image_parts(paths)
        self.assertEqual(parts.readable, tuple(paths))
        self.assertIn("확인하지 못했습니다: disk.E02", parts.problem)


class NtfsAnalysisTests(SetCase):
    def disk(self) -> bytes:
        image = self.base / "whole.raw"
        ntfs_volume_gen.build_disk_image(image, bulk_files=5, bulk_dirs=1)
        data = image.read_bytes()
        image.unlink()
        return data

    def test_every_part_of_a_whole_set_is_given_to_sleuth_kit(self) -> None:
        data = self.disk()
        source = self.write(data, size=(len(data) // 3 // SECTOR + 1) * SECTOR)
        commands: list[list[str]] = []

        def tool(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
            commands.append([str(part) for part in command])
            return subprocess.CompletedProcess(command, 0, "002:  000   0000002048   0000099999   0000097952   Basic data partition\n", "")

        def stream(command: Sequence[str], path: Path) -> subprocess.CompletedProcess[bytes]:
            commands.append([str(part) for part in command])
            path.write_bytes(b"x" * 600)
            return subprocess.CompletedProcess(command, 0, b"", b"")

        extract_ntfs_metadata(source, self.base / "meta", runner=tool, stream_runner=stream, tool_resolver=lambda name: name)
        parts = [str(self.base / f"disk.00{number}") for number in (1, 2, 3)]
        self.assertEqual({command[0] for command in commands}, {"mmls", "fls", "icat"})
        for command in commands:
            self.assertEqual([part for part in command if part in parts], parts, command)

    def test_a_partition_behind_the_first_part_is_recognized(self) -> None:
        data = self.disk()
        start = data.index(b"NTFS    ") - 3
        source = self.write(data, size=start // 2)
        self.assertTrue(partition_has_ntfs_oem_id(source, start))

    def test_a_gap_is_read_with_the_built_in_reader_and_said(self) -> None:
        data = self.disk()
        size = (len(data) // 3 // SECTOR + 1) * SECTOR
        source = self.write(data.ljust(5 * size, b"\0"), size=size, without=[4])

        def unused(*_args: object) -> None:
            raise AssertionError("Sleuth Kit was given an incomplete set")

        manifest = extract_ntfs_metadata(
            source, self.base / "meta", runner=unused, stream_runner=unused, tool_resolver=lambda name: name
        )
        self.assertIn("disk.004", manifest["image_parts_problem"])
        self.assertIn("logfile", manifest["outputs"])
        with open_unallocated_image(source, work_dir=self.base / "work", stream_runner=unused, tool_resolver=lambda name: name) as image:
            self.assertIn("disk.004", image.parts_problem)
        with self.assertRaisesRegex(NtfsUnallocError, r"disk\.002"):
            (self.base / "disk.002").unlink()
            with open_unallocated_image(source, work_dir=self.base / "work", stream_runner=unused, tool_resolver=lambda name: name):
                self.fail("the $Bitmap is in the missing part")


class OtherSetTests(SetCase):
    def test_a_missing_file_of_a_split_wim_is_named(self) -> None:
        for number, name in ((1, "install.swm"), (3, "install3.swm")):
            (self.base / name).write_bytes(b"MSWIM\0\0\0".ljust(40, b"\0") + struct.pack("<HH", number, 3) + bytes(200))

        def seven_zip(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
            target = next((part[2:] for part in command if part.startswith("-o")), "")
            if target:
                (Path(target) / "a.txt").write_bytes(b"a")
            return subprocess.CompletedProcess(command, 0, "7-Zip", "")

        for name in ("install.swm", "install3.swm"):
            with self.subTest(name):
                result = extract_archive_image_to_directory(
                    self.base / name, self.base / f"stage-{name}", runner=seven_zip, tool_resolver=lambda tool: tool if tool == "7z" else None
                )
                self.assertEqual(len(result.extraction_notes), 1)
                self.assertIn("install2.swm.", result.extraction_notes[0])

    def test_a_flat_extent_shorter_than_its_descriptor_is_named(self) -> None:
        disk = self.base / "vm.vmdk"
        disk.write_text('# Disk DescriptorFile\nversion=1\nRW 20 FLAT "vm-f001.vmdk" 0\nRW 20 FLAT "vm-f002.vmdk" 4\n', encoding="ascii")
        for name, sectors in (("vm-f001.vmdk", 20), ("vm-f002.vmdk", 24)):
            (self.base / name).write_bytes(bytes(sectors * SECTOR))
        self.assertEqual(disk_references(disk).short_note(), "")
        (self.base / "vm-f002.vmdk").write_bytes(bytes(20 * SECTOR))
        note = disk_references(disk).short_note()
        self.assertIn("vm-f002.vmdk(10,240바이트, 설명에는 12,288바이트)", note)
        self.assertNotIn("vm-f001.vmdk", note)


if __name__ == "__main__":
    unittest.main()
