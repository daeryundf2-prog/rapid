"""A whole RAW image reads the same however it was cut into files; a cut file is named, or its place is said to be open."""

from __future__ import annotations

import random
import tempfile
import unittest
from collections.abc import Sequence
from functools import cache
from pathlib import Path
from unittest import mock

from rapidtriage.core.disk_image import (
    DiskImageExtractionError,
    extract_raw_image_to_directory,
)
from rapidtriage.core.e01_native import NativeImageError, open_image_media
from rapidtriage.core.image_parts import raw_image_parts
from rapidtriage.core.run import RunModeError
from rapidtriage.core.run.input_preparation import prepare_run_input_root
from tests import ntfs_volume_gen
from tests.fat_volume_gen import ExfatBuilder, FatBuilder, mbr
from tests.test_incomplete_image_sets import SleuthKit, no_tools

SECTOR, KIB, MIB = 512, 1 << 10, 1 << 20
IN_PLACE, OPEN, STOPPED = "read", "read, place open", "stopped at a part"

LAYOUTS: dict[str, list[int]] = {
    "equal": [2 * MIB] * 20,
    "equal, two parts and a rest": [4 * MIB] * 2,
    "4 MiB and a rest": [4 * MIB],
    "larger first of two": [6 * MIB],
    "smaller first of two": [3 * MIB],
    "3, 2, 1 MiB and a rest": [3 * MIB, 2 * MIB, MIB],
    "1, 2, 1.5 MiB and a rest": [MIB, 2 * MIB, 3 * MIB // 2],
    "2, 2, 3 MiB and a rest": [2 * MIB, 2 * MIB, 3 * MIB],
    "2, 2, 1, 2 MiB and a rest": [2 * MIB, 2 * MIB, MIB, 2 * MIB],
    "no whole sectors": [3 * MIB + 7, MIB - 1, 2 * MIB + 100],
}


def cut(image: bytes, sizes: Sequence[int]) -> list[bytes]:
    parts, start = [], 0
    for size in sizes:
        if start + size < len(image):
            parts.append(image[start : start + size])
            start += size
    return [*parts, image[start:]]


def layouts(image: bytes) -> dict[str, list[bytes]]:
    third = len(image) // 3
    return {
        **{name: cut(image, sizes) for name, sizes in LAYOUTS.items()},
        "tiny last part": [image[:-700], image[-700:]],
        "tiny last of three": cut(image, [(len(image) - 100) // 2] * 2),
        "split -n 3": cut(image, [third, third]),
        "split -n 2": cut(image, [len(image) // 2]),
    }


@cache
def images() -> dict[str, bytes]:
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "disk.raw"
        ntfs_volume_gen.build_disk_image(path)
        ntfs = path.read_bytes()
    start = ntfs_volume_gen.PARTITION_SECTOR * SECTOR
    # WHY: format: an NTFS volume keeps a second boot sector in its last sector, which the generator leaves empty.
    ntfs = ntfs[:-SECTOR] + ntfs[start : start + SECTOR]
    fat, exfat = FatBuilder(16, 5000, per_cluster=4), ExfatBuilder(2300)
    for volume, size in ((fat, 700_000), (exfat, 700_000)):
        noise = random.Random(5)
        for number in range(12):
            folder = volume.mkdir(volume.root, f"dir{number}")
            volume.add(folder, f"file{number}.pdf", b"%PDF-" + noise.randbytes(size))
    # WHY: evidence: photos start at many places of a camera card, so in a moved part one can start where another is recorded.
    card, noise = FatBuilder(16, 5000, per_cluster=4), random.Random(8)
    photos = card.mkdir(card.root, "DCIM", clusters=20)
    for number in range(150):
        card.add(photos, f"IMG{number}.JPG", b"\xff\xd8\xff" + noise.randbytes(noise.randrange(1_000, 120_000)))
    free = bytes(MIB)
    return {
        "NTFS disk": ntfs,
        "NTFS disk with free space behind": ntfs + free,
        "FAT16 volume": fat.image(),
        "FAT16 disk with free space behind": mbr([(6, fat.image())]) + free,
        "camera card with free space behind": mbr([(6, card.image())]) + free,
        "exFAT disk with free space behind": mbr([(7, exfat.image())]) + free,
        "nothing known": random.Random(1).randbytes(9 * MIB),
    }


class LayoutCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()

    def write(self, parts: Sequence[bytes]) -> Path:
        for old in self.base.glob("disk.*"):
            old.unlink()
        for number, part in enumerate(parts, start=1):
            (self.base / f"disk.{number:03d}").write_bytes(part)
        return self.base / "disk.001"

    def read(self, source: Path) -> tuple[bytes, str]:
        try:
            with open_image_media(source) as (handle, _kind):
                return handle.read(), handle.parts_problem
        except NativeImageError as exc:
            return b"", str(exc)


class WholeImageTests(LayoutCase):
    def test_every_layout_of_a_whole_image(self) -> None:
        """The table: every whole image is read whole, without a word where its volumes prove it."""
        # WHY: evidence: a photo or an exFAT folder does not name its place, and a loss as long as the free space behind leaves the end the same.
        unproven = ("camera card with free space behind", "exFAT disk with free space behind", "nothing known")
        uneven = ("4 MiB and a rest", "larger first of two", "smaller first of two", "3, 2, 1 MiB and a rest", "1, 2, 1.5 MiB and a rest", "2, 2, 3 MiB and a rest", "no whole sectors")
        # WHY: evidence: one part smaller than its equal neighbours looks like a cut copy, and nothing in these images says otherwise.
        expected = {
            **{(kind, name): OPEN for kind in unproven for name in uneven}, ("nothing known", "tiny last part"): OPEN,
            **{(kind, "2, 2, 1, 2 MiB and a rest"): STOPPED for kind in unproven},
        }
        table = {}
        for kind, image in images().items():
            for name, parts in layouts(image).items():
                read, problem = self.read(self.write(parts))
                table[kind, name] = (IN_PLACE if not problem else OPEN) if read == image else STOPPED
                self.assertTrue(image.startswith(read), (kind, name))
                self.assertEqual(bool(problem), table[kind, name] != IN_PLACE, (kind, name))
        self.assertEqual({case: found for case, found in table.items() if found != IN_PLACE}, expected)

    def test_a_cut_part_gives_no_bytes_from_another_place_without_a_word(self) -> None:
        silent = []
        for kind, image in images().items():
            for name, parts in layouts(image).items():
                for index in range(len(parts) - 1):
                    for lost in (1, SECTOR, 4 * KIB, 64 * KIB, MIB - 1, MIB):
                        whole = [part[:-lost] if number == index else part for number, part in enumerate(parts)]
                        read, problem = self.read(self.write(whole))
                        if not image.startswith(read) and not problem:
                            silent.append((kind, name, index, lost))
        # WHY: format: the third of the parts 2, 2, 3 MiB is as long as the others without its last MiB, so only a record that moved can tell.
        same_sizes = {(kind, "2, 2, 3 MiB and a rest", 2, MIB) for kind in images() if kind.startswith(("camera", "exFAT", "nothing"))}
        self.assertEqual(set(silent) - same_sizes, set())

    def test_a_cut_first_part_stops_the_reading_when_the_image_shows_it(self) -> None:
        for kind, image in images().items():
            if kind == "nothing known" or kind.startswith(("exFAT", "camera")):
                continue
            for name in ("4 MiB and a rest", "larger first of two", "3, 2, 1 MiB and a rest"):
                with self.subTest(kind, layout=name):
                    first, *rest = layouts(image)[name]
                    read, problem = self.read(self.write([first[: -64 * KIB], *rest]))
                    self.assertEqual(read, first[: -64 * KIB])
                    self.assertIn("확정할 수 없습니다", problem)

    def test_a_last_part_that_is_cut_does_not_hide_the_others(self) -> None:
        image = images()["FAT16 volume"]
        parts = layouts(image)["4 MiB and a rest"]
        read, _problem = self.read(self.write([parts[0], parts[1][: -64 * KIB]]))
        self.assertEqual(read, image[: -64 * KIB])


class ExtractionTests(LayoutCase):
    def files(self, source: Path, name: str) -> dict[str, bytes]:
        folder = extract_raw_image_to_directory(source, self.base / name, tool_resolver=no_tools).extract_dir
        return {path.relative_to(folder).as_posix(): path.read_bytes() for path in folder.rglob("*") if path.is_file()}

    def test_the_same_files_come_out_of_a_split_image(self) -> None:
        for kind in ("NTFS disk", "FAT16 disk with free space behind"):
            image = images()[kind]
            whole = self.files(self.write([image]), f"whole-{kind}")
            self.assertGreater(len(whole), 10)
            for name in ("4 MiB and a rest", "3, 2, 1 MiB and a rest", "tiny last part"):
                with self.subTest(kind, layout=name):
                    self.assertEqual(self.files(self.write(layouts(image)[name]), f"{kind}-{name}"), whole)

    def test_a_gap_before_the_file_table_is_not_called_damage(self) -> None:
        parts = layouts(images()["NTFS disk"])["equal"]
        for name, missing in (("disk.002", 2), ("disk.003", 3)):
            with self.subTest(name):
                source = self.write(parts)
                (self.base / name).unlink()
                self.assertEqual(len(raw_image_parts(sorted(self.base.glob("disk.*"))).readable), missing - 1)
                with self.assertRaisesRegex(RunModeError, name) as caught, mock.patch("shutil.which", no_tools):
                    prepare_run_input_root(source, input_kind=None, output_dir=self.base / f"out-{missing}")
                self.assertNotIn("손상되었습니다. 이 이미지는", str(caught.exception))
                self.assertNotIn("이미지의 해시를 확인하고", str(caught.exception))

    def test_sleuth_kit_that_reads_nothing_names_the_part(self) -> None:
        class Failing(SleuthKit):
            def __call__(self, command):  # type: ignore[no-untyped-def]
                result = super().__call__(command)
                result.returncode = 1
                return result

        tools = Failing()
        source = self.write(layouts(images()["NTFS disk"])["equal"])
        (self.base / "disk.004").unlink()
        with self.assertRaisesRegex(DiskImageExtractionError, r"disk\.004.*tsk_recover failed"):
            extract_raw_image_to_directory(source, self.base / "stage", runner=tools, tool_resolver=tools.resolve)


if __name__ == "__main__":
    unittest.main()
