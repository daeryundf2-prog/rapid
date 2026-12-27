"""No check of an E01 set leaves out a chunk that libewf, given every file, reads at its place; and none comes from another place."""

from __future__ import annotations

import random
import struct
import tempfile
import unittest
from collections.abc import Iterator, Sequence
from pathlib import Path
from unittest import mock

from rapidtriage.core.e01.segments import discover_e01_segments
from rapidtriage.core.e01_hash import compute_ewf_media_hash
from rapidtriage.core.e01_native.media import pyewf
from rapidtriage.core.evidence import identify_evidence
from rapidtriage.core.image_parts import ewf_image_parts, ewf_segment_suffixes
from tests import ewf_writer
from tests.ewf_writer import CHUNK, ewf_segments, ex01_file

CHUNKS = 8
DESCRIPTOR = 76


def media(chunks: int = CHUNKS) -> bytes:
    return random.Random(chunks).randbytes(chunks * CHUNK)


def descriptors(segment: bytes) -> Iterator[tuple[int, bytes]]:
    offset = 13
    while True:
        kind = segment[offset : offset + 16].rstrip(b"\0")
        yield offset, kind
        if kind in (b"next", b"done"):
            return
        offset = struct.unpack_from("<Q", segment, offset + 16)[0]


@unittest.skipIf(pyewf is None, "needs pyewf")
class SetTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.media = media()

    def write(self, segments: Sequence[bytes], suffixes: Sequence[str] | None = None) -> list[Path]:
        for old in self.base.iterdir():
            old.unlink()
        paths = [self.base / f"disk{suffix}" for _data, suffix in zip(segments, suffixes or ewf_segment_suffixes(".E01"))]
        for path, data in zip(paths, segments, strict=True):
            path.write_bytes(data)
        return paths

    def chunks(self, paths: Sequence[Path], image: bytes) -> tuple[set[int], set[int]]:
        """The chunks that libewf reads from ``paths`` as they are in ``image``, and those it gives other bytes for."""
        handle, right, wrong = pyewf.handle(), set(), set()
        try:
            handle.open([str(path) for path in paths])
            for number in range(min(len(image), handle.get_media_size()) // CHUNK):
                handle.seek(number * CHUNK)
                try:
                    data = handle.read(CHUNK)
                except OSError:
                    continue
                (right if data == image[number * CHUNK : (number + 1) * CHUNK] else wrong).add(number)
        except OSError:
            pass
        finally:
            handle.close()
        return right, wrong

    def assertNothingLess(self, paths: Sequence[Path], image: bytes) -> None:
        parts = ewf_image_parts(discover_e01_segments(paths[0]))
        all_files, _wrong = self.chunks(paths, image)
        read, wrong = self.chunks(parts.readable, image)
        self.assertLessEqual(all_files, read)
        self.assertEqual(wrong, set())

    def test_any_damaged_byte_of_a_section_descriptor(self) -> None:
        chance = random.Random(5)
        for per_table in (1, 2):
            with mock.patch.object(ewf_writer, "CHUNKS_PER_TABLE", per_table):
                segments = ewf_segments(self.media, chunks_per_segment=2, read_errors=[(3, 2)])
            places = [(number, offset + byte) for number, data in enumerate(segments) for offset, _kind in descriptors(data) for byte in range(DESCRIPTOR)]
            for number, at in chance.sample(places, 250):
                damaged = bytearray(segments[number])
                damaged[at] ^= 1 << chance.randrange(8)
                with self.subTest(per_table=per_table, segment=number + 1, at=at):
                    self.assertNothingLess(self.write([bytes(damaged) if index == number else data for index, data in enumerate(segments)]), self.media)

    def test_a_segment_cut_at_any_place(self) -> None:
        chance = random.Random(6)
        segments = ewf_segments(self.media, chunks_per_segment=2)
        for _ in range(60):
            number = chance.randrange(4)
            length = chance.choice((len(segments[number]) - chance.randrange(1, 400), chance.randrange(20, len(segments[number]))))
            with self.subTest(segment=number + 1, length=length):
                self.assertNothingLess(self.write([data[:length] if index == number else data for index, data in enumerate(segments)]), self.media)

    def test_names(self) -> None:
        segments = ewf_segments(self.media, chunks_per_segment=2)
        for suffixes, order in (
            ([".E01", ".E02", ".E03", ".E04"], (0, 1, 2, 3)), ([".e01", ".E02", ".e03", ".E04"], (0, 1, 2, 3)),
            ([".E01", ".E02", ".E03", ".E04"], (0, 2, 1, 3)), ([".E01", ".E02", ".E03", ".E04"], (3, 2, 1, 0)), ([".E01", ".E03", ".E04", ".E07"], (0, 1, 2, 3)),
        ):
            with self.subTest(suffixes=suffixes, order=order):
                paths = self.write([segments[number] for number in order], suffixes)
                parts = ewf_image_parts(discover_e01_segments(paths[0]))
                self.assertEqual(self.chunks(parts.readable, self.media), (set(range(CHUNKS)), set()))
                self.assertEqual((parts.problem, bool(parts.doubt)), ("", order != (0, 1, 2, 3) or ".E07" in suffixes))
                self.assertTrue(compute_ewf_media_hash(tuple(paths))["available"])
                self.assertTrue(identify_evidence(paths[0]).to_dict()["can_extract"])

    def test_whole_sets_say_nothing(self) -> None:
        many = media(103)
        cases = {
            "one file": (ewf_segments(self.media), None, self.media), "tiny last file": (ewf_segments(self.media, chunks_per_segment=7), None, self.media),
            "past .E99": (ewf_segments(many, chunks_per_segment=1), None, many), "Ex01": ([ex01_file(self.media)], [".Ex01"], self.media),
        }
        for name, (segments, suffixes, image) in cases.items():
            with self.subTest(name):
                paths = self.write(segments, suffixes)
                parts = ewf_image_parts(discover_e01_segments(paths[0]))
                self.assertEqual((parts.readable, parts.problem, parts.doubt), (tuple(paths), "", ""))
                self.assertEqual(self.chunks(parts.readable, image), (set(range(len(image) // CHUNK)), set()))

    def test_a_check_that_fails_leaves_every_file_in(self) -> None:
        paths = self.write(ewf_segments(self.media, chunks_per_segment=2))
        for failure in (OSError("x"), ValueError("x"), MemoryError()):
            with self.subTest(type(failure).__name__), mock.patch("rapidtriage.core.image_parts._ewf_segment", side_effect=failure), self.assertLogs("rapidtriage", "WARNING"):
                parts = ewf_image_parts(paths)
            self.assertEqual((parts.readable, parts.fault), (tuple(paths), ""))
            self.assertIn("확인하지 못했습니다", parts.problem)


if __name__ == "__main__":
    unittest.main()
