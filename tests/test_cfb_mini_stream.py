"""Streams below the mini stream cutoff of a compound file ([MS-CFB] §2.2, §2.4, §2.6.1)."""

from __future__ import annotations

import hashlib
import struct
import unittest

from rapidtriage.artifacts.windows.recent_files.cfb import (
    parse_ole_compound_streams,
    read_cfb_mini_chain,
)
from tests.windows_artifact_fixtures import cfb_directory_entry

FREESECT, ENDOFCHAIN, FATSECT = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD
MINI_SECTOR = 64


def compound_file(streams: list[tuple[str, bytes, list[int]]]) -> bytes:
    """Version 3 file: sector 0 FAT, 1 directory, 2 mini FAT, 3 and 5 the mini stream, 4 an unrelated sector.

    ``streams`` gives each stream its mini sectors in chain order. The mini stream itself is fragmented
    (sector 3 then 5), as after an edit.
    """
    mini_fat = [FREESECT] * 128
    mini_stream = bytearray(b"\xee" * 1024)
    directory = cfb_directory_entry("Root Entry", 5, child_id=1, start_sector=3, stream_size=1024)
    for number, (name, data, chain) in enumerate(streams, start=1):
        for index, sector in enumerate(chain):
            piece = data[index * MINI_SECTOR : (index + 1) * MINI_SECTOR]
            mini_stream[sector * MINI_SECTOR : sector * MINI_SECTOR + len(piece)] = piece
            mini_fat[sector] = chain[index + 1] if index + 1 < len(chain) else ENDOFCHAIN
        right = number + 1 if number < len(streams) else FREESECT
        directory += cfb_directory_entry(name, 2, right_id=right, start_sector=chain[0], stream_size=len(data))
    fat = [FATSECT, ENDOFCHAIN, ENDOFCHAIN, 5, ENDOFCHAIN, ENDOFCHAIN] + [FREESECT] * 122
    header = bytearray(512)
    header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<HHHHH", header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<II", header, 44, 1, 1)
    struct.pack_into("<IIIII", header, 56, 4096, 2, 1, ENDOFCHAIN, 0)
    struct.pack_into("<109I", header, 76, 0, *[FREESECT] * 108)
    sectors = [struct.pack("<128I", *fat), directory.ljust(512, b"\x00"), struct.pack("<128I", *mini_fat)]
    return bytes(header) + b"".join(sectors) + bytes(mini_stream[:512]) + b"UNRELATED REGULAR SECTOR".ljust(512, b"#") + bytes(mini_stream[512:])


class MiniStreamTests(unittest.TestCase):
    def test_fragmented_mini_chains_are_joined_in_chain_order(self) -> None:
        first = bytes(range(200))
        second = b"second stream, one mini sector exactly".ljust(MINI_SECTOR, b".")
        streams = parse_ole_compound_streams(compound_file([("DestList", first, [9, 2, 14, 1]), ("1a", second, [3])]))
        self.assertEqual([(stream["name"], stream["data"]) for stream in streams], [("DestList", first), ("1a", second)])
        for stream, data in zip(streams, (first, second)):
            self.assertEqual(
                (stream["size"], stream["sha256"], stream["sha256_scope"]), (len(data), hashlib.sha256(data).hexdigest(), "full-stream")
            )


    def test_broken_mini_chain_hashes_only_the_bytes_it_reached(self) -> None:
        """[MS-CFB] §2.4: the stream's chain is in the mini FAT; the regular sector of the same number is another stream's."""
        data = bytes(range(200))
        blob = bytearray(compound_file([("DestList", data, [4, 2, 7, 1])]))
        struct.pack_into("<I", blob, 512 * 3 + 4 * 2, FREESECT)
        (stream,) = parse_ole_compound_streams(bytes(blob))
        self.assertEqual((stream["data"], stream["hashed_bytes"], stream["sha256"]), (data[:128], 128, ""))
        self.assertEqual(
            (stream["sha256_scope"], stream["readable_prefix_sha256"]), ("readable-prefix-only", hashlib.sha256(data[:128]).hexdigest())
        )

    def test_lost_mini_stream_does_not_yield_a_regular_sector(self) -> None:
        """[MS-CFB] §2.6.3: a stream below the cutoff is in the mini stream, never in the regular sector of that number."""
        for name, offset in (("mini stream start", 512 * 2 + 116), ("mini FAT start", 0x3C)):
            blob = bytearray(compound_file([("DestList", bytes(range(200)), [4, 2, 7, 1])]))
            struct.pack_into("<I", blob, offset, ENDOFCHAIN)
            with self.subTest(lost=name):
                (stream,) = parse_ole_compound_streams(bytes(blob))
                self.assertEqual((stream["data"], stream["size"], stream["sha256"], stream["hashed_bytes"]), (b"", 200, "", 0))

    def test_high_size_bits_of_a_version_3_file_are_ignored(self) -> None:
        """[MS-CFB] §2.6.1, Stream Size: older version 3 writers did not initialize the most significant 32 bits."""
        data = bytes(range(200))
        blob = bytearray(compound_file([("DestList", data, [4, 2, 7, 1])]))
        struct.pack_into("<I", blob, 512 * 2 + 128 + 124, 1)
        (stream,) = parse_ole_compound_streams(bytes(blob))
        self.assertEqual((stream["data"], stream["size"], stream["sha256_scope"]), (data, 200, "full-stream"))


    def test_bytes_behind_the_mini_stream_belong_to_no_stream(self) -> None:
        """[MS-CFB] 2.6.2: the size of the root entry is the size of the mini stream, not of its last sector."""
        inside, behind = b"i" * MINI_SECTOR, b"b" * MINI_SECTOR
        blob = bytearray(compound_file([("1", inside, [0]), ("2", behind, [1])]))
        struct.pack_into("<Q", blob, 512 * 2 + 120, MINI_SECTOR)
        first, second = parse_ole_compound_streams(bytes(blob))
        self.assertEqual((first["data"], first["sha256_scope"]), (inside, "full-stream"))
        self.assertEqual((second["data"], second["sha256"], second["sha256_scope"]), (b"", "", "readable-prefix-only"))


class MiniChainTests(unittest.TestCase):
    STREAM = b"".join(bytes([value]) * MINI_SECTOR for value in b"ABCD")

    def test_chain_is_cut_to_the_directory_size(self) -> None:
        mini_fat = [ENDOFCHAIN, 3, FREESECT, 0]
        self.assertEqual(read_cfb_mini_chain(self.STREAM, mini_fat, 1, MINI_SECTOR, 130), b"B" * 64 + b"D" * 64 + b"A" * 2)

    def test_damaged_chains_end_with_the_bytes_that_were_reachable(self) -> None:
        cases = {
            "free sector": ([FREESECT, 2, FREESECT, FREESECT], b"B" * 64 + b"C" * 64),
            "outside the mini FAT": ([FREESECT, 77, FREESECT, FREESECT], b"B" * 64),
            "loop": ([FREESECT, 2, 1, FREESECT], b"B" * 64 + b"C" * 64),
        }
        for name, (mini_fat, expected) in cases.items():
            with self.subTest(name=name):
                self.assertEqual(read_cfb_mini_chain(self.STREAM, mini_fat, 1, MINI_SECTOR, 200), expected)

    def test_mini_stream_shorter_than_its_mini_fat(self) -> None:
        self.assertEqual(read_cfb_mini_chain(self.STREAM[:100], [1, 2, ENDOFCHAIN], 0, MINI_SECTOR, 192), b"A" * 64 + b"B" * 36)
        self.assertEqual(read_cfb_mini_chain(self.STREAM[:128], [3, ENDOFCHAIN, ENDOFCHAIN, 1], 0, MINI_SECTOR, 192), b"A" * 64)

    def test_stream_without_a_start_sector_is_empty(self) -> None:
        """[MS-CFB] §2.6.1: an empty stream has ENDOFCHAIN as its starting sector."""
        self.assertEqual(read_cfb_mini_chain(self.STREAM, [ENDOFCHAIN], ENDOFCHAIN, MINI_SECTOR, 64), b"")


if __name__ == "__main__":
    unittest.main()
