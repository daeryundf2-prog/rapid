"""Registry value data cells: ordinary, inline and big data.

Layout: M. Suhanov, "Windows registry file format specification", sections "Key value", "Big data" and "Cell".
Both readers (Python and, when built, the Rust extension) must return the same evidence.
"""

from __future__ import annotations

import struct
import unittest

from rapidtriage.artifacts.windows.registry.hive import (
    NativeRegistryHive,
    RustRegistryHive,
)
from rapidtriage.artifacts.windows.registry_engine import load_registry_extension
from tests.registry_hive_gen import (
    BIG_DATA_SEGMENT,
    REG_BINARY,
    GenKey,
    GenValue,
    RegfBuilder,
)

FIRST_HBIN = 4096


def engines() -> list[tuple[str, object]]:
    native = load_registry_extension()[0]
    readers: list[tuple[str, object]] = [("python", NativeRegistryHive)]
    if native is not None:
        readers.append(("rust", lambda blob: RustRegistryHive(blob, native=native)))
    return readers


def payload(size: int) -> bytes:
    """Position-dependent bytes, so a wrong segment order or boundary changes the result."""
    return b"".join(struct.pack("<I", number) for number in range(size // 4 + 1))[:size]


def hive_with(data: bytes, *, minor_version: int = 5) -> bytearray:
    root = GenKey("ROOT", values=[GenValue("v", REG_BINARY, data)])
    return bytearray(RegfBuilder(minor_version=minor_version).build(root))


def u32(blob: bytes, offset: int) -> int:
    return struct.unpack_from("<I", blob, offset)[0]


class Cells:
    """Cell offsets of the big-data value of ``hive_with``, read from the bytes themselves."""

    def __init__(self, blob: bytes) -> None:
        vk = blob.index(b"vk\x01\x00", FIRST_HBIN)
        self.record = u32(blob, vk + 8)
        assert blob[FIRST_HBIN + self.record + 4 :][:2] == b"db"
        self.segment_list = u32(blob, FIRST_HBIN + self.record + 8)
        count = struct.unpack_from("<H", blob, FIRST_HBIN + self.record + 6)[0]
        self.segments = [u32(blob, FIRST_HBIN + self.segment_list + 4 + 4 * index) for index in range(count)]


def set_free(blob: bytearray, cell: int) -> None:
    size = struct.unpack_from("<i", blob, FIRST_HBIN + cell)[0]
    struct.pack_into("<i", blob, FIRST_HBIN + cell, abs(size))


class RegistryValueDataTests(unittest.TestCase):
    def assert_data(self, actual: bytes, expected: bytes) -> None:
        """Equality of large values; ``assertEqual`` would build a diff that takes minutes and gigabytes."""
        if actual != expected:
            position = next((index for index, pair in enumerate(zip(actual, expected)) if pair[0] != pair[1]), min(len(actual), len(expected)))
            self.fail(f"{len(actual)} bytes instead of {len(expected)}, first difference at {position}")

    def read(self, blob: bytes, reader: object) -> tuple[bytes, object, dict[str, int]]:
        hive = reader(bytes(blob))
        value = hive.value(hive.root, "v")
        return hive.value_bytes(value), hive.value_data_allocated(value), dict(hive.errors)

    def test_big_data_segments_are_joined_without_their_padding(self) -> None:
        """Data above 16344 bytes is split into segments of 16344 bytes; the last one holds the rest."""
        for size in (BIG_DATA_SEGMENT, BIG_DATA_SEGMENT + 1, 2 * BIG_DATA_SEGMENT, 2 * BIG_DATA_SEGMENT + 5):
            blob = hive_with(payload(size))
            for name, reader in engines():
                with self.subTest(size=size, engine=name):
                    data, allocated, errors = self.read(blob, reader)
                    self.assert_data(data, payload(size))
                    self.assertEqual((allocated, errors), (True, {}))

    def test_a_value_that_fills_one_segment_is_plain_data(self) -> None:
        """16344 bytes still fit one cell: a leading "db" is then part of the value, not a big data record."""
        plain = b"db\x02\x00" + payload(BIG_DATA_SEGMENT - 4)
        for name, reader in engines():
            with self.subTest(engine=name):
                self.assert_data(self.read(hive_with(plain), reader)[0], plain)

    def test_hives_before_version_1_4_store_large_data_in_one_cell(self) -> None:
        """Big data records exist since minor version 4: a 1.3 value starting with "db" is plain data."""
        data = b"db\x02\x00" + payload(20_000)
        blob = hive_with(data, minor_version=3)
        for name, reader in engines():
            with self.subTest(engine=name):
                actual, allocated, errors = self.read(blob, reader)
                self.assert_data(actual, data)
                self.assertEqual((allocated, errors), (True, {}))

    def test_a_lost_segment_ends_the_value_and_is_counted(self) -> None:
        """Bytes after a missing segment must not be moved up as if they followed the first one."""
        blob = hive_with(payload(2 * BIG_DATA_SEGMENT + 100))
        cells = Cells(blob)
        struct.pack_into("<I", blob, FIRST_HBIN + cells.segment_list + 8, 0x7FFFFFF8)
        for name, reader in engines():
            with self.subTest(engine=name):
                data, allocated, errors = self.read(blob, reader)
                self.assert_data(data, payload(BIG_DATA_SEGMENT))
                self.assertEqual((allocated, errors["big-data-segment-missing"]), (None, 1))

    def test_a_freed_cell_anywhere_in_the_big_data_chain_is_reported(self) -> None:
        """A positive cell size marks a free cell; its bytes may already be reused."""
        original = hive_with(payload(2 * BIG_DATA_SEGMENT + 100))
        cells = Cells(original)
        for part, cell in (("record", cells.record), ("list", cells.segment_list), ("first", cells.segments[0]), ("last", cells.segments[-1])):
            blob = bytearray(original)
            set_free(blob, cell)
            for name, reader in engines():
                with self.subTest(freed=part, engine=name):
                    self.assertIs(self.read(blob, reader)[1], False)

    def test_inline_data_has_no_cell(self) -> None:
        """Bit 31 of the size: up to 4 bytes live in the data offset field, first byte first."""
        for data in (b"\x01\x02\x03\x04", b"\xaa\xbb"):
            for name, reader in engines():
                with self.subTest(data=data, engine=name):
                    self.assertEqual(self.read(hive_with(data), reader), (data, None, {}))

    def test_ordinary_data_cell_state_and_bad_offsets(self) -> None:
        original = hive_with(payload(40))
        vk = original.index(b"vk\x01\x00", FIRST_HBIN)
        freed = bytearray(original)
        set_free(freed, u32(original, vk + 8))
        misaligned, outside = bytearray(original), bytearray(original)
        struct.pack_into("<I", misaligned, vk + 8, u32(original, vk + 8) + 4)
        struct.pack_into("<I", outside, vk + 8, 0x00FFFFF8)
        for name, reader in engines():
            with self.subTest(engine=name):
                self.assertEqual(self.read(original, reader)[:2], (payload(40), True))
                self.assertEqual(self.read(freed, reader)[:2], (payload(40), False))
                self.assertEqual(self.read(misaligned, reader), (b"", None, {"misaligned-cell-offset": 1}))
                self.assertEqual(self.read(outside, reader), (b"", None, {"cell-offset-out-of-bounds": 1}))

    def test_data_size_larger_than_its_cell_stops_at_the_cell(self) -> None:
        blob = hive_with(payload(40))
        vk = blob.index(b"vk\x01\x00", FIRST_HBIN)
        struct.pack_into("<I", blob, vk + 4, 4000)
        for name, reader in engines():
            with self.subTest(engine=name):
                # WHY: The 40-byte value sits in a 48-byte cell (4-byte size field, 8-byte alignment).
                self.assertEqual(self.read(blob, reader)[0], payload(40) + b"\x00" * 4)


if __name__ == "__main__":
    unittest.main()
