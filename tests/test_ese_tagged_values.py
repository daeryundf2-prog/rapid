"""ESE tagged columns, multi-values, 7-bit compression and typed values.

Layouts: microsoft/Extensible-Storage-Engine ``dev/ese/src/inc/tagfld.hxx`` (TAGFLD, TAGFLD_HEADER, TWOVALUES,
MULTIVALUES) and ``dev/ese/src/ese/compression.cxx`` (header byte = scheme << 3 | bits of the last byte - 1).
"""

from __future__ import annotations

import struct
import unittest
import uuid

from rapidtriage.artifacts.windows.ese_native import EseDatabase
from rapidtriage.artifacts.windows.ese_native.pages import EseColumn
from rapidtriage.artifacts.windows.ese_native.records import EseRecordData
from rapidtriage.artifacts.windows.ese_native.values import (
    decompress_ese_value,
    parse_column_value,
)
from tests.windows_artifact_fixtures import build_minimal_ese_database_with_lv

LONG_VALUE, COMPRESSED, SEPARATED, MULTI_VALUES, TWO_VALUES, NULL = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
LONG_BINARY, LONG_TEXT = 11, 12
UTF16, ASCII = 1200, 20127


def seven_bit(data: bytes, scheme: int) -> bytes:
    """ErrCompress7BitAscii_: 7 low bits per character, least significant bit first."""
    bits = "".join(format(byte, "07b")[::-1] for byte in data)
    body = bytes(int(bits[index : index + 8][::-1], 2) for index in range(0, len(bits), 8))
    return bytes([scheme << 3 | (len(bits) - 1) % 8]) + body


def record(tags: list[tuple[int, int | None, bytes]], *, small_page: bool = False, small_null: tuple[int, ...] = ()) -> bytes:
    """A record without fixed or variable columns: (column id, header byte or None, data) per tagged column."""
    entries = b""
    values = b""
    for identifier, header, data in tags:
        offset = 4 * len(tags) + len(values)
        if small_page:
            offset |= (0x4000 if header is not None else 0) | (0x2000 if identifier in small_null else 0)
        entries += struct.pack("<HH", identifier, offset)
        values += (b"" if header is None else bytes([header])) + data
    return b"\x00\x7f\x04\x00" + entries + values


def multi_values(*instances: tuple[bytes, bool]) -> bytes:
    """MULTIVALUES: u16 offsets (0x8000 = separated instance) from the start of the array, then the data."""
    offsets = b""
    data = b""
    for value, separated in instances:
        offsets += struct.pack("<H", (2 * len(instances) + len(data)) | (0x8000 if separated else 0))
        data += value
    return offsets + data


def read(raw: bytes, column: EseColumn, *, small_page: bool = False, lv_getter=None):
    decoded = EseRecordData(raw, new_record_format=True, is_small_page=small_page, lv_getter=lv_getter)
    return (*decoded.value(column), decoded.unresolved_long_value_keys)


class TaggedColumnTests(unittest.TestCase):
    def test_two_values_split_at_the_first_length_byte(self) -> None:
        """TWOVALUES: one length byte for the first value, the rest is the second value."""
        raw = record([(256, MULTI_VALUES | TWO_VALUES, b"\x03abcdefgh"), (257, 0, b"next")])
        value, markers, _ = read(raw, EseColumn(256, "Scope", LONG_TEXT, codepage=ASCII))
        self.assertEqual((value, markers), (["abc", "defgh"], []))

    def test_multi_values_keep_order_empty_instances_and_the_last_value(self) -> None:
        body = multi_values(("가나".encode("utf-16-le"), False), (b"", False), ("C:\\x".encode("utf-16-le"), False))
        raw = record([(256, MULTI_VALUES | LONG_VALUE, body), (300, LONG_VALUE, "other".encode("utf-16-le"))])
        value, markers, _ = read(raw, EseColumn(256, "Paths", LONG_TEXT, codepage=UTF16))
        self.assertEqual((value, markers), (["가나", "", "C:\\x"], []))
        self.assertEqual(read(raw, EseColumn(300, "Other", LONG_TEXT, codepage=UTF16))[0], "other")

    def test_separated_instance_is_read_from_the_long_value_tree(self) -> None:
        """An unreadable long value is null with its key kept apart, never the 4-byte key shown as data."""
        body = multi_values((b"in-row", False), (b"\x07\x00\x00\x01", True), (b"\x09\x00\x00\x01", True))
        raw = record([(256, MULTI_VALUES | LONG_VALUE, body)])
        stored = {b"\x07\x00\x00\x01": b"long value"}
        value, markers, unresolved = read(raw, EseColumn(256, "Blob", LONG_BINARY), lv_getter=stored.get)
        self.assertEqual(value, [b"in-row", b"long value", None])
        self.assertEqual(markers, ["lv-key-unresolved"])
        self.assertEqual(unresolved, {256: ["09000001"]})

    def test_only_the_first_instance_of_a_compressed_multi_value_is_compressed(self) -> None:
        """tagfld.hxx MULTIVALUES::RetrieveInstance: ``FCompressed() && ( 0 == imvRetrieve )``."""
        plain = b"C:\\Windows\\System32"
        body = multi_values((seven_bit(plain, 1), False), (b"\x08raw", False))
        raw = record([(256, MULTI_VALUES | LONG_VALUE | COMPRESSED, body)])
        value, markers, _ = read(raw, EseColumn(256, "Blob", LONG_BINARY))
        self.assertEqual((value, markers), ([plain, b"\x08raw"], []))

    def test_separated_single_value_without_its_long_value_is_null(self) -> None:
        raw = record([(256, LONG_VALUE | SEPARATED, b"\x2a\x00\x00\x00")])
        value, markers, unresolved = read(raw, EseColumn(256, "Blob", LONG_BINARY), lv_getter=lambda _key: None)
        self.assertEqual((value, markers, unresolved), (None, ["lv-key-unresolved"], {256: ["2a000000"]}))

    def test_null_overrides_the_column_default(self) -> None:
        """TAGFLD_HEADER fNull: the row says NULL; an absent column takes the catalog default instead."""
        column = EseColumn(256, "State", LONG_TEXT, codepage=ASCII)
        column.default = b"default"
        self.assertIsNone(read(record([(256, NULL, b"")]), column)[0])
        self.assertEqual(read(record([(300, 0, b"x")]), column)[0], "default")

    def test_small_page_tag_offsets_carry_flags_in_the_high_bits(self) -> None:
        """TAGFLD on 2-8 KiB pages: 0x4000 = header byte present, 0x2000 = NULL, 13 offset bits."""
        raw = record(
            [(256, None, b"plain"), (257, LONG_VALUE | COMPRESSED, seven_bit(b"compress", 1)), (258, None, b""), (259, None, b"tail")],
            small_page=True,
            small_null=(258,),
        )
        columns = [EseColumn(number, str(number), LONG_TEXT, codepage=ASCII) for number in (256, 257, 258, 259)]
        columns[2].default = b"default"
        self.assertEqual([read(raw, column, small_page=True)[0] for column in columns], ["plain", "compress", None, "tail"])

    def test_tag_offsets_past_the_record_are_reported(self) -> None:
        raw = bytearray(record([(256, 0, b"abc"), (257, 0, b"def")]))
        struct.pack_into("<H", raw, 4 + 4 + 2, 2)
        value, markers, _ = read(bytes(raw), EseColumn(256, "A", LONG_TEXT, codepage=ASCII))
        self.assertEqual((value, markers), (None, ["tagged-bounds-invalid"]))

    def test_older_tagged_format_is_reported_not_replaced_by_the_default(self) -> None:
        """Without fPageNewRecordFormat (cpage.hxx, 0x800) tagged data is u16 id, u16 size, u8 flags, value (libesedb, revision 2)."""
        raw = b"\x00\x7f\x04\x00" + struct.pack("<HHB", 256, 7, 0) + b"stored"
        column = EseColumn(256, "State", LONG_TEXT, codepage=ASCII)
        column.default = b"default"
        decoded = EseRecordData(raw, new_record_format=False, is_small_page=True)
        self.assertEqual(decoded.value(column), (None, ["old-record-format-tagged-columns-not-decoded"]))
        self.assertEqual(EseRecordData(raw[:4], new_record_format=False, is_small_page=True).value(column), ("default", []))

    def test_truncated_multi_value_array_is_a_structure_error(self) -> None:
        """An odd offset array cannot be read as instances; callers contain it per record (RECORD_DECODE_ERRORS)."""
        raw = record([(256, MULTI_VALUES, b"\x05\x00abc")])
        with self.assertRaises(struct.error):
            read(raw, EseColumn(256, "A", LONG_BINARY))


class SevenBitCompressionTests(unittest.TestCase):
    def test_bytes_of_the_ese_source_example(self) -> None:
        """compression.cxx, comment of ErrCompress7BitAscii_: "01234567" is stored as b0 98 6c 46 ab d9 6e."""
        stored = bytes.fromhex("b0986c46abd96e")
        self.assertEqual(seven_bit(b"01234567", 1)[1:], stored)
        self.assertEqual(decompress_ese_value(b"\x0f" + stored), b"01234567")
        self.assertEqual(decompress_ese_value(b"\x17" + stored), "01234567".encode("utf-16-le"))

    def test_lengths_around_the_byte_boundaries(self) -> None:
        text = b"HKLM\\Software\\Example~{}|\x7f\x00end of the value"
        for length in range(1, len(text) + 1):
            with self.subTest(length=length):
                self.assertEqual(decompress_ese_value(seven_bit(text[:length], 1)), text[:length])

    def test_length_comes_from_the_header_when_seven_spare_bits_remain(self) -> None:
        """ErrDecompress7BitAscii_/Unicode_: count = ((cb - 2) * 8 + (header & 7) + 1) / 7; 7 characters fill 49 of 56 bits."""
        self.assertEqual(decompress_ese_value(seven_bit(b"cmd.exe", 1)), b"cmd.exe")
        self.assertEqual(decompress_ese_value(seven_bit(b"cmd.exe", 2)), "cmd.exe".encode("utf-16-le"))

    def test_unsupported_schemes_are_not_returned_as_data(self) -> None:
        """compression.cxx ErrDecompress: SCRUB (4), XPRESS9 (5), XPRESS10 (6), LZ4 (7) and unknown schemes have no plain value here."""
        for scheme in (0, 4, 5, 6, 7, 31):
            with self.subTest(scheme=scheme):
                raw = record([(256, LONG_VALUE | COMPRESSED, bytes([scheme << 3]) + b"\x01\x02\x03")])
                value, markers, _ = read(raw, EseColumn(256, "Blob", LONG_BINARY))
                self.assertEqual((value, markers), (None, ["compressed-value-not-decompressed"]))

    def test_compressed_first_instance_that_cannot_be_read_is_null(self) -> None:
        raw = record([(256, MULTI_VALUES | LONG_VALUE | COMPRESSED, multi_values((b"\x28\x01\x02", False), (b"raw", False)))])
        value, markers, _ = read(raw, EseColumn(256, "Blob", LONG_BINARY))
        self.assertEqual((value, markers), ([None, b"raw"], ["compressed-value-not-decompressed"]))

    def test_xpress_value_is_a_size_and_a_plain_lz77_stream(self) -> None:
        """ErrDecompressXpress_: scheme byte, u16 output size, stream; the stream is the [MS-XCA] 300-byte LZ77 example."""
        stored = b"\x18" + struct.pack("<H", 300) + bytes.fromhex("ffffff1f 616263 1700 0f ff 2601")
        self.assertEqual(decompress_ese_value(stored), b"abc" * 100)
        self.assertIsNone(decompress_ese_value(stored[:-1]))

    def test_output_cap(self) -> None:
        self.assertEqual(decompress_ese_value(seven_bit(b"abcdefghij", 1), max_output=4), b"abcd")


class LongValueCompletenessTests(unittest.TestCase):
    """libesedb, "Long Values": the root record holds the total size, segments are keyed by their offset in the value."""

    CHUNKS = (b"A" * 1000, b"B" * 1000, b"C" * 500)

    def blob_column(self, *, segments: int) -> tuple[object, list[str], dict[str, object]]:
        """The Blob value when only the first ``segments`` of the three segments are stored."""
        data = bytearray(build_minimal_ese_database_with_lv(lv_chunks=list(self.CHUNKS)))
        page = 7 * 4096
        struct.pack_into("<H", data, page + 34, 0x1000 | (2 + segments))
        database = EseDatabase(bytes(data))
        [(_node, row, markers)] = list(database.iter_table_rows(database.tables[0]))
        return row.get("Blob"), markers, row.unreadable_values

    def test_all_segments_give_the_value(self) -> None:
        self.assertEqual(self.blob_column(segments=3)[:2], (b"".join(self.CHUNKS), []))

    def test_missing_segments_make_the_value_unreadable(self) -> None:
        for segments in (0, 1, 2):
            with self.subTest(segments=segments):
                value, markers, unreadable = self.blob_column(segments=segments)
                self.assertEqual((value, markers), (None, ["Blob:lv-key-unresolved"]))
                self.assertEqual(unreadable["Blob"]["long_value_reference_keys_hex"], ["01020304"])  # type: ignore[index]


class TypedValueTests(unittest.TestCase):
    """JET_coltyp values (Microsoft Learn, "JET_COLTYP"): width, sign and epoch of each type."""

    def test_fixed_types(self) -> None:
        guid = uuid.UUID("6b29fc40-ca47-1067-b31d-00dd010662da")
        cases = (
            (1, b"\xff", True),
            (1, b"\x00", False),
            (2, b"\xfe", 254),
            (3, b"\xfe\xff", -2),
            (4, b"\xfe\xff\xff\xff", -2),
            (5, struct.pack("<q", -(2**40)), -(2**40)),
            (6, struct.pack("<f", -1.5), -1.5),
            (7, struct.pack("<d", 1234.0625), 1234.0625),
            # WHY: OLE automation date format: days since 1899-12-30; 45292.75 is 2024-01-01 18:00.
            (8, struct.pack("<d", 45292.75), "2024-01-01T18:00:00"),
            (14, b"\xfe\xff\xff\xff", 4294967294),
            (15, struct.pack("<q", 2**62), 2**62),
            (16, bytes.fromhex("40fc296b 47ca 6710 b31d 00dd010662da"), str(guid)),
            (17, b"\xfe\xff", 65534),
        )
        for coltyp, raw, expected in cases:
            with self.subTest(coltyp=coltyp):
                self.assertEqual(parse_column_value(EseColumn(1, "c", coltyp), raw), expected)

    def test_short_values_are_unknown_not_zero(self) -> None:
        for coltyp, width in ((3, 2), (4, 4), (5, 8), (6, 4), (7, 8), (8, 8), (14, 4), (15, 8), (16, 16), (17, 2)):
            with self.subTest(coltyp=coltyp):
                self.assertIsNone(parse_column_value(EseColumn(1, "c", coltyp), b"\x01" * (width - 1)))


if __name__ == "__main__":
    unittest.main()
