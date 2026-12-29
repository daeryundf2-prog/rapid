"""Boundary walkers of the carving formats, against sizes computed from each format specification."""

from __future__ import annotations

import io
import struct
import unittest
import zipfile
import zlib

from rapidtriage.core import carving_formats as formats
from tests import carving_r3_fixtures as fx

DIFSECT = 0xFFFFFFFC
FAT_SECTORS = 110
FAR_SECTOR = 109 * 128


def hwp_with_difat_chain() -> bytearray:
    """A version 3 compound file whose 110th FAT sector is listed only in a DIFAT sector.

    Sector map: 0 mini FAT, 1 mini stream, 2-110 the 109 FAT sectors of the header, 111 the DIFAT
    sector, 112 the 110th FAT sector, 13952 (described by that last FAT sector) the directory.
    """
    small = fx.ole()
    header = bytearray(small[:512])
    listed = list(range(2, 111))
    struct.pack_into("<I", header, 0x2C, FAT_SECTORS)
    struct.pack_into("<I", header, 0x30, FAR_SECTOR)
    struct.pack_into("<I", header, 0x3C, 0)
    struct.pack_into("<II", header, 0x44, 111, 1)
    struct.pack_into("<109I", header, 0x4C, *listed)
    fat = [fx.FREESECT] * (FAT_SECTORS * 128)
    fat[0] = fat[1] = fat[FAR_SECTOR] = fx.ENDOFCHAIN
    for number in (*listed, 112):
        fat[number] = fx.FATSECT
    fat[111] = DIFSECT
    raw_fat = struct.pack(f"<{len(fat)}I", *fat)
    directory = bytearray(small[1024:1536])
    struct.pack_into("<I", directory, 0x74, 1)
    data = bytearray((FAR_SECTOR + 2) * 512)
    data[:512] = header

    def put(number: int, content: bytes) -> None:
        data[(number + 1) * 512 : (number + 1) * 512 + len(content)] = content

    put(0, small[1536:2048])
    put(1, small[2048:2560])
    put(2, raw_fat[: 109 * 512])
    put(111, struct.pack("<128I", 112, *([fx.FREESECT] * 126), fx.ENDOFCHAIN))
    put(112, raw_fat[109 * 512 :])
    put(FAR_SECTOR, bytes(directory))
    return data


class CompoundFileFatTests(unittest.TestCase):
    """[MS-CFB] 2.2 (header offsets), 2.3 (FAT) and 2.5 (DIFAT: last entry is the next DIFAT sector)."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.large = bytes(hwp_with_difat_chain())

    def test_fat_sector_listed_only_in_the_difat_chain_is_used(self) -> None:
        self.assertEqual(
            formats.walk_hwp(self.large + b"\xe5" * 5000), (len(self.large), "length-field", "ole-fat")
        )

    def test_file_cut_before_its_directory_is_silent(self) -> None:
        # WHY: any file of this format (.doc, .msi) can be cut like this, so it must not become a bad-HWP row.
        for size in (len(self.large) - 512, len(self.large) // 2, 114 * 512):
            with self.subTest(size=size):
                result = formats.walk_hwp(self.large[:size])
                self.assertIsInstance(result, str)
                self.assertTrue(formats.is_silent(result), result)

    def test_damaged_difat_chain_is_rejected_with_its_reason(self) -> None:
        loop = bytearray(self.large)
        struct.pack_into("<128I", loop, 112 * 512, *([fx.FREESECT] * 127), 111)
        self.assertEqual(formats.walk_hwp(bytes(loop)), "hwp-difat-chain-invalid")

        too_short = bytearray(self.large)
        struct.pack_into("<I", too_short, 112 * 512, fx.FREESECT)
        self.assertEqual(formats.walk_hwp(bytes(too_short)), "no-structure:hwp-fat-beyond-window")

        for offset in (0x44, 112 * 512):
            outside = bytearray(self.large)
            struct.pack_into("<I", outside, offset, FAR_SECTOR + 1)
            self.assertEqual(formats.walk_hwp(bytes(outside)), "no-structure:hwp-fat-beyond-window")

        empty = bytearray(self.large)
        struct.pack_into("<I", empty, 0x2C, 0)
        self.assertEqual(formats.walk_hwp(bytes(empty)), "hwp-fat-empty")

    def test_version_4_sectors_start_after_a_4096_byte_header(self) -> None:
        """[MS-CFB] 2.2: a version 4 header is padded to 4096 bytes; sector n starts at (n + 1) * 4096."""
        small = fx.ole()
        header = bytearray(small[:512])
        struct.pack_into("<HHH", header, 0x1A, 4, 0xFFFE, 12)
        free = struct.pack("<I", fx.FREESECT)
        data = (
            bytes(header).ljust(4096, b"\x00")
            + small[512:1024].ljust(4096, b"\xff")
            + small[1024:1536].ljust(4096, b"\x00")
            + small[1536:2048] + free * (3584 // 4)
            + small[2048:2560].ljust(4096, b"\x00")
        )
        self.assertEqual(len(data), 5 * 4096)
        self.assertIsNone(formats.validate_cfb(data[:512]))
        self.assertEqual(formats.walk_hwp(data + b"\xe5" * 9000), (5 * 4096, "length-field", "ole-fat"))

    def test_file_header_in_regular_sectors(self) -> None:
        """[MS-CFB] 2.6.1: a stream of at least the mini stream cutoff size lives in FAT sectors."""
        data = bytearray(fx.ole())
        struct.pack_into("<I", data, 0x38, 64)
        struct.pack_into("<I", data, 1024 + 128 + 0x74, 3)
        self.assertEqual(formats.walk_hwp(bytes(data)), (len(data), "length-field", "ole-fat"))
        struct.pack_into("<I", data, 512 + 12, 3)
        self.assertIsInstance(formats.walk_hwp(bytes(data)), str)

    def test_cyclic_mini_fat_is_a_corrupt_hwp_not_a_truncated_one(self) -> None:
        data = bytearray(fx.ole())
        struct.pack_into("<I", data, 1536 + 4, 0)
        self.assertEqual(formats.walk_hwp(bytes(data)), "hwp-fileheader-chain-invalid")


class WavWalkTests(unittest.TestCase):
    """Multimedia Programming Interface and Data Specifications 1.0, RIFF chunks (word-aligned) and WAVEFORMATEX."""

    def test_odd_sized_chunk_before_fmt_is_followed_by_a_pad_byte(self) -> None:
        plain = fx.wav(400)
        chunk = b"LIST" + struct.pack("<I", 5) + b"INFO!" + b"\x00"
        data = b"RIFF" + struct.pack("<I", len(plain) - 8 + len(chunk)) + b"WAVE" + chunk + plain[12:]
        self.assertIsNone(formats.validate_wav(data[:256]))
        self.assertEqual(formats.walk_wav(data + b"\xe5" * 100), (len(data), "length-field", "riff-size"))
        cut = data[:4] + struct.pack("<I", 4 + len(chunk)) + data[8:]
        self.assertEqual(formats.walk_wav(cut), "wav-riff-size-before-fmt-end")

    def test_long_padding_before_format_chunk(self):
        from tests.test_carving_boundaries import carve

        for size in (982, 4096, 65536):
            plain = fx.wav()
            chunk = b"JUNK" + struct.pack("<I", size) + bytes(size)
            data = b"RIFF" + struct.pack("<I", len(plain) + size) + plain[8:12] + chunk + plain[12:]
            self.assertEqual(carve(data, "wav"), [(0, len(data), "length-field")])

    def test_fmt_fields(self) -> None:
        def wav(audio_format: int, channels: int, rate: int, byte_rate: int, align: int, bits: int) -> bytes:
            fmt = struct.pack("<HHIIHH", audio_format, channels, rate, byte_rate, align, bits)
            return b"RIFF" + struct.pack("<I", 100) + b"WAVEfmt " + struct.pack("<I", 16) + fmt + b"data\x40\x00\x00\x00"

        self.assertIsNone(formats.validate_wav(wav(1, 2, 44100, 176400, 4, 16)))
        self.assertIsNone(formats.validate_wav(wav(1, 2, 48000, 288000, 6, 24)))
        self.assertIsNone(formats.validate_wav(wav(0x55, 2, 44100, 16000, 1, 0)))
        self.assertEqual(formats.validate_wav(wav(1, 2, 44100, 44100, 4, 16)), "wav-inconsistent-pcm-fmt")
        self.assertEqual(formats.validate_wav(wav(1, 2, 44100, 88200, 2, 16)), "wav-inconsistent-pcm-fmt")
        self.assertEqual(formats.validate_wav(wav(0x1234, 2, 44100, 176400, 4, 16)), "wav-unknown-format:0x1234")
        self.assertEqual(formats.validate_wav(wav(1, 2, 44100, 176400, 4, 16)[:34]), "wav-truncated-fmt-chunk")


class Mp3FrameTests(unittest.TestCase):
    """ISO/IEC 11172-3 2.4.2.3 and 13818-3 2.4.2.3 (header fields), 2.4.3.1 (Layer III slot count)."""

    def test_frame_lengths_per_mpeg_version(self) -> None:
        # WHY: the format gives 144 * bitrate / rate (72 * for MPEG-2 and 2.5), rounded down, plus padding.
        for header, length, what in (
            ("fffb9000", 417, "MPEG-1 128 kbit/s 44.1 kHz"),
            ("fffb9200", 418, "the same with padding"),
            ("fffbe400", 960, "MPEG-1 320 kbit/s 48 kHz"),
            ("fffb1800", 144, "MPEG-1 32 kbit/s 32 kHz"),
            ("fff38000", 208, "MPEG-2 64 kbit/s 22.05 kHz"),
            ("fff3e800", 720, "MPEG-2 160 kbit/s 16 kHz"),
            ("ffe31800", 72, "MPEG-2.5 8 kbit/s 8 kHz"),
        ):
            with self.subTest(what):
                frame = formats.mp3_frame(bytes.fromhex(header))
                self.assertIsNotNone(frame)
                self.assertEqual(frame[0], length)

    def test_reserved_fields_are_not_frames(self) -> None:
        for header, what in (
            ("ffeb9000", "reserved version"),
            ("fffd9000", "Layer II"),
            ("fff99000", "reserved layer"),
            ("fffbf000", "bad bitrate index 15"),
            ("fffb0000", "free format"),
            ("fffb9c00", "reserved sampling rate"),
            ("fffb9002", "reserved emphasis"),
            ("ff1b9000", "sync shorter than 11 bits"),
        ):
            with self.subTest(what):
                self.assertIsNone(formats.mp3_frame(bytes.fromhex(header)))

    def test_id3_tag_size_is_syncsafe_and_a_v24_footer_is_added(self) -> None:
        """ID3v2.4.0 structure 3.1: 7 bits per size byte, header excluded; flag 0x10 adds a 10-byte footer."""
        self.assertEqual(formats._id3_size(b"ID3\x03\x00\x00\x00\x00\x02\x01"), 10 + 257)
        self.assertEqual(formats._id3_size(b"ID3\x03\x00\x00\x01\x01\x00\x00"), 10 + 2097152 + 16384)
        self.assertEqual(formats._id3_size(b"ID3\x04\x00\x10\x00\x00\x02\x01"), 10 + 257 + 10)
        self.assertEqual(formats._id3_size(b"ID3\x03\x00\x10\x00\x00\x02\x01"), 10 + 257)
        self.assertIsNone(formats._id3_size(b"ID3\x04\x00\x00\x00\x00\x80\x01"))
        self.assertEqual(formats.validate_mp3_id3(b"ID3\x05\x00\x00\x00\x00\x00\x10"), "no-structure:id3-invalid-version")
        self.assertEqual(formats.validate_mp3_id3(b"ID3\x03\x00\x01\x00\x00\x00\x10"), "id3-invalid-flags")

    def test_id3v1_trailer_belongs_to_the_file(self) -> None:
        """ID3v1: a 128-byte block starting with TAG directly after the audio."""
        trailer = b"TAG" + b"title".ljust(125, b"\x00")
        for data, walk in ((fx.mp3_id3(10), formats.walk_mp3_id3), (fx.mp3_frames(10), formats.walk_mp3_sync)):
            with self.subTest(walk=walk.__name__):
                self.assertEqual(walk(data + trailer + b"\x00" * 500)[:2], (len(data) + 128, "length-field"))
                self.assertEqual(walk(data + trailer[:100])[0], len(data))

    def test_frames_of_another_stream_end_the_walk(self) -> None:
        first = fx.mp3_frames(9)
        other = (b"\xff\xfb\x94\x00" + b"\x22" * 380) * 9
        self.assertEqual(formats.walk_mp3_sync(first + other)[0], len(first))

    def test_tag_without_audio(self) -> None:
        tag = fx.mp3_id3(0)
        self.assertEqual(formats.walk_mp3_id3(tag + b"\x00" * 5000), "mp3-no-frame-after-id3")
        # WHY: a frame may still follow at an offset past a short window, so that case stays silent.
        self.assertTrue(formats.is_silent(formats.walk_mp3_id3(tag + b"\x00" * 100)))
        self.assertEqual(formats.walk_mp3_id3(tag + fx.mp3_frames(1) + fx.MP3_FRAME_HEADER), "mp3-truncated-after-id3")
        padded = tag + b"\x00" * 300 + fx.mp3_frames(5)
        self.assertEqual(formats.walk_mp3_id3(padded + b"\x00" * 50)[0], len(padded))


class BmffWalkTests(unittest.TestCase):
    """ISO/IEC 14496-12 4.2: size 1 means a 64-bit largesize after the type, size 0 means 'to the end of the file'."""

    FTYP = fx._box(b"ftyp", b"isom\x00\x00\x02\x00isom")
    MOOV = fx._box(b"moov", b"\x00" * 100)

    def test_64_bit_box_size(self) -> None:
        payload = b"\x22" * 1000
        large = struct.pack(">I", 1) + b"mdat" + struct.pack(">Q", 16 + len(payload)) + payload
        data = self.FTYP + large + self.MOOV
        self.assertEqual(formats.walk_bmff(data + b"\xe5" * 64), (len(data), "length-field", "box-walk"))
        beyond = self.FTYP + self.MOOV + struct.pack(">I", 1) + b"mdat" + struct.pack(">Q", 1 << 33) + payload
        self.assertEqual(
            formats.walk_bmff(beyond), (len(beyond), "length-field-truncated", "box-walk", len(self.FTYP + self.MOOV))
        )
        header_cut = self.FTYP + self.MOOV + struct.pack(">I", 1) + b"mdat" + b"\x00" * 3
        self.assertEqual(formats.walk_bmff(header_cut)[1:], ("length-field-truncated", "box-walk", len(self.FTYP + self.MOOV)))

    def test_box_that_runs_to_the_end_of_the_file(self) -> None:
        data = self.FTYP + self.MOOV + b"\x00\x00\x00\x00mdat" + b"\x22" * 500
        self.assertEqual(
            formats.walk_bmff(data), (len(data), "length-field-truncated", "box-walk", len(self.FTYP + self.MOOV))
        )

    def test_box_smaller_than_its_header_ends_the_file(self) -> None:
        good = self.FTYP + self.MOOV
        self.assertEqual(formats.walk_bmff(good + b"\x00\x00\x00\x04free" + b"\x00" * 50)[0], len(good))
        tiny_large = struct.pack(">I", 1) + b"mdat" + struct.pack(">Q", 15)
        self.assertEqual(formats.walk_bmff(good + tiny_large + b"\x00" * 50)[0], len(good))

    def test_brand_from_the_compatible_list(self) -> None:
        """4.3: major brand, minor version, then compatible brands up to the end of the box."""
        self.assertIsNone(formats.validate_m4a(fx.bmff(b"mp42", (b"isom", b"M4A "))))
        self.assertEqual(formats.validate_mp4(fx.bmff(b"mp42", (b"isom", b"M4A "))), "other-subtype:m4a")
        after = fx._box(b"ftyp", b"mp42\x00\x00\x00\x00isom") + b"M4A " + b"\x00" * 16
        self.assertIsNone(formats.validate_mp4(after))


class ZipWalkTests(unittest.TestCase):
    """PKWARE APPNOTE 4.3.7 (local header), 4.3.9 (data descriptor), 4.3.12 (central directory), 4.3.16 (end record)."""

    @staticmethod
    def streamed_docx() -> bytes:
        """zipfile writes zero sizes and data descriptors when the output cannot seek."""

        class Pipe(io.RawIOBase):
            def __init__(self) -> None:
                self.data = bytearray()

            def writable(self) -> bool:
                return True

            def write(self, chunk) -> int:
                self.data += bytes(chunk)
                return len(chunk)

        pipe = Pipe()
        source = zipfile.ZipFile(io.BytesIO(fx.ooxml("docx")))
        with zipfile.ZipFile(pipe, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in source.namelist():
                archive.writestr(name, source.read(name))
        return bytes(pipe.data)

    def test_members_with_data_descriptors(self) -> None:
        data = self.streamed_docx()
        self.assertEqual(data[6] & 8, 8)
        self.assertEqual(data[18:26], b"\x00" * 8)
        self.assertEqual(formats.classify_zip(data), ("docx", None, None))
        self.assertEqual(formats.walk_zip(data + b"\xe5" * 200), (len(data), "footer-validated", "zip-eocd"))
        directory = data.index(b"PK\x01\x02")
        self.assertEqual(formats.walk_zip(data[: directory + 10])[1:], ("bounded-no-footer", "zip-eocd", directory))

    def test_archive_comment_belongs_to_the_file(self) -> None:
        buffer = io.BytesIO(fx.plain_zip())
        with zipfile.ZipFile(buffer, "a") as archive:
            archive.comment = b"case note"
        data = buffer.getvalue()
        self.assertTrue(data.endswith(b"case note"))
        self.assertEqual(formats.walk_zip(data + b"\xe5" * 40)[0], len(data))
        self.assertEqual(formats.walk_zip(data[:-4])[0], len(data) - 9)

    def test_end_record_inside_a_stored_member_is_not_the_end(self) -> None:
        buffer = io.BytesIO()
        inner = fx.plain_zip()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("inner.zip", inner)
            archive.writestr("after.txt", "tail")
        data = buffer.getvalue()
        self.assertEqual(formats.walk_zip(data + b"\xe5" * 40)[0], len(data))
        start = data.index(inner)
        self.assertEqual(formats.walk_zip(data[start:])[0], len(inner))
        second = data.index(b"PK\x03\x04", start + len(inner))
        self.assertEqual(formats.walk_zip(data[second:]), "no-structure:zip-member-inside-archive")

    def test_end_record_whose_directory_does_not_end_at_it_is_ignored(self) -> None:
        """4.3.16: directory offset plus directory size must reach the end record itself."""
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
            archive.writestr("note.bin", b"\x00" * 22)
        data = bytearray(buffer.getvalue())
        directory = data.index(b"PK\x01\x02")
        struct.pack_into("<4s4xHHIIH", data, 30 + len("note.bin"), b"PK\x05\x06", 1, 1, 46, directory, 0)
        self.assertEqual(formats.walk_zip(bytes(data) + b"\xe5" * 40)[0], len(data))

    def test_damaged_office_container_names_what_is_missing(self) -> None:
        def container(*names: str) -> bytes:
            buffer = io.BytesIO()
            source = zipfile.ZipFile(io.BytesIO(fx.ooxml("xlsx")))
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                for name in names:
                    archive.writestr(name, source.read(name))
            return buffer.getvalue()

        self.assertEqual(
            formats.classify_zip(container("_rels/.rels", "xl/workbook.xml")), ("xlsx", "ooxml-missing-content-types", "xlsx")
        )
        self.assertEqual(formats.classify_zip(container("xl/workbook.xml")), ("zip", None, None))
        damaged = bytearray(container("[Content_Types].xml", "xl/workbook.xml"))
        damaged[30 + len("[Content_Types].xml")] = 0x07  # WHY: RFC 1951 3.2.3 reserves DEFLATE block type 3.
        self.assertEqual(formats.classify_zip(bytes(damaged)), ("xlsx", "ooxml-content-types-unreadable", "xlsx"))


class PeWalkTests(unittest.TestCase):
    """PE format: optional header offsets, section table and the attribute certificate table (a file offset)."""

    @staticmethod
    def pe32() -> bytearray:
        """``fx.pe()`` with a 224-byte PE32 optional header, so its section table starts 16 bytes earlier."""
        plus = fx.pe()
        data = bytearray(plus)
        struct.pack_into("<HHIIIHH", data, 0x84, 0x014C, 2, 0, 0, 0, 224, 0x102)
        struct.pack_into("<H", data, 0x98, 0x10B)
        data[0x98 + 224 : 0x98 + 224 + 80] = plus[0x98 + 240 : 0x98 + 240 + 80]
        data[0x98 + 224 + 80 : 0x98 + 240 + 80] = b"\x00" * 16
        return data

    def test_signature_after_the_last_section_is_part_of_the_file(self) -> None:
        for data, directory in ((bytearray(fx.pe()), 0x98 + 112), (self.pe32(), 0x98 + 96)):
            with self.subTest(directory=directory):
                self.assertEqual(formats.walk_pe(bytes(data) + b"\xe5" * 0x400)[0], 0x800)
                struct.pack_into("<II", data, directory + 4 * 8, 0x800, 0x1A8)
                signed = bytes(data) + b"\x30" * 0x1A8
                self.assertEqual(formats.walk_pe(signed + b"\xe5" * 64), (0x9A8, "length-field", "section-table"))
                self.assertEqual(formats.walk_pe(signed[:-1]), (0x9A7, "length-field-truncated", "section-table"))
                struct.pack_into("<II", data, directory + 4 * 8, 0x600, 0x1000)
                self.assertEqual(formats.walk_pe(bytes(data) + b"\xe5" * 0x2000)[0], 0x800)

    def test_end_is_the_highest_section_not_the_last_listed(self) -> None:
        data = bytearray(fx.pe())
        table = 0x98 + 240
        first, second = bytes(data[table : table + 40]), bytes(data[table + 40 : table + 80])
        data[table : table + 80] = second + first
        self.assertEqual(formats.walk_pe(bytes(data) + b"\xe5" * 100)[0], 0x800)
        struct.pack_into("<II", data, table + 16, 0, 0x4000)
        self.assertEqual(formats.walk_pe(bytes(data) + b"\xe5" * 100)[0], 0x600)

    def test_corrupt_headers(self) -> None:
        for offset, layout, value, reason in (
            (0x98, "<H", 0x30B, "pe-invalid-optional-header"),
            (0x98 + 36, "<I", 0x300, "pe-invalid-file-alignment:768"),
            (0x98 + 240 + 20, "<I", 0x410, "pe-unaligned-section"),
            (0x98 + 240 + 16, "<I", 0x80000000, "pe-implausible-section-size"),
            (0x98 + 240, "<I", 0x01020304, "pe-invalid-section-name"),
            (0x86, "<H", 90, "pe-section-table-beyond-probe"),
        ):
            with self.subTest(reason):
                data = bytearray(fx.pe())
                struct.pack_into(layout, data, offset, value)
                self.assertEqual(formats.validate_pe(bytes(data)), reason)


class EvtxWalkTests(unittest.TestCase):
    """[MS-EVEN6] / libevtx file header: chunk count at 0x2A, version 3.1 or 3.2, CRC32 of bytes 0-119 at 0x7C."""

    @staticmethod
    def header(chunks: int, minor: int = 1) -> bytes:
        data = bytearray(fx.evtx(1)[:4096])
        struct.pack_into("<H", data, 0x24, minor)
        struct.pack_into("<H", data, 0x2A, chunks)
        struct.pack_into("<I", data, 0x7C, zlib.crc32(bytes(data[:120])))
        return bytes(data)

    def test_dirty_log_with_a_stale_chunk_count_keeps_all_chunks(self) -> None:
        # WHY: an EVTX log that was not closed has more chunks than its header says.
        body = fx.evtx(3)[4096:]
        self.assertEqual(
            formats.walk_evtx(self.header(1) + body + b"\xe5" * 100), (4096 + 3 * 65536, "length-field", "chunk-count")
        )
        self.assertEqual(
            formats.walk_evtx(self.header(5) + body), (4096 + 3 * 65536, "length-field-truncated", "chunk-count")
        )

    def test_versions(self) -> None:
        self.assertIsNone(formats.validate_evtx(self.header(1, minor=2)))
        self.assertEqual(formats.validate_evtx(self.header(1, minor=9)), "evtx-unknown-minor-version:9")


if __name__ == "__main__":
    unittest.main()
