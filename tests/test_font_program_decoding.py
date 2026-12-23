"""Character maps of embedded fonts: OpenType ``cmap``/``post`` tables, CFF charsets (Adobe TN5176) and PDF CMaps."""

from __future__ import annotations

import struct
import unittest

from rapidtriage.core.pdf_cid import (
    _cff_dict,
    _cmap_subtable,
    cff_charset,
    parse_bf_cmap,
    parse_cid_cmap,
    sfnt_glyph_text,
    sfnt_table,
)
from tests.test_pdf_cid_fonts import build_sfnt


def format4(segments: list[tuple[int, int, int, int]], glyphs: tuple[int, ...] = ()) -> bytes:
    """OpenType cmap format 4: ``segments`` = (startCode, endCode, idDelta, idRangeOffset)."""
    count = len(segments)
    body = struct.pack(f">{count}H", *(item[1] for item in segments)) + b"\x00\x00"
    body += struct.pack(f">{count}H", *(item[0] for item in segments))
    body += struct.pack(f">{count}h", *(item[2] for item in segments))
    body += struct.pack(f">{count}H", *(item[3] for item in segments)) + struct.pack(f">{len(glyphs)}H", *glyphs)
    return struct.pack(">7H", 4, 14 + len(body), 0, count * 2, 0, 0, 0) + body


def format12(*groups: tuple[int, int, int]) -> bytes:
    return struct.pack(">HHIII", 12, 0, 16 + 12 * len(groups), 0, len(groups)) + b"".join(struct.pack(">III", *group) for group in groups)


def cmap(*subtables: tuple[int, int, bytes]) -> bytes:
    records, body, start = b"", b"", 4 + 8 * len(subtables)
    for platform, encoding, data in subtables:
        records += struct.pack(">HHI", platform, encoding, start + len(body))
        body += data
    return struct.pack(">HH", 0, len(subtables)) + records + body


class CmapSubtableTests(unittest.TestCase):
    """OpenType 1.9 "cmap - Character to Glyph Index Mapping Table"; every table stands behind 6 other bytes."""

    def read(self, table: bytes) -> dict[int, int]:
        return _cmap_subtable(b"\xff" * 6 + table, 6)

    def test_format_0_byte_encoding(self) -> None:
        glyphs = bytearray(256)
        glyphs[0x41], glyphs[0xFF] = 3, 200
        table = struct.pack(">HHH", 0, 262, 0) + bytes(glyphs)
        self.assertEqual(self.read(table), {0x41: 3, 0xFF: 200})
        self.assertEqual(self.read(table[:-1]), {})

    def test_format_4_specification_example(self) -> None:
        """Characters 10-20, 30-90 and 153-480 on a contiguous glyph range from 1 (idDelta -9, -18, -80)."""
        found = self.read(format4([(10, 20, -9, 0), (30, 90, -18, 0), (153, 480, -80, 0), (0xFFFF, 0xFFFF, 1, 0)]))
        self.assertEqual({code: found.get(code) for code in (9, 10, 20, 21, 30, 90, 152, 153, 480)}, {9: None, 10: 1, 20: 11, 21: None, 30: 12, 90: 72, 152: None, 153: 73, 480: 400})
        self.assertEqual(sorted(found.values()), list(range(1, 401)))

    def test_format_4_glyph_array(self) -> None:
        """idRangeOffset counts from its own position; idDelta is added modulo 65536 to a nonzero array entry only."""
        segments = [(0x30, 0x31, -0x2F, 0), (0x41, 0x43, 2, 6), (0x61, 0x62, -1, 10), (0xFFFF, 0xFFFF, 1, 0)]
        found = self.read(format4(segments, (9, 0, 4, 0xFFFF, 1)))
        self.assertEqual(found, {0x30: 1, 0x31: 2, 0x41: 11, 0x43: 6, 0x61: 0xFFFE})
        cut = self.read(format4(segments, (9, 0, 4, 0xFFFF)))
        self.assertEqual(cut, {0x30: 1, 0x31: 2, 0x41: 11, 0x43: 6, 0x61: 0xFFFE})
        self.assertEqual(self.read(format4(segments)[:-1]), {})

    def test_format_6_trimmed_table(self) -> None:
        table = struct.pack(">5H", 6, 16, 0, 0x3131, 3) + struct.pack(">3H", 5, 0, 7)
        self.assertEqual(self.read(table), {0x3131: 5, 0x3133: 7})
        self.assertEqual(self.read(table[:-2]), {0x3131: 5})

    def test_format_12_segmented_coverage(self) -> None:
        """Groups of startCharCode, endCharCode, startGlyphID; a backwards group or one past U+10FFFF is damaged."""
        found = self.read(format12((0xAC00, 0xAC02, 300), (0x50, 0x40, 1), (0x10FFFF, 0x110000, 1), (0x1F600, 0x1F600, 70000)))
        self.assertEqual(found, {0xAC00: 300, 0xAC01: 301, 0xAC02: 302, 0x1F600: 70000})
        self.assertEqual(self.read(format12((0x41, 0x42, 1), (0x61, 0x62, 3))[:-1]), {0x41: 1, 0x42: 2})


class FontTableTests(unittest.TestCase):
    def test_full_unicode_subtable_goes_first_and_shared_glyphs_take_the_lowest_code(self) -> None:
        """Encoding (3,10) covers (3,1); (1,0) is a Macintosh byte map and no Unicode source."""
        font = build_sfnt(
            {
                b"cmap": cmap(
                    (1, 0, struct.pack(">5H", 6, 12, 0, 0x7A, 1) + struct.pack(">H", 9)),
                    (3, 1, format4([(0x20, 0x20, -0x1F, 0), (0x41, 0x41, -0x3F, 0), (0xA0, 0xA0, -0x9F, 0), (0xE000, 0xE000, 0x2007, 0), (0xFFFF, 0xFFFF, 1, 0)])),
                    (3, 10, format12((0x1F600, 0x1F600, 2))),
                )
            }
        )
        self.assertEqual(sfnt_glyph_text(font), {1: " ", 2: "\U0001f600"})

    def test_post_names_mix_the_macintosh_order_and_own_strings(self) -> None:
        """OpenType "post" version 2.0: index 36 is A and 3 is space in the Macintosh order; 258 on are Pascal strings."""
        names = b"\x07uniAC00" + b"\x01x" + b"\x03g12"
        post = struct.pack(">I", 0x00020000) + bytes(28) + struct.pack(">H6H", 6, 0, 36, 3, 258, 260, 300) + names
        self.assertEqual(sfnt_glyph_text(build_sfnt({b"post": post})), {1: "A", 2: " ", 3: "\uac00"})
        self.assertEqual(sfnt_glyph_text(build_sfnt({b"post": post[:40]})), {})

    def test_table_directory_damage(self) -> None:
        font = build_sfnt({b"cmap": b"1234", b"post": b"5678"})
        self.assertEqual((sfnt_table(font, b"cmap"), sfnt_table(font, b"post"), sfnt_table(font, b"glyf")), (b"1234", b"5678", None))
        self.assertIsNone(sfnt_table(font[:-1], b"post"))
        self.assertIsNone(sfnt_table(font[:30], b"post"))
        self.assertIsNone(sfnt_table(b"ttcf" + font[4:], b"cmap"))


def index(items: list[bytes], size: int) -> bytes:
    """TN5176 section 5 INDEX with ``size``-byte offsets, the first offset is 1."""
    offsets = [1 + sum(map(len, items[:count])) for count in range(len(items) + 1)]
    return struct.pack(">HB", len(items), size) + b"".join(offset.to_bytes(size, "big") for offset in offsets) + b"".join(items)


def cff(charset: bytes | None, glyphs: int, strings: list[bytes], *, cid: bool = False) -> bytes:
    """CFF with offsets as 16-bit DICT operands (28); without ``charset`` the operator is left out."""

    def top(charset_at: int, charstrings_at: int) -> bytes:
        ros = b"\x1c\x01\x87\x1c\x01\x88\x8b\x0c\x1e" if cid else b""
        return ros + (b"\x1c" + struct.pack(">h", charset_at) + b"\x0f" if charset is not None else b"") + b"\x1c" + struct.pack(">h", charstrings_at) + b"\x11"

    head = b"\x01\x00\x05\x02\xee" + index([b"Synthetic"], 1)
    names = index(strings, 2) + b"\x00\x00"
    charset_at = len(head) + len(index([top(0, 0)], 1)) + len(names)
    return head + index([top(charset_at, charset_at + len(charset or b""))], 1) + names + (charset or b"") + index([b"\x0e"] * glyphs, 3)


class CompactFontTests(unittest.TestCase):
    def test_dictionary_operands(self) -> None:
        """TN5176 Table 4 examples, and the real numbers -2.25 (e2 a2 5f) and 0.140541E-3 (0a 14 05 41 c3 ff) before an operator."""
        numbers = {0: "8b", 100: "ef", -100: "27", 1000: "fa7c", -1000: "fe7c", 10000: "1c2710", -10000: "1cd8f0", 100000: "1d000186a0", -100000: "1dfffe7960"}
        for value, code in numbers.items():
            with self.subTest(value=value):
                self.assertEqual(_cff_dict(bytes.fromhex(code) + b"\x11"), {17: [value]})
        found = _cff_dict(bytes.fromhex("1ee2a25f" "1e0a140541c3ff" "0c07" "fa7c" "8b" "12" "ef" "0f"))
        self.assertEqual((len(found[1207]), found[18], found[15]), (2, [1000, 0], [100]))

    def test_charset_ranges(self) -> None:
        """TN5176 section 13: format 1 counts nLeft in one byte, format 2 in two; SID 34 is A, own strings start at 391."""
        for form, pack in ((1, ">HB"), (2, ">HH")):
            with self.subTest(form=form):
                ranges = bytes([form]) + struct.pack(pack, 34, 2) + struct.pack(pack, 8, 0) + struct.pack(pack, 391, 1)
                found = cff_charset(cff(ranges, 7, [b"uniAC00", b"uniB098"]))
                self.assertEqual((found.cid_keyed, found.glyph_ids), (False, [0, 34, 35, 36, 8, 391, 392]))
                self.assertEqual([found.glyph_name(gid) for gid in range(8)], ["", "A", "B", "C", "quoteright", "uniAC00", "uniB098", ""])

    def test_cid_charset_longer_than_a_byte_range(self) -> None:
        found = cff_charset(cff(b"\x02" + struct.pack(">HH", 1000, 299) + struct.pack(">HH", 5, 60000), 303, [b"Adobe", b"Identity"], cid=True))
        self.assertTrue(found.cid_keyed)
        self.assertEqual((len(found.glyph_ids), found.glyph_ids[1], found.glyph_ids[300], found.glyph_ids[301:]), (303, 1000, 1299, [5, 6]))
        self.assertEqual(found.cid_to_gid()[1299], 300)
        self.assertEqual(found.glyph_name(1), "")

    def test_default_charset_is_isoadobe(self) -> None:
        """TN5176 Table 9: charset defaults to 0, where the SID equals the glyph index (1 space, 34 A, 66 a)."""
        found = cff_charset(cff(None, 70, []))
        self.assertEqual([found.glyph_name(gid) for gid in (1, 34, 66)], ["space", "A", "a"])

    def test_damaged_fonts_give_no_charset(self) -> None:
        whole = cff(b"\x01" + struct.pack(">HB", 34, 2), 4, [])
        self.assertEqual(cff_charset(whole).glyph_ids, [0, 34, 35, 36])
        self.assertIsNone(cff_charset(whole[:-3]))
        self.assertIsNone(cff_charset(cff(b"\x07" + struct.pack(">HB", 34, 2), 4, [])))
        self.assertIsNone(cff_charset(b"\x02" + whole[1:]))


class CharacterMapTests(unittest.TestCase):
    def test_tounicode_example_of_the_pdf_specification(self) -> None:
        """ISO 32000-1 9.10.3: code ranges, an array of ligatures and a surrogate pair."""
        width, found = parse_bf_cmap(
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange\n2 beginbfrange\n<0000> <005E> <0020>\n"
            b"<005F> <0061> [<00660066> <00660069> <00660066006C>]\nendbfrange\n1 beginbfchar\n<3A51> <D840DC3E>\nendbfchar"
        )
        self.assertEqual(width, 2)
        self.assertEqual((found[0], found[0x21], found[0x5E]), (" ", "A", "~"))
        self.assertEqual([found[code] for code in (0x5F, 0x60, 0x61)], ["ff", "fi", "ffl"])
        self.assertEqual(found[0x3A51], "\U0002003e")
        self.assertEqual(len(found), 0x62 + 1)

    def test_one_byte_codes_and_damaged_ranges(self) -> None:
        width, found = parse_bf_cmap(
            b"begincodespacerange <00> <FF> endcodespacerange beginbfrange <41> <43> <AC00> <00000000> <7FFFFFFF> <0041> <61> <62> <> endbfrange"
            b" beginbfrange <70> <71> [<0031> <0032> <0033>] endbfrange beginbfchar <80> <41> endbfchar"
        )
        self.assertEqual(width, 1)
        self.assertEqual(found, {0x41: "\uac00", 0x42: "\uac01", 0x43: "\uac02", 0x70: "1", 0x71: "2", 0x80: "A"})

    def test_white_space_inside_hexadecimal_strings(self) -> None:
        """ISO 32000-1 7.3.4.3: white space between the digits of a hexadecimal string is ignored."""
        width, found = parse_bf_cmap(
            b"begincodespacerange <00 00> <FF\nFF> endcodespacerange beginbfchar <00 01> <0066 0069> < 0002 > <AC\r\n00> endbfchar"
            b" beginbfrange <00 10> <00 11> <00 41> <00 20> <00 21> [<00 61> <0062 0063>] endbfrange"
        )
        self.assertEqual((width, found), (2, {1: "fi", 2: "\uac00", 0x10: "A", 0x11: "B", 0x20: "a", 0x21: "bc"}))
        spaced = b"begincodespacerange <00 00> <FF FF> endcodespacerange begincidrange <00 20> <00 21> 1 endcidrange begincidchar <AC 00> 7 endcidchar"
        self.assertEqual(parse_cid_cmap(spaced), (2, {0x20: 1, 0x21: 2, 0xAC00: 7}))

    def test_cid_ranges(self) -> None:
        """Adobe TN5014: cidrange gives consecutive CIDs from the first; one code width only."""
        content = b"begincodespacerange <0000> <FFFF> endcodespacerange begincidrange <0020> <0022> 1 <0030> <002F> 7 endcidrange begincidchar <AC00> 1086 endcidchar"
        self.assertEqual(parse_cid_cmap(content), (2, {0x20: 1, 0x21: 2, 0x22: 3, 0xAC00: 1086}))
        mixed = content.replace(b"<0000> <FFFF>", b"<00> <80> <8140> <FEFE>")
        self.assertIsNone(parse_cid_cmap(mixed))


if __name__ == "__main__":
    unittest.main()
