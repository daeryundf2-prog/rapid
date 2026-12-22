"""PDF composite (Type0) fonts without a ToUnicode map: text recovered only where a standard or
the embedded font program defines it, the rest disclosed as ``glyph-only``.

Every PDF and font program is synthetic and built byte-wise in the test.
"""

from __future__ import annotations

import gzip
import hashlib
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from rapidtriage.core import doc_text, pdf_cid
from rapidtriage.core.case_report import build_pdf_document, paginate_pdf_lines
from rapidtriage.core.docs import run_docs_search


def build_sfnt(tables: dict[bytes, bytes]) -> bytes:
    tags = sorted(tables)
    records = b""
    body = b""
    first = 12 + 16 * len(tags)
    for tag in tags:
        data = tables[tag]
        records += struct.pack(">4sIII", tag, 0, first + len(body), len(data))
        body += data + b"\x00" * (-len(data) % 4)
    return struct.pack(">IHHHH", 0x00010000, len(tags), 0, 0, 0) + records + body


def cmap_format4(mapping: dict[int, int], platform: int = 3, encoding: int = 1) -> bytes:
    """cmap table with one format 4 subtable, one segment per code (idDelta)."""
    segments = [(code, (gid - code) & 0xFFFF) for code, gid in sorted(mapping.items())] + [(0xFFFF, 1)]
    count = len(segments)
    ends = b"".join(struct.pack(">H", code) for code, _ in segments)
    deltas = b"".join(struct.pack(">H", delta) for _, delta in segments)
    body = ends + b"\x00\x00" + ends + deltas + b"\x00\x00" * count
    subtable = struct.pack(">HHHHHHH", 4, 14 + len(body), 0, count * 2, 0, 0, 0) + body
    return struct.pack(">HHHHI", 0, 1, platform, encoding, 12) + subtable


def post_format2(names: list[str]) -> bytes:
    """post 2.0 naming glyph ``i`` ``names[i]`` (all custom names except .notdef)."""
    indexes: list[int] = []
    custom: list[str] = []
    for name in names:
        if name == ".notdef":
            indexes.append(0)
        else:
            indexes.append(258 + len(custom))
            custom.append(name)
    header = struct.pack(">IIhhIIIII", 0x00020000, 0, 0, 0, 0, 0, 0, 0, 0)
    return (
        header
        + struct.pack(">H", len(names))
        + struct.pack(f">{len(names)}H", *indexes)
        + b"".join(bytes([len(name)]) + name.encode("latin-1") for name in custom)
    )


def cff_index(items: list[bytes]) -> bytes:
    if not items:
        return b"\x00\x00"
    offsets = [1]
    for item in items:
        offsets.append(offsets[-1] + len(item))
    return struct.pack(">HB", len(items), 4) + b"".join(struct.pack(">I", value) for value in offsets) + b"".join(items)


def cff_int(value: int) -> bytes:
    return b"\x1d" + struct.pack(">i", value)


def build_cff(charset_ids: list[int], strings: tuple[str, ...] = (), *, cid_keyed: bool = False) -> bytes:
    """Bare CFF FontSet: glyph ``i`` (1-based) has SID/CID ``charset_ids[i-1]``; empty charstrings."""
    items = [item.encode("latin-1") for item in strings]
    if cid_keyed:
        items += [b"Adobe", b"Identity"]
    header = bytes([1, 0, 4, 4])
    names = cff_index([b"Synthetic"])
    string_index = cff_index(items)
    global_subrs = cff_index([])
    charset = b"\x00" + b"".join(struct.pack(">H", value) for value in charset_ids)
    charstrings = cff_index([b"\x0e"] * (len(charset_ids) + 1))

    def top(charset_offset: int, charstrings_offset: int) -> bytes:
        ros = cff_int(391 + len(strings)) + cff_int(392 + len(strings)) + cff_int(0) + b"\x0c\x1e" if cid_keyed else b""
        return ros + cff_int(charset_offset) + b"\x0f" + cff_int(charstrings_offset) + b"\x11"

    base = len(header) + len(names) + len(cff_index([top(0, 0)])) + len(string_index) + len(global_subrs)
    top_index = cff_index([top(base, base + len(charset))])
    return header + names + top_index + string_index + global_subrs + charset + charstrings


def build_pdf(content: bytes, objects: dict[int, bytes | tuple[bytes, bytes]], *, fonts: bytes = b"/F1 5 0 R") -> bytes:
    """Page 3 draws ``content`` (object 4) with the font resources ``fonts``; ``objects`` from 5 on.

    A ``(dictionary, data)`` object is written as a FlateDecode stream."""
    every: dict[int, bytes | tuple[bytes, bytes]] = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Page /Parent 2 0 R /Resources << /Font << " + fonts + b" >> >> /Contents 4 0 R >>",
        4: (b"", content),
        **objects,
    }
    out = bytearray(b"%PDF-1.7\n")
    for number, body in sorted(every.items()):
        if isinstance(body, tuple):
            dictionary, data = body
            packed = zlib.compress(data)
            out += f"{number} 0 obj << {dictionary.decode('latin-1')} /Length {len(packed)} /Filter /FlateDecode >>\nstream\n".encode()
            out += packed + b"\nendstream\nendobj\n"
        else:
            out += f"{number} 0 obj ".encode() + body + b" endobj\n"
    out += b"trailer << /Root 1 0 R >>\n%%EOF\n"
    return bytes(out)


def show(codes: list[int], font: bytes = b"/F1") -> bytes:
    return b"BT " + font + b" 12 Tf 72 720 Td <" + "".join(f"{code:04X}" for code in codes).encode() + b"> Tj ET\n"


def type0(descendant: int, *, encoding: bytes = b"/Identity-H", extra: bytes = b"") -> bytes:
    return b"<< /Type /Font /Subtype /Type0 /BaseFont /ABCDEF+Synthetic /Encoding " + encoding + f" /DescendantFonts [{descendant} 0 R]".encode() + extra + b" >>"


def cid_font(subtype: bytes, *, ordering: bytes = b"Identity", descriptor: int | None = None, extra: bytes = b"") -> bytes:
    body = b"<< /Type /Font /Subtype /" + subtype + b" /BaseFont /ABCDEF+Synthetic /CIDSystemInfo << /Registry (Adobe) /Ordering (" + ordering + b") /Supplement 0 >>"
    if descriptor is not None:
        body += f" /FontDescriptor {descriptor} 0 R".encode()
    return body + extra + b" >>"


def descriptor(key: bytes, program: int) -> bytes:
    return b"<< /Type /FontDescriptor /FontName /ABCDEF+Synthetic /Flags 4 /" + key + f" {program} 0 R >>".encode()


def unique_glyphs(text: str) -> dict[str, int]:
    """Character -> glyph id 1.. in order of first use (a subset font's layout)."""
    glyphs: dict[str, int] = {}
    for char in text:
        glyphs.setdefault(char, len(glyphs) + 1)
    return glyphs


def extract(pdf: bytes) -> doc_text.DocumentText:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "doc.pdf"
        path.write_bytes(pdf)
        return doc_text.extract_pdf_document_text(path)


def truetype_identity_pdf(text: str, *, tables: dict[bytes, bytes] | None = None, codes: list[int] | None = None) -> bytes:
    glyphs = unique_glyphs(text)
    program = build_sfnt(tables if tables is not None else {b"cmap": cmap_format4({ord(char): gid for char, gid in glyphs.items()})})
    return build_pdf(
        show(codes if codes is not None else [glyphs[char] for char in text]),
        {
            5: type0(6),
            6: cid_font(b"CIDFontType2", descriptor=7, extra=b" /CIDToGIDMap /Identity"),
            7: descriptor(b"FontFile2", 8),
            8: (b"/Length1 0", program),
        },
    )


class EmbeddedFontProgramTests(unittest.TestCase):
    def test_identity_h_truetype_subset_unicode_cmap_recovers_text(self) -> None:
        result = extract(truetype_identity_pdf("계약서 사본 ABC"))
        self.assertEqual(result.status, "ok")
        self.assertIn("계약서 사본 ABC", result.text)
        self.assertEqual(result.reason, "")
        self.assertFalse([item for item in result.warnings if "glyph-only" in item])

    def test_cid_to_gid_map_stream_selects_the_glyph(self) -> None:
        text = "비밀번호"
        glyphs = unique_glyphs(text)
        program = build_sfnt({b"cmap": cmap_format4({ord(char): gid for char, gid in glyphs.items()})})
        # WHY: CIDs differ from glyph ids so the CIDToGIDMap stream bytes decide the glyph.
        cids = {char: 200 + gid * 3 for char, gid in glyphs.items()}
        cid_to_gid = bytearray(2 * (max(cids.values()) + 1))
        for char, cid in cids.items():
            cid_to_gid[cid * 2 : cid * 2 + 2] = struct.pack(">H", glyphs[char])
        pdf = build_pdf(
            show([cids[char] for char in text]),
            {
                5: type0(6),
                6: cid_font(b"CIDFontType2", descriptor=7, extra=b" /CIDToGIDMap 9 0 R"),
                7: descriptor(b"FontFile2", 8),
                8: (b"", program),
                9: (b"", bytes(cid_to_gid)),
            },
        )
        result = extract(pdf)
        self.assertEqual(result.status, "ok")
        self.assertIn("비밀번호", result.text)

    def test_post_glyph_names_spell_text_when_the_cmap_is_stripped(self) -> None:
        names = [".notdef", "uniD68C", "uniC758", "uni B", "space", "A", "f_i", "uniB85D.alt"]
        program = build_sfnt({b"post": post_format2(names)})
        pdf = build_pdf(
            show([1, 2, 4, 5, 6, 7, 3]),
            {
                5: type0(6),
                6: cid_font(b"CIDFontType2", descriptor=7),
                7: descriptor(b"FontFile2", 8),
                8: (b"", program),
            },
        )
        result = extract(pdf)
        self.assertEqual(result.status, "ok")
        self.assertIn("회의 Afi록", result.text)
        # WHY: "uni B" is no glyph-list format: one glyph-only glyph, not guessed.
        self.assertIn("glyph-only", result.reason)

    def test_symbol_and_macintosh_cmaps_are_not_text(self) -> None:
        # WHY: subset fonts in PDF files carry dummy (3,0)/(1,0) subtables mapping byte codes, not characters.
        glyphs = {0xF041: 1, 0xF042: 2}
        for platform, encoding, codes in ((3, 0, glyphs), (1, 0, {0x41: 1, 0x42: 2})):
            with self.subTest(platform=platform):
                pdf = truetype_identity_pdf("", tables={b"cmap": cmap_format4(codes, platform, encoding)}, codes=[1, 2])
                result = extract(pdf)
                self.assertEqual(result.status, "no-text")
                self.assertEqual(result.text, "")
                self.assertTrue(result.reason.startswith("glyph-only"), result.reason)
                self.assertIn("2개", result.reason)

    def test_name_keyed_cff_charset_names_glyphs(self) -> None:
        # WHY: CFF charset format 0 for glyphs 1-4: custom strings uniD55C/uniAE00 (SID 391/392), standard SIDs space (1) and A (34).
        program = build_cff([391, 392, 1, 34], ["uniD55C", "uniAE00"])
        pdf = build_pdf(
            show([1, 2, 3, 4]),
            {
                5: type0(6),
                6: cid_font(b"CIDFontType0", descriptor=7),
                7: descriptor(b"FontFile3", 8),
                8: (b"/Subtype /Type1C", program),
            },
        )
        result = extract(pdf)
        self.assertEqual(result.status, "ok")
        self.assertIn("한글 A", result.text)
        self.assertEqual(result.reason, "")

    def test_cid_keyed_cff_holds_no_characters_without_a_collection(self) -> None:
        program = build_cff([1086, 1087], cid_keyed=True)
        objects: dict[int, bytes | tuple[bytes, bytes]] = {
            5: type0(6),
            6: cid_font(b"CIDFontType0", descriptor=7),
            7: descriptor(b"FontFile3", 8),
            8: (b"/Subtype /CIDFontType0C", program),
        }
        result = extract(build_pdf(show([1086, 1087]), objects))
        self.assertEqual(result.status, "no-text")
        self.assertTrue(result.reason.startswith("glyph-only"), result.reason)
        # WHY: the same CIDs in the Adobe-Korea1 collection are 가/각 (Adobe-Korea1-UCS2 provenance).
        objects[6] = cid_font(b"CIDFontType0", ordering=b"Korea1", descriptor=7)
        result = extract(build_pdf(show([1086, 1087]), objects))
        self.assertEqual(result.status, "ok")
        self.assertIn("가각", result.text)

    def test_partial_tounicode_falls_back_to_the_font_program_per_code(self) -> None:
        text = "압수목록"
        glyphs = unique_glyphs(text)
        program = build_sfnt({b"cmap": cmap_format4({ord(char): gid for char, gid in glyphs.items() if char != "압"})})
        to_unicode = b"begincmap\n1 begincodespacerange <0000> <FFFF> endcodespacerange\n1 beginbfchar\n<0001> <C555>\nendbfchar\nendcmap"
        pdf = build_pdf(
            show([glyphs[char] for char in text]),
            {
                5: type0(6, extra=b" /ToUnicode 9 0 R"),
                6: cid_font(b"CIDFontType2", descriptor=7),
                7: descriptor(b"FontFile2", 8),
                8: (b"", program),
                9: (b"", to_unicode),
            },
        )
        result = extract(pdf)
        self.assertIn("압수목록", result.text)
        self.assertEqual(result.reason, "")

    def test_malformed_font_programs_are_glyph_only_not_errors(self) -> None:
        good = build_sfnt({b"cmap": cmap_format4({0xAC00: 1})})
        for label, key, program in (
            ("truncated sfnt", b"FontFile2", good[:30]),
            ("table past the end", b"FontFile2", good[:12] + struct.pack(">4sIII", b"cmap", 0, 4000, 9000)),
            ("garbage cff", b"FontFile3", b"\x01\x00\x04\x04\xff\xff\x09"),
        ):
            with self.subTest(label):
                pdf = build_pdf(
                    show([1]),
                    {
                        5: type0(6),
                        6: cid_font(b"CIDFontType2" if key == b"FontFile2" else b"CIDFontType0", descriptor=7),
                        7: descriptor(key, 8),
                        8: (b"", program),
                    },
                )
                result = extract(pdf)
                self.assertEqual(result.status, "no-text")
                self.assertTrue(result.reason.startswith("glyph-only"), result.reason)


class CharacterCollectionTests(unittest.TestCase):
    def test_non_embedded_adobe_collections_map_cids_to_unicode(self) -> None:
        # WHY: CIDs taken from Adobe-Korea1-UCS2 / Adobe-Japan1-UCS2 (mapping-resources-pdf provenance).
        cases = (
            (b"Korea1", [3296, 1238, 1, 34], "한글 A"),
            (b"Japan1", [3284, 3722, 1952], "日本語"),
        )
        for ordering, cids, expected in cases:
            with self.subTest(ordering=ordering):
                pdf = build_pdf(show(cids), {5: type0(6), 6: cid_font(b"CIDFontType0", ordering=ordering)})
                result = extract(pdf)
                self.assertEqual(result.status, "ok")
                self.assertIn(expected, result.text)

    def test_bundled_cmaps_are_the_upstream_files_with_their_license(self) -> None:
        # WHY: sha256 of adobe-type-tools/mapping-resources-pdf pdf2unicode/<name> at commit 2dd5e53.
        upstream = {
            "Adobe-CNS1-UCS2": "8375afd535e153a7e3bcf448be93e5012b26229547a20d52520e46e3c386351f",
            "Adobe-GB1-UCS2": "368b40ec05568faf323cfbbddf23c60d566bbc88e366981eb6541b026381a3b8",
            "Adobe-Japan1-UCS2": "6a9693361647a37996312cc57071bb79f8c06411207be7c730a83fda1254cd82",
            "Adobe-Korea1-UCS2": "45bcf869acdcec2507f75836919e589e7137b9f9dbaa8e4975747035024248ef",
            "Adobe-KR-UCS2": "6861a3208f331ecd73369c5d51eacf3b72c820fe3c87524f79c9ac1bb16830ec",
        }
        for name, digest in upstream.items():
            with self.subTest(name=name):
                content = gzip.decompress((pdf_cid.CID_MAPS_DIR / f"{name}.gz").read_bytes())
                self.assertEqual(hashlib.sha256(content).hexdigest(), digest)
        license_text = (pdf_cid.CID_MAPS_DIR / "LICENSE.txt").read_text(encoding="utf-8")
        self.assertIn("Copyright 1990-2019 Adobe", license_text)
        self.assertIn("Redistributions in binary form must reproduce", license_text)

    def test_every_bundled_collection_loads_without_notdef_or_variation_selectors(self) -> None:
        for ordering in pdf_cid.COLLECTIONS:
            with self.subTest(ordering=ordering):
                table = pdf_cid.collection_text(ordering)
                self.assertGreater(len(table), 15000)
                self.assertNotIn(0, table)
                self.assertFalse([text for text in table.values() if "\ufffd" in text or "\ufe00" in text])
        self.assertEqual(pdf_cid.collection_text("Identity"), {})

    def test_embedded_cmap_stream_maps_codes_to_collection_cids(self) -> None:
        cmap = (
            b"/CIDInit /ProcSet findresource begin 12 dict begin begincmap\n"
            b"1 begincodespacerange <0000> <FFFF> endcodespacerange\n"
            b"1 begincidrange <0041> <0043> 1086 endcidrange\n1 begincidchar <0050> 34 endcidchar\n"
            b"endcmap CMapName currentdict /CMap defineresource pop end end"
        )
        objects: dict[int, bytes | tuple[bytes, bytes]] = {
            5: type0(6, encoding=b"9 0 R"),
            6: cid_font(b"CIDFontType0", ordering=b"Korea1"),
            9: (b"/Type /CMap /CMapName /Custom", cmap),
        }
        result = extract(build_pdf(show([0x41, 0x42, 0x43, 0x50, 0x60]), objects))
        self.assertIn("가각간A", result.text)
        self.assertIn("1개", result.reason)  # WHY: byte code <0060> is outside the embedded CMap: glyph-only

    def test_codes_of_an_undecodable_predefined_cmap_are_not_read_as_cids(self) -> None:
        # WHY: KSC-H (ISO-2022 GL) has no stdlib codec for its encoding: its code <043E> is not CID 1086 (가).
        font = b"<< /Type /Font /Subtype /Type0 /BaseFont /Synthetic /Encoding /KSC-H /DescendantFonts [6 0 R] >>"
        result = extract(build_pdf(show([0x043E]), {5: font, 6: cid_font(b"CIDFontType0", ordering=b"Korea1")}))
        self.assertEqual(result.status, "no-text")
        self.assertNotIn("가", result.text)
        self.assertTrue(result.reason.startswith("glyph-only"), result.reason)

    def test_inline_descendant_font_dictionary(self) -> None:
        font = (
            b"<< /Type /Font /Subtype /Type0 /BaseFont /HYSMyeongJo /Encoding /Identity-H /DescendantFonts "
            b"[<< /Type /Font /Subtype /CIDFontType0 /BaseFont /HYSMyeongJo /W [1 [500]] "
            b"/CIDSystemInfo << /Registry (Adobe) /Ordering (Korea1) /Supplement 2 >> >>] >>"
        )
        result = extract(build_pdf(show([1086]), {5: font}))
        self.assertIn("가", result.text)


class PredefinedCMapTests(unittest.TestCase):
    def test_predefined_cjk_cmaps_decode_codes_as_their_encoding(self) -> None:
        cases = (
            (b"/UniKS-UCS2-H", "증거 목록".encode("utf-16-be"), "증거 목록"),
            (b"/UniJIS-UTF16-V", "証拠".encode("utf-16-be"), "証拠"),
            (b"/KSCms-UHC-H", "증거 목록".encode("cp949"), "증거 목록"),
            (b"/KSC-EUC-H", "목록".encode("euc_kr"), "목록"),
            (b"/90ms-RKSJ-H", "証拠".encode("cp932"), "証拠"),
            (b"/GBK-EUC-H", "证据".encode("gbk"), "证据"),
            (b"/ETen-B5-H", "證據".encode("cp950"), "證據"),
        )
        for encoding, raw, expected in cases:
            with self.subTest(encoding=encoding):
                content = b"BT /F1 12 Tf 72 720 Td <" + raw.hex().encode() + b"> Tj ET"
                font = b"<< /Type /Font /Subtype /Type0 /BaseFont /Synthetic /Encoding " + encoding + b" /DescendantFonts [6 0 R] >>"
                result = extract(build_pdf(content, {5: font, 6: cid_font(b"CIDFontType0", ordering=b"Korea1")}))
                self.assertEqual(result.status, "ok")
                self.assertIn(expected, result.text)

    def test_undecodable_bytes_in_a_predefined_cmap_are_glyph_only(self) -> None:
        content = b"BT /F1 12 Tf 72 720 Td <" + ("목록".encode("euc_kr") + b"\xff\xfe").hex().encode() + b"> Tj ET"
        font = b"<< /Type /Font /Subtype /Type0 /BaseFont /Synthetic /Encoding /KSC-EUC-H /DescendantFonts [6 0 R] >>"
        result = extract(build_pdf(content, {5: font, 6: cid_font(b"CIDFontType0", ordering=b"Korea1")}))
        self.assertIn("목록", result.text)
        self.assertNotIn("\ufffd", result.text)
        self.assertIn("glyph-only", result.reason)

    def test_rapidtriage_case_report_pdf_is_searchable(self) -> None:
        # WHY: core/case_report writes HYGoThic-Medium with /UniKS-UTF16-H and no ToUnicode in its PDF.
        pdf = build_pdf_document(paginate_pdf_lines([("사건 보고서 증거 목록", 14), ("해시 검증 완료", 10)]))
        result = extract(pdf)
        self.assertEqual(result.status, "ok")
        self.assertIn("사건 보고서 증거 목록", result.text)
        self.assertIn("해시 검증 완료", result.text)


class GlyphOnlyDisclosureTests(unittest.TestCase):
    def test_glyph_only_part_of_a_readable_document_reaches_the_docs_row(self) -> None:
        glyphs = unique_glyphs("계약서")
        program = build_sfnt({b"cmap": cmap_format4({ord(char): gid for char, gid in glyphs.items()})})
        content = show([1, 2, 3]) + show([7, 8, 9], b"/F2")
        pdf = build_pdf(
            content,
            {
                5: type0(6),
                6: cid_font(b"CIDFontType2", descriptor=7),
                7: descriptor(b"FontFile2", 8),
                8: (b"", program),
                9: type0(10),
                10: cid_font(b"CIDFontType2"),  # WHY: not embedded, Adobe-Identity: no source for these PDF codes
            },
            fonts=b"/F1 5 0 R /F2 9 0 R",
        )
        result = extract(pdf)
        self.assertEqual(result.status, "ok")
        self.assertIn("계약서", result.text)
        self.assertTrue(result.reason.startswith("glyph-only"), result.reason)
        self.assertIn("3개", result.reason)
        self.assertIn(result.reason, result.warnings)
        self.assertEqual(result.as_metadata()["text_reason"], result.reason)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "contract.pdf").write_bytes(pdf)
            payload = run_docs_search(root, ["계약서"], manifest={"providers": []})
        row = payload["candidates"][0]
        self.assertTrue(row["matched"])
        self.assertTrue(str(row["text_reason"]).startswith("glyph-only"))


class GlyphNameTests(unittest.TestCase):
    def test_adobe_glyph_list_forms_only(self) -> None:
        cases = {
            "uniAC00": "가",
            "uni00410042": "AB",
            "u1F600": "\U0001f600",
            "f_i": "fi",
            "a.sc": "a",
            "quoteright": "\u2019",
            "space": " ",
            "zero": "0",
            "grave": "`",
            "asciitilde": "~",
            "g12": "",
            "cid01086": "",
            "uniac00": "",  # WHY: lowercase hex is not a glyph-list format
            "uniE000": "",  # WHY: a private-use code point is no text in any encoding
            "uniD800": "",  # WHY: a surrogate is no Unicode scalar in any encoding
            ".notdef": "",
            "uniAC00_g12": "",  # WHY: one unreadable component makes the whole name unreadable (AGL specification)
        }
        for name, expected in cases.items():
            with self.subTest(name=name):
                self.assertEqual(pdf_cid.glyph_name_text(name), expected)


if __name__ == "__main__":
    unittest.main()
