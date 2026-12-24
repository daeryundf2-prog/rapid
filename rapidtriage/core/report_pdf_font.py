"""The two bundled TrueType fonts of the PDF report: which characters they draw, how wide, and what to embed.

``report_fonts/*.ttf`` hold every modern Hangul syllable (``scripts/build-report-fonts.py``). A report
embeds only the outlines it uses, under their original glyph numbers, so the glyph number is the character
code of the PDF and no renumbering is needed.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path

_FONT_DIR = Path(__file__).with_name("report_fonts")
_EMBEDDED_TABLES = ("glyf", "head", "hhea", "hmtx", "loca", "maxp")
_COMPOSITE_MORE = 0x0020


class PdfFont:
    """One weight of the report font."""

    def __init__(self, name: str) -> None:
        self.name = f"RFRPRT+RapidForensicReport-{name.capitalize()}"
        self._data = (_FONT_DIR / f"{name}.ttf").read_bytes()
        count = struct.unpack_from(">H", self._data, 4)[0]
        self._tables: dict[str, tuple[int, int]] = {}
        for index in range(count):
            tag, _checksum, offset, length = struct.unpack_from(">4sLLL", self._data, 12 + index * 16)
            self._tables[tag.decode("ascii")] = (offset, length)
        head, hhea = self._tables["head"][0], self._tables["hhea"][0]
        self._units = struct.unpack_from(">H", self._data, head + 18)[0]
        self._long_offsets = struct.unpack_from(">h", self._data, head + 50)[0] == 1
        self.ascent, self.descent = (value * 1000 // self._units for value in struct.unpack_from(">hh", self._data, hhea + 4))
        self._metrics = struct.unpack_from(">H", self._data, hhea + 34)[0]
        self.glyph_count = struct.unpack_from(">H", self._data, self._tables["maxp"][0] + 4)[0]
        self.glyphs = self._read_cmap()

    def glyph(self, char: str) -> int:
        """Glyph number of ``char``; 0 when the font does not draw it."""
        return self.glyphs.get(ord(char), 0)

    def advance(self, glyph: int) -> float:
        """Width of a glyph in 1/1000 of the font size."""
        offset = self._tables["hmtx"][0] + min(glyph, self._metrics - 1) * 4
        return struct.unpack_from(">H", self._data, offset)[0] * 1000 / self._units

    def subset(self, glyphs: Iterable[int]) -> bytes:
        """The font file with the outlines of ``glyphs`` only; every glyph keeps its number and width."""
        wanted = {0, *glyphs}
        pending = list(wanted)
        while pending:
            for part in self._components(self._outline(pending.pop())):
                if part not in wanted:
                    wanted.add(part)
                    pending.append(part)
        outlines = bytearray()
        offsets = [0]
        for glyph in range(self.glyph_count):
            if glyph in wanted:
                outline = self._outline(glyph)
                outlines += outline + b"\0" * (-len(outline) % 4)
            offsets.append(len(outlines))
        head = bytearray(self._table("head"))
        struct.pack_into(">h", head, 50, 1)
        tables = {tag: self._table(tag) for tag in _EMBEDDED_TABLES}
        tables.update(glyf=bytes(outlines), head=bytes(head), loca=struct.pack(f">{len(offsets)}L", *offsets))
        return _font_file(tables)

    def _table(self, tag: str) -> bytes:
        offset, length = self._tables[tag]
        return self._data[offset : offset + length]

    def _outline(self, glyph: int) -> bytes:
        loca = self._tables["loca"][0]
        if self._long_offsets:
            start, end = struct.unpack_from(">LL", self._data, loca + glyph * 4)
        else:
            start, end = (value * 2 for value in struct.unpack_from(">HH", self._data, loca + glyph * 2))
        base = self._tables["glyf"][0]
        return self._data[base + start : base + end]

    @staticmethod
    def _components(outline: bytes) -> list[int]:
        if len(outline) < 10 or struct.unpack_from(">h", outline)[0] >= 0:
            return []
        parts: list[int] = []
        offset = 10
        flags = _COMPOSITE_MORE
        while flags & _COMPOSITE_MORE:
            flags, glyph = struct.unpack_from(">HH", outline, offset)
            parts.append(glyph)
            offset += 4 + (4 if flags & 0x0001 else 2)
            offset += 2 if flags & 0x0008 else 4 if flags & 0x0040 else 8 if flags & 0x0080 else 0
        return parts

    def _read_cmap(self) -> dict[int, int]:
        """Character code to glyph number, from the font's format 4 table (Basic Multilingual Plane)."""
        base = self._tables["cmap"][0]
        count = struct.unpack_from(">H", self._data, base + 2)[0]
        records = [struct.unpack_from(">HHL", self._data, base + 4 + index * 8) for index in range(count)]
        start = base + next(offset for platform, encoding, offset in records if (platform, encoding) == (3, 1))
        segments = struct.unpack_from(">H", self._data, start + 6)[0] // 2
        ends = struct.unpack_from(f">{segments}H", self._data, start + 14)
        starts = struct.unpack_from(f">{segments}H", self._data, start + 16 + segments * 2)
        deltas = struct.unpack_from(f">{segments}H", self._data, start + 16 + segments * 4)
        ranges_at = start + 16 + segments * 6
        ranges = struct.unpack_from(f">{segments}H", self._data, ranges_at)
        glyphs: dict[int, int] = {}
        for index in range(segments):
            for code in range(starts[index], min(ends[index], 0xFFFE) + 1):
                glyph = code
                if ranges[index]:
                    at = ranges_at + index * 2 + ranges[index] + (code - starts[index]) * 2
                    glyph = struct.unpack_from(">H", self._data, at)[0]
                    if not glyph:
                        continue
                glyph = (glyph + deltas[index]) & 0xFFFF
                if glyph:
                    glyphs[code] = glyph
        return glyphs


def _font_file(tables: dict[str, bytes]) -> bytes:
    count = len(tables)
    power = count.bit_length() - 1
    header = struct.pack(">LHHHH", 0x00010000, count, 16 << power, power, (count - (1 << power)) * 16)
    directory = bytearray()
    body = bytearray()
    for tag in sorted(tables):
        data = tables[tag]
        padded = data + b"\0" * (-len(data) % 4)
        checksum = sum(struct.unpack(f">{len(padded) // 4}L", padded)) & 0xFFFFFFFF
        directory += struct.pack(">4sLLL", tag.encode("ascii"), checksum, 12 + count * 16 + len(body), len(data))
        body += padded
    return bytes(header + directory + body)


@lru_cache(maxsize=2)
def pdf_font(name: str) -> PdfFont:
    return PdfFont(name)
