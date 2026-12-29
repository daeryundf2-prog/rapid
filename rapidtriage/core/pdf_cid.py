"""Unicode for PDF composite (Type0) font codes that carry no ``/ToUnicode`` map.

Only mappings that are defined by a standard or by the embedded font itself are used; a code
none of them covers stays unmapped (``glyph-only``) instead of being guessed:

* predefined CJK CMaps (``/Encoding /UniKS-UCS2-H``, ``/KSCms-UHC-H``, ``/90ms-RKSJ-H`` ...):
  the character code *is* text in the named encoding (UCS-2/UTF-16/UTF-8/UTF-32, EUC-KR, CP949,
  Shift-JIS, EUC-JP, GB2312, GBK, GB18030, Big5) and is decoded with the stdlib codec;
* ``Identity-H``/``-V`` with an ``Adobe-Korea1/KR/Japan1/GB1/CNS1`` character collection: the
  code is the CID and Adobe's ``Adobe-<ordering>-UCS2`` CMap (PDF 32000-1 §9.10.2 step b) maps it,
  bundled gzip-compressed and byte-identical in ``pdf_cid_maps/`` (adobe-type-tools/
  mapping-resources-pdf ``pdf2unicode/`` at commit 2dd5e53, BSD-3-Clause, ``LICENSE.txt``);
* the embedded font program: TrueType/OpenType ``cmap`` Unicode subtables (3,1)/(3,10)/(0,*),
  ``post`` 2.0 glyph names, and the charset glyph names of a name-keyed CFF font. Names are read
  only in Adobe Glyph List *forms* (``uniXXXX``, ``uXXXX[XX]``, ASCII names, ``_`` ligatures,
  ``.suffix`` variants); any other name (``g12``, ``cid00042``) is not text.
"""

from __future__ import annotations

import codecs
import gzip
import re
import struct
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import cache
from pathlib import Path

__all__ = [
    "CffCharset",
    "cff_charset",
    "collection_text",
    "glyph_name_text",
    "parse_bf_cmap",
    "parse_cid_cmap",
    "predefined_cmap_decoder",
    "sfnt_glyph_text",
    "sfnt_table",
    "utf16be_hex",
]

CID_MAPS_DIR = Path(__file__).with_name("pdf_cid_maps")
# WHY: Registry-Ordering of the bundled Adobe-<ordering>-UCS2 CMaps (provenance: pdf_cid_maps/LICENSE.txt).
COLLECTIONS = ("Korea1", "KR", "Japan1", "GB1", "CNS1")
# WHY: glyph ids/CIDs are 16-bit in these font formats; a program or CIDToGIDMap claiming more is malformed.
MAX_GLYPHS = 65536
# WHY: bounds the code points walked in one cmap (format 12 groups can claim the whole range).
MAX_CMAP_CODES = 0x110000
_VARIATION_SELECTORS_RE = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]")


def utf16be_hex(value: bytes) -> str:
    try:
        raw = bytes.fromhex(value.decode("ascii"))
    except ValueError:
        return ""
    if len(raw) % 2:
        raw = b"\x00" + raw
    return raw.decode("utf-16-be", errors="ignore")


_SPACED_HEX_RE = re.compile(rb"<[0-9A-Fa-f]*\s[0-9A-Fa-f\s]*>")


def _compact_hex(content: bytes) -> bytes:
    """``content`` without the white space a hexadecimal string may contain (PDF 32000-1 §7.3.4.3)."""
    return _SPACED_HEX_RE.sub(lambda match: b"".join(match.group(0).split()), content)


def parse_bf_cmap(content: bytes) -> tuple[int | None, dict[int, str]]:
    """``(code byte width or None, code -> text)`` of a ``bfchar``/``bfrange`` CMap."""
    content = _compact_hex(content)
    code_bytes: int | None = None
    for block in re.findall(rb"begincodespacerange(.*?)endcodespacerange", content, re.DOTALL):
        first = re.search(rb"<([0-9A-Fa-f]+)>", block)
        if first:
            code_bytes = max(1, len(first.group(1)) // 2)
            break
    mapping: dict[int, str] = {}
    for block in re.findall(rb"beginbfchar(.*?)endbfchar", content, re.DOTALL):
        for source, target in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]*)>", block):
            mapping[int(source, 16)] = utf16be_hex(target)
    for block in re.findall(rb"beginbfrange(.*?)endbfrange", content, re.DOTALL):
        for match in re.finditer(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(<[0-9A-Fa-f]*>|\[[^\]]*\])", block):
            low, high = int(match.group(1), 16), int(match.group(2), 16)
            target = match.group(3)
            if high - low > 65535:
                continue
            if target.startswith(b"["):
                items = re.findall(rb"<([0-9A-Fa-f]*)>", target)
                for offset, item in enumerate(items[: high - low + 1]):
                    mapping[low + offset] = utf16be_hex(item)
            else:
                base_hex = target[1:-1]
                if not base_hex:
                    continue
                base = int(base_hex, 16)
                width = len(base_hex)
                for offset in range(high - low + 1):
                    mapping[low + offset] = utf16be_hex(format(base + offset, f"0{width}x").encode())
    return code_bytes, mapping


def parse_cid_cmap(content: bytes) -> tuple[int, dict[int, int]] | None:
    """``(code byte width, code -> CID)`` of an embedded CMap stream (``cidrange``/``cidchar``).

    None when its codespace mixes code widths or it maps nothing; codes an embedded CMap inherits
    through ``usecmap`` are not read."""
    content = _compact_hex(content)
    widths = {
        len(low) // 2
        for block in re.findall(rb"begincodespacerange(.*?)endcodespacerange", content, re.DOTALL)
        for low in re.findall(rb"<([0-9A-Fa-f]+)>\s*<[0-9A-Fa-f]+>", block)
    }
    if len(widths) != 1:
        return None
    mapping: dict[int, int] = {}
    budget = MAX_CMAP_CODES
    for block in re.findall(rb"begincidrange(.*?)endcidrange", content, re.DOTALL):
        for low_hex, high_hex, first in re.findall(rb"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*(\d+)", block):
            low, high = int(low_hex, 16), int(high_hex, 16)
            if low > high or high - low >= min(budget, MAX_GLYPHS):
                continue
            budget -= high - low + 1
            for offset in range(high - low + 1):
                mapping[low + offset] = int(first) + offset
    for block in re.findall(rb"begincidchar(.*?)endcidchar", content, re.DOTALL):
        for code, cid in re.findall(rb"<([0-9A-Fa-f]+)>\s*(\d+)", block):
            mapping[int(code, 16)] = int(cid)
    return (widths.pop(), mapping) if mapping else None


@cache
def collection_text(ordering: str) -> Mapping[int, str]:
    """CID -> text of an Adobe character collection (empty for an unbundled ordering).

    U+FFFD (CID 0, ``.notdef``) is no text; variation selectors are dropped so a glyph variant
    still matches its base character in a search."""
    if ordering not in COLLECTIONS:
        return {}
    content = gzip.decompress((CID_MAPS_DIR / f"Adobe-{ordering}-UCS2.gz").read_bytes())
    _, mapping = parse_bf_cmap(content)
    out: dict[int, str] = {}
    for cid, text in mapping.items():
        text = _VARIATION_SELECTORS_RE.sub("", text)
        if text and text != "\ufffd":
            out[cid] = text
    return out


_UNICODE_CMAP_RE = re.compile(r"Uni[A-Za-z0-9]*-(UCS2|UTF16|UTF8|UTF32)(?:-HW)?-[HV]")
_UNICODE_CMAP_CODECS = {"UCS2": "utf-16-be", "UTF16": "utf-16-be", "UTF8": "utf-8", "UTF32": "utf-32-be"}
# WHY: predefined CMaps (PDF 32000-1 Table 118) whose codes are a legacy encoding Python decodes;
# ISO-2022 "GL" CMaps (``H``, ``KSC-H``, ``GB-H`` ...), CNS-EUC and GB/T 12345 have no stdlib codec.
_LEGACY_CMAP_CODECS = {
    "KSC-EUC": "euc_kr",
    "KSCpc-EUC": "cp949",
    "KSCms-UHC": "cp949",
    "KSCms-UHC-HW": "cp949",
    "90ms-RKSJ": "cp932",
    "90msp-RKSJ": "cp932",
    "90pv-RKSJ": "shift_jis",
    "83pv-RKSJ": "shift_jis",
    "Add-RKSJ": "shift_jis",
    "Ext-RKSJ": "shift_jis",
    "EUC": "euc_jp",
    "GB-EUC": "gb2312",
    "GBpc-EUC": "gb2312",
    "GBK-EUC": "gbk",
    "GBKp-EUC": "gbk",
    "GBK2K": "gb18030",
    "B5pc": "big5",
    "ETen-B5": "cp950",
    "ETenms-B5": "cp950",
    "HKscs-B5": "big5hkscs",
}


def predefined_cmap_decoder(name: str) -> Callable[[bytes], tuple[str, int]] | None:
    """Decoder ``bytes -> (text, undecodable glyph count)`` for a predefined CJK CMap name."""
    match = _UNICODE_CMAP_RE.fullmatch(name)
    if match:
        codec = _UNICODE_CMAP_CODECS[match.group(1)]
    else:
        base, _, direction = name.rpartition("-")
        codec = _LEGACY_CMAP_CODECS.get(base) if direction in ("H", "V") else None
    if codec is None:
        return None
    info = codecs.lookup(codec)

    def decode(raw: bytes) -> tuple[str, int]:
        text = info.decode(raw, "replace")[0]
        missing = text.count("\ufffd")
        return (text.replace("\ufffd", "") if missing else text), missing

    return decode


# WHY: Adobe Glyph List names of U+0020-U+007E in code point order (AGL specification).
_ASCII_GLYPH_NAMES = (
    "space", "exclam", "quotedbl", "numbersign", "dollar", "percent", "ampersand", "quotesingle",
    "parenleft", "parenright", "asterisk", "plus", "comma", "hyphen", "period", "slash",
    "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
    "colon", "semicolon", "less", "equal", "greater", "question", "at",
    *"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "bracketleft", "backslash", "bracketright", "asciicircum", "underscore", "grave",
    *"abcdefghijklmnopqrstuvwxyz",
    "braceleft", "bar", "braceright", "asciitilde",
)  # fmt: skip
_NAME_TEXT: dict[str, str] = {name: chr(0x20 + index) for index, name in enumerate(_ASCII_GLYPH_NAMES)}
# WHY: PDF 32000-1 Annex D assigns WinAnsiEncoding names to codes 0x80–0xFF.
_WINANSI_GLYPH_NAMES = (
    "Euro", "quotesinglbase", "florin", "quotedblbase", "ellipsis", "dagger", "daggerdbl", "circumflex",
    "perthousand", "Scaron", "guilsinglleft", "OE", "Zcaron", "quoteleft", "quoteright", "quotedblleft",
    "quotedblright", "bullet", "endash", "emdash", "tilde", "trademark", "scaron", "guilsinglright", "oe",
    "zcaron", "Ydieresis", "nbspace", "exclamdown", "cent", "sterling", "currency", "yen", "brokenbar", "section",
    "dieresis", "copyright", "ordfeminine", "guillemotleft", "logicalnot", "sfthyphen", "registered", "macron",
    "degree", "plusminus", "twosuperior", "threesuperior", "acute", "mu", "paragraph", "periodcentered",
    "cedilla", "onesuperior", "ordmasculine", "guillemotright", "onequarter", "onehalf", "threequarters",
    "questiondown", "Agrave", "Aacute", "Acircumflex", "Atilde", "Adieresis", "Aring", "AE", "Ccedilla", "Egrave",
    "Eacute", "Ecircumflex", "Edieresis", "Igrave", "Iacute", "Icircumflex", "Idieresis", "Eth", "Ntilde",
    "Ograve", "Oacute", "Ocircumflex", "Otilde", "Odieresis", "multiply", "Oslash", "Ugrave", "Uacute",
    "Ucircumflex", "Udieresis", "Yacute", "Thorn", "germandbls", "agrave", "aacute", "acircumflex", "atilde",
    "adieresis", "aring", "ae", "ccedilla", "egrave", "eacute", "ecircumflex", "edieresis", "igrave", "iacute",
    "icircumflex", "idieresis", "eth", "ntilde", "ograve", "oacute", "ocircumflex", "otilde", "odieresis",
    "divide", "oslash", "ugrave", "uacute", "ucircumflex", "udieresis", "yacute", "thorn", "ydieresis",
)
_NAME_TEXT.update(zip(_WINANSI_GLYPH_NAMES, bytes(range(128, 256)).decode("cp1252", errors="ignore"), strict=True))
# WHY: TrueType ``post`` format names 3-97 follow the Macintosh standard order (space .. asciitilde).
_MAC_GLYPH_NAMES = {3 + index: name for index, name in enumerate(_ASCII_GLYPH_NAMES)}
# WHY: CFF standard strings 1-95 are StandardEncoding 0x20-0x7E by specification (quoteright/quoteleft at 0x27/0x60).
_CFF_STANDARD_STRINGS = {
    1 + index: {"quotesingle": "quoteright", "grave": "quoteleft"}.get(name, name)
    for index, name in enumerate(_ASCII_GLYPH_NAMES)
}
_UNI_RE = re.compile(r"uni((?:[0-9A-F]{4})+)")
_U_RE = re.compile(r"u([0-9A-F]{4,6})")


def _scalar(value: int) -> str:
    """The character of a code point that is text: no controls, surrogates, U+FFFD or private use."""
    if value < 0x20 or 0xD800 <= value <= 0xDFFF or 0xE000 <= value <= 0xF8FF or value == 0xFFFD or value >= 0xF0000:
        return ""
    return chr(value)


def glyph_name_text(name: str) -> str:
    """Text a glyph name spells under the Adobe Glyph List rules, ``""`` when it spells none."""
    base = name.split(".", 1)[0]
    if not base:
        return ""
    parts: list[str] = []
    for component in base.split("_"):
        text = _NAME_TEXT.get(component)
        if text is None:
            uni = _UNI_RE.fullmatch(component)
            u = _U_RE.fullmatch(component)
            if uni:
                digits = uni.group(1)
                text = "".join(_scalar(int(digits[i : i + 4], 16)) for i in range(0, len(digits), 4))
                text = text if len(text) * 4 == len(digits) else ""
            elif u:
                text = _scalar(int(u.group(1), 16))
        if not text:
            return ""
        parts.append(text)
    return "".join(parts)


def sfnt_table(data: bytes, tag: bytes) -> bytes | None:
    if len(data) < 12 or data[:4] not in (b"\x00\x01\x00\x00", b"OTTO", b"true"):
        return None
    count = struct.unpack_from(">H", data, 4)[0]
    for index in range(count):
        offset = 12 + index * 16
        if offset + 16 > len(data):
            return None
        record_tag, _checksum, start, length = struct.unpack_from(">4sIII", data, offset)
        if record_tag == tag:
            return data[start : start + length] if start + length <= len(data) else None
    return None


def _cmap_subtable(table: bytes, offset: int) -> dict[int, int]:
    """Code point -> glyph id of one cmap subtable (formats 0, 4, 6, 12)."""
    out: dict[int, int] = {}
    if offset + 4 > len(table):
        return out
    fmt = struct.unpack_from(">H", table, offset)[0]
    if fmt == 0 and offset + 262 <= len(table):
        for code, gid in enumerate(table[offset + 6 : offset + 262]):
            if gid:
                out[code] = gid
    elif fmt == 4 and offset + 14 <= len(table):
        seg_count = struct.unpack_from(">H", table, offset + 6)[0] // 2
        ends_at = offset + 14
        starts_at = ends_at + seg_count * 2 + 2
        deltas_at = starts_at + seg_count * 2
        ranges_at = deltas_at + seg_count * 2
        if ranges_at + seg_count * 2 > len(table):
            return out
        for segment in range(seg_count):
            end = struct.unpack_from(">H", table, ends_at + segment * 2)[0]
            start = struct.unpack_from(">H", table, starts_at + segment * 2)[0]
            delta = struct.unpack_from(">H", table, deltas_at + segment * 2)[0]
            range_offset = struct.unpack_from(">H", table, ranges_at + segment * 2)[0]
            if start > end or start == 0xFFFF:
                continue
            for code in range(start, end + 1):
                if range_offset:
                    at = ranges_at + segment * 2 + range_offset + (code - start) * 2
                    if at + 2 > len(table):
                        break
                    gid = struct.unpack_from(">H", table, at)[0]
                    gid = (gid + delta) & 0xFFFF if gid else 0
                else:
                    gid = (code + delta) & 0xFFFF
                if gid:
                    out[code] = gid
    elif fmt == 6 and offset + 10 <= len(table):
        first, count = struct.unpack_from(">HH", table, offset + 6)
        for index in range(min(count, (len(table) - offset - 10) // 2)):
            gid = struct.unpack_from(">H", table, offset + 10 + index * 2)[0]
            if gid:
                out[first + index] = gid
    elif fmt == 12 and offset + 16 <= len(table):
        groups = struct.unpack_from(">I", table, offset + 12)[0]
        budget = MAX_CMAP_CODES
        for index in range(min(groups, (len(table) - offset - 16) // 12)):
            start, end, gid = struct.unpack_from(">III", table, offset + 16 + index * 12)
            if start > end or end > 0x10FFFF or end - start >= budget:
                continue
            budget -= end - start + 1
            for code in range(start, end + 1):
                if gid + code - start:
                    out[code] = gid + code - start
    return out


def _cmap_glyph_text(table: bytes) -> dict[int, str]:
    """Glyph id -> text from the Unicode subtables only.

    (3,0) symbol and (1,0) Macintosh subtables are skipped: subset fonts in PDFs carry dummy ones
    that map byte codes, not characters."""
    if len(table) < 4:
        return {}
    count = struct.unpack_from(">H", table, 2)[0]
    offsets: list[tuple[int, int]] = []
    for index in range(count):
        if 4 + index * 8 + 8 > len(table):
            break
        platform, encoding, offset = struct.unpack_from(">HHI", table, 4 + index * 8)
        if platform == 0 or (platform == 3 and encoding in (1, 10)):
            offsets.append((0 if encoding in (4, 6, 10) else 1, offset))
    out: dict[int, str] = {}
    for _rank, offset in sorted(offsets):
        for code, gid in sorted(_cmap_subtable(table, offset).items()):
            text = _scalar(code)
            if text and gid < MAX_GLYPHS:
                # WHY: a glyph several code points share takes the lowest (U+0020 over U+00A0); the cmap format is many-to-one.
                out.setdefault(gid, text)
    return out


def _post_glyph_names(table: bytes) -> dict[int, str]:
    if len(table) < 34 or table[:4] != b"\x00\x02\x00\x00":
        return {}
    count = struct.unpack_from(">H", table, 32)[0]
    indexes_end = 34 + count * 2
    if indexes_end > len(table):
        return {}
    indexes = struct.unpack_from(f">{count}H", table, 34)
    custom: list[str] = []
    position = indexes_end
    while position < len(table):
        length = table[position]
        custom.append(table[position + 1 : position + 1 + length].decode("latin-1"))
        position += 1 + length
    names: dict[int, str] = {}
    for gid, index in enumerate(indexes):
        name = _MAC_GLYPH_NAMES.get(index) if index < 258 else (custom[index - 258] if index - 258 < len(custom) else None)
        if name:
            names[gid] = name
    return names


def sfnt_glyph_text(data: bytes) -> dict[int, str]:
    """Glyph id -> text of a TrueType/OpenType font: Unicode cmap, then ``post`` glyph names."""
    out = _cmap_glyph_text(sfnt_table(data, b"cmap") or b"")
    for gid, name in _post_glyph_names(sfnt_table(data, b"post") or b"").items():
        if gid not in out:
            text = glyph_name_text(name)
            if text:
                out[gid] = text
    return out


@dataclass
class CffCharset:
    """Charset of the first font of a CFF ``FontSet``.

    ``glyph_ids[gid]`` is the glyph's CID (CID-keyed) or SID (name-keyed); glyph 0 is .notdef."""

    cid_keyed: bool
    glyph_ids: list[int] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)

    def glyph_name(self, gid: int) -> str:
        if self.cid_keyed or not 0 < gid < len(self.glyph_ids):
            return ""
        sid = self.glyph_ids[gid]
        if sid >= 391:
            return self.strings[sid - 391] if sid - 391 < len(self.strings) else ""
        # WHY: only SIDs 1-95 of the CFF specification's standard strings are bundled.
        return _CFF_STANDARD_STRINGS.get(sid, "")

    def cid_to_gid(self) -> dict[int, int]:
        return {cid: gid for gid, cid in enumerate(self.glyph_ids) if gid}


def _cff_index(data: bytes, offset: int) -> tuple[list[bytes], int]:
    if offset + 2 > len(data):
        raise ValueError("CFF INDEX out of range")
    count = struct.unpack_from(">H", data, offset)[0]
    if count == 0:
        return [], offset + 2
    off_size = data[offset + 2] if offset + 2 < len(data) else 0
    if not 1 <= off_size <= 4:
        raise ValueError("CFF offSize")
    offsets_at = offset + 3
    base = offsets_at + (count + 1) * off_size - 1
    offsets = [
        int.from_bytes(data[offsets_at + index * off_size : offsets_at + (index + 1) * off_size], "big")
        for index in range(count + 1)
    ]
    if base + offsets[-1] > len(data):
        raise ValueError("CFF INDEX data out of range")
    items = [data[base + offsets[index] : base + offsets[index + 1]] for index in range(count)]
    return items, base + offsets[-1]


def _cff_dict(data: bytes) -> dict[int, list[float]]:
    out: dict[int, list[float]] = {}
    operands: list[float] = []
    index = 0
    while index < len(data):
        byte = data[index]
        if byte <= 21:
            operator = byte
            if byte == 12:
                operator = 1200 + (data[index + 1] if index + 1 < len(data) else 0)
                index += 1
            out[operator] = operands
            operands = []
            index += 1
        elif byte == 28:
            operands.append(struct.unpack_from(">h", data, index + 1)[0])
            index += 3
        elif byte == 29:
            operands.append(struct.unpack_from(">i", data, index + 1)[0])
            index += 5
        elif byte == 30:  # WHY: a CFF real is encoded as nibbles up to a 0xF nibble (specification).
            index += 1
            while index < len(data) and (data[index] & 0x0F) != 0x0F and (data[index] >> 4) != 0x0F:
                index += 1
            index += 1
            operands.append(0.0)
        elif 32 <= byte <= 246:
            operands.append(byte - 139)
            index += 1
        elif 247 <= byte <= 250:
            operands.append((byte - 247) * 256 + data[index + 1] + 108)
            index += 2
        elif 251 <= byte <= 254:
            operands.append(-(byte - 251) * 256 - data[index + 1] - 108)
            index += 2
        else:
            index += 1
    return out


def cff_charset(data: bytes) -> CffCharset | None:
    """Charset of a bare CFF font program (``FontFile3 /CIDFontType0C``/``Type1C``), else None."""
    try:
        if len(data) < 4 or data[0] != 1:
            return None
        _names, offset = _cff_index(data, data[2])
        top_dicts, offset = _cff_index(data, offset)
        raw_strings, _offset = _cff_index(data, offset)
        if not top_dicts:
            return None
        top = _cff_dict(top_dicts[0])
        charstrings = top.get(17)
        if not charstrings:
            return None
        glyph_count = min(len(_cff_index(data, int(charstrings[-1]))[0]), MAX_GLYPHS)
        cid_keyed = 1230 in top  # WHY: the ROS operator (12 30) marks a CID-keyed CFF (specification).
        charset = CffCharset(cid_keyed, strings=[item.decode("latin-1") for item in raw_strings])
        charset_offset = int((top.get(15) or [0])[-1])
        if charset_offset <= 2:
            # WHY: predefined CFF charsets by specification: ISOAdobe is SID = glyph id; Expert/ExpertSubset name no ASCII glyphs.
            charset.glyph_ids = list(range(glyph_count)) if charset_offset == 0 and not cid_keyed else []
            return charset
        fmt = data[charset_offset]
        ids = [0]
        position = charset_offset + 1
        while len(ids) < glyph_count:
            if fmt == 0:
                ids.append(struct.unpack_from(">H", data, position)[0])
                position += 2
            elif fmt in (1, 2):
                first = struct.unpack_from(">H", data, position)[0]
                left = data[position + 2] if fmt == 1 else struct.unpack_from(">H", data, position + 2)[0]
                position += 3 if fmt == 1 else 4
                ids.extend(range(first, first + min(left, glyph_count - len(ids) - 1) + 1))
            else:
                return None
        charset.glyph_ids = ids[:glyph_count]
        return charset
    except (IndexError, ValueError, struct.error):
        return None
