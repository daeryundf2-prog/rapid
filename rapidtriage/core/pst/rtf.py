"""Compressed RTF ([MS-OXRTFCP]) and the text or HTML inside RTF mail bodies ([MS-OXRTFEX])."""

from __future__ import annotations

import re
import struct

from .encoding import crc32
from .errors import PstError
from .strings import CodePage

_COMPRESSED, _UNCOMPRESSED = 0x75465A4C, 0x414C454D
_DICTIONARY = (
    b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor "
    b"MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20"
    b"\\b\\i\\u\\tab\\tx"
)
_WINDOW = 4096
MAX_RTF_BYTES = 64 * 1024 * 1024


def decompress(data: bytes) -> tuple[bytes, bool]:
    """``(RTF bytes, checksum matches)`` of a PidTagRtfCompressed value."""
    if len(data) < 16:
        raise PstError("압축 RTF가 머리글보다 짧음")
    stored, size, kind, crc = struct.unpack_from("<IIII", data)
    content = data[16 : stored + 4]
    if kind == _UNCOMPRESSED:
        return content[:size], True
    if kind != _COMPRESSED:
        raise PstError(f"알 수 없는 RTF 압축 0x{kind:08X}")
    if size > MAX_RTF_BYTES:
        raise PstError(f"RTF 본문 {size:,}바이트가 읽기 한도를 넘음")
    start = len(_DICTIONARY)
    out = bytearray(_DICTIONARY)
    end, position = len(content), 0
    while position < end:
        control = content[position]
        position += 1
        for bit in range(8):
            if position >= end:
                break
            if not control >> bit & 1:
                out.append(content[position])
                position += 1
                continue
            if position + 2 > end:
                break
            token = content[position] << 8 | content[position + 1]
            position += 2
            distance = (len(out) - (token >> 4)) % _WINDOW
            if distance == 0:
                return bytes(out[start : start + size]), crc32(content) == crc
            if distance > len(out):
                raise PstError("압축 RTF가 시작 전의 내용을 가리킴")
            length = (token & 0xF) + 2
            if distance >= length:
                at = len(out) - distance
                out += out[at : at + length]
            else:
                for _ in range(length):
                    out.append(out[-distance])
        if len(out) - start > size + 32:
            break
    return bytes(out[start : start + size]), crc32(content) == crc


_TOKEN = re.compile(rb"\\([a-zA-Z]{1,32})(-?\d{1,10})? ?|\\'([0-9a-fA-F]{2})|\\([^a-zA-Z])|([{}])|[\r\n]+|([^\\{}\r\n]+)", re.DOTALL)
_HIDDEN_GROUPS = frozenset(
    b"fonttbl colortbl stylesheet info pict object themedata colorschememapping datastore latentstyles listtable "
    b"listoverridetable rsidtbl generator header footer headerl headerr footerl footerr fldinst filetbl revtbl "
    b"bkmkstart bkmkend xmlnstbl mmathPr nonshppict".split()
)
_BREAKS = {b"par": "\n", b"line": "\n", b"sect": "\n", b"page": "\n", b"row": "\n", b"cell": "\t", b"tab": "\t"}
_SYMBOLS = {
    b"lquote": "\u2018", b"rquote": "\u2019", b"ldblquote": "\u201c", b"rdblquote": "\u201d", b"bullet": "\u2022",
    b"endash": "\u2013", b"emdash": "\u2014", b"emspace": "\u2003", b"enspace": "\u2002",
}  # fmt: skip
_ESCAPED = {b"~": "\u00a0", b"_": "\u2011", b"\\": "\\", b"{": "{", b"}": "}", b"\n": "\n", b"\r": "\n"}
_CHARSET_PAGES = {
    77: 10000, 128: 932, 129: 949, 130: 1361, 134: 936, 136: 950, 161: 1253, 162: 1254, 163: 1258, 177: 1255, 178: 1256,
    186: 1257, 204: 1251, 222: 874, 238: 1250,
}  # fmt: skip


class _Group:
    __slots__ = ("font", "hidden", "in_fonts", "markup", "skip_after_unicode", "starred", "vanished")

    def __init__(self, parent: _Group | None = None) -> None:
        self.vanished = parent.vanished if parent else False
        self.hidden = parent.hidden if parent else False
        self.in_fonts = parent.in_fonts if parent else False
        self.markup = parent.markup if parent else False
        self.skip_after_unicode = parent.skip_after_unicode if parent else 1
        self.font = parent.font if parent else -1
        self.starred = False


class _RtfReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._out: list[str] = []
        self._pending = bytearray()
        self._page = 1252
        self._font_pages: dict[int, int] = {}
        self._group = _Group()
        self._default_font = -1
        self._high = 0
        self.is_html = False
        self._rtf_only = False
        self._encapsulated = False

    def read(self) -> str:
        stack: list[_Group] = []
        skip = 0
        for match in _TOKEN.finditer(self._data):
            word, number, hexadecimal, escaped, brace, plain = match.groups()
            if brace:
                self._flush()
                skip = 0
                if brace == b"{":
                    stack.append(self._group)
                    self._group = _Group(self._group)
                elif stack:
                    self._group = stack.pop()
            elif skip and (hexadecimal or escaped in _ESCAPED or word in _SYMBOLS):
                # WHY: format: a break is no stand-in for a character: a writer that leaves the stand-in out puts one right behind.
                skip -= 1
            elif word:
                self._flush()
                if word == b"u" and number:
                    self._unicode(int(number))
                    skip = self._group.skip_after_unicode
                else:
                    self._word(word, int(number) if number else None)
                    skip = 0
            elif hexadecimal:
                if self._visible():
                    self._pending.append(int(hexadecimal, 16))
            elif escaped:
                self._flush()
                if escaped == b"*":
                    self._group.starred = True
                elif escaped in _ESCAPED:
                    self._add(_ESCAPED[escaped])
            elif plain:
                if skip:
                    plain, skip = plain[skip:], max(0, skip - len(plain))
                if self._visible():
                    self._pending += plain
        self._flush()
        return "".join(self._out)

    def _visible(self) -> bool:
        return not self._group.hidden and not self._group.vanished and (not self._rtf_only or self._group.markup)

    def _add(self, text: str) -> None:
        if self._visible():
            self._out.append(text)

    def _flush(self) -> None:
        if self._pending:
            page = self._font_pages.get(self._group.font, self._page)
            self._out.append(CodePage(page).decode(bytes(self._pending))[0])
            self._pending.clear()

    def _unicode(self, number: int) -> None:
        number &= 0xFFFF
        if 0xD800 <= number < 0xDC00:
            self._high = number
            return
        if 0xDC00 <= number < 0xE000:
            number = 0x10000 + ((self._high - 0xD800) << 10) + (number - 0xDC00) if self._high else 0xFFFD
        self._high = 0
        self._add(chr(number))

    def _word(self, word: bytes, number: int | None) -> None:
        group = self._group
        if word == b"htmltag" and group.starred:
            group.markup, group.hidden = True, False
        elif word in _HIDDEN_GROUPS or group.starred:
            group.in_fonts = word == b"fonttbl"
            group.hidden = True
        elif word == b"htmlrtf":
            self._rtf_only = self._encapsulated and number != 0
        elif word in (b"fromhtml", b"fromtext"):
            self._encapsulated, self.is_html = True, word == b"fromhtml"
        elif word == b"ansicpg" and number:
            self._page = number
        elif word == b"f" and number is not None:
            group.font = number
        elif word == b"deff" and number is not None:
            self._default_font = group.font = number
        elif word == b"v":
            group.vanished = number != 0
        elif word == b"plain":
            group.vanished = False
            group.font = self._default_font
        elif word == b"fcharset" and group.in_fonts and number in _CHARSET_PAGES:
            self._font_pages[group.font] = _CHARSET_PAGES[number]
        elif word == b"uc" and number is not None:
            group.skip_after_unicode = max(0, number)
        elif word in _BREAKS:
            self._add(_BREAKS[word])
        elif word in _SYMBOLS:
            self._add(_SYMBOLS[word])
        group.starred = False


def rtf_content(data: bytes) -> tuple[str, bool]:
    """``(content, is HTML)``: the HTML the RTF encapsulates, else the visible text."""
    reader = _RtfReader(data)
    content = reader.read()
    return content, reader.is_html
