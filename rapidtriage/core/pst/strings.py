"""Code pages of the 8-bit strings (PtypString8) and HTML bodies of a mailbox."""

from __future__ import annotations

import codecs
from dataclasses import dataclass
from functools import lru_cache

# WHY: Windows encoding numbers whose Python codec is not called "cp<number>" ([MS-UCODEREF] 2.2.1).
_CODECS = {
    936: "gbk", 1200: "utf-16-le", 1201: "utf-16-be", 1361: "johab", 10000: "mac-roman", 20127: "cp1252", 20866: "koi8-r",
    20932: "euc-jp", 20936: "gb2312", 20949: "cp949", 21866: "koi8-u", 28591: "cp1252", 28599: "cp1254",
    50220: "iso2022-jp", 50221: "iso2022-jp", 50222: "iso2022-jp", 50225: "iso2022-kr", 51932: "euc-jp",
    51936: "gb2312", 51949: "cp949", 52936: "hz", 54936: "gb18030", 65000: "utf-7", 65001: "utf-8",
}  # fmt: skip
# WHY: the ANSI encoding Windows uses for the primary language of a locale id ([MS-LCID] 2.2).
_LOCALE_PAGES = {0x12: 949, 0x11: 932, 0x04: 936, 0x19: 1251, 0x22: 1251, 0x1F: 1254, 0x0D: 1255, 0x01: 1256, 0x1E: 874, 0x2A: 1258}
FALLBACK_CODECS = ("utf-8", "cp949", "cp1252")


@lru_cache(maxsize=64)
def codec_name(number: int) -> str:
    """Python codec of a Windows code page number, ``""`` when there is none."""
    name = _CODECS.get(number) or (f"iso8859-{number - 28590}" if 28592 <= number <= 28605 else f"cp{number}")
    try:
        return codecs.lookup(name).name
    except LookupError:
        return ""


def locale_code_page(locale_id: int) -> int:
    if locale_id in (0x0404, 0x0C04, 0x1404):
        return 950
    return _LOCALE_PAGES.get(locale_id & 0x3FF, 0)


@dataclass(frozen=True)
class CodePage:
    """The declared code page of 8-bit strings and the property it came from; ``number`` 0 = none declared."""

    number: int = 0
    source: str = ""

    def decode(self, data: bytes) -> tuple[str, str]:
        """``(text, codec)``; the codec carries ``-guessed`` or ``-replaced`` when the declared page did not fit."""
        codec = codec_name(self.number) if self.number else ""
        if codec:
            try:
                return data.decode(codec), codec
            except UnicodeDecodeError:
                pass
        for guess in FALLBACK_CODECS:
            try:
                return data.decode(guess), f"{guess}-guessed"
            except UnicodeDecodeError:
                continue
        codec = codec or "cp1252"
        return data.decode(codec, errors="replace"), f"{codec}-replaced"
