"""How a spreadsheet shows its numbers: days and amounts are stored as bare numbers, and the format of the cell says what they are."""

from __future__ import annotations

import datetime as dt
import operator
import re
import zipfile
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from decimal import ROUND_HALF_UP, Decimal, localcontext

from ..safe_xml import safe_xml_fromstring

_STYLES = "xl/styles.xml"
_WORKBOOK = "xl/workbook.xml"
_MAX_PART_BYTES = 32 * 1024**2
_BUILT_IN = {
    3: "#,##0", 4: "#,##0.00", 9: "0%", 10: "0.00%",
    **dict.fromkeys((14, 15, 16, 17, *range(27, 32), 34, 35, 36, *range(50, 55), 57, 58), "yyyy-mm-dd"),
    22: "yyyy-mm-dd h:mm", **dict.fromkeys((18, 19, 20, 21, 32, 33, 45, 47, 55, 56), "h:mm:ss"), 46: "[h]:mm:ss",
    **dict.fromkeys((37, 38, 41, 42), "#,##0"), **dict.fromkeys((39, 40, 43, 44), "#,##0.00"),
}
"""The formats that a workbook names by number only, as what they show."""
_LITERAL = re.compile(r'"[^"]*"|\\.|_.|\*.')
_ELAPSED = re.compile(r"\[(?:h+|m+|s+)\]", re.IGNORECASE)
_BRACKETS = re.compile(r"\[[^\]]*\]")
_CONDITION = re.compile(r"\[(<=|>=|<>|=|<|>)([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[Ee][+-]?\d+)?)\]")
_COMPARE = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge, "=": operator.eq, "<>": operator.ne}
_NUMBER = re.compile(r"([#0?][#0?,]*)(?:\.([#0?]+))?(,*)")
_LAST_DAY = 2_958_465
"""9999-12-31, the last day that a spreadsheet can hold."""


@dataclass(frozen=True, slots=True)
class _Format:
    kind: str
    """``day``, ``clock`` (a time of a day), ``elapsed`` (hours that go past 24) or ``number``."""
    least: int = 0
    most: int = 0
    """Digits behind the point that are always there, and at most."""
    grouped: bool = False
    thousands: int = 0
    """How many times the number is divided by 1,000."""
    percent: bool = False
    sections: tuple[_Format | None, ...] = ()
    conditions: tuple[tuple[str, Decimal] | None, ...] = ()


@dataclass(frozen=True, slots=True)
class CellFormats:
    """The formats of the cell styles of one workbook, by the number a cell refers to."""

    formats: Mapping[str, _Format] = field(default_factory=dict)
    since_1904: bool = False

    def shown(self, value: str, style: str | None) -> str:
        """What the cell shows for the stored number ``value``; empty when that is the number itself."""
        known = self.formats.get(style or "0")
        if known is None or not value or len(value) > 40:
            return ""
        try:
            number = Decimal(value)
            if not number.is_finite():
                return ""
            if known.sections:
                if known.conditions:
                    known = next((
                        section for section, test in zip(known.sections, known.conditions, strict=True)
                        if test is None or _COMPARE[test[0]](number, test[1])
                    ), None)
                else:
                    index = 2 if number.is_zero() and len(known.sections) == 3 else int(number < 0)
                    known = known.sections[index]
                if known is None:
                    return ""
            text = _number(number, known) if known.kind == "number" else self._moment(float(number), known.kind)
        except ArithmeticError:
            return ""
        return "" if text == value else text

    def _moment(self, number: float, kind: str) -> str:
        if not 0 <= number <= _LAST_DAY:
            return ""
        seconds = round(number * 86400)
        if kind == "elapsed":
            return f"{seconds // 3600}:{seconds // 60 % 60:02}:{seconds % 60:02}"
        if kind == "clock":
            return f"{seconds // 3600 % 24:02}:{seconds // 60 % 60:02}:{seconds % 60:02}"
        days, clock = divmod(seconds, 86400)
        start = dt.datetime(1904, 1, 1) if self.since_1904 else dt.datetime(1899, 12, 31)
        if not self.since_1904:
            # The 1900 calendar inserts a fictitious leap day. Keep its raw value instead of dating it February 28.
            if days == 60:
                return ""
            if days > 60:
                days -= 1
        try:
            moment = start + dt.timedelta(days=days, seconds=clock)
        except OverflowError:
            return ""
        return f"{moment:%Y-%m-%d}" if not clock else f"{moment:%Y-%m-%d %H:%M:%S}"


def _number(number: Decimal, known: _Format) -> str:
    if number.copy_abs() >= Decimal("1e25"):
        return ""
    # Scaling preserves at most the 40 input digits. Round only once, when formatting.
    with localcontext() as context:
        context.prec = 40
        context.rounding = ROUND_HALF_UP
        number = number.scaleb(2 * known.percent - 3 * known.thousands)
        text = f"{abs(number):{',' if known.grouped else ''}.{known.most}f}"
    whole, point, rest = text.partition(".")
    kept = rest[: known.least] + rest[known.least :].rstrip("0")
    sign = "-" if number < 0 and text.strip("0.,") else ""
    return f"{sign}{whole}{point if kept else ''}{kept}{'%' if known.percent else ''}"


def read_cell_formats(archive: zipfile.ZipFile, members: AbstractSet[str]) -> CellFormats:
    """WHY: evidence: a style sheet that cannot be read costs the look of the numbers only, never the numbers."""
    try:
        if _STYLES not in members or archive.getinfo(_STYLES).file_size > _MAX_PART_BYTES:
            return CellFormats()
        styles = safe_xml_fromstring(archive.read(_STYLES))
        own = {row.get("numFmtId"): row.get("formatCode") or "" for row in styles.iterfind(".//{*}numFmts/{*}numFmt")}
        formats = {}
        read: dict[str, _Format | None] = {}
        for place, row in enumerate(styles.iterfind("./{*}cellXfs/{*}xf")):
            number = row.get("numFmtId") or "0"
            if number not in read:
                read[number] = _format_of(own[number] if number in own else _BUILT_IN.get(int(number), "") if number.isdigit() else "")
            known = read[number]
            if known is not None:
                formats[str(place)] = known
        since_1904 = False
        if _WORKBOOK in members and archive.getinfo(_WORKBOOK).file_size <= _MAX_PART_BYTES:
            properties = safe_xml_fromstring(archive.read(_WORKBOOK)).find("./{*}workbookPr")
            since_1904 = properties is not None and properties.get("date1904") in ("1", "true")
        return CellFormats(formats, since_1904)
    except Exception:
        return CellFormats()


_LONGEST_CODE = 255


def _format_of(code: str) -> _Format | None:
    """One numeric section or different formats for positive, negative and zero values."""
    if len(code) > _LONGEST_CODE:
        # WHY: format: Excel writes no longer one, and a hostile one takes the patterns below minutes.
        return None
    sections = _LITERAL.sub("", code).split(";")[:3]
    if any(re.search(r"\[[<>=]", part) for part in sections):
        conditions = []
        for part in sections:
            match = _CONDITION.search(part)
            if not match and re.search(r"\[[<>=]", part):
                return None
            try:
                conditions.append((match[1], Decimal(match[2])) if match else None)
            except ArithmeticError:
                return None
        return _Format("sections", sections=tuple(_section(part) for part in sections), conditions=tuple(conditions))
    if len(sections) > 1:
        return _Format("sections", sections=tuple(_section(part) for part in sections))
    return _section(sections[0])


def _section(plain: str) -> _Format | None:
    if _ELAPSED.search(plain):
        return _Format("elapsed")
    plain = _BRACKETS.sub("", plain)
    if plain.strip().casefold() in ("general", "standard", "@", ""):
        return None
    letters = set(re.sub(r"am/pm|a/p", "h", plain, flags=re.IGNORECASE).casefold())
    if letters & {"y", "d"} or ("m" in letters and not letters & {"h", "s"}):
        return _Format("day")
    if letters & {"h", "s"}:
        return _Format("clock")
    if (found := _NUMBER.search(plain)) is None or "e" in letters or "/" in plain:
        return None
    digits, decimals, behind = found[1], found[2] or "", found[3]
    thousands = len(behind) + (len(digits) - len(digits.rstrip(",")) if not decimals else 0)
    grouped, percent = "," in digits.rstrip(","), "%" in plain
    if not grouped and not percent and not thousands:
        return None
    return _Format("number", decimals.count("0"), len(decimals), grouped, thousands, percent)
