"""How a spreadsheet shows its numbers: days and amounts are stored as bare numbers, and the format of the cell says what they are."""

from __future__ import annotations

import datetime as dt
import re
import zipfile
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field

from ..safe_xml import safe_xml_fromstring

_STYLES = "xl/styles.xml"
_WORKBOOK = "xl/workbook.xml"
_MAX_PART_BYTES = 32 * 1024**2
_DAY_FORMATS = frozenset({*range(14, 23), *range(27, 37), *range(45, 48), *range(50, 59)})
_GROUPED_FORMATS = frozenset({3, 4, *range(37, 45)})
_QUOTED = re.compile(r'"[^"]*"|\\.|\[(?!h|m|s)[^\]]*\]|_.|\*.', re.IGNORECASE)
_LAST_DAY = 2_958_465
"""9999-12-31, the last day that a spreadsheet can hold."""


@dataclass(frozen=True, slots=True)
class CellFormats:
    """The formats of the cell styles of one workbook, by the number a cell refers to."""

    kinds: Mapping[str, str] = field(default_factory=dict)
    since_1904: bool = False

    def shown(self, value: str, style: str | None) -> str:
        """``2026-03-10 [46091]``: what the cell shows, with the stored number behind it; other values as they are."""
        kind = self.kinds.get(style or "0")
        if kind is None or not value:
            return value
        try:
            number = float(value)
        except ValueError:
            return value
        text = self._day(number) if kind == "day" else _grouped(value, number)
        return f"{text} [{value}]" if text and text != value else value

    def _day(self, number: float) -> str:
        if not 0 <= number <= _LAST_DAY:
            return ""
        # WHY: format: day 60 of the 1900 system is a 29 February that never was, so the days before it count from one day later.
        start = dt.datetime(1904, 1, 1) if self.since_1904 else dt.datetime(1899, 12, 30 if number >= 60 else 31)
        try:
            moment = start + dt.timedelta(seconds=round(number * 86400))
        except OverflowError:
            return ""
        if number < 1:
            return f"{moment:%H:%M:%S}"
        return f"{moment:%Y-%m-%d}" if number == int(number) else f"{moment:%Y-%m-%d %H:%M:%S}"


def _grouped(value: str, number: float) -> str:
    if abs(number) < 1000 or abs(number) >= 1e15:
        return ""
    return f"{int(value):,}" if re.fullmatch(r"-?\d+", value) else f"{number:,.2f}".rstrip("0").rstrip(".")


def read_cell_formats(archive: zipfile.ZipFile, members: AbstractSet[str]) -> CellFormats:
    """WHY: evidence: a style sheet that cannot be read costs the look of the numbers only, never the numbers."""
    try:
        if _STYLES not in members or archive.getinfo(_STYLES).file_size > _MAX_PART_BYTES:
            return CellFormats()
        styles = safe_xml_fromstring(archive.read(_STYLES))
        own = {row.get("numFmtId"): _kind_of(row.get("formatCode") or "") for row in styles.iterfind(".//{*}numFmts/{*}numFmt")}
        kinds = {}
        for place, row in enumerate(styles.iterfind("./{*}cellXfs/{*}xf")):
            number = row.get("numFmtId") or "0"
            kind = own[number] if number in own else _built_in(number)
            if kind:
                kinds[str(place)] = kind
        since_1904 = False
        if _WORKBOOK in members and archive.getinfo(_WORKBOOK).file_size <= _MAX_PART_BYTES:
            properties = safe_xml_fromstring(archive.read(_WORKBOOK)).find("./{*}workbookPr")
            since_1904 = properties is not None and properties.get("date1904") in ("1", "true")
        return CellFormats(kinds, since_1904)
    except Exception:
        return CellFormats()


def _built_in(number: str) -> str:
    known = int(number) if number.isdigit() else -1
    return "day" if known in _DAY_FORMATS else "grouped" if known in _GROUPED_FORMATS else ""


def _kind_of(code: str) -> str:
    plain = _QUOTED.sub("", code.split(";")[0])
    if re.search(r"[ymdhs]", plain, re.IGNORECASE):
        return "day"
    return "grouped" if "#,#" in plain or "0,0" in plain else ""
