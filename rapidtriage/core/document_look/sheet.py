"""The first rows and columns of a worksheet as the program shows them."""

from __future__ import annotations

import posixpath
import time
from dataclasses import dataclass, field
from decimal import Decimal

from ..docs.formats import TextExtractionTooLarge

MAX_COLUMNS = 16_384
MAX_TEXT = 4_096
MAX_SECONDS = 5.0


class TookTooLong(TextExtractionTooLarge):
    """The time for one document ran out; on a PC with less to do it may be enough."""


def in_time(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise TookTooLong("document")


@dataclass
class Sheet:
    name: str
    columns: list[int] = field(default_factory=list)
    """The columns that are drawn, counted from 0."""
    rows: list[tuple[int, list[str]]] = field(default_factory=list)
    """``(row number, the text of each drawn column)``."""
    hidden_sheets: int = 0
    first_is_hidden: bool = False
    hidden_rows: int = 0
    hidden_columns: int = 0
    encrypted: bool = False
    listed: list[tuple[str, bool]] = field(default_factory=list)
    """The name of every sheet of the file, and whether it is hidden."""
    at: int = 0
    """Which of them this one is."""
    others: int = 0
    """Charts and macro sheets, which are not drawn."""
    goes_on: bool = False
    """Whether the file was not read to its end."""

    def note(self) -> str:
        """WHY: evidence: what the document hides is said, since a small picture of it cannot show that."""
        said = [
            "" if self.rows else "빈 시트",
            f"숨긴 시트 {self.hidden_sheets}개" if self.hidden_sheets else "",
            "첫 시트를 숨겨 두어 그 다음 시트를 그림" if self.first_is_hidden else "",
            f"그린 곳까지 숨긴 줄 {self.hidden_rows}개" if self.hidden_rows else "",
            f"그린 곳까지 숨긴 칸 {self.hidden_columns}개" if self.hidden_columns else "",
        ]
        return ", ".join(part for part in said if part)


def chosen_sheet(listed: list[tuple[str, bool]], wanted: int | None) -> Sheet:
    """The sheet that is drawn: the one at ``wanted``, or the first that is not hidden."""
    at = next((at for at, (_name, hidden) in enumerate(listed) if not hidden), None) if wanted is None else wanted if wanted < len(listed) else None
    if at is None:
        raise KeyError("no sheet that is shown")
    return Sheet(listed[at][0], hidden_sheets=sum(hidden for _name, hidden in listed), first_is_hidden=wanted is None and listed[0][1], listed=listed, at=at)


class Grid:
    """Collects the cells of the drawn columns and rows, leaving out the hidden ones."""

    def __init__(self, sheet: Sheet, *, rows: int, columns: int, hidden_columns: set[int]) -> None:
        self.sheet = sheet
        self._rows = rows
        self._hidden: set[int] = set()
        at = 0
        while len(sheet.columns) < columns and at < MAX_COLUMNS:
            if at in hidden_columns:
                sheet.hidden_columns += 1
            else:
                sheet.columns.append(at)
            at += 1
        self._place = {column: place for place, column in enumerate(sheet.columns)}

    @property
    def full(self) -> bool:
        return len(self.sheet.rows) >= self._rows

    def row(self, number: int) -> None:
        """Start the row ``number`` (from 1); rows without cells before it are drawn empty."""
        last = self.sheet.rows[-1][0] if self.sheet.rows else 0
        for drawn in range(last + 1, number + 1):
            if self.full:
                return
            if drawn not in self._hidden:
                self.sheet.rows.append((drawn, [""] * len(self.sheet.columns)))

    def hide(self, number: int) -> None:
        self._hidden.add(number)
        self.sheet.hidden_rows += 1

    def put(self, column: int, text: str) -> None:
        if (place := self._place.get(column)) is not None and self.sheet.rows:
            self.sheet.rows[-1][1][place] = " ".join(text[:MAX_TEXT].split())


def column_name(at: int) -> str:
    """``A`` for 0, ``AA`` for 26."""
    name = ""
    at += 1
    while at:
        at, letter = divmod(at - 1, 26)
        name = chr(65 + letter) + name
    return name


def column_place(address: str) -> int:
    """The column of a cell address, counted from 0; -1 when it names none."""
    at = 0
    for letter in address:
        if not "A" <= letter <= "Z":
            break
        at = at * 26 + ord(letter) - 64
    return at - 1


def general(value: str) -> str:
    """WHY: evidence: the number can be that of an account, a card or a person, so its digits are kept; a fraction is stored in binary,
    of which a spreadsheet counts 15 digits."""
    if len(value) <= 11:
        return value
    try:
        number = Decimal(value)
        return f"{number:.0f}" if number == number.to_integral_value() and abs(number) < 10**21 else f"{float(number):.15g}"
    except (ArithmeticError, ValueError):
        return value


def part_of(folder: str, target: str) -> str:
    """The part of an Office file that a relationship of a part in ``folder`` names."""
    return posixpath.normpath(target.lstrip("/") if target.startswith("/") else posixpath.join(folder, target))
