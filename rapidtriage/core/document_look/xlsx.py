"""The first sheet of an Excel workbook, read as a stream: a workbook with a million rows costs what its first rows cost."""

from __future__ import annotations

import time
import zipfile
from collections.abc import Mapping
from pathlib import Path
from xml.etree import ElementTree as ET

from .. import collection_index
from ..client_waiting import raise_if_client_gone
from ..docs.cell_formats import read_cell_formats
from ..docs.formats import TextExtractionTooLarge
from ..docs.office_text import part_of, shared_string_index, worksheet_entries
from ..safe_xml import UnsafeXmlError, safe_xml_fromstring
from .sheet import (
    MAX_COLUMNS,
    MAX_SECONDS,
    MAX_TEXT,
    Grid,
    Sheet,
    chosen_sheet,
    column_place,
    general,
    in_time,
)

_CHUNK = 65_536
MAX_READ_BYTES = 64 * 1024 * 1024
MAX_INDEX_BYTES = 4 * 1024 * 1024
_WORKBOOK, _RELATIONS, _STRINGS = "xl/workbook.xml", "xl/_rels/workbook.xml.rels", "xl/sharedStrings.xml"


class _Enough(Exception):
    """What is drawn has been read."""


class _Target:
    """Expat target of a part that is read only as far as it is needed."""

    def doctype(self, _name: str, _pubid: str | None, _system: str | None) -> None:
        raise UnsafeXmlError("XML DTD/entity declarations are disabled")

    def start(self, tag: str, attributes: Mapping[str, str]) -> None:
        raise NotImplementedError

    def end(self, tag: str) -> None:
        raise NotImplementedError

    def data(self, text: str) -> None:
        raise NotImplementedError

    def close(self) -> None:
        return None


class _Rows(_Target):
    def __init__(self, sheet: Sheet, *, rows: int, columns: int) -> None:
        self.sheet = sheet
        self._size = {"rows": rows, "columns": columns}
        self._hidden: set[int] = set()
        self._grid: Grid | None = None
        self._number = 0
        self._skipped = False
        self._cell: dict[str, str] = {}
        self._column = -1
        self._into = ""
        self._phonetic = False
        self.cells: list[tuple[int, int, dict[str, str]]] = []
        """``(row place, column, what the cell holds)``, resolved once the shared strings are read."""

    def start(self, tag: str, attributes: Mapping[str, str]) -> None:
        match tag.rpartition("}")[2]:
            case "col" if attributes.get("hidden") in ("1", "true"):
                first, last = int(attributes.get("min") or 0), int(attributes.get("max") or 0)
                self._hidden.update(range(max(first - 1, 0), min(last, MAX_COLUMNS)))
            case "row":
                self._grid = self._grid or Grid(self.sheet, hidden_columns=self._hidden, **self._size)
                if self._grid.full:
                    raise _Enough
                self._number = int(attributes.get("r") or self._number + 1)
                self._skipped = attributes.get("hidden") in ("1", "true")
                self._column = -1
                if self._skipped:
                    self._grid.hide(self._number)
                else:
                    self._grid.row(self._number)
            case "c":
                address = attributes.get("r") or ""
                self._column = column_place(address) if address else self._column + 1
                self._cell = {"t": attributes.get("t") or "n", "s": attributes.get("s") or "0"}
            case "v" | "f" as part:
                self._into = part
            case "t" if self._cell and not self._phonetic:
                self._into = "v"
            case "rPh":
                self._phonetic = True

    def finish(self) -> None:
        """An empty sheet has its columns all the same."""
        self._grid = self._grid or Grid(self.sheet, hidden_columns=self._hidden, **self._size)

    def data(self, text: str) -> None:
        if self._into and len(self._cell.get(self._into, "")) < MAX_TEXT:
            self._cell[self._into] = self._cell.get(self._into, "") + text

    def end(self, tag: str) -> None:
        match tag.rpartition("}")[2]:
            case "v" | "f" | "t":
                self._into = ""
            case "rPh":
                self._phonetic = False
            case "c":
                if not self._skipped and self.sheet.rows and self.sheet.rows[-1][0] == self._number and self._column in self.sheet.columns:
                    self.cells.append((len(self.sheet.rows) - 1, self._column, self._cell))
                self._cell = {}
            case "sheetData":
                raise _Enough


class _Strings(_Target):
    def __init__(self, wanted: set[int]) -> None:
        self._wanted, self._last = wanted, max(wanted)
        self._at = -1
        self._reading = False
        self._phonetic = False
        self.found: dict[int, str] = {}

    def start(self, tag: str, attributes: Mapping[str, str]) -> None:
        name = tag.rpartition("}")[2]
        if name == "si":
            self._at += 1
            if self._at > self._last:
                raise _Enough
            if self._at in self._wanted:
                self.found[self._at] = ""
        self._phonetic = self._phonetic or name == "rPh"
        self._reading = name == "t" and not self._phonetic and self._at in self._wanted

    def data(self, text: str) -> None:
        if self._reading and len(self.found.get(self._at, "")) < MAX_TEXT:
            self.found[self._at] = self.found.get(self._at, "") + text

    def end(self, tag: str) -> None:
        self._reading = False
        if tag.rpartition("}")[2] == "rPh":
            self._phonetic = False


def xlsx_sheet(path: Path, *, rows: int, columns: int, wanted: int | None = None) -> Sheet:
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        members = set(archive.namelist())
        sheet, part = _chosen(archive, members, wanted)
        reader = _Rows(sheet, rows=rows, columns=columns)
        deadline = time.monotonic() + MAX_SECONDS
        _feed(archive, part, reader, deadline)
        refs = {ref for _, _, cell in reader.cells if cell["t"] == "s" and (ref := shared_string_index(cell.get("v", ""))) is not None}
        strings = _Strings(refs) if refs else None
        if strings is not None and _STRINGS in members:
            _feed(archive, _STRINGS, strings, deadline)
        formats = read_cell_formats(archive, members)
    reader.finish()
    for row, column, cell in reader.cells:
        value = cell.get("v", "")
        match cell["t"]:
            case "s" if value.strip():
                ref = shared_string_index(value)
                value = strings.found.get(ref, "…") if strings is not None and ref is not None else "…"
            case "b":
                value = {"1": "TRUE", "0": "FALSE"}.get(value, value)
            case "n":
                value = formats.shown(value, cell["s"]) or general(value)
        if not value and cell.get("f"):
            value = f"={cell['f']}"
        sheet.rows[row][1][sheet.columns.index(column)] = " ".join(value.split())
    return sheet


def _feed(archive: zipfile.ZipFile, part: str | zipfile.ZipInfo, target: _Target, deadline: float) -> None:
    parser = ET.XMLParser(target=target)
    read = 0
    with archive.open(part) as stream:
        try:
            while chunk := stream.read(_CHUNK):
                read += len(chunk)
                # WHY: evidence: a small file can hold gigabytes of spaces, and a string at the end of a long list can take minutes.
                in_time(deadline)
                if read > MAX_READ_BYTES:
                    raise TextExtractionTooLarge(part if isinstance(part, str) else part.filename)
                raise_if_client_gone()
                parser.feed(chunk)
        except _Enough:
            return


def _chosen(archive: zipfile.ZipFile, members: set[str], wanted: int | None) -> tuple[Sheet, zipfile.ZipInfo]:
    """The sheet at ``wanted`` or the first that is not hidden, and its part."""
    targets = {}
    for relation in _index(archive, _RELATIONS).iterfind("{*}Relationship"):
        if relation.get("TargetMode") != "External" and (relation.get("Type") or "").endswith("/worksheet"):
            targets[relation.get("Id")] = part_of("xl", relation.get("Target") or "")
    listed = []
    for entry in _index(archive, _WORKBOOK).iterfind("./{*}sheets/{*}sheet"):
        part = targets.get(next((value for key, value in entry.attrib.items() if key.endswith("}id")), ""), "")
        listed.append((entry.get("name") or "", part, entry.get("state") in ("hidden", "veryHidden")))
    entries = worksheet_entries(archive, (part for _, part, _ in listed))
    drawn = []
    for name, part, state in listed:
        count = len(entries.get(part, ()))
        for number, info in enumerate(entries.pop(part, []), 1):
            label = name if count == 1 else f"{name} (중복 {number}/{count})"
            drawn.append((label, info, state))
    sheet = chosen_sheet([(name, state) for name, _part, state in drawn], wanted)
    sheet.hidden_sheets = sum(state for _name, _part, state in listed)
    sheet.first_is_hidden = wanted is None and listed[0][2]
    sheet.others = sum(part not in members for _, part, _ in listed)
    return sheet, drawn[sheet.at][1]


def _index(archive: zipfile.ZipFile, part: str) -> ET.Element:
    if archive.getinfo(part).file_size > MAX_INDEX_BYTES:
        raise TextExtractionTooLarge(part)
    return safe_xml_fromstring(archive.read(part))
