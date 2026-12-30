"""The first sheet of an Excel 5.0 to 2003 workbook ([MS-XLS])."""

from __future__ import annotations

import math
import struct
import time
from collections.abc import Iterator
from pathlib import Path

from ..doc_text.decoding import code_page_codec
from ..doc_text.msoffice import _ContinuedReader
from ..doc_text.ole import OleError, open_ole
from ..docs.cell_formats import _BUILT_IN, CellFormats, _format_of
from ..docs.formats import TextExtractionTooLarge
from .sheet import Grid, Sheet, general

_BOF, _EOF, _CONTINUE, _FILEPASS = 0x0809, 0x000A, 0x003C, 0x002F
_INDEX, _MAX_STYLES, MAX_SECONDS = 0x020B, 65_536, 5.0
_CODEPAGE, _DATEMODE, _BOUNDSHEET, _SST, _FORMAT, _XF = 0x0042, 0x0022, 0x0085, 0x00FC, 0x041E, 0x00E0
_ROW, _COLINFO, _FORMULA, _STRING, _BOOLERR = 0x0208, 0x007D, 0x0006, 0x0207, 0x0205
_LABELSST, _LABEL, _RSTRING, _NUMBER, _RK, _MULRK = 0x00FD, 0x0204, 0x00D6, 0x0203, 0x027E, 0x00BD
_ERRORS = {0x00: "#NULL!", 0x07: "#DIV/0!", 0x0F: "#VALUE!", 0x17: "#REF!", 0x1D: "#NAME?", 0x24: "#NUM!", 0x2A: "#N/A"}


def xls_first_sheet(path: Path, *, rows: int, columns: int) -> Sheet:
    ole = open_ole(path)
    stream = "Workbook" if ole.exists("Workbook") else "Book"
    data = ole.read(stream)
    deadline = time.monotonic() + MAX_SECONDS
    book = _Book(data, deadline)
    if book.encrypted:
        return Sheet("", encrypted=True)
    if not book.sheets:
        raise OleError("no worksheet")
    hidden = sum(state for _name, _start, state in book.sheets)
    shown = next(((name, start) for name, start, state in book.sheets if not state), None)
    if shown is None:
        raise OleError("no sheet that is shown")
    sheet = Sheet(shown[0], hidden_sheets=hidden, first_is_hidden=book.sheets[0][2])
    _read(data, shown[1], book, sheet, rows, columns)
    return sheet


def _in_time(deadline: float) -> None:
    if time.monotonic() > deadline:
        raise TextExtractionTooLarge("worksheet")


def _records(data: bytes, offset: int, deadline: float) -> Iterator[tuple[int, list[bytes]]]:
    """``(record type, its bytes and those of its CONTINUE records)`` up to the end of the substream."""
    depth = 0
    while offset + 4 <= len(data):
        _in_time(deadline)
        kind, length = struct.unpack_from("<HH", data, offset)
        chunks = [data[offset + 4 : offset + 4 + length]]
        offset += 4 + length
        while offset + 4 <= len(data) and struct.unpack_from("<H", data, offset)[0] == _CONTINUE:
            length = struct.unpack_from("<H", data, offset + 2)[0]
            chunks.append(data[offset + 4 : offset + 4 + length])
            offset += 4 + length
        depth += (kind == _BOF) - (kind == _EOF)
        if kind == _EOF and depth <= 0:
            return
        if depth <= 1:
            yield kind, chunks


class _Book:
    def __init__(self, data: bytes, deadline: float) -> None:
        self.encrypted = False
        self.deadline = deadline
        self.codec = "cp1252"
        self.sheets: list[tuple[str, int, bool]] = []
        self._strings: list[bytes] = []
        self._read_strings: list[str] = []
        self._reader: _ContinuedReader | None = None
        codes = dict(_BUILT_IN)
        styles: list[int] = []
        since_1904 = False
        self.biff5 = data[4:6] != b"\x00\x06"
        for kind, chunks in _records(data, 0, deadline):
            first = chunks[0]
            if kind == _FILEPASS:
                self.encrypted = True
                return
            if kind == _CODEPAGE and len(first) >= 2:
                self.codec = code_page_codec(struct.unpack_from("<H", first)[0])
            elif kind == _DATEMODE:
                since_1904 = first[:1] == b"\x01"
            elif kind == _BOUNDSHEET and len(first) > 7:
                start, state, sheet_type = struct.unpack_from("<IBB", first)
                if sheet_type == 0:
                    self.sheets.append((self.short_text(first[6:]), start, bool(state & 3)))
            elif kind == _SST and len(first) >= 8:
                self._reader = _ContinuedReader([first[8:], *chunks[1:]])
            elif kind == _FORMAT and len(first) > 3:
                codes[struct.unpack_from("<H", first)[0]] = self.short_text(first[2:]) if self.biff5 else self.text([first[2:], *chunks[1:]])
            elif kind == _XF and len(first) >= 4 and len(styles) < _MAX_STYLES:
                styles.append(struct.unpack_from("<H", first, 2)[0])
        known = {str(place): found for place, style in enumerate(styles) if (found := _format_of(codes.get(style, ""))) is not None}
        self.formats = CellFormats(known, since_1904)

    def short_text(self, payload: bytes) -> str:
        """A string with a one-byte length: a sheet name or, in Excel 5.0/95, a number format."""
        if self.biff5:
            return payload[1 : 1 + payload[0]].decode(self.codec, errors="replace")
        wide = payload[1] & 1
        return payload[2 : 2 + payload[0] * (1 + wide)].decode("utf-16le" if wide else "latin-1", errors="replace")

    def text(self, chunks: list[bytes]) -> str:
        reader = _ContinuedReader(chunks)
        return reader.byte_string(self.codec) if self.biff5 else reader.plain_string()

    def shared(self, index: int) -> str:
        """WHY: format: the strings follow one another without a table of places that every program writes, so they are read up to the one wanted."""
        while self._reader is not None and len(self._read_strings) <= index:
            _in_time(self.deadline)
            if not self._reader._ensure():
                return ""
            self._read_strings.append(self._reader.unicode_string())
        return self._read_strings[index] if index < len(self._read_strings) else ""


def _read(data: bytes, start: int, book: _Book, sheet: Sheet, rows: int, columns: int) -> None:
    hidden_rows: set[int] = set()
    hidden_columns: set[int] = set()
    cells: dict[int, dict[int, str]] = {}
    waiting: tuple[int, int] | None = None
    in_order = False
    for kind, chunks in _records(data, start, book.deadline):
        first = chunks[0]
        if kind == _INDEX:
            in_order = len(first) > 16
        elif kind == _COLINFO and len(first) >= 10:
            low, high, _width, _style, flags = struct.unpack_from("<5H", first)
            if flags & 1:
                hidden_columns.update(range(low, min(high, 255) + 1))
        elif kind == _ROW and len(first) >= 14:
            if struct.unpack_from("<H", first, 12)[0] & 0x20:
                hidden_rows.add(struct.unpack_from("<H", first)[0])
        elif kind == _STRING and waiting is not None:
            cells[waiting[0]][waiting[1]] = book.text(chunks)
            waiting = None
        elif len(first) >= 6 and kind in (_LABELSST, _LABEL, _RSTRING, _NUMBER, _RK, _MULRK, _FORMULA, _BOOLERR):
            row, column, style = struct.unpack_from("<3H", first)
            # WHY: format: a sheet with an index has its cells in blocks of 32 rows; other programs may write column by column.
            if row - len(hidden_rows) > rows + 32:
                if in_order:
                    break
                continue
            values = cells.setdefault(row, {})
            if kind == _MULRK:
                for place in range((len(first) - 6) // 6):
                    style, packed = struct.unpack_from("<HI", first, 4 + 6 * place)
                    values[column + place] = _number(_rk(packed), style, book)
            elif kind == _FORMULA and first[12:14] == b"\xff\xff":
                values[column] = "" if first[6] in (0, 3) else _constant(first[8], first[6] == 2)
                waiting = (row, column) if first[6] == 0 else None
            else:
                values[column] = _value(kind, first, chunks, style, book)
    grid = Grid(sheet, rows=rows, columns=columns, hidden_columns=hidden_columns)
    for row in range(max(cells, default=-1) + 1):
        if grid.full:
            break
        if row in hidden_rows:
            grid.hide(row + 1)
            continue
        grid.row(row + 1)
        for column, text in cells.get(row, {}).items():
            grid.put(column, text)


def _value(kind: int, first: bytes, chunks: list[bytes], style: int, book: _Book) -> str:
    if kind == _LABELSST:
        return book.shared(struct.unpack_from("<I", first, 6)[0])
    if kind in (_LABEL, _RSTRING):
        return book.text([first[6:], *chunks[1:]])
    if kind == _BOOLERR:
        return _constant(first[6], first[7] == 1)
    if kind == _RK:
        return _number(_rk(struct.unpack_from("<I", first, 6)[0]), style, book)
    return _number(struct.unpack_from("<d", first, 6)[0], style, book)


def _constant(value: int, error: bool) -> str:
    return _ERRORS.get(value, "#ERR") if error else "TRUE" if value else "FALSE"


def _rk(packed: int) -> float:
    """[MS-XLS] 2.5.218: a number in 30 bits, whole or the upper half of a double, and divided by 100 or not."""
    value = float((packed - (1 << 32) if packed & 0x80000000 else packed) >> 2) if packed & 2 else struct.unpack("<d", b"\0\0\0\0" + struct.pack("<I", packed & 0xFFFFFFFC))[0]
    return value / 100 if packed & 1 else value


def _number(value: float, style: int, book: _Book) -> str:
    text = repr(int(value)) if math.isfinite(value) and abs(value) < 1e15 and value == int(value) else repr(value)
    return book.formats.shown(text, str(style)) or general(text)
