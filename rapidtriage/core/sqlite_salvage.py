"""Read what is left of a damaged SQLite database, and say what was not read.

SQLite ends a query at the first damaged page, so one bad page hid every row of its table, also the rows
stored after it. A collector that reads evidence inside :func:`source_damage_sink` gets a private copy of
the readable rows instead (:func:`readable_copy`), and the sink gets one note per damaged database.

The copy never holds fewer rows of a table than a plain read of it: rows are taken in storage order, not by
their number, because a damaged row number is no longer in order. A row whose value cannot be read is kept
with that value empty.
"""

from __future__ import annotations

import re
import sqlite3
import threading
from array import array
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from itertools import islice
from pathlib import Path

DamageSink = Callable[[Path, str], None]
# WHY: bounds the row ids tried between the readable evidence rows before and after the damage of one table.
MAX_GAP_PROBES = 512
# WHY: bounds the rows of one table passed again to reach the evidence behind an unreadable value.
MAX_SKIPPED_ROWS = 2_000_000_000
_CHECK_MESSAGES = 100
# WHY: SQLite 3.38 answers "ok" to quick_check for some damaged cells that end a query on the evidence early; its slower
# integrity_check finds them. 3.45 is the oldest version whose quick_check was seen to find them too.
_CHECK = "quick_check" if sqlite3.sqlite_version_info >= (3, 45, 0) else "integrity_check"
_SQLITE_CORRUPT = 11
# WHY: a snapshot of evidence limits a value to a few times the size of its file; only a damaged record states more.
_SQLITE_TOOBIG = 18
_ROW_ID_LIMIT = 2**63
_READ_ERRORS = (sqlite3.Error, MemoryError)
_TREE_MESSAGE = re.compile(r"Tree (\d+) ")
# WHY: these messages of the SQLite check concern an index, a constraint or unused space, not the stored rows. Any other
# one is damage; it does not always name the table.
_HARMLESS_MESSAGE = re.compile(
    r"(?i)ok$|\*\*\* in database|(main )?freelist|page \d+: pointer map|pointer map page|null value in|check constraint|"
    r"(numeric|text|non-\w+) value in|non-unique|wrong # of entries|row \d+ (missing from|values differ from) index|"
    r"rowid not at end-of-record|unable to validate the inverted index"
)
_UNUSED_PAGE_MESSAGE = re.compile(r"Page (\d+)(?::| is) never used")
_UNKNOWN_COLLATION = re.compile(r"no such collation sequence: (.+)", re.DOTALL)
_KEY_ORDER_MESSAGE = re.compile(r"row not in PRIMARY KEY order")
_PLAIN_TYPE = re.compile(r"[A-Za-z_][A-Za-z0-9_ ]*(?:\(\s*[+-]?\d+\s*(?:,\s*[+-]?\d+\s*)?\))?\Z")

_state = threading.local()


@contextmanager
def source_damage_sink(sink: DamageSink | None) -> Iterator[None]:
    """Route the damage notes of the databases this thread opens to ``sink`` as ``(source, Korean reason)``; ``None``: no notes
    and no copy of the readable rows."""
    previous = current_damage_sink()
    _state.sink = sink
    try:
        yield
    finally:
        _state.sink = previous


def current_damage_sink() -> DamageSink | None:
    return getattr(_state, "sink", None)


@dataclass
class Damage:
    """What the structure check of SQLite says about the stored rows."""

    trees: set[int] = field(default_factory=set)
    # WHY: damage whose table the check did not name; evidence rows of any table can be missing.
    unnamed: bool = False
    unused_pages: list[int] = field(default_factory=list)

    def __bool__(self) -> bool:
        return bool(self.trees) or self.unnamed


def _table_is_suspect(connection: sqlite3.Connection, name: str, root_page: int) -> bool:
    """Whether the check of one table fails; SQLite before 3.33 checks all tables instead."""
    damage = find_damage(connection, _quoted(name))
    return damage.unnamed or root_page in damage.trees


def find_damage(connection: sqlite3.Connection, scope: str = str(_CHECK_MESSAGES)) -> Damage:
    """Damaged tables and indexes of the database, and pages that belong to neither; ``scope`` can name one table."""
    damage = Damage()
    lines: list[str] = []
    stand_ins: list[str] = []
    try:
        while True:
            lines.clear()
            try:
                with closing(connection.execute(f"PRAGMA {_CHECK}({scope})")) as messages:
                    for (message,) in messages:
                        lines.extend(_as_text(message).splitlines())
                break
            except sqlite3.DatabaseError as exc:
                unknown = _UNKNOWN_COLLATION.search(str(exc))
                if unknown is None or unknown[1] in stand_ins or not _stand_in_collation(connection, unknown[1]):
                    corrupt = (getattr(exc, "sqlite_errorcode", 0) or 0) & 0xFF in (_SQLITE_CORRUPT, _SQLITE_TOOBIG)
                    damage.unnamed = corrupt or "malformed" in str(exc)
                    break
                stand_ins.append(unknown[1])
    finally:
        # WHY: with a stand-in left behind, a query on the evidence would search an index by an order it does not have.
        for name in stand_ins:
            connection.create_collation(name, None)
    if stand_ins:
        lines = [line for line in lines if not _KEY_ORDER_MESSAGE.search(line)]
    for line in lines:
        if tree := _TREE_MESSAGE.match(line):
            damage.trees.add(int(tree[1]))
        elif unused := _UNUSED_PAGE_MESSAGE.match(line):
            damage.unused_pages.append(int(unused[1]))
        elif line and not _HARMLESS_MESSAGE.match(line):
            damage.unnamed = True
    if damage and len(lines) >= _CHECK_MESSAGES:
        damage.unnamed = True
    return damage


def _stand_in_collation(connection: sqlite3.Connection, name: str) -> bool:
    """Define a text order only the program of the evidence knows (Android: LOCALIZED), so that the check can run."""
    try:
        connection.create_collation(name, lambda left, right: (left > right) - (left < right))
    except (sqlite3.Error, UnicodeError):
        return False
    return True


def lost_row_pages(database: Path, pages: Sequence[int], page_size: int) -> int:
    """How many of the ``pages`` that belong to no table hold rows."""
    found = 0
    with database.open("rb") as handle:
        for page in pages:
            handle.seek((page - 1) * page_size)
            head = handle.read(5)
            # WHY: SQLite file format 1.6: a leaf page starts with 13 (table) or 10 (index), its cell count is at offset 3.
            found += head[:1] in (b"\x0d", b"\x0a") and any(head[3:5])
    return found


def readable_copy(source: Path, options: str, target: Path) -> list[str]:
    """Copy every readable row of ``source`` (opened with the URI ``options``) to the new database ``target``.

    Returns a Korean note per table that lost rows or values, or may have; none when only indexes are damaged.
    A table keeps its definition; when a damaged row breaks a constraint of it, the constraints are left out.
    Raises ``sqlite3.DatabaseError`` when the table list is unreadable.
    """
    notes: list[str] = []
    with (
        closing(sqlite3.connect(f"{source.as_uri()}?{options}", uri=True, isolation_level=None)) as reader,
        closing(sqlite3.connect(target, isolation_level=None)) as writer,
    ):
        reader.text_factory = writer.text_factory = _Text
        damage = find_damage(reader)
        # WHY: collectors read the evidence by these; Firefox states the unit of its timestamps in user_version.
        writer.execute(f"PRAGMA encoding='{_as_text(reader.execute('PRAGMA encoding').fetchone()[0])}'").close()
        for name in ("user_version", "application_id"):
            writer.execute(f"PRAGMA {name}={int(reader.execute(f'PRAGMA {name}').fetchone()[0])}").close()
        for setting in ("journal_mode=MEMORY", "synchronous=OFF", "ignore_check_constraints=ON", "foreign_keys=OFF"):
            writer.execute(f"PRAGMA {setting}").close()
        objects = [
            (_as_text(kind), _as_text(name), _as_text(sql), root)
            for kind, name, sql, root in reader.execute("SELECT type, name, sql, rootpage FROM main.sqlite_master").fetchall()
        ]
        for kind, name, sql, root in objects:
            if kind == "table" and not name.startswith("sqlite_"):
                suspect = _table_is_suspect(reader, name, root) if damage.unnamed and root else (root or 0) in damage.trees
                note = _TableCopy(reader, writer, name, sql, suspect=suspect).run()
                if note:
                    notes.append(note)
        for kind, _name, sql, _root in objects:
            if kind == "view":
                _define(writer, sql)
    return notes


class _Text(bytes):
    """A stored text as its bytes, so that undecodable text is copied as it is."""

    __slots__ = ()


def _as_text(value: object) -> str:
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value or "")


def _bindable(values: tuple[object, ...]) -> list[object]:
    return [value.decode("utf-8", "replace") if isinstance(value, _Text) else value for value in values]


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _affinity(declared: str) -> str:
    """Type that converts stored values as ``declared`` does (SQLite datatypes, 3.1)."""
    declared = declared.upper()
    for affinity, parts in (("INTEGER", ("INT",)), ("TEXT", ("CHAR", "CLOB", "TEXT")), ("BLOB", ("BLOB",))):
        if any(part in declared for part in parts):
            return affinity
    if not declared:
        return "BLOB"
    return "REAL" if any(part in declared for part in ("REAL", "FLOA", "DOUB")) else "NUMERIC"


_DEFINITION_ACTIONS = frozenset(
    {
        sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_CREATE_VIEW, sqlite3.SQLITE_CREATE_INDEX, sqlite3.SQLITE_INSERT,
        sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_TRANSACTION, sqlite3.SQLITE_REINDEX,
    }
)  # fmt: skip


def _define(writer: sqlite3.Connection, sql: str) -> bool:
    """Run a definition stored in the evidence; anything but a plain table or view is refused."""
    writer.set_authorizer(lambda action, *_: sqlite3.SQLITE_OK if action in _DEFINITION_ACTIONS else sqlite3.SQLITE_DENY)
    try:
        writer.execute(sql).close()
    except (sqlite3.Error, sqlite3.Warning):
        return False
    finally:
        writer.set_authorizer(lambda *_: sqlite3.SQLITE_OK)
    return True


@dataclass
class _Stretch:
    """Rows found one after the other in the order of ``where`` and ``order``."""

    where: str
    order: str
    count: int
    # WHY: row numbers of the evidence table, empty for a table without them; 8 bytes each, as there can be millions.
    ids: array[int] = field(default_factory=lambda: array("q"))

    def __post_init__(self) -> None:
        pairs = zip(self.ids, islice(self.ids, 1, None))
        self.ordered = bool(self.ids) and all(
            (low > high if "DESC" in self.order else low < high) for low, high in pairs
        )


class _TableCopy:
    def __init__(self, reader: sqlite3.Connection, writer: sqlite3.Connection, name: str, sql: str, *, suspect: bool) -> None:
        self.reader, self.writer = reader, writer
        self.name, self.sql, self.suspect = name, sql, suspect
        self.source = f"main.{_quoted(name)}"
        columns = [
            (_as_text(column[1]), _as_text(column[2]), column[5], column[6])
            for column in reader.execute(f"PRAGMA main.table_xinfo({_quoted(name)})").fetchall()
        ]
        self.virtual = sql.lstrip().upper().startswith("CREATE VIRTUAL")
        self.columns = columns
        # WHY: SQLite schema format: hidden 1 is a parameter of a virtual table, 2 a column that is computed on reading
        # and not stored; both stay empty.
        self.stored = [column[0] for column in columns if column[3] not in (1, 2)]
        self.generated = any(column[3] for column in columns)
        keys = [column for column in columns if column[2]]
        indexes = [] if self.virtual else reader.execute(f"PRAGMA main.index_list({_quoted(name)})").fetchall()
        primary = next((_as_text(index[1]) for index in indexes if _as_text(index[3]) == "pk"), "")
        self.indexes = [_as_text(index[1]) for index in indexes]
        without_rowid = bool(primary) and self._is_without_rowid(primary)
        self.integer_key = (
            keys[0][0] if len(keys) == 1 and keys[0][1].upper() == "INTEGER" and not primary and not without_rowid else ""
        )
        taken = {column[0].lower() for column in columns}
        alias = next((alias for alias in ("_rowid_", "rowid", "oid") if alias not in taken), "")
        self.alias = "" if without_rowid or self.virtual else alias
        self.rowid = "" if without_rowid or self.virtual else _quoted(self.integer_key) if self.integer_key else alias
        self.key_columns = [name for name, _descending, _collation in self._index_keys(primary)] if without_rowid else []
        self.reverse_order = (
            f"ORDER BY {self.rowid} DESC" if self.rowid else self._reversed(primary) if without_rowid else ""
        )
        # WHY: SQLite reads a table without row numbers through any index that holds the asked columns, also with NOT
        # INDEXED; the rows of two such reads come in different order, so the evidence rows are always read from the key.
        self.access = "" if self.virtual else f"INDEXED BY {_quoted(primary)}" if without_rowid else "NOT INDEXED"
        stored_pages = [reader.execute(f"PRAGMA main.{part}").fetchone()[0] for part in ("page_count", "page_size")]
        # WHY: SQLite file format: a stored row takes at least 4 bytes; more rows are the same pages read again.
        self.max_rows = max(stored_pages[0] * stored_pages[1] // 4, 1000)
        self.utf8 = _as_text(reader.execute("PRAGMA main.encoding").fetchone()[0]) == "UTF-8"
        self.damaged = False
        self.skip_left = MAX_SKIPPED_ROWS

    def _is_without_rowid(self, primary: str) -> bool:
        """Whether the key index holds the whole row, as in a table without row numbers."""
        rows = self.reader.execute(f"PRAGMA main.index_xinfo({_quoted(primary)})").fetchall()
        return all(row[1] != -1 for row in rows)

    def _index_keys(self, index: str) -> list[tuple[str, bool, str]]:
        """``(column, descending, collation)`` of the sorted columns of an index."""
        rows = self.reader.execute(f"PRAGMA main.index_xinfo({_quoted(index)})").fetchall()
        return [(_as_text(row[2]), bool(row[3]), _as_text(row[4])) for row in rows if row[5] and row[1] >= 0]

    def _reversed(self, index: str) -> str:
        parts = (
            f"{_quoted(name)} COLLATE {_quoted(collation)} {'ASC' if descending else 'DESC'}"
            for name, descending, collation in self._index_keys(index)
        )
        return f"ORDER BY {', '.join(parts)}"

    def run(self) -> str:
        stretches = self._find_rows()
        layouts = [self._as_defined, self._with_key, self._plain]
        for layout in layouts[2 if self.virtual else 1 if self.generated else 0 :]:
            self.copied = self.renumbered = self.unread_values = self.from_indexes = 0
            self.writer.execute(f"DROP TABLE IF EXISTS main.{_quoted(self.name)}").close()
            if not layout():
                continue
            self.writer.execute("BEGIN").close()
            try:
                self._copy(stretches)
                if self.damaged or self.suspect:
                    self._add_from_indexes()
            except sqlite3.IntegrityError:
                # WHY: a damaged evidence row can break a constraint, such as a second row with the same number.
                self.writer.execute("COMMIT").close()
                continue
            self.writer.execute("COMMIT").close()
            break
        return self._note(stretches)

    def _note(self, stretches: Sequence[_Stretch]) -> str:
        details = ""
        if self.unread_values:
            details += f" 값 {self.unread_values:,}개는 손상돼 비워 두었습니다."
        if any(stretch.ids and not stretch.ordered for stretch in stretches):
            details += " 행 번호의 순서가 맞지 않아 번호나 내용이 틀린 행이 있을 수 있습니다."
        if self.from_indexes:
            details += f" 그중 {self.from_indexes:,}행은 표에서 읽히지 않아 색인에 있는 값만 넣었습니다."
        if self.renumbered:
            details += f" 번호가 겹친 {self.renumbered:,}행에는 새 번호를 붙였습니다."
        if self.damaged:
            return f"표 {self.name}: 손상된 부분을 건너뛰고 {self.copied:,}행을 읽음.{details}"
        if self.suspect or details:
            return f"표 {self.name}: 저장 구조가 손상됨. {self.copied:,}행을 읽었지만 빠진 행이 있을 수 있음.{details}"
        return ""

    def _find_rows(self) -> list[_Stretch]:
        first = self._scan("", "")
        if not self.damaged or not self.reverse_order:
            return [first]
        last = self._scan("", self.reverse_order)
        stretches = [first, last]
        if self.rowid:
            low = max(first.ids) if first.ids else None
            high = min(last.ids) if last.ids else None
            stretches += self._between(low, high)
        return stretches

    def _scan(self, where: str, order: str) -> _Stretch:
        """The rows in reading order up to the first damaged page, by their numbers only."""
        ids = array("q")
        count = 0
        try:
            with closing(self._select(self.rowid or "1", where, order, self.max_rows + 1)) as rows:
                for (rowid,) in rows:
                    count += 1
                    if self.rowid:
                        ids.append(rowid)
        except _READ_ERRORS:
            self.damaged = True
        if count > self.max_rows:
            self.damaged = True
        return _Stretch(where, order, count, ids)

    def _select(self, columns: str, where: str, order: str, limit: int = -1, offset: int = 0) -> sqlite3.Cursor:
        return self.reader.execute(f"SELECT {columns} FROM {self.source} {self.access} {where} {order} LIMIT {limit} OFFSET {offset}")

    def _between(self, low: int | None, high: int | None) -> Iterator[_Stretch]:
        """Rows between two damaged pages, found by trying row numbers inside the unread range."""
        if low is not None and high is not None:
            gaps = deque([(low, high)])
        else:
            # WHY: the damage reaches the first or last page of the table, so the range has no known end; row numbers
            # of evidence tables grow by one, so nearby numbers are tried before distant ones.
            start = low if low is not None else high if high is not None else 0
            steps = [0, *(2**power for power in range(63))]
            near = [start + step if high is None else start - step for step in steps]
            near = [value for value in near if -_ROW_ID_LIMIT <= value < _ROW_ID_LIMIT]
            gaps = deque((min(pair) - 1, max(pair) + 1) for pair in zip(near, near[1:]))
        for _ in range(MAX_GAP_PROBES):
            if not gaps:
                return
            low, high = gaps.popleft()
            middle = (low + high) // 2
            if middle <= low:
                continue
            after = self._scan(f"WHERE {self.rowid} >= {middle} AND {self.rowid} < {high}", f"ORDER BY {self.rowid}")
            before = self._scan(f"WHERE {self.rowid} > {low} AND {self.rowid} < {middle}", f"ORDER BY {self.rowid} DESC")
            yield from (stretch for stretch in (before, after) if stretch.count)
            gaps.append((low, before.ids[-1] if before.ids else middle))
            gaps.append((after.ids[-1] if after.ids else middle, high))

    def _as_defined(self) -> bool:
        self.write_rowid = "" if self.integer_key else self.alias
        self.lookup = _quoted(self.integer_key) if self.integer_key else self.alias
        return _define(self.writer, self.sql)

    def _with_key(self) -> bool:
        self.write_rowid = "" if self.integer_key else self.alias
        self.lookup = _quoted(self.integer_key) if self.integer_key else self.alias
        return self._create(self.integer_key)

    def _plain(self) -> bool:
        self.write_rowid = self.lookup = self.alias
        return self._create("") or self._create("", affinities=True)

    def _create(self, key: str, *, affinities: bool = False) -> bool:
        def declared(name: str, kind: str) -> str:
            if name == key:
                return "INTEGER PRIMARY KEY"
            return kind if not affinities and _PLAIN_TYPE.match(kind) else _affinity(kind) if kind else ""

        body = ", ".join(f"{_quoted(name)} {declared(name, kind)}" for name, kind, _key, _hidden in self.columns)
        return _define(self.writer, f"CREATE TABLE {_quoted(self.name)} ({body})")

    def _copy(self, stretches: Sequence[_Stretch]) -> None:
        seen: set[int] = set()
        used: set[int] = set()
        renumber: list[tuple[object, ...]] = []
        for number, stretch in enumerate(stretches):
            for rowid, values in self._rows(stretch):
                # WHY: a damaged page pointer can lead two readings to the same evidence rows; those count once.
                if rowid is None and len(stretches) > 1:
                    key = hash(values)
                    if number and key in seen:
                        continue
                    seen.add(key)
                if rowid is not None:
                    repeated = rowid in used
                    if number and repeated and self._written(rowid) == values:
                        continue
                    if repeated and self.write_rowid:
                        renumber.append(values)
                        continue
                    used.add(rowid)
                self._insert(rowid if self.write_rowid else None, values)
        for values in renumber:
            self._insert(None, values)
        self.renumbered = len(renumber)

    def _add_from_indexes(self) -> None:
        """Rows that only an index still holds: a query answered from that index would have shown them."""
        key = [self.rowid] if self.rowid else [_quoted(name) for name in self.key_columns]
        lookup = [self.lookup] if self.rowid else key
        if not key or not all(lookup):
            return
        found: dict[tuple[object, ...], dict[str, object]] = {}
        # WHY: a copy without the constraints of the evidence table has no key to look a row up by.
        present = set() if self.rowid else set(self.writer.execute(f"SELECT {', '.join(lookup)} FROM {_quoted(self.name)}"))
        for index in self.indexes:
            rows = self.reader.execute(f"PRAGMA main.index_xinfo({_quoted(index)})").fetchall()
            names = [name for name in (_as_text(row[2]) for row in rows if row[1] >= 0) if name in self.stored]
            if missing := self._missing_rows(index, key, lookup, names, present):
                for row_key, values in missing.items():
                    found.setdefault(row_key, {}).update(values)
        for row_key, values in found.items():
            if self.integer_key:
                values[self.integer_key] = row_key[0]
            self._insert(
                row_key[0] if self.write_rowid else None,  # type: ignore[arg-type]
                tuple(values.get(name) for name in self.stored),
            )
        self.from_indexes = len(found)

    def _missing_rows(
        self, index: str, key: list[str], lookup: list[str], names: list[str], present: set[tuple[object, ...]]
    ) -> dict[tuple[object, ...], dict[str, object]]:
        """Rows of ``index`` that the copy lacks; none when the index cannot be read or contradicts the rows that are there."""
        columns = ", ".join((*key, *map(_quoted, names)))
        known = f"SELECT {', '.join(map(_quoted, names)) or 'NULL'} FROM {_quoted(self.name)} WHERE " + " AND ".join(
            f"{name} IS ?" for name in lookup
        )
        missing: dict[tuple[object, ...], dict[str, object]] = {}
        agreed = contradicted = 0
        try:
            with closing(
                self.reader.execute(f"SELECT {columns} FROM {self.source} INDEXED BY {_quoted(index)} LIMIT {self.max_rows}")
            ) as rows:
                for row in rows:
                    row_key, values = tuple(row[: len(key)]), tuple(row[len(key) :])
                    if not self.rowid:
                        copied = values if row_key in present else None
                    else:
                        copied = self.writer.execute(known, _bindable(row_key)).fetchone()
                    if copied is None:
                        missing[row_key] = dict(zip(names, values))
                    elif copied == (values or (None,)) or not self.rowid:
                        agreed += 1
                    else:
                        contradicted += 1
        except _READ_ERRORS:
            return {}
        # WHY: a row whose number is damaged is in the table under another number; only an index that holds more rows
        # than the table proves that evidence rows are missing.
        return missing if contradicted <= agreed and agreed + contradicted + len(missing) > self.copied else {}

    def _written(self, rowid: int) -> tuple[object, ...] | None:
        columns = ", ".join(map(_quoted, self.stored)) or "NULL"
        return self.writer.execute(f"SELECT {columns} FROM {_quoted(self.name)} WHERE {self.lookup} = ?", (rowid,)).fetchone()

    def _insert(self, rowid: int | None, values: tuple[object, ...]) -> None:
        columns = [_quoted(name) for name in self.stored]
        parameters: list[object] = []
        marks = []
        for value in values:
            mark = "?"
            if isinstance(value, _Text):
                try:
                    value = value.decode("utf-8")
                except UnicodeDecodeError:
                    # WHY: SQLite takes the bytes of a cast in the encoding of the database, and hands out UTF-8 always.
                    if self.utf8:
                        mark, value = "CAST(? AS TEXT)", bytes(value)
                    else:
                        value = value.decode("utf-8", "replace")
            marks.append(mark)
            parameters.append(value)
        if rowid is not None:
            columns.append(self.write_rowid)
            marks.append("?")
            parameters.append(rowid)
        row = f"({', '.join(columns)}) VALUES ({', '.join(marks)})" if columns else "DEFAULT VALUES"
        self.writer.execute(f"INSERT INTO {_quoted(self.name)} {row}", parameters)
        self.copied += 1

    def _rows(self, stretch: _Stretch) -> Iterator[tuple[int | None, tuple[object, ...]]]:
        """``(row number, values)`` of each found row; an unreadable value is None and counted."""
        columns = ", ".join((self.rowid or "NULL", *map(_quoted, self.stored)))
        position = 0
        while position < stretch.count:
            read = position
            try:
                with closing(self._from(stretch, columns, position)) as rows:
                    for row in rows:
                        yield (stretch.ids[position] if stretch.ids else None), tuple(row[1:])
                        position += 1
            except _READ_ERRORS:
                self.damaged = True
            if position >= stretch.count:
                return
            if self.skip_left <= 0:
                self.damaged = True
                return
            yield (stretch.ids[position] if stretch.ids else None), self._single_values(stretch, position)
            position += 1
            self.skip_left -= position - read

    def _from(self, stretch: _Stretch, columns: str, position: int, limit: int | None = None) -> sqlite3.Cursor:
        """The rows of ``stretch`` from ``position`` on, reached by number where the numbers are in order."""
        left = stretch.count - position if limit is None else limit
        if position and stretch.ordered:
            compare = "<=" if "DESC" in stretch.order else ">="
            where = f"{stretch.where} AND" if stretch.where else "WHERE"
            order = stretch.order or f"ORDER BY {self.rowid}"
            where = f"{where} {self.rowid} {compare} {stretch.ids[position]}"
            with closing(self._select(self.rowid, where, order, 1)) as found:
                if found.fetchone() == (stretch.ids[position],):
                    return self._select(columns, where, order, left)
        self.skip_left -= position
        return self._select(columns, stretch.where, stretch.order, left, position)

    def _single_values(self, stretch: _Stretch, position: int) -> tuple[object, ...]:
        values: list[object] = []
        for name in self.stored:
            value = None
            try:
                with closing(self._from(stretch, _quoted(name), position, 1)) as rows:
                    value = rows.fetchone()[0]
            except (*_READ_ERRORS, TypeError):
                self.unread_values += 1
            values.append(value)
        return tuple(values)
