"""Random damage to small databases: the copy of the readable rows never holds less than a plain read, and says so."""

from __future__ import annotations

import random
import sqlite3
import tempfile
import unittest
from collections import Counter
from contextlib import closing
from pathlib import Path

from rapidtriage.core.sqlite_salvage import source_damage_sink
from rapidtriage.core.sqlite_snapshot import open_sqlite_snapshot

ROUNDS = 400
ROWS = 300
TABLES = {
    "keyed": "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT, b INTEGER, c)",
    "numbered": "CREATE TABLE t(id TEXT, a TEXT, b INTEGER, c)",
    "text key": "CREATE TABLE t(id TEXT PRIMARY KEY, a TEXT NOT NULL, b INTEGER UNIQUE, c)",
    "without rowid": "CREATE TABLE t(id TEXT, a TEXT, b INTEGER, c, PRIMARY KEY(id, b DESC)) WITHOUT ROWID",
}
Row = tuple[object, ...]


def build(path: Path, definition: str, rng: random.Random) -> None:
    with closing(sqlite3.connect(path)) as connection:
        connection.execute(f"PRAGMA page_size = {rng.choice((512, 1024, 4096))}")
        if rng.random() < 0.2:
            connection.execute("PRAGMA encoding = 'UTF-16le'")
        connection.execute(definition)
        connection.execute("CREATE TABLE other(v)")
        connection.execute("CREATE INDEX t_a ON t(a, b)")
        connection.execute("CREATE VIEW seen AS SELECT a FROM t")
        for number in range(1, ROWS + 1):
            key: object = number * 3 if "INTEGER PRIMARY" in definition else f"k{number:05}"
            long = "x" * rng.choice((0, 5, 40, 40, 2_000))
            connection.execute("INSERT INTO t VALUES(?, ?, ?, ?)", (key, f"row {number} {long}", number, b"\0" * (number % 7)))
        connection.execute("INSERT INTO other VALUES('kept')")
        connection.commit()


def table_pages(path: Path, names: tuple[str, ...]) -> tuple[int, dict[str, list[int]]]:
    """Page size, and the pages of each table or index from its first row to its last."""
    data = path.read_bytes()
    size = int.from_bytes(data[16:18], "big")
    with closing(sqlite3.connect(path)) as connection:
        roots = dict(connection.execute("SELECT name, rootpage FROM sqlite_master WHERE rootpage"))

    def pages(number: int) -> list[int]:
        start = (number - 1) * size
        if data[start] not in (2, 5):
            return [number]
        cells = int.from_bytes(data[start + 3 : start + 5], "big")
        offsets = [int.from_bytes(data[start + 12 + 2 * n : start + 14 + 2 * n], "big") for n in range(cells)]
        children = [int.from_bytes(data[start + offset : start + offset + 4], "big") for offset in offsets]
        children.append(int.from_bytes(data[start + 8 : start + 12], "big"))
        return [number, *(page for child in children for page in pages(child))]

    return size, {name: pages(roots[name]) for name in names if name in roots}


def damage(path: Path, rng: random.Random) -> str:
    """Change one to three places of the table or of an index; what was done, for the failure message."""
    size, found = table_pages(path, ("t", "t_a", "sqlite_autoindex_t_1"))
    target = "t" if rng.random() < 0.8 else rng.choice(sorted(found))
    pages = found[target]
    data = bytearray(path.read_bytes())
    done = [target]
    for _ in range(rng.choice((1, 1, 1, 2, 3))):
        page = rng.choice((pages[0], pages[min(1, len(pages) - 1)], pages[-1], rng.choice(pages), rng.choice(pages)))
        start = (page - 1) * size
        cells = int.from_bytes(data[start + 3 : start + 5], "big")
        head = 12 if data[start] in (2, 5) else 8
        cell = rng.choice((0, max(cells - 1, 0), rng.randrange(max(cells, 1))))
        pointer = start + head + 2 * cell
        if pointer + 2 > len(data):
            continue
        at = start + int.from_bytes(data[pointer : pointer + 2], "big")
        kind = rng.choice(("page", "page header", "cell count", "cell", "cell", "row number", "pointer", "swap", "anywhere"))
        if kind == "page":
            data[start : start + size] = rng.choice((bytes(size), rng.randbytes(size)))
        elif kind == "page header":
            data[start + rng.randrange(8)] = rng.randrange(256)
        elif kind == "cell count":
            data[start + 4] = rng.randrange(256)
        elif kind == "cell" and at + 12 < len(data):
            data[at + rng.randrange(12)] = rng.randrange(256)
        elif kind == "row number" and at + 3 < len(data):
            data[at + (2 if data[at] & 0x80 else 1)] = rng.randrange(256)
        elif kind == "pointer":
            data[pointer + rng.randrange(2)] = rng.randrange(256)
        elif kind == "swap" and cells > 1:
            other = min(start + head + 2 * rng.randrange(cells), len(data) - 2)
            data[pointer : pointer + 2], data[other : other + 2] = data[other : other + 2], data[pointer : pointer + 2]
        else:
            data[start + rng.randrange(size)] = rng.randrange(256)
        done.append(f"{kind} of page {page}")
    path.write_bytes(data)
    return ", ".join(done)


def comparable(value: object) -> object:
    """A damaged cell can hold the number 12 in a text column; stored again there it is the text 12."""
    if value is None or isinstance(value, bytes):
        return value
    try:
        return f"{float(str(value)):.9g}"
    except ValueError:
        return str(value)


def read(connection: sqlite3.Connection, query: str) -> list[Row]:
    """The rows up to the first error, as a collector that keeps them would see them."""
    rows: list[Row] = []
    connection.row_factory = None
    connection.text_factory = lambda raw: raw.decode("utf-8", "replace")
    try:
        for row in connection.execute(query):
            rows.append(tuple(map(comparable, row)))
    except sqlite3.Error:
        pass
    return rows


QUERIES = (
    "SELECT id, a, b, c FROM t NOT INDEXED",
    "SELECT id, c FROM t NOT INDEXED",
    "SELECT id, b FROM t NOT INDEXED WHERE c IS NOT 'x'",
    "SELECT a, c FROM t NOT INDEXED",
    "SELECT v FROM other",
)
# WHY: SQLite answers these from an index. A damaged evidence cell of the table can differ there, so rows are counted.
INDEX_QUERIES = ("SELECT a, b FROM t", "SELECT id FROM t ORDER BY a", "SELECT 1 FROM t", "SELECT a FROM seen")


class RandomDamageTests(unittest.TestCase):
    def test_no_readable_row_is_lost_and_every_loss_is_reported(self) -> None:
        rng = random.Random(20261224)
        reported = Counter()
        for number in range(ROUNDS):
            label, definition = rng.choice(sorted(TABLES.items()))
            with tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / "e.db"
                build(path, definition, rng)
                with closing(sqlite3.connect(path)) as connection:
                    whole = Counter(read(connection, QUERIES[0]))
                change = f"round {number}, {label}: {damage(path, rng)}"
                with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)) as connection:
                    plain = [Counter(read(connection, query)) for query in QUERIES]
                    counts = [len(read(connection, query)) for query in INDEX_QUERIES]
                notes: list[str] = []
                with source_damage_sink(lambda _source, reason, notes=notes: notes.append(reason)):
                    with open_sqlite_snapshot(path) as connection:
                        salvaged = [Counter(read(connection, query)) for query in QUERIES]
                        salvaged_counts = [len(read(connection, query)) for query in INDEX_QUERIES]
                for query, before, after in zip(QUERIES, plain, salvaged):
                    self.assertEqual(before - after, Counter(), f"{change}: {query}")
                for query, before, after in zip(INDEX_QUERIES, counts, salvaged_counts):
                    self.assertGreaterEqual(after, min(before, ROWS), f"{change}: {query}")
                changed = plain[0] != whole or salvaged[0] != whole
                if len(whole) != sum(salvaged[0].values()):
                    self.assertTrue(notes, f"{change}: rows are missing without a word")
                reported[(changed, bool(notes))] += 1
        self.assertGreater(reported[True, True], ROUNDS // 4)


if __name__ == "__main__":
    unittest.main()
