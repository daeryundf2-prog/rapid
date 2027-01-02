"""Results without the small pictures and the first bytes of attachments that a reader keeps in its records.

WHY: evidence: the record of every photo that could be decoded holds the photo itself, up to 128 pixels wide, and the record of an attachment
its first 64 bytes, which is all of a small one. An examiner who leaves the copies of evidence out must not send these either."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import zlib
from collections.abc import Callable, Collection, Mapping
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path

from ..artifact_profiles import iter_payload_records
from ..case import source_row_sha256
from ..case_db.output_contents import content_mark, output_mark, row_files
from ..case_db.row_templates import ROW_TEMPLATE_TABLE
from ..case_db.schema import (
    ARTIFACT_DATA_ZLIB_LEVEL,
    has_table,
    register_case_db_functions,
)
from ..emptied_results import EMPTIED_NAME, read_emptied
from ..evidence_text import json_text
from .contents import CHUNK

PICTURE_KEY, BYTES_KEY = "data_uri", "bounded_preview_hex"
_KEYS = tuple(f'"{key}"'.encode() for key in (PICTURE_KEY, BYTES_KEY))
_VALUE = re.compile(
    rb'((?<!\\)"(?:' + PICTURE_KEY.encode() + rb')"\s*:\s*)"data:image/[^"\\]*"|((?<!\\)"(?:' + BYTES_KEY.encode() + rb')"\s*:\s*)"[0-9a-fA-F]+"'
)
_LONGEST_VALUE = 4 * CHUNK
_OPERATIONS_UNASKED, _INDEX_PAGES = 10_000, 2_000


@dataclass
class Emptied:
    """What was taken out of the results of one run."""

    pictures: int = 0
    attachments: int = 0
    files: dict[str, Path] = field(default_factory=dict)
    """The copy that goes along, by the path of the result below the folder of the run."""
    rows: dict[str, str] = field(default_factory=dict)
    """SHA-256 that a whole row had, by the one that it has now."""


def _blank(found: re.Match[bytes]) -> bytes:
    # WHY: format: spaces behind a value mean nothing in JSON, and with them every other row stays at its place in the file.
    start = (found[1] or found[2]) + b'""'
    return start + b" " * (len(found[0]) - len(start))


def without_embedded(data: bytes) -> bytes:
    return _VALUE.sub(_blank, data) if any(key in data for key in _KEYS) else data


def _holds_any(path: Path, wanted: tuple[bytes, ...], stop: Callable[[], None]) -> bool:
    before = b""
    with path.open("rb") as stream:
        while piece := stream.read(CHUNK):
            stop()
            if any(text in before + piece for text in wanted):
                return True
            before = piece[-64:]
    return False


def _rewrite(source: Path, target: Path, advance: Callable[[int], None] = lambda _size: None) -> tuple[str, str]:
    """Write ``source`` again without the values, at the same length; the SHA-256 before and after."""
    old, new, held = hashlib.sha256(), hashlib.sha256(), b""
    with source.open("rb") as stream, target.open("wb") as output:
        while piece := stream.read(CHUNK):
            advance(len(piece))
            old.update(piece)
            held = without_embedded(held + piece)
            # WHY: evidence: a value that the end of the piece cuts is looked at again together with the next piece.
            start = max(held.rfind(key) for key in _KEYS) - 1
            cut = max(start, 0) if start >= -1 and len(held) - start < _LONGEST_VALUE else max(len(held) - 64, 0)
            new.update(held[:cut])
            output.write(held[:cut])
            held = held[cut:]
        new.update(held)
        output.write(held)
    return old.hexdigest(), new.hexdigest()


def _emptied_row(value: object, taken: set[tuple[str, str]]) -> object:
    """``value`` as it is read from the copy; the same object when nothing in it was taken out. ``taken`` gets what was."""
    if isinstance(value, dict):
        made = {key: _emptied_member(key, item, taken) for key, item in value.items()}
        return made if any(made[key] is not item for key, item in value.items()) else value
    if isinstance(value, list):
        items = [_emptied_row(item, taken) for item in value]
        return items if any(new is not old for new, old in zip(items, value, strict=True)) else value
    return value


def _emptied_member(key: str, item: object, taken: set[tuple[str, str]]) -> object:
    if isinstance(item, str) and (key == PICTURE_KEY and item.startswith("data:image/") or key == BYTES_KEY and re.fullmatch("[0-9a-fA-F]+", item)):
        taken.add((key, item))
        return ""
    return _emptied_row(item, taken)


def empty_results(run: Path, names: Collection[str], work: Path, advance: Callable[[int], None]) -> Emptied:
    """Copies in ``work`` of the JSON results that hold a picture or the first bytes of an attachment; the results stay as they are."""
    made, earlier = Emptied(), read_emptied(run)
    digests: dict[str, str] = dict(earlier.get("files", {}))
    marks: dict[str, str] = dict(earlier.get("marks", {}))

    def at(name: str) -> Path:
        return run.joinpath(*name.split("/"))

    def copy(name: str) -> None:
        target = work / f"{len(made.files)}{Path(name).suffix}"
        before, now = _rewrite(at(name), target, advance)
        made.files[name] = target
        digests[now] = digests.get(before, before)

    texts = [name for name in names if name.endswith((".json", ".jsonl")) and name != EMPTIED_NAME]
    for name in texts:
        if _holds_any(at(name), _KEYS, lambda: advance(0)):
            copy(name)
        else:
            advance(at(name).stat().st_size)
    for outputs in sorted({name.rpartition(".")[0] + ".json" for name in made.files}):
        if outputs in names:
            if outputs.startswith("artifacts/"):
                _count_rows(at(outputs), made, lambda: advance(0))
            below = outputs.rpartition("/")[0]
            here = [made.files.get(f"{below}/{path.name}" if below else path.name, path) for path in row_files({"files": at(outputs)})["files"]]
            before = output_mark(str(at(outputs)))
            marks[content_mark(tuple(here))] = marks.get(before, before)
    if made.files:
        listed = work / EMPTIED_NAME
        listed.write_text(json_text({"files": digests, "marks": marks, "rows": {**earlier.get("rows", {}), **made.rows}}), encoding="utf-8")
        made.files[EMPTIED_NAME] = listed
    return made


def _count_rows(output: Path, made: Emptied, stop: Callable[[], None]) -> None:
    payload = json.loads(output.read_bytes())
    if not isinstance(payload, Mapping):
        return
    for row in iter_payload_records(payload, payload_path=output):
        stop()
        taken: set[tuple[str, str]] = set()
        new = _emptied_row(row, taken)
        if new is not row:
            # WHY: format: a mail names an attachment at several places of its record.
            made.pictures += sum(key == PICTURE_KEY for key, _value in taken)
            made.attachments += sum(key == BYTES_KEY for key, _value in taken)
            before = source_row_sha256(row)
            made.rows[source_row_sha256(new)] = before


def empty_database(path: Path, progress: Callable[[float], None], cancelled: threading.Event) -> None:
    """Take the same values out of this copy of a case DB, also out of its index and its free pages.

    WHY: provenance: every SHA-256 in it stays the one that was recorded; :func:`~..emptied_results.is_row` knows the row that belongs to it."""
    with closing(sqlite3.connect(path)) as connection:
        if not has_table(connection, "artifact"):
            return
        register_case_db_functions(connection)
        connection.set_progress_handler(cancelled.is_set, _OPERATIONS_UNASKED)
        packed = "data_blob" in {row[1] for row in connection.execute("PRAGMA table_info(artifact)")}
        most = int(connection.execute("SELECT max(id) FROM artifact").fetchone()[0] or 1)
        last = -1
        while batch := connection.execute(
            f"SELECT id, data_json, {'data_blob' if packed else 'NULL'} FROM artifact WHERE id > ? ORDER BY id LIMIT 500", (last,)
        ).fetchall():
            last = batch[-1][0]
            progress(last / most * 0.6)
            for number, text, blob in batch:
                old = zlib.decompress(blob) if blob is not None else str(text).encode("utf-8", "surrogatepass")
                if (new := without_embedded(old)) == old:
                    continue
                if blob is not None:
                    connection.execute("UPDATE artifact SET data_blob = ? WHERE id = ?", (zlib.compress(new, ARTIFACT_DATA_ZLIB_LEVEL), number))
                else:
                    connection.execute("UPDATE artifact SET data_json = ? WHERE id = ?", (new.decode("utf-8", "surrogatepass"), number))
        if has_table(connection, ROW_TEMPLATE_TABLE):
            for number, blob in connection.execute(f"SELECT rowid, template FROM {ROW_TEMPLATE_TABLE}").fetchall():
                old = zlib.decompress(blob)
                if (new := without_embedded(old)) != old:
                    connection.execute(f"UPDATE {ROW_TEMPLATE_TABLE} SET template = ? WHERE rowid = ?", (zlib.compress(new), number))
        connection.commit()
        # WHY: evidence: the index and the free pages of the file still hold what was taken out of the rows, and rows of an earlier run that were deleted.
        if has_table(connection, "artifact_fts"):
            _merge_index(connection, lambda: progress(0.6))
        connection.commit()
        progress(0.8)
        whole = path.with_name(f"{path.name}.whole")
        connection.execute("VACUUM INTO ?", (str(whole),))
    whole.replace(path)
    progress(1.0)


def _merge_index(connection: sqlite3.Connection, tick: Callable[[], None]) -> None:
    """Merge the index into one part, which drops the words of earlier texts, in steps between which the examiner can cancel."""
    pages = -_INDEX_PAGES
    while True:
        tick()
        before = connection.total_changes
        connection.execute("INSERT INTO artifact_fts(artifact_fts, rank) VALUES ('merge', ?)", (pages,))
        if connection.total_changes - before < 2:
            break
        pages = _INDEX_PAGES
    connection.execute("INSERT INTO artifact_fts(artifact_fts) VALUES ('optimize')")
