"""Case JSON bookmarks of a run whose outputs a resume wrote anew.

A bookmark names its row by output file and position, and another row can stand there after the resume. One rule holds for every
kind of bookmark: its row is known by the digest saved with it, or, for a part of an artifact row that an older version saved
without one, by what the outputs or the last import held at that position when it was saved. It stays on that row, or follows
it to its new position. A bookmark whose row is not known, or not found once, is reported and carries ``reference.not_followed``,
the reason and the digest of its row, until that row is found or the examiner sets the bookmark again.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

from ..artifact_profiles import (
    PROFILE_REF_KEY,
    read_payload_records,
)
from ..case import (
    ARTIFACT_KEYS,
    HASH_KEYS,
    PATH_KEYS,
    CaseBookmarkError,
    build_review_history_entry,
    case_json_lock,
    event_content,
    find_first_string,
    load_case_payload,
    load_source_payload,
    now_iso,
    resolve_case_source_row,
    resolve_pointer_tokens,
    save_case_payload,
    source_row_sha256,
    split_json_pointer,
    upsert_bookmark,
)
from ..case_db.helpers import normalize_path_for_db
from ..case_db.import_evidence import (
    CHANGED,
    SAME,
    UNPROVEN,
    EvidenceFiles,
    ImportEvidence,
    file_digest,
    row_copy_time,
)
from ..case_db.output_contents import row_files
from ..case_db.row_fields import REREAD_VALUES
from ..case_db.row_links import (
    NOT_LINKED_REASONS,
    _agree,
    _is_empty,
    _leaves,
    _Record,
    _record,
    _rows,
    follow_rows,
)
from ..case_db.row_links import (
    describes_file as row_is_about_file,
)
from ..case_db.run_attribution import (
    RUN_CASE_DB_NAME,
    earlier_imports,
    import_of_present_outputs,
)
from ..case_db.run_locator import RunLocatorIndex, location_source, parse_ordinal
from ..case_db.run_search_rows import _time
from ..case_db.schema import artifact_data_select_sql, artifact_row_data_json
from ..evidence_text import json_text, stored_path
from ..json_stream import JsonStreamError, iter_array_items
from ..run_summary_file import (
    RUN_SUMMARY_NAME,
    localize_run_outputs,
    read_run_summary_bytes,
)
from ..sqlite_files import sqlite_file_uri
from ..submission import iter_reference_rows
from .comparison import without_copy_identity
from .rows import CASE_JSON_FILE_NAME

_NO_ROW = "새 산출물에 이 증거 행이 없거나 같은 행이 둘 이상입니다"
_NOT_SHOWN = "북마크를 저장할 때의 행을 확인할 근거가 없습니다. 지금 그 위치에는 다른 행이 있을 수 있습니다"
_NESTED_GONE = "행은 찾았지만 북마크한 부분이 새 산출물에 없습니다"
_NESTED_CHANGED = "행은 찾았지만 북마크한 부분의 내용이 다릅니다"
_UNREAD = "산출물을 읽지 못했습니다"

_LAST_RUN = 0

_Key = tuple[object, str, object]
_Place = tuple[str, int]
_Cited = tuple[dict[str, object], dict[str, object], str, list[str]]


class _Known(NamedTuple):
    """The row a bookmark was saved on: its digest, the row as the outputs held it before the run, and the import that holds it at the bookmark's position.

    All empty when the check before the run looked and could not tell. ``shown``: the row was seen to hold what the bookmark saved.
    ``content``: the digest of a timeline event without its places in the run's outputs. ``seen_on``: the import whose evidence
    the bookmark was saved on, or ``_LAST_RUN`` for a run whose outputs no import read."""

    digest: str | None = None
    row: Mapping[str, object] | None = None
    source_id: int | None = None
    shown: bool = True
    content: str | None = None
    seen_on: int | None = None


class SavedBookmarks(NamedTuple):
    """What is known of the rows of the bookmarks (:func:`_key`) before a run replaces the outputs; a bookmark not in ``rows`` was not checked.

    ``unchecked``: what could not be read, and why."""

    rows: Mapping[_Key, _Known] = {}
    unchecked: tuple[str, ...] = ()


class _Output:
    """An output with bookmarks. Of one with a row file only the rows asked for are held, and each call reads the file once."""

    def __init__(self, path: Path) -> None:
        self._payload = load_source_payload(path)
        self._rows: list[object] | None = [] if self._payload.get("records_path") else None
        self._asked: set[int] = set()
        self.view = self._payload if self._rows is None else {**self._payload, "records_path": None, "artifacts": self._rows}

    def read(self, positions: Iterable[int]) -> None:
        if self._rows is None or not (asked := set(positions) - self._asked):
            return
        for index, row in read_payload_records(self._payload, asked).items():
            self._rows.extend([None] * (index + 1 - len(self._rows)))
            self._rows[index] = row
        self._asked |= asked

    def pointers(self, collection: str, digests: Collection[str]) -> dict[str, list[str]]:
        """Where the rows of ``collection`` with one of these digests are; an event also by the digest of its content."""
        found: dict[str, list[str]] = {}
        for pointer, row in iter_reference_rows(self._payload, command=str(self._payload.get("command") or ""), pointer=f"/{collection}/0"):
            for digest in {source_row_sha256(row), _event_digest(collection, row)} & set(digests):
                found.setdefault(str(digest), []).append(pointer)
        return found


_Outputs = dict[str, "_Output | str"]
"""The outputs with bookmarks by name; for one that could not be read, its path and the reason."""


def _read_rows(found: _Outputs, outputs: Mapping[str, object], wanted: Iterable[tuple[str, str]]) -> None:
    """Read the ``(output name, position)`` rows, every output in one pass; one that cannot be read does not keep the others back."""
    positions: dict[str, set[int]] = {}
    for name, position in wanted:
        ordinal = parse_ordinal(position)
        positions.setdefault(name, set()).update(() if ordinal is None else (ordinal,))
    for name, asked in positions.items():
        path = Path(str(outputs[name]))
        try:
            output = found.get(name) or _Output(path)
            if isinstance(output, _Output):
                output.read(asked)
            found[name] = output
        except Exception as exc:
            found[name] = f"{_UNREAD}: {path}: {type(exc).__name__}: {exc}"


@dataclass
class _Followed:
    """A bookmark that is not on the same row any more, or may not be."""

    bookmark: dict[str, object]
    reference: dict[str, object]
    name: str
    pointer: str
    collection: str
    ordinal: int | None
    tokens: list[str]
    output: _Output
    known: _Known
    table: str = "artifact"
    row_id: int | None = None
    moved: str | None = None
    evidence: str | None = None

    @property
    def place(self) -> _Place | None:
        """Output name and row position of a bookmark in an artifact output."""
        return (self.name, self.ordinal) if self.ordinal is not None and self.name.startswith("artifacts_") else None


def _key(bookmark: Mapping[str, object], reference: Mapping[str, object]) -> _Key:
    return bookmark.get("bookmark_id"), str(reference.get("pointer") or ""), reference.get("row_sha256")


def _cited(payload: Mapping[str, object], outputs: Mapping[str, object]) -> list[_Cited]:
    """``(bookmark, reference, output name, pointer tokens)`` of the bookmarks on ``outputs``; a pointer that names no row has none."""
    names = {Path(str(raw)).name: str(name) for name, raw in outputs.items() if raw and Path(str(raw)).suffix == ".json"}
    found: list[_Cited] = []
    for bookmark in payload["bookmarks"]:  # type: ignore[union-attr]
        reference = bookmark.get("reference") if isinstance(bookmark, dict) else None
        if isinstance(reference, dict) and reference.get("row_sha256") and reference.get("pointer"):
            name = names.get(Path(str(reference.get("file") or "")).name)
            if name is not None:
                try:
                    tokens = split_json_pointer(str(reference["pointer"]))
                except CaseBookmarkError:
                    tokens = []
                found.append((bookmark, reference, name, tokens if len(tokens) > 1 else []))
    return found


def bookmarks_before_run(output_dir: Path) -> SavedBookmarks:
    """The rows the bookmarks of a run folder are on, read before a run replaces its outputs.

    A fault here never stops the run: its reason is recorded with the bookmarks of the run."""
    case_path, database = output_dir / CASE_JSON_FILE_NAME, output_dir / RUN_CASE_DB_NAME
    if not case_path.is_file() or not database.is_file():
        return SavedBookmarks()
    # WHY: the case lookup reads the import receipts through the persist step, so a module-level import is an ImportError.
    from ..case_db.run_case import run_case_in

    try:
        summary = json.loads(read_run_summary_bytes(output_dir / RUN_SUMMARY_NAME))
        # WHY: provenance: the recorded folder shows that the run folder was moved or copied, so it is compared before it is replaced.
        localize_run_outputs(summary, output_dir.resolve())
        summary["output_dir"] = str(output_dir)
        outputs = summary["outputs"]
        cited = [item for item in _cited(load_case_payload(case_path), outputs) if item[3]]
        if not cited:
            return SavedBookmarks()
        rows, unchecked = _rows_now(cited, outputs)
        with closing(sqlite3.connect(sqlite_file_uri(database), uri=True)) as connection:
            connection.row_factory = sqlite3.Row
            case_id = run_case_in(connection, summary, "", new_case="").case_id
            present = import_of_present_outputs(connection, case_id, outputs, output_dir)
            holder = {name: None if name in present.replaced else present.source_id for _bookmark, _reference, name, _tokens in cited}
            readable = [item for item in cited if item[2] not in unchecked]
            known = _known_rows(connection, readable, rows, holder, earlier_imports(connection, case_id, summary), outputs)
        return SavedBookmarks(known, tuple(unchecked.values()))
    except Exception as exc:
        return SavedBookmarks(unchecked=(f"{type(exc).__name__}: {exc}",))


def _rows_now(cited: list[_Cited], outputs: Mapping[str, object]) -> tuple[dict[tuple[str, str], Mapping[str, object]], dict[str, str]]:
    """The whole row at the position of every bookmark by ``(output name, row pointer)``, and why an output could not be read."""
    artifacts: _Outputs = {}
    _read_rows(artifacts, outputs, ((name, tokens[1]) for _bookmark, _reference, name, tokens in cited if name.startswith("artifacts_")))
    found: dict[tuple[str, str], Mapping[str, object]] = {}
    unchecked = {name: reason for name, reason in artifacts.items() if isinstance(reason, str)}
    others: dict[tuple[str, str], set[str]] = {}
    for _bookmark, reference, name, tokens in cited:
        pointer, output = _row_pointer(str(reference["pointer"])), artifacts.get(name)
        if output is None:
            others.setdefault((name, tokens[0]), set()).add(pointer)
        elif isinstance(output, _Output) and (row := _object(output.view, pointer)) is not None:
            found[name, pointer] = row
    for (name, collection), pointers in others.items():
        try:
            for position, item in enumerate(iter_array_items(Path(str(outputs[name])), collection)):
                if (pointer := f"/{collection}/{position}") in pointers and isinstance(item, Mapping):
                    found[name, pointer] = item
        except (JsonStreamError, OSError) as exc:
            unchecked[name] = f"{outputs[name]}: {type(exc).__name__}: {exc}"
    return found, unchecked


def _known_rows(
    connection: sqlite3.Connection, cited: list[_Cited], rows: Mapping[tuple[str, str], Mapping[str, object]],
    holder: Mapping[str, int | None], imports: Sequence[int], outputs: Mapping[str, object],
) -> dict[_Key, _Known]:
    """``holder``: the import that read the output with this name as it is now."""
    added = [_time(connection.execute("SELECT added_at FROM evidence_source WHERE id = ?", (source_id,)).fetchone()[0]) for source_id in imports]
    times = [moment for moment in added if moment is not None]
    # WHY: provenance: with a clock that was set back, no time tells which import a bookmark was saved on.
    dated = bool(times) and len(times) == len(added) and times == sorted(times)
    found: dict[_Key, _Known] = {}
    earlier: dict[int, list[_Cited]] = {}
    held: dict[_Key, str] = {}
    for bookmark, reference, name, tokens in cited:
        key, digest = _key(bookmark, reference), _saved_digest(reference, tokens)
        row, source_id = rows.get((name, _row_pointer(str(reference["pointer"])))), holder[name]
        content = _saved_content(reference)
        saved, written = _time(bookmark.get("updated_at")), _written(name, outputs[name])
        last = next((each for each, moment in zip(reversed(imports), reversed(times)) if moment <= saved), None) if saved is not None and dated else None
        # WHY: provenance: an output that no import read was written after the last import.
        after = source_id is None and dated and saved is not None and written is not None and saved >= written >= times[-1]
        seen_on = _LAST_RUN if after else last if source_id is None or last is not None else source_id
        found[key] = _Known(digest, content=content, seen_on=seen_on)
        if digest is not None:
            present = _event_digest(tokens[0], row) if row is not None else None
            if row is not None and (source_row_sha256(row) == digest or (content is not None and present == content)):
                found[key] = _Known(digest, row, source_id, content=present, seen_on=seen_on)
            continue
        if saved is None or written is None or not dated or reference.get("not_followed"):
            continue
        if source_id is None:
            present = after
        else:
            # WHY: provenance: the console can import outputs later, so a bookmark on the only import can be older than it.
            present = source_id == last or (list(imports) == [source_id] and saved >= written)
        shows = row is not None and source_row_sha256(_resolved(row, tokens[2:])) == reference["row_sha256"]
        if row is not None and shows:
            held[key] = source_row_sha256(row)
        if not present:
            if last is not None:
                earlier.setdefault(last, []).append((bookmark, reference, name, tokens))
        elif row is not None and shows:
            found[key] = _Known(held[key], row, source_id, content=_event_digest(tokens[0], row), seen_on=seen_on)
    for source_id, items in earlier.items():
        for key, known in _rows_of_import(connection, source_id, items).items():
            # WHY: provenance: another row at this position now shows the saved part as well, so either can be the one the bookmark was saved on.
            if held.get(key, known.digest) == known.digest:
                found[key] = known
    return found


def _rows_of_import(connection: sqlite3.Connection, source_id: int, cited: list[_Cited]) -> dict[_Key, _Known]:
    """The rows an import holds at the positions of bookmarks on parts, where no other row of the output holds an equal part."""
    places = {(name, parse_ordinal(tokens[1])) for _bookmark, _reference, name, tokens in cited}
    parts = {(name, tuple(tokens[2:])) for _bookmark, _reference, name, tokens in cited}
    at: dict[tuple[str, int | None], dict[str, object]] = {}
    holders: Counter[tuple[str, tuple[str, ...], str]] = Counter()
    for _row_id, name, position, data in _imported_rows(connection, source_id, {name for name, _position in places}):
        holders.update((name, tokens, source_row_sha256(_resolved(data, tokens))) for output, tokens in parts if output == name)
        if (name, position) in places:
            at[name, position] = data
    found = {}
    for bookmark, reference, name, tokens in cited:
        data = at.get((name, parse_ordinal(tokens[1])))
        if data is None:
            continue
        part = source_row_sha256(_resolved(data, tokens[2:]))
        # WHY: provenance: the time alone is no proof; outputs whose import failed can have held another row here when the bookmark was saved.
        if holders[name, tuple(tokens[2:]), part] == 1 and _shows(data, tokens[2:], bookmark, reference):
            found[_key(bookmark, reference)] = _Known(_row_sha256(data), None, source_id, part == reference["row_sha256"])
    return found


def _shows(data: Mapping[str, object], tokens: Sequence[str], bookmark: Mapping[str, object], reference: Mapping[str, object]) -> bool:
    """Whether an imported row holds what the bookmark shows of its part."""
    part, snapshot = _resolved(data, tokens), bookmark.get("snapshot")
    if part is not None and source_row_sha256(part) == reference["row_sha256"]:
        return True
    # WHY: format: an import leaves out most values every row of a type shares, so such a row holds the part without them.
    if not data.get(PROFILE_REF_KEY) or not isinstance(snapshot, Mapping):
        return False
    read = {"path": PATH_KEYS, "hash": HASH_KEYS, "artifact_key": ARTIFACT_KEYS}
    values = {name: find_first_string(part, keys) for name, keys in read.items()} if isinstance(part, Mapping) else {}
    return all(value is None or value == snapshot.get(name) for name, value in values.items())


def _written(name: str, path: object) -> datetime | None:
    """When an output was written."""
    try:
        return max(datetime.fromtimestamp(file.stat().st_mtime, timezone.utc) for file in row_files({name: path})[name])
    except OSError:
        return None


def _saved_digest(reference: Mapping[str, object], tokens: Sequence[str]) -> str | None:
    """The digest of the whole row that a bookmark was saved on; an older version saved none with a part of a row."""
    mark = reference.get("not_followed")
    digest = mark.get("row_sha256") if isinstance(mark, Mapping) else reference.get("artifact_row_sha256" if len(tokens) > 2 else "row_sha256")
    return str(digest) if digest else None


def _saved_content(reference: Mapping[str, object]) -> str | None:
    """The digest of the content of the timeline event that a bookmark was saved on."""
    mark = reference.get("not_followed")
    digest = (mark if isinstance(mark, Mapping) else reference).get("content_sha256")
    return str(digest) if digest else None


def _event_digest(collection: str, row: Mapping[str, object]) -> str | None:
    return source_row_sha256(event_content(row)) if collection == "events" else None


def relink_case_bookmarks(
    connection: sqlite3.Connection, output_dir: Path, outputs: Mapping[str, object], case_id: str,
    *, previous: int, current: int, history: ImportEvidence, saved: SavedBookmarks,
) -> dict[str, list[dict[str, object]]]:
    """Point every bookmark whose row moved at the same evidence row; ``{"moved": [...], "not_moved": [...]}``.

    ``previous`` is the earlier import of this run, ``current`` the import of the outputs now on disk.
    Verdict, tags, note, times and history of a bookmark stay."""
    result: dict[str, list[dict[str, object]]] = {"moved": [], "not_moved": []}
    case_path = output_dir / CASE_JSON_FILE_NAME
    if not case_path.is_file():
        return result
    index = RunLocatorIndex(connection, case_id, outputs, output_dir=output_dir)
    index.evidence_source_id = current
    sources: _Outputs = {}

    with case_json_lock(case_path):
        payload = load_case_payload(case_path)
        before = json.dumps(payload, default=str)
        followed: list[_Followed] = []
        cited = _cited(payload, outputs)
        _read_rows(sources, outputs, ((name, tokens[1]) for _bookmark, _reference, name, tokens in cited if tokens))
        for bookmark, reference, name, tokens in cited:
            checked = saved.rows.get(_key(bookmark, reference))
            known = checked or _Known(_saved_digest(reference, tokens), content=_saved_content(reference))
            output, pointer = sources.get(name, _NOT_SHOWN) if tokens else _NOT_SHOWN, str(reference["pointer"])
            if isinstance(output, str):
                result["not_moved"].append(_report(bookmark, reference, name, output, checked, case_path, outputs[name]))
                continue
            row = _object(output.view, _row_pointer(pointer))
            item = _Followed(bookmark, reference, name, pointer, tokens[0], parse_ordinal(tokens[1]), tokens[2:], output, known)
            if row is not None and known.digest == source_row_sha256(row) and source_row_sha256(_resolved(row, tokens[2:])) == reference["row_sha256"]:
                if (state := _file_state(connection, item, pointer, current, history)) == SAME:
                    _settle(reference, known.digest, known.content)
                    _keep_file_digest(connection, item, current)
                else:
                    result["not_moved"].append(_report(bookmark, reference, name, NOT_LINKED_REASONS[state], checked, case_path, outputs[name], state))
            else:
                followed.append(item)
        _find_rows(connection, index, followed, sources, previous, current, history)
        _read_rows(sources, outputs, ((item.name, item.moved.split("/")[2]) for item in followed if item.moved is not None))
        for item in followed:
            output, reason, fresh = sources[item.name], None, None
            if isinstance(output, str):
                reason = output
            elif item.moved is None:
                reason = NOT_LINKED_REASONS[item.evidence] if item.evidence else (_NOT_SHOWN if item.known.source_id is None and item.known.digest is None else _NO_ROW)
            elif (fresh := _fresh(item, Path(str(outputs[item.name])), item.moved)) is None:
                reason = _NESTED_GONE
            else:
                new_row = _object(output.view, _row_pointer(item.moved))
                stays = item.place is not None and _row_pointer(item.moved) == _row_pointer(item.pointer)
                if item.known.row is not None and not stays and not _same_values(item.known.row, new_row, event=item.collection == "events"):
                    reason = _NO_ROW
                elif item.tokens and not _same_object(item, new_row, fresh):
                    reason = _NESTED_CHANGED
                elif (state := _file_state(connection, item, item.moved, current, history)) != SAME:
                    reason, item.evidence = NOT_LINKED_REASONS[state], state
            if reason is not None or fresh is None:
                checked = item.known if _key(item.bookmark, item.reference) in saved.rows else None
                result["not_moved"].append(_report(item.bookmark, item.reference, item.name, str(reason), checked, case_path, outputs[item.name], item.evidence))
                continue
            _keep_file_digest(connection, item, current)
            if item.moved == item.pointer and fresh["reference"]["row_sha256"] == item.reference["row_sha256"]:  # type: ignore[index]
                # WHY: provenance: the next resume needs the row the object is in now; what the bookmark shows did not change.
                _settle(item.reference, fresh["reference"].get("artifact_row_sha256"), fresh["reference"].get("content_sha256"))  # type: ignore[attr-defined]
            else:
                entry = _entry(item.bookmark, item.reference, item.name)
                _point_at(item, fresh)
                result["moved"].append({**entry, "to": item.moved, "new_row_sha256": fresh["reference"]["row_sha256"]})  # type: ignore[index]
        if json.dumps(payload, default=str) != before:
            save_case_payload(case_path, payload)
    return result


def _report(
    bookmark: Mapping[str, object], reference: dict[str, object], name: str, reason: str, known: _Known | None, case_path: Path, output: object,
    evidence: str | None = None,
) -> dict[str, object]:
    """Mark a bookmark as not followed; the digest of its row, where that is known, finds the row when a later run holds it again.

    Without a check before the run (``known`` is ``None``) nothing is marked, and the next run judges."""
    options = {"--source": output, "--pointer": reference.get("pointer"), "--bookmark-id": bookmark.get("bookmark_id")}
    entry = {
        **_entry(bookmark, reference, name),
        "title": str(bookmark.get("summary") or ""),
        "reason": reason,
        "action": "지금 산출물에서 행을 확인해 북마크를 다시 지정하세요. 보고서에서 빼려면 다음을 실행하세요: "
        + " ".join(["rapidtriage case", f'"{case_path}"', *(f'{option} "{value}"' for option, value in options.items()), "--exclude-from-report"]),
    }
    if known is not None:
        digest = known.digest if known.shown else None
        digests = {"row_sha256": digest, "content_sha256": known.content, "evidence": evidence}
        reference["not_followed"] = {"reason": reason, **{name: value for name, value in digests.items() if value}}
        if digest and str(reference["pointer"]).count("/") > 2:
            reference["artifact_row_sha256"] = digest
    return entry


def _settle(reference: dict[str, object], digest: object, content: object) -> None:
    reference.pop("not_followed", None)
    if digest and str(reference["pointer"]).count("/") > 2:
        reference["artifact_row_sha256"] = digest
    if content:
        reference["content_sha256"] = content


def _entry(bookmark: Mapping[str, object], reference: Mapping[str, object], name: str) -> dict[str, object]:
    return {"bookmark_id": bookmark.get("bookmark_id"), "output": name, "from": str(reference["pointer"]), "row_sha256": reference["row_sha256"]}


def _find_rows(
    connection: sqlite3.Connection, index: RunLocatorIndex, followed: list[_Followed], sources: _Outputs,
    previous: int, current: int, history: ImportEvidence,
) -> None:
    """Fill in where the row of each bookmark is now: the one row with its digest, or the same evidence row that a later version reads differently.

    Every import and output is read once for each kind of row, however many bookmarks there are."""
    artifacts = [item for item in followed if item.place is not None]
    # WHY: format: an import records the digest of every artifact row, so the row file is not read for the rows it finds.
    _follow_imported(connection, index, artifacts, current, history)
    wanted: dict[tuple[str, str], list[_Followed]] = {}
    for item in followed:
        if item.moved is None and item.known.digest is not None:
            wanted.setdefault((item.name, item.collection), []).append(item)
    for (name, collection), items in wanted.items():
        try:
            pointers = items[0].output.pointers(collection, {digest for item in items for digest in (item.known.digest, item.known.content) if digest})
        except Exception as exc:
            sources[name] = f"{_UNREAD}: {name}: {type(exc).__name__}: {exc}"
            continue
        for item in items:
            if len(rows := pointers.get(str(item.known.content or item.known.digest), [])) == 1:
                item.moved = "/".join([rows[0], *item.pointer.split("/")[3:]])
    # WHY: provenance: outputs no import read were replaced, and the import before them can still hold the row, at this or another position.
    unnamed = [item for item in artifacts if item.moved is None and item.known.source_id is None and item.known.digest is not None]
    holders: dict[tuple[str, str | None], list[int]] = {}
    for row_id, name, _position, data in _imported_rows(connection, previous, {item.name for item in unnamed}):
        holders.setdefault((name, _row_sha256(data)), []).append(row_id)
    for item in unnamed:
        if len(ids := holders.get((item.name, item.known.digest), [])) == 1:
            item.known, item.row_id = item.known._replace(source_id=previous), ids[0]
    others = []
    for item in followed:
        if item.moved is None and item.name in ("files", "docs"):
            _follow_file(connection, index, item, current, history)
        elif item.moved is None and item.place is None:
            others.append(item)
    _follow_imported(connection, index, [*(item for item in unnamed if item.row_id is not None), *others], current, history)


def _follow_imported(
    connection: sqlite3.Connection, index: RunLocatorIndex, followed: list[_Followed], current: int, history: ImportEvidence,
) -> None:
    """Follow the bookmarks whose row an import holds to the same evidence row in ``current``."""
    after = _artifact_rows(connection, current, [item.place for item in followed if item.place is not None])
    for source_id in {item.known.source_id for item in followed if item.known.source_id is not None}:
        items = [item for item in followed if item.known.source_id == source_id]
        same = history.same(source_id, current)
        before = _artifact_rows(connection, source_id, [item.place for item in items if item.place is not None])
        tables: dict[str, dict[int, list[_Followed]]] = {}
        for item in items:
            table, row_id = ("artifact", item.row_id or before.get(item.place)) if item.place is not None else _other_row(connection, index, item, source_id, current)
            if row_id is None:
                continue
            item.table = table
            tables.setdefault(table, {}).setdefault(row_id, []).append(item)
        for table, rows in tables.items():
            found = follow_rows(connection, table, rows.keys(), source_id, current, same_evidence=same, history=history)
            if same:
                lost = {row_id: after[each[0].place] for row_id, each in rows.items() if row_id not in found and each[0].place in after and each[0].tokens}  # type: ignore[index]
                found.update(_reread_in_place(connection, source_id, lost))
            for row_id, new_id in found.items():
                for item in rows[row_id]:
                    item.moved = _pointer_of(index, item, new_id)


def _file_state(connection: sqlite3.Connection, item: _Followed, pointer: str, current: int, history: ImportEvidence) -> str:
    """How the evidence file of a bookmark on a file, document or file event compares with the one it was saved on.

    WHY: evidence: its row names path, size and time, which another content can have as well."""
    seen_on, recorded = item.known.seen_on, item.reference.get("file_sha256")
    if history.same(seen_on or None, current):
        return SAME
    if item.place is not None:
        return _described_file_state(connection, item, current, history)
    if item.name not in ("files", "docs", "timeline"):
        return SAME
    if item.name == "timeline":
        ordinal = parse_ordinal(pointer.split("/")[2])
        event = connection.execute(
            "SELECT file_record_id, artifact_id FROM event WHERE evidence_source_id = ? ORDER BY id LIMIT 1 OFFSET ?", (current, ordinal)
        ).fetchone() if ordinal is not None else None
        new = event[0] if event is not None and event[1] is None else None
        if new is None or seen_on is None:
            return SAME
    else:
        new = _file_with(connection, current, normalize_path_for_db(_evidence_path(item)), deleted=_on_deleted(item))
        if new is not None and recorded:
            if (state := history.bookmarked_file(new, recorded)) != UNPROVEN:
                return state
        if new is None or seen_on is None:
            return UNPROVEN
    key = str(connection.execute("SELECT normalized_path FROM file_record WHERE id = ?", (new,)).fetchone()[0])
    if seen_on == _LAST_RUN:
        state = history.since_last_run(key, new)
    else:
        old = _file_with(connection, seen_on, key, deleted=_on_deleted(item))
        state = history.compare(old, new) if old is not None else UNPROVEN
    return SAME if item.name == "timeline" and state != CHANGED else state


def _described_file_state(connection: sqlite3.Connection, item: _Followed, current: int, history: ImportEvidence) -> str:
    """How the file compares that a bookmarked artifact row describes; ``SAME`` for a row about a record, which its content tells."""
    place = (item.name, parse_ordinal((item.moved or item.pointer).split("/")[2]))
    row_id = _artifact_rows(connection, current, [place]).get(place)  # type: ignore[list-item, call-overload]
    if row_id is None or not item.known.seen_on or not row_is_about_file(connection, row_id):
        return SAME
    new, key = connection.execute(
        "SELECT f.id, f.normalized_path FROM artifact r JOIN file_record f ON f.id = r.file_record_id WHERE r.id = ?", (row_id,)
    ).fetchone()
    if item.known.seen_on == _LAST_RUN:
        return history.since_last_run(str(key), new)
    old = _file_with(connection, item.known.seen_on, str(key))
    return history.compare(old, new) if old is not None else UNPROVEN


def files_of_bookmarks(output_dir: Path) -> list[str]:
    """The evidence files whose digest a bookmark of the folder records."""
    case_path = output_dir / CASE_JSON_FILE_NAME
    try:
        bookmarks = load_case_payload(case_path)["bookmarks"] if case_path.is_file() else []
    except (OSError, ValueError):
        return []
    snapshots = [bookmark.get("snapshot") for bookmark in bookmarks if (bookmark.get("reference") or {}).get("file_sha256")]  # type: ignore[union-attr, attr-defined]
    return [str(snapshot["path"]) for snapshot in snapshots if isinstance(snapshot, Mapping) and snapshot.get("path")]


def keep_bookmark_digests(output_dir: Path, outputs: Mapping[str, object], files: EvidenceFiles) -> dict[str, str]:
    """:func:`add_bookmark_digests` for every bookmark on ``outputs``; ``{normalized path: SHA-256}`` of the bookmarked files."""
    case_path = output_dir / CASE_JSON_FILE_NAME
    if not case_path.is_file():
        return {}
    # WHY: evidence: reading a large file takes minutes, so the case JSON is locked only to store the digests.
    payload = load_case_payload(case_path)
    found = add_bookmark_digests(payload, outputs, files)
    digests = {_digest_key(bookmark): bookmark["reference"]["file_sha256"] for bookmark, *_rest in _cited(payload, outputs) if bookmark["reference"].get("file_sha256")}
    if digests:
        with case_json_lock(case_path):
            payload = load_case_payload(case_path)
            missing = [bookmark for bookmark, *_rest in _cited(payload, outputs) if not bookmark["reference"].get("file_sha256") and _digest_key(bookmark) in digests]
            for bookmark in missing:
                bookmark["reference"]["file_sha256"] = digests[_digest_key(bookmark)]
            if missing:
                save_case_payload(case_path, payload)
    return found


def _digest_key(bookmark: Mapping[str, object]) -> tuple[object, ...]:
    reference = bookmark["reference"]
    return bookmark.get("bookmark_id"), reference["pointer"], reference["row_sha256"], reference.get("file")  # type: ignore[index, attr-defined]


def add_bookmark_digests(
    payload: Mapping[str, object], outputs: Mapping[str, object], files: EvidenceFiles, *, pointer: str | None = None,
) -> dict[str, str]:
    """Record the SHA-256 of the evidence file with each bookmark on a file or document (``pointer``: only the one there) while it is the file its row names."""
    cited = [
        (bookmark, reference, name, tokens) for bookmark, reference, name, tokens in _cited(payload, outputs)
        if name in ("files", "docs") and len(tokens) == 2 and not reference.get("not_followed")
        and pointer in (None, reference["pointer"])
    ]
    rows = _rows_now(cited, outputs)[0] if cited else {}
    found: dict[str, str] = {}
    for _bookmark, reference, name, _tokens in cited:
        row = rows.get((name, _row_pointer(str(reference["pointer"]))))
        if row is None or source_row_sha256(row) != reference["row_sha256"] or (copied := row_copy_time(row)) is None:
            continue
        path, size = str(row.get("path") or ""), row.get("size")
        digest = reference.get("file_sha256")
        if not digest and isinstance(size, int):
            digest = files.read(path, size, copied)
        if digest:
            reference["file_sha256"] = found[normalize_path_for_db(path)] = str(digest)  # type: ignore[index]
    return found


def _keep_file_digest(connection: sqlite3.Connection, item: _Followed, current: int) -> None:
    """Record the file a bookmark is on now, so that the next check does not depend on when it was saved."""
    if item.name in ("files", "docs"):
        new = _file_with(connection, current, normalize_path_for_db(_evidence_path(item)), deleted=_on_deleted(item))
        if new is not None and (digest := file_digest(connection, new)) is not None:
            item.reference["file_sha256"] = digest


def _evidence_path(item: _Followed) -> str:
    snapshot = item.bookmark.get("snapshot")
    row = item.known.row or {}
    return str(row.get("path") or (snapshot.get("path") if isinstance(snapshot, Mapping) else None) or "")


def _file_with(connection: sqlite3.Connection, source_id: int, path_key: str, *, deleted: bool = False) -> int | None:
    """The one file record of an import with this path; a deleted file can have the path of an existing one."""
    rows = connection.execute(
        "SELECT id FROM file_record WHERE case_id = (SELECT case_id FROM evidence_source WHERE id = ?) AND evidence_source_id = ? AND normalized_path = ? AND is_deleted = ? LIMIT 2",
        (source_id, source_id, path_key, int(deleted)),
    ).fetchall()
    return int(rows[0][0]) if len(rows) == 1 else None


def _on_deleted(item: _Followed) -> bool:
    return (item.known.row or {}).get("is_deleted") is True


def _follow_file(connection: sqlite3.Connection, index: RunLocatorIndex, item: _Followed, current: int, history: ImportEvidence) -> None:
    """Follow a bookmark on a file or document to the row with its path when the file is the same one."""
    new = _file_with(connection, current, normalize_path_for_db(_evidence_path(item)), deleted=_on_deleted(item))
    if new is None:
        return
    if (state := _file_state(connection, item, item.pointer, current, history)) != SAME:
        item.evidence = state
        return
    if item.name == "docs":
        rows = connection.execute("SELECT id FROM indexed_document WHERE file_record_id = ? AND source_type = 'document' LIMIT 2", (new,)).fetchall()
        if len(rows) != 1:
            return
        new = int(rows[0][0])
    item.table = "indexed_document" if item.name == "docs" else "file_record"
    item.moved = _pointer_of(index, item, new)


def carry_bookmarks(
    connection: sqlite3.Connection, output_dir: Path, outputs: Mapping[str, object], case_id: str, *, previous: int, current: int,
    history: ImportEvidence, saved: SavedBookmarks, add_audit_event: Callable[..., str], actor: str = "local-user",
) -> dict[str, object]:
    """:func:`relink_case_bookmarks` with its audit event; the result fields of the import."""
    try:
        moved = relink_case_bookmarks(connection, output_dir, outputs, case_id, previous=previous, current=current, history=history, saved=saved)
    except (OSError, CaseBookmarkError) as exc:
        moved = {"moved": [], "not_moved": [{"reason": f"북마크를 확인하지 못했습니다: {exc}"}]}
    if any(moved.values()) or saved.unchecked:
        unchecked = {"unchecked": list(saved.unchecked)} if saved.unchecked else {}
        add_audit_event(
            case_id=case_id, action="review.bookmarks-linked", target_type="evidence_source", target_id=str(previous), actor=actor,
            params_json=json_text({"same_evidence": history.same(previous, current), **moved, **unchecked}, sort_keys=True),
            result="partial" if moved["not_moved"] or saved.unchecked else "ok",
        )
    return {"bookmarks": moved} if any(moved.values()) else {}


def _other_row(connection: sqlite3.Connection, index: RunLocatorIndex, item: _Followed, source_id: int, current: int) -> tuple[str, int | None]:
    """Table and id of the row that an import holds at the position of a bookmark on an event or indicator."""
    if item.name == "indicators" and item.ordinal is not None:
        index.evidence_source_id = source_id
        try:
            return "artifact", index._indicator_id(item.ordinal, scanner=item.collection == "ioc_scanner_hits")
        finally:
            index.evidence_source_id = current
            index._first.clear()
    if item.collection != "events" or item.ordinal is None:
        return "artifact", None
    row = connection.execute("SELECT id FROM event WHERE evidence_source_id = ? ORDER BY id LIMIT 1 OFFSET ?", (source_id, item.ordinal)).fetchone()
    snapshot = item.bookmark.get("snapshot")
    path = snapshot.get("path") if isinstance(snapshot, Mapping) else None
    return "event", int(row[0]) if row is not None and _event_path(connection, int(row[0])) in ("", path) else None


def _pointer_of(index: RunLocatorIndex, item: _Followed, new_id: int) -> str | None:
    location = index.locate(item.table, index.links.named(item.table, str(new_id)))
    cited = location_source(location) if location is not None else None
    return "/".join([cited[1], *item.pointer.split("/")[3:]]) if cited is not None and cited[0] == item.name else None


def _fresh(item: _Followed, source_path: Path, pointer: str) -> dict[str, object] | None:
    """A new bookmark on the object at ``pointer``; ``None`` when the output holds none there."""
    if _object(item.output.view, pointer) is None:
        return None
    payload: dict[str, object] = {"bookmarks": []}
    upsert_bookmark(
        payload, source_path=source_path.expanduser().resolve(), source_payload=item.output.view, source_pointer=pointer,
        bookmark_id=None, tags=[], remove_tags=[], note=None, review_status=None, include_in_report=None,
    )
    return payload["bookmarks"][0]  # type: ignore[index]


def _point_at(item: _Followed, fresh: Mapping[str, object]) -> None:
    bookmark = item.bookmark
    review = bookmark.get("review") if isinstance(bookmark.get("review"), Mapping) else {}
    history = bookmark.get("review_history")
    kept = {key: value for key, value in item.reference.items() if key != "not_followed"}
    bookmark.update(reference={**kept, **fresh["reference"]}, snapshot=fresh["snapshot"], summary=fresh["summary"])  # type: ignore[dict-item]
    bookmark["review_history"] = [
        *(history if isinstance(history, list) else []),
        build_review_history_entry(
            action="updated", at=now_iso(), status=str(review.get("status") or "unreviewed"),
            include_in_report=bool(review.get("include_in_report")), tags=[str(tag) for tag in bookmark.get("tags") or []],
            note=str(bookmark.get("note") or ""), changed_fields=["reference"], actor="run --resume",
        ),
    ]


def _row_pointer(pointer: str) -> str:
    return "/".join(pointer.split("/")[:3])


def _same_values(old: Mapping[str, object], new: Mapping[str, object] | None, *, event: bool) -> bool:
    """Whether two whole rows are equal in every value both record.

    WHY: provenance: an import leaves out most values that every row of a type shares, so its rows do not show such a difference."""
    if new is None:
        return False
    before, after = (dict(_leaves(without_copy_identity(event_content(row) if event else row).get("details") or {})) for row in (old, new))  # type: ignore[attr-defined]
    return _agree(before, after)


def _same_object(item: _Followed, new_row: Mapping[str, object] | None, fresh: Mapping[str, object]) -> bool:
    """Whether the object found is what the bookmark showed: by its digest, or without what names the engine and the copy that was read."""
    if fresh["reference"]["row_sha256"] == item.reference["row_sha256"]:  # type: ignore[index]
        return True
    event = item.collection == "events"
    if event and new_row is not None and item.known.content == _event_digest(item.collection, new_row):
        return True
    if item.known.row is None or new_row is None:
        return False
    before, after = (_resolved(without_copy_identity(event_content(row) if event else row), item.tokens) for row in (item.known.row, new_row))
    return before is not None and before == after


def _reread_in_place(connection: sqlite3.Connection, previous: int, rows: Mapping[int, int]) -> dict[int, int]:
    """The ``rows`` (row of ``previous``: new row at its position) that are one record which a later parser reads differently.

    The values both record have to be equal, except ``REREAD_VALUES``, lists, a yes or no, and a degree. No other earlier
    row of the file may have as many values in common with the new row."""
    found: dict[int, tuple[int, _Record, int]] = {}
    for row_id, new_id in rows.items():
        old, new = (_record(_artifact(connection, each)) for each in (row_id, new_id))
        if old is None or new is None or old.group != new.group:
            continue
        both = [(name, value, new.values[name]) for name, value in old.values.items() if not _is_empty(value) and not _is_empty(new.values.get(name))]
        if all(
            value == other or name.rsplit(".", 1)[-1] in REREAD_VALUES or (isinstance(value, (list, bool, float)) and type(value) is type(other))
            for name, value, other in both
        ):
            found[row_id] = new_id, new, sum(value == other for _name, value, other in both)
    groups = {new.group: [] for _new_id, new, _equal in found.values()}  # type: ignore[var-annotated]
    for row in _rows(connection, "artifact", previous, {group[1] for group in groups}) if groups else ():
        if (record := _record(row, groups)) is not None:
            groups[record.group].append((int(row["id"]), record.values))
    return {
        row_id: new_id
        for row_id, (new_id, new, equal) in found.items()
        if all(other == row_id or _equal_values(values, new.values) < equal for other, values in groups[new.group])
    }


def _equal_values(old: Mapping[str, object], new: Mapping[str, object]) -> int:
    return sum(not _is_empty(value) and new.get(name) == value for name, value in old.items())


def _object(source: Mapping[str, object], pointer: str) -> dict[str, object] | None:
    try:
        return resolve_case_source_row(source, source_command=str(source.get("command") or ""), source_pointer=pointer)
    except CaseBookmarkError:
        return None


def _resolved(row: object, tokens: Sequence[str]) -> object:
    try:
        return resolve_pointer_tokens(row, list(tokens))
    except CaseBookmarkError:
        return None


def _event_path(connection: sqlite3.Connection, event_id: int) -> str:
    """The path of an imported event, to check that a bookmark position still means the event it was saved on."""
    row = connection.execute(
        "SELECT r.target, f.path, f.normalized_path FROM event r LEFT JOIN file_record f ON f.id = r.file_record_id WHERE r.id = ?", (event_id,)
    ).fetchone()
    shown, file_path, file_key = (str(value or "") for value in row)
    return stored_path(shown, file_key) if shown == file_path else shown


def _artifact_rows(connection: sqlite3.Connection, source_id: int, places: Iterable[_Place]) -> dict[_Place, int]:
    """Ids of the imported artifact rows at these positions of the outputs the import read."""
    wanted = set(places)
    if not wanted:
        return {}
    rows = connection.execute(
        "SELECT json_extract(data_json, '$.source_locator.output_name'), json_extract(data_json, '$.source_locator.row_index'), id "
        "FROM artifact WHERE evidence_source_id = ? AND json_extract(data_json, '$.source_locator.output_name') IN (SELECT value FROM json_each(?))",
        (source_id, json.dumps(sorted({name for name, _ordinal in wanted}))),
    )
    return {(name, ordinal): int(row_id) for name, ordinal, row_id in rows if (name, ordinal) in wanted}


def _imported_rows(connection: sqlite3.Connection, source_id: int, names: Collection[str]) -> Iterator[tuple[int, str, int, dict[str, object]]]:
    """``(row id, output name, position, data)`` of every artifact row an import read from these outputs."""
    if not names:
        return
    for row in connection.execute(
        f"SELECT id, {artifact_data_select_sql(connection)} FROM artifact WHERE evidence_source_id = ? "
        "AND json_extract(data_json, '$.source_locator.output_name') IN (SELECT value FROM json_each(?)) ORDER BY id",
        (source_id, json.dumps(sorted(names))),
    ):
        data = json.loads(artifact_row_data_json(row))
        locator = data.pop("source_locator")
        yield int(row["id"]), str(locator["output_name"]), int(locator["row_index"]), data


def _artifact(connection: sqlite3.Connection, row_id: int) -> sqlite3.Row:
    return connection.execute(
        f"SELECT id, artifact_type, parser_name, title, {artifact_data_select_sql(connection)} FROM artifact WHERE id = ?", (row_id,)
    ).fetchone()


def _row_sha256(data: Mapping[str, object]) -> str | None:
    """Digest of the whole row an import read; ``None`` when an older version imported it without."""
    if data.get(PROFILE_REF_KEY) and not data.get("indexed_row_sha256"):
        return None
    return str(data.get("indexed_row_sha256") or source_row_sha256(data))
