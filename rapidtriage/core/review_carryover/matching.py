"""Finding the new row, bookmark or artifact for an earlier decision."""

from __future__ import annotations

import json
import sqlite3
import zlib
from collections.abc import Iterator, Mapping
from pathlib import Path

from ..artifact_profiles import (
    PROFILE_REF_KEY,
    PROFILES_PAYLOAD_KEY,
    expand_profile,
    read_payload_record,
)
from ..case import (
    CASE_SOURCE_EXTRA_ROWS,
    CASE_SOURCE_ROWS,
    CaseBookmarkError,
    source_row_sha256,
    split_json_pointer,
)
from ..case_db import CaseDatabaseError
from ..case_db.helpers import SHARED_DETAILS_KEY
from ..case_db.run_locator import ARTIFACT_LOCATOR_KEY
from ..case_db.schema import artifact_data_select_sql, artifact_row_data_json
from .comparison import _SHA256, _legacy_evtx_comparison
from .rows import RUN_SUMMARY_FILE_NAME, _Rows


def _original_outputs(original_output: Path) -> Mapping[str, object]:
    try:
        summary = json.loads((original_output / RUN_SUMMARY_FILE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    outputs = summary.get("outputs") if isinstance(summary, Mapping) else None
    return outputs if isinstance(outputs, Mapping) else {}


def _find_row(
    original: _Rows, replay: _Rows, original_path: Path, replay_path: Path, pointer: str, *, unique: bool = False,
) -> tuple[str | None, str]:
    """The replay pointer of the original row (same pointer first), or ``None`` and the reason.

    ``unique`` (bookmarks): no same-pointer shortcut; exactly one replay row may match. Otherwise a row
    keeps its pointer only when both runs hold the same group of whole-row copies. A moved row is followed
    only when it was the one whole-row copy in the original."""
    try:
        suffix = split_json_pointer(pointer)[2:]
        row_pointer = "/".join(pointer.split("/")[:3])
        original_row = original.row(original_path, row_pointer)
        wanted = original.identity(original_row, suffix)
    except (OSError, CaseBookmarkError) as exc:
        return None, f"original-row-unreadable: {exc}"

    def match(row: object, same_pointer: bool) -> str:
        if replay.identity(row, suffix, like=original_row) == wanted:
            return "same-pointer" if same_pointer else "pointer-corrected"
        if legacy := _legacy_evtx_comparison(row, original_row):
            comparison, reason = legacy
            if replay.identity(comparison, suffix, like=original_row) == wanted:
                return reason
        return ""

    parts = pointer.split("/")
    try:
        command = str(replay.payload(replay_path).get("command") or "")
    except (OSError, CaseBookmarkError) as exc:
        return None, f"replay-output-unreadable: {exc}"
    indexed = len(parts) >= 3 and parts[1] in (CASE_SOURCE_ROWS.get(command), *CASE_SOURCE_EXTRA_ROWS.get(command, ()))
    if not unique and not (indexed and parts[2].isascii() and parts[2].isdecimal()):
        # WHY: outside the indexed row arrays no group of whole-row copies can be compared, so only an exact
        # pointer match keeps the row identity.
        try:
            if how := match(replay.row(replay_path, row_pointer), same_pointer=True):
                return pointer, how
        except (OSError, CaseBookmarkError):
            pass
        return None, "row-changed"
    if not indexed:
        return None, "row-changed"
    collection = parts[1]
    if not unique:
        try:
            replay_row = replay.row(replay_path, row_pointer)
            same = match(replay_row, same_pointer=True)
        except (OSError, CaseBookmarkError):
            same = ""
        if same:
            # WHY: a surviving duplicate at the same offset could be any of the original copies. Only keep
            # the pointer when both runs hold the same group of whole-row copies, for nested pointers too.
            try:
                originals = original.identity_positions(original_path, collection, original_row)
            except (OSError, ValueError) as exc:
                return None, f"original-row-unreadable: {exc}"
            try:
                copies = replay.identity_positions(replay_path, collection, replay_row)
            except (OSError, ValueError) as exc:
                return None, f"replay-output-unreadable: {exc}"
            return (pointer, same) if copies == originals else (None, "row-ambiguous")
    matches = []
    try:
        index = replay.candidate_index(replay_path, collection)
        if index is None:
            rows: Iterator[tuple[int, object]] = replay.iter_rows(replay_path, collection)
        else:
            held = index.get(replay.comparison_digest(original.normalized(original_row)), [])
            rows = ((position, None) for position in (held if isinstance(held, list) else [held]))
        for position, row in rows:
            if index is not None and len(matches) == 2:
                break  # WHY: a second matching row already makes the replay row identity ambiguous.
            try:
                if index is not None:
                    row = replay.row(replay_path, f"/{collection}/{position}")
                if how := match(row, same_pointer=unique and position == int(parts[2])):
                    matches.append((position, how))
            except CaseBookmarkError:
                continue
    except (OSError, ValueError) as exc:
        return None, f"replay-output-unreadable: {exc}"
    if len(matches) != 1:
        return None, "row-ambiguous" if matches else "row-changed"
    # WHY: a moved row is followed only when it was the one whole-row copy in the original; copies cannot
    # be told apart, and a nested verdict belongs to its parent row.
    try:
        copies = len(original.identity_positions(original_path, collection, original_row))
    except (OSError, ValueError) as exc:
        return None, f"original-row-unreadable: {exc}"
    if copies != 1:
        return None, "row-ambiguous"
    position, how = matches[0]
    if unique and index is None:
        # WHY: iteration can skip malformed JSONL sidecar records, so the bookmark writer's resolver verifies the row.
        try:
            if not match(replay.row(replay_path, f"/{collection}/{position}"), same_pointer=how == "same-pointer"):
                return None, "row-changed"
        except (OSError, CaseBookmarkError):
            return None, "row-changed"
    return "/".join(["", collection, str(position), *parts[3:]]), how


def _find_bookmark_row(
    original: _Rows, replay: _Rows, original_path: Path, replay_path: Path, pointer: str, expected: str, held: object = None
) -> tuple[str | None, str]:
    """The reviewed original row: the saved pointer while it still has the saved digest; for a whole-row
    bookmark, otherwise the one row of its collection that has it. Then find that row once in the replay.
    ``held`` is the digest of the whole row that a bookmark on an object inside it records; it finds that row the same way."""
    parts = pointer.split("/", 3)
    if len(parts) < 3 or parts[0]:
        return None, "original-row-stale"
    try:
        int(parts[2])  # WHY: only the array-index spellings a bookmark can be created with name a row identity.
    except ValueError:
        return None, "original-row-stale"
    try:
        try:
            unmoved = source_row_sha256(original.row(original_path, pointer)) == expected and (
                not held or held == source_row_sha256(original.row(original_path, "/".join(parts[:3])))
            )
        except CaseBookmarkError:
            unmoved = False  # WHY: the original output lost the saved index; the row digest decides.
        matched: str | None = pointer
        if not unmoved:
            # WHY: a nested digest covers the sub-object only. Another event can hold the same payload,
            # and a nested verdict belongs to its parent row.
            row_digest = str(held or "") if len(parts) == 4 else expected
            position = original.digest_index(original_path, parts[1]).get(bytes.fromhex(row_digest), -1) if _SHA256.fullmatch(row_digest) else -1
            if position == -1:
                return None, "original-row-stale"
            if position is None:
                return None, "original-row-ambiguous"
            matched = "/".join(["", parts[1], str(position), *parts[3:]])
            if source_row_sha256(original.row(original_path, matched)) != expected:
                return None, "original-row-stale"
    except (OSError, ValueError) as exc:
        return None, f"original-row-unreadable: {exc}"
    new_pointer, how = _find_row(original, replay, original_path, replay_path, matched, unique=True)
    if how == "same-pointer" and matched != pointer:
        how = "pointer-corrected"
    return new_pointer, how


def _matches_indexed_artifact(
    connection: sqlite3.Connection, target_id: str, rows: _Rows, path: Path, pointer: str,
) -> bool:
    """Check the DB's imported artifact against the output at its recorded ordinal."""
    record = connection.execute(
        f"SELECT {artifact_data_select_sql(connection)} FROM artifact WHERE id = ?", (target_id,),
    ).fetchone()
    if record is None:
        return False
    try:
        stored = json.loads(artifact_row_data_json(record))
        if not isinstance(stored, dict):
            return False
        stored.pop(ARTIFACT_LOCATOR_KEY, None)
        stored.pop(SHARED_DETAILS_KEY, None)
        payload = rows.payload(path)
        index = int(pointer.rsplit("/", 1)[1])
        raw = read_payload_record(payload, index, expand=False)
        if raw is None:
            return False
        profiles = payload.get(PROFILES_PAYLOAD_KEY)
        if stored.get(PROFILE_REF_KEY) or raw.get(PROFILE_REF_KEY):
            ref = str(raw.get(PROFILE_REF_KEY) or "")
            if not isinstance(profiles, Mapping) or not isinstance(profiles.get(ref), Mapping):
                return False
            # WHY: The stored digest binds the omitted profile fields to the artifact at import time.
            varying = expand_profile(raw, profiles, include_type_templates=False)
            full = expand_profile(raw, profiles)
            if stored.pop("indexed_row_sha256", None) != source_row_sha256(full):
                return False
        else:
            varying = raw
        return source_row_sha256(stored) == source_row_sha256(varying)
    except (OSError, ValueError, IndexError, TypeError, CaseBookmarkError, CaseDatabaseError, zlib.error):
        return False
