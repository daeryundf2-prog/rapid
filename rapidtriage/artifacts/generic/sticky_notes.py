"""Windows Sticky Notes databases and deleted-note candidates."""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ...core.doc_text import ole_damage
from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import DatabaseCopy, open_sqlite_snapshot
from ...core.unread_evidence import note_damaged_start
from .._coverage import cut_source_rows
from .._shared import (
    filetime_to_iso,
    hashed_source_or_refusal,
    normalize_key,
    read_prefix,
    sha256_text,
    sqlite_table_names,
)
from .._walk import sorted_evidence_files
from .compound_file import CompoundFile, CompoundFileError
from .constants import (
    EMAIL_RE,
    PARSER_VERSION,
    PROVIDER_NAME,
    STICKY_NOTE_COMPOUND_MAX_BYTES,
    STICKY_NOTE_RECOVERY_LIMIT,
    STICKY_NOTE_RECOVERY_SCAN_BYTES,
    STICKY_NOTE_ROW_LIMIT,
    URL_RE,
)
from .values import (
    boolish,
    database_citation,
    first_matching_column,
    first_regex_match,
    normalize_sqlite_time,
    optional_text,
    redact_note_preview,
    sqlite_count_rows,
    sqlite_table_columns,
)


def collect_sticky_notes(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        name = path.name.lower()
        if name == "plum.sqlite":
            yield from collect_sticky_notes_sqlite(path)
        elif name == "stickynotes.snt":
            yield from collect_sticky_notes_compound(path)


def collect_sticky_notes_compound(path: Path) -> Iterable[ArtifactRecord]:
    """Notes of ``StickyNotes.snt``, the store Windows 7 to 10 1511 used: one storage per note, its text in stream ``3``.

    Of a file over the limit only the first bytes are read; every row then says so.
    """
    source = hashed_source_or_refusal(PROVIDER_NAME, path, algorithms=("sha256",), retain=STICKY_NOTE_COMPOUND_MAX_BYTES)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    with source:
        data, hashes, size = source.read(), source.hashes, source.size
    base: dict[str, object] = {
        "parser": "sticky-notes-snt",
        "parser_version": PARSER_VERSION,
        "source_path": str(path.resolve()),
        "source_format": "compound-file",
        "source_hashes": hashes,
        **({"source_size": size, "source_bytes_read": len(data)} if len(data) < size else {}),
        "validation_required": True,
        "commercial_grade_ready": False,
        "commercial_grade_blockers": sticky_notes_blockers(),
    }
    try:
        compound = CompoundFile(data)
    except CompoundFileError as exc:
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="sticky-note-db-unreadable",
            path=str(path.resolve()),
            supported=False,
            details={**base, "coverage_status": "compound-file-open-failed", "error": str(exc)[:300]},
        )
        note_damaged_start(path)
        return
    if len(data) == size and (damage := ole_damage(path)):
        yield from cut_source_rows(PROVIDER_NAME, path, f"{path.name} 스티커 메모 파일의 일부가 없습니다({damage}). 없는 메모는 결과에 없습니다.")
    storages = [(name, compound.entries[index]) for name, index in compound.paths.items() if compound.entries[index]["type"] == 1]
    for index, (name, storage) in enumerate(storages):
        raw = compound.read_stream(f"{name}/3")
        stated = compound.stream_size(f"{name}/3")
        cut = raw is not None and len(raw) < stated
        text = (raw or b"").decode("utf-16le", errors="replace").rstrip("\x00").strip()
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="sticky-note",
            path=str(path.resolve()),
            supported=True,
            details={
                **base,
                "source_index": index,
                "note_id": name,
                "created_at": filetime_to_iso(int(storage["created"])),
                "updated_at": filetime_to_iso(int(storage["modified"])),
                "is_deleted": False,
                "text_preview": redact_note_preview(text),
                "text_sha256": sha256_text(text),
                "text_length": len(text),
                "coverage_status": "snt-note-text-missing" if raw is None else "snt-note-text-cut" if cut else "snt-note-storage-decoded",
                **({"text_stream_bytes": stated, "text_stream_bytes_read": len(raw or b"")} if cut else {}),
                "risk_flags": sticky_note_risk_flags(text, False, account_hint=""),
            },
        )


def _sticky_note_record(
    path: Path,
    row: sqlite3.Row,
    text: str,
    *,
    columns: Mapping[str, str],
    table_name: str,
    source_index: int,
    citation: Mapping[str, object],
    schema_profile: dict[str, object],
) -> ArtifactRecord:
    is_deleted = boolish(row[columns["deleted"]]) if columns["deleted"] else False
    account_hint = optional_text(row[columns["account"]]) if columns["account"] else ""
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="sticky-note",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "sticky-notes-plum",
            "parser_version": PARSER_VERSION,
            "source_path": str(path.resolve()),
            **citation,
            "source_table": table_name,
            "source_index": source_index,
            "rowid": row["__rapid_rowid__"],
            "created_at": normalize_sqlite_time(row[columns["created"]]) if columns["created"] else "",
            "updated_at": normalize_sqlite_time(row[columns["updated"]]) if columns["updated"] else "",
            "is_deleted": is_deleted,
            "account_hint": account_hint,
            "color_hint": optional_text(row[columns["color"]]) if columns["color"] else "",
            "text_preview": redact_note_preview(text),
            "text_sha256": sha256_text(text),
            "text_length": len(text),
            "sticky_note_schema_profile": schema_profile,
            "sticky_note_review_profile": sticky_note_review_profile(
                text=text,
                is_deleted=is_deleted,
                account_hint=account_hint,
                source_table=table_name,
                recovered=False,
            ),
            "coverage_status": "plum-sqlite-row-normalized",
            "validation_required": True,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": sticky_notes_blockers(),
            "risk_flags": sticky_note_risk_flags(text, is_deleted, account_hint=account_hint),
        },
    )


def _recovery_candidate_record(
    path: Path,
    candidate: Mapping[str, object],
    *,
    source_index: int,
    citation: Mapping[str, object],
    schema_profile: dict[str, object],
) -> ArtifactRecord:
    text = str(candidate["text"])
    account_hint = str(candidate.get("account_hint", ""))
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="sticky-note-recovery-candidate",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "sticky-notes-plum",
            "parser_version": PARSER_VERSION,
            "source_path": str(path.resolve()),
            **citation,
            "source_index": source_index,
            "source_offset": candidate["source_offset"],
            "encoding": candidate["encoding"],
            "recovery_method": candidate["recovery_method"],
            "recovery_reason": candidate["recovery_reason"],
            "text_preview": redact_note_preview(text),
            "text_sha256": sha256_text(text),
            "text_length": len(text),
            "sticky_note_schema_profile": schema_profile,
            "sticky_note_review_profile": sticky_note_review_profile(
                text=text,
                is_deleted=True,
                account_hint=account_hint,
                source_table="bounded-string-scan",
                recovered=True,
            ),
            "coverage_status": "plum-sqlite-bounded-string-recovery-candidate",
            "validation_required": True,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": sticky_notes_blockers(),
            "risk_flags": sticky_note_risk_flags(
                text,
                True,
                account_hint=account_hint,
            ),
        },
    )


def collect_sticky_notes_sqlite(path: Path) -> Iterable[ArtifactRecord]:
    database_copy = DatabaseCopy()
    # Evidence SQLite is only ever read from a private snapshot copy
    # (immutable working copy), never opened in place.
    snapshot_stack = contextlib.ExitStack()
    try:
        connection = snapshot_stack.enter_context(open_sqlite_snapshot(path.resolve(), database_copy=database_copy))
        connection.row_factory = sqlite3.Row
    except sqlite3.Error as exc:
        snapshot_stack.close()
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="sticky-note-db-unreadable",
            path=str(path.resolve()),
            supported=False,
            details={
                "parser": "sticky-notes-plum",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                **database_citation(path, database_copy),
                "coverage_status": "sqlite-open-failed",
                "error": str(exc)[:300],
                "validation_required": True,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": sticky_notes_blockers(),
            },
        )
        note_damaged_start(path)
        return
    citation = database_citation(path, database_copy)
    with snapshot_stack:
        tables = sticky_note_candidate_tables(connection)
        schema_profile = sticky_notes_schema_profile(connection, tables)
        emitted = 0
        live_note_hashes: set[str] = set()
        for table_name, columns in tables:
            if emitted >= STICKY_NOTE_ROW_LIMIT:
                break
            text_column = first_matching_column(columns, ("text", "content", "body", "note", "plain", "payload"))
            if not text_column:
                continue
            note_columns = {
                "created": first_matching_column(columns, ("createdat", "created", "createtime", "creationtime")),
                "updated": first_matching_column(columns, ("updatedat", "updated", "modified", "modifiedtime", "lastmodified")),
                "deleted": first_matching_column(columns, ("isdeleted", "deleted", "trashed")),
                "color": first_matching_column(columns, ("color", "theme")),
                "account": first_matching_column(columns, ("account", "user", "userid", "email")),
            }
            sql = f'SELECT rowid AS "__rapid_rowid__", * FROM "{table_name}" LIMIT ?'
            try:
                rows = connection.execute(sql, (STICKY_NOTE_ROW_LIMIT - emitted,)).fetchall()
            except sqlite3.Error:
                continue
            for row in rows:
                text = optional_text(row[text_column])
                if not text.strip():
                    continue
                live_note_hashes.add(sha256_text(text))
                emitted += 1
                yield _sticky_note_record(
                    path,
                    row,
                    text,
                    columns=note_columns,
                    table_name=table_name,
                    source_index=emitted - 1,
                    citation=citation,
                    schema_profile=schema_profile,
                )
        for candidate_index, candidate in enumerate(sticky_note_recovery_candidates(database_copy.path, live_note_hashes)):
            yield _recovery_candidate_record(
                path,
                candidate,
                source_index=candidate_index,
                citation=citation,
                schema_profile=schema_profile,
            )


def sticky_note_candidate_tables(connection: sqlite3.Connection) -> list[tuple[str, list[str]]]:
    try:
        table_names = sqlite_table_names(connection)
    except sqlite3.Error:
        return []
    candidates: list[tuple[str, list[str]]] = []
    for table_name in table_names:
        try:
            columns = sqlite_table_columns(connection, table_name)
        except sqlite3.Error:
            continue
        normalized = {normalize_key(column) for column in columns}
        if normalized.intersection({"text", "content", "body", "note", "plain", "payload"}):
            candidates.append((table_name, columns))
    return candidates


def sticky_notes_schema_profile(
    connection: sqlite3.Connection,
    candidate_tables: Sequence[tuple[str, list[str]]],
) -> dict[str, object]:
    candidate_names = {table_name for table_name, _columns in candidate_tables}
    try:
        table_names = sqlite_table_names(connection)
    except sqlite3.Error:
        table_names = []
    table_profiles: list[dict[str, object]] = []
    for table_name in table_names[:30]:
        try:
            columns = sqlite_table_columns(connection, table_name)
        except sqlite3.Error:
            columns = []
        table_profiles.append(
            {
                "name": table_name,
                "columns": columns,
                "row_count": sqlite_count_rows(connection, table_name),
                "is_note_candidate": table_name in candidate_names,
                "has_text_column": bool(
                    first_matching_column(columns, ("text", "content", "body", "note", "plain", "payload"))
                ),
                "has_deleted_column": bool(first_matching_column(columns, ("isdeleted", "deleted", "trashed"))),
                "has_account_column": bool(first_matching_column(columns, ("account", "user", "userid", "email"))),
                "has_timestamp_column": bool(
                    first_matching_column(
                        columns,
                        ("createdat", "created", "createtime", "creationtime", "updatedat", "modified", "lastmodified"),
                    )
                ),
            }
        )
    return {
        "profile_version": "sticky-notes-schema-profile-v1",
        "database_open_status": "opened",
        "table_count": len(table_names),
        "bounded_table_count": len(table_profiles),
        "candidate_note_table_count": len(candidate_tables),
        "candidate_note_tables": [table_name for table_name, _columns in candidate_tables],
        "tables": table_profiles,
        "truncated_tables": len(table_names) > len(table_profiles),
        "validation_required": True,
        "validation_guidance": (
            "Schema profile identifies plausible Sticky Notes tables and columns. Confirm app version, account/device "
            "attribution, deleted state, and row semantics against a known-answer plum.sqlite fixture before reporting."
        ),
    }


def sticky_note_recovery_candidates(path: Path, live_text_hashes: set[str]) -> list[dict[str, object]]:
    blob = read_prefix(path, STICKY_NOTE_RECOVERY_SCAN_BYTES)
    candidates: list[dict[str, object]] = []
    seen_hashes: set[str] = set(live_text_hashes)
    for encoding, iterator in (
        ("ascii", iter_ascii_strings_with_offsets(blob, minimum=14)),
        ("utf-16le", iter_utf16le_strings_with_offsets(blob, minimum=14)),
    ):
        for offset, text in iterator:
            cleaned = " ".join(text.split())
            text_hash = sha256_text(cleaned)
            if text_hash in seen_hashes or not looks_like_sticky_note_recovery_text(cleaned):
                continue
            seen_hashes.add(text_hash)
            candidates.append(
                {
                    "source_offset": offset,
                    "encoding": encoding,
                    "text": cleaned,
                    "account_hint": first_regex_match(cleaned, EMAIL_RE),
                    "recovery_method": "bounded-sqlite-string-scan",
                    "recovery_reason": "string-fragment-not-present-in-live-note-rows",
                }
            )
            if len(candidates) >= STICKY_NOTE_RECOVERY_LIMIT:
                return candidates
    return candidates


def sticky_note_review_profile(
    *,
    text: str,
    is_deleted: bool,
    account_hint: str,
    source_table: str,
    recovered: bool,
) -> dict[str, object]:
    lowered = text.lower()
    sensitive_terms = [
        term
        for term in ("password", "passwd", "otp", "secret", "token", "api key", "apikey", "seed", "recovery")
        if term in lowered
    ]
    urls = [match.group(0) for match in URL_RE.finditer(text)][:10]
    emails = [match.group(0) for match in EMAIL_RE.finditer(text)][:10]
    return {
        "profile_version": "sticky-note-review-profile-v1",
        "source_table": source_table,
        "source_kind": "bounded-recovery-candidate" if recovered else "sqlite-live-row",
        "deleted_state": "deleted-or-recovered-candidate" if is_deleted else "live-row",
        "text_length": len(text),
        "sensitive_term_hits": sensitive_terms,
        "url_candidates": urls,
        "email_candidates": emails,
        "account_hint_present": bool(account_hint),
        "values_are_candidates": recovered,
        "source_viewer_hint": "Open plum.sqlite with the SQLite/hex viewer and verify the row or source offset before reporting.",
        "report_blockers": [
            "app-version-schema-fixture-required",
            "deleted-state-trusted-diff-required" if is_deleted or recovered else "row-semantics-trusted-diff-required",
            "account-device-attribution-corroboration-required",
        ],
    }


def looks_like_sticky_note_recovery_text(text: str) -> bool:
    if len(text) < 14 or len(text) > 2000:
        return False
    lowered = text.lower()
    if any(term in lowered for term in ("create table", "sqlite_", "pragma ", "index ", "microsoft.msn", "http://schemas")):
        return False
    if not any(character.isalpha() for character in text):
        return False
    if any(term in lowered for term in ("password", "passwd", "otp", "secret", "token", "api key", "apikey", "seed")):
        return True
    if first_regex_match(text, EMAIL_RE) or first_regex_match(text, URL_RE):
        return True
    return " " in text and len(text.split()) >= 3


def iter_ascii_strings_with_offsets(blob: bytes, *, minimum: int) -> Iterable[tuple[int, str]]:
    start: int | None = None
    current = bytearray()
    for index, value in enumerate(blob):
        if 32 <= value <= 126:
            if start is None:
                start = index
            current.append(value)
            continue
        if start is not None and len(current) >= minimum:
            yield start, current.decode("utf-8", errors="replace")
        start = None
        current = bytearray()
    if start is not None and len(current) >= minimum:
        yield start, current.decode("utf-8", errors="replace")


def iter_utf16le_strings_with_offsets(blob: bytes, *, minimum: int) -> Iterable[tuple[int, str]]:
    start: int | None = None
    chars: list[str] = []
    index = 0
    while index + 1 < len(blob):
        value = blob[index]
        null = blob[index + 1]
        if 32 <= value <= 126 and null == 0:
            if start is None:
                start = index
            chars.append(chr(value))
            index += 2
            continue
        if start is not None and len(chars) >= minimum:
            yield start, "".join(chars)
        start = None
        chars = []
        index += 1
    if start is not None and len(chars) >= minimum:
        yield start, "".join(chars)


def sticky_note_risk_flags(text: str, is_deleted: bool, *, account_hint: str = "") -> list[str]:
    lowered = text.lower()
    flags = ["sticky-note-text"]
    if is_deleted:
        flags.append("deleted-note-row")
    if account_hint or first_regex_match(text, EMAIL_RE):
        flags.append("sticky-note-account-or-email-candidate")
    if first_regex_match(text, URL_RE):
        flags.append("sticky-note-url-candidate")
    if any(term in lowered for term in ("password", "passwd", "otp", "secret", "token", "api key", "apikey", "seed")):
        flags.append("possible-sensitive-note")
    return flags


def sticky_notes_blockers() -> list[str]:
    return [
        "sticky-notes-schema-version-not-verified",
        "deleted-row-recovery-not-complete",
        "account-and-device-attribution-needs-corroboration",
    ]
