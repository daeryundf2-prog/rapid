"""Run outputs, analyses and document bodies an index is built from, with their signatures."""

from __future__ import annotations

import codecs
import hashlib
import json
import logging
import os
import re
import sqlite3
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from pathlib import Path

from ..analysis_state import STATE_FILE_NAME, TERMINAL_STATUSES, read_analysis_state
from ..artifact_profiles import (
    PROFILE_REF_KEY,
    PROFILES_PAYLOAD_KEY,
    decoded_details,
    expand_profile,
    payload_row_kernels,
    read_artifact_output_head,
    resolve_records_path,
)
from ..case_db.run_attribution import attributed_evidence_source_id
from ..docs import (
    MAX_EXTRACT_TEXT_BYTES,
    OFFICE_SEARCH_TEXT_KINDS,
    OFFICE_SEARCH_TEXT_VERSION,
)
from ..docs.formats import DOCUMENT_TEXT_MAX_CHARS, SAME_FORMAT_KINDS
from ..evidence_text import stored_path
from ..json_stream import iter_array_items, iter_jsonl_bytes
from ..textnorm import normalize_nfc
from .row_values import MAX_TIMES_PER_ROW, DocTime, doc_time

LOGGER = logging.getLogger("rapidtriage.core.search_index.build")

SEARCH_INDEX_KIND = "search-index"
CANCEL_EVERY_ROWS = 500
# WHY: the docs stage extracts document text up to the same file size, so every document whose
# body the case DB holds can be re-extracted while its evidence file is on disk.
DOC_BODY_MAX_FILE_BYTES = MAX_EXTRACT_TEXT_BYTES
ANALYSIS_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


# ---------------------------------------------------------------------------
# readers
# ---------------------------------------------------------------------------


def iter_jsonl_rows(path: Path, *, limit: int | None = None) -> Iterator[tuple[int, dict[str, object] | None]]:
    """``(record_index, row)``: every ``{``-line takes one index (invalid JSON -> ``None``), like the API readers."""
    index = 0
    with open(path, "rb") as handle:
        for line in iter_jsonl_bytes(handle):
            stripped = line.strip()
            if not stripped.startswith(b"{"):
                continue
            if limit is not None and index >= limit:
                return
            try:
                row = json.loads(stripped)
            except ValueError:
                row = None
            yield index, row if isinstance(row, dict) else None
            index += 1


SMALL_TYPE_ROWS = 2000


def _varying_details(raw: Mapping[str, object], profiles: Mapping[str, object]) -> Mapping[str, object]:
    """The row's own detail values with low-cardinality codes resolved (no per-file context, no per-type template)."""
    details = raw.get("details") if isinstance(raw.get("details"), Mapping) else {}
    profile = profiles.get(str(raw.get(PROFILE_REF_KEY) or ""))
    codes = profile.get("codes") if isinstance(profile, Mapping) else None
    return decoded_details(details, codes) if isinstance(codes, Mapping) else details


def large_types(head: Mapping[str, object]) -> set[str]:
    """Artifact types of a kind output with more than ``SMALL_TYPE_ROWS`` rows (from its summary)."""
    summary = head.get("summary") if isinstance(head.get("summary"), Mapping) else {}
    type_counts = summary.get("artifact_type_counts") if isinstance(summary.get("artifact_type_counts"), Mapping) else {}
    return {str(name) for name, count in type_counts.items() if isinstance(count, int) and count > SMALL_TYPE_ROWS}


def iter_kind_output(path: Path) -> Iterator[tuple[int, dict[str, object] | None, Mapping[str, object] | None]]:
    """``(record_index, expanded row, text details)`` of one ``artifacts_<kind>`` output.

    ``text details`` is the row's varying part for artifact types with more
    than ``SMALL_TYPE_ROWS`` rows: per-type templates and per-file context
    repeat in every row (hive mount, channel family, parser boilerplate) and
    would only bloat the trigram index. Small types keep every value (a value
    shared by all five USB rows is still searchable).
    """
    head = read_artifact_output_head(path)
    profiles = head.get(PROFILES_PAYLOAD_KEY)
    profiles = profiles if isinstance(profiles, Mapping) else None
    native = payload_row_kernels(head) if profiles else None
    large = large_types(head)
    if head.get("records_path") or head.get("records_file"):
        try:
            records = resolve_records_path(head, path)
        except PermissionError:
            return
        if records is None or not records.is_file():
            return
        rows: Iterable[tuple[int, dict[str, object] | None]] = iter_jsonl_rows(records)
    else:
        rows = ((index, row if isinstance(row, dict) else None) for index, row in enumerate(iter_array_items(path, "artifacts")))
    for index, row in rows:
        if row is None:
            yield index, None, None
            continue
        if profiles and row.get(PROFILE_REF_KEY):
            expanded = expand_profile(row, profiles, copy_templates=False, native=native)
            if str(row.get("artifact_type") or "") in large:
                yield index, expanded, _varying_details(row, profiles)
                continue
            yield index, expanded, expanded.get("details") if isinstance(expanded.get("details"), Mapping) else {}
            continue
        yield index, row, row.get("details") if isinstance(row.get("details"), Mapping) else {}


def _timeline_sources(details: Mapping[str, object]) -> Iterator[tuple[str, int]]:
    """A merged event can cite the same row both directly and in a key's value list."""
    for name in ("source_record", "also_in", "key_rows", "detections"):
        records = details.get(name)
        if name == "source_record":
            records = [records]
        if not isinstance(records, list):
            continue
        for record in records:
            if name == "detections" and isinstance(record, dict):
                record = record.get("source_record")
            if isinstance(record, dict) and isinstance(record.get("row_index"), int):
                yield str(record.get("output") or ""), record["row_index"]


def load_timeline_times(
    timeline_path: Path | None,
    check_cancel: Callable[[], None],
    skipped: Counter[str] | None = None,
    unlisted_paths: set[str] | None = None,
) -> dict[tuple[str, int], list[DocTime]]:
    """``(output, row_index) -> [DocTime]`` from the timeline output (streamed)."""
    times: dict[tuple[str, int], list[DocTime]] = {}
    if timeline_path is None or not timeline_path.is_file():
        return times
    for position, event in enumerate(iter_array_items(timeline_path, "events")):
        if position % (CANCEL_EVERY_ROWS * 20) == 0:
            check_cancel()
        if not isinstance(event, dict):
            continue
        details = event.get("details") if isinstance(event.get("details"), dict) else {}
        # WHY: evidence: this event stands for a group of keys with one time; the index takes the time of each key from its own row.
        if details.get("scope") == "inventory":
            continue
        # WHY: provenance: an event of a file merges only with the MFT record of that file, which its list always names.
        if unlisted_paths is not None and details.get("also_in_truncated") and event.get("source") == "artifacts":
            unlisted_paths.add(str(event.get("path") or ""))
        labels = event.get("labels")
        time = doc_time(
            event.get("timestamp"),
            str(event.get("timezone") or ""),
            str(event.get("timestamp_kind") or "event"),
            tuple(str(item) for item in labels) if isinstance(labels, list) else (),
            day_only=details.get("time_precision") == "date",
        )
        if time is None:
            continue
        for source in _timeline_sources(details):
            bucket = times.setdefault(source, [])
            if time in bucket:
                continue
            if len(bucket) < MAX_TIMES_PER_ROW:
                bucket.append(time)
            elif skipped is not None:
                skipped["times-capped"] += 1
    return times


def unfiled_document_key(position: int, name: str) -> str:
    """Key of a document by its position in the docs output, which the case DB rows keep, and its name."""
    return f"{position}\0{normalize_nfc(name)}"


class DocumentBodies:
    """The text of each document in the run case DB, read when it is asked for: together they do not fit in memory."""

    def __init__(self, case_db: Path | None, summary: Mapping[str, object]) -> None:
        self._connection: sqlite3.Connection | None = None
        self._rows: dict[str, tuple[int, bool]] = {}
        if case_db is None or not case_db.is_file():
            return
        try:
            self._connection = sqlite3.connect(f"{case_db.resolve().as_uri()}?mode=ro", uri=True)
            encoding = self._connection.execute("PRAGMA encoding").fetchone()[0]
            self._decoder = codecs.getincrementaldecoder(encoding)
            # WHY: provenance: a resumed run adds its rows beside those of its earlier import, whose bodies an older reader wrote.
            current = attributed_evidence_source_id(self._connection, summary)
            rows = self._connection.execute(
                "WITH start AS (SELECT evidence_source_id, MIN(id) AS id FROM indexed_document WHERE source_type = 'document' GROUP BY 1) "
                "SELECT f.path, f.normalized_path, d.title, d.id - start.id, d.id, "
                f"d.field_name IN ({', '.join('?' for _ in OFFICE_SEARCH_TEXT_KINDS)}) AND s.value IS NOT ? "
                "FROM indexed_document d JOIN start ON start.evidence_source_id IS d.evidence_source_id "
                "LEFT JOIN file_record f ON f.id = d.file_record_id "
                "LEFT JOIN schema_info s ON s.key = 'office_text_revision:' || d.evidence_source_id "
                "WHERE d.source_type = 'document' AND d.body != '' AND (? IS NULL OR d.evidence_source_id = ?) "
                "ORDER BY d.evidence_source_id DESC, d.id",
                (*OFFICE_SEARCH_TEXT_KINDS, OFFICE_SEARCH_TEXT_VERSION, current, current),
            )
            for path, path_key, title, position, row_id, legacy in rows:
                key = os.path.normcase(stored_path(str(path), str(path_key))) if path else unfiled_document_key(position, title)
                known = self._rows.get(key)
                if known is None or (known[1] and not legacy):
                    self._rows[key] = (row_id, bool(legacy))
        except sqlite3.Error as exc:
            LOGGER.warning("search index: document bodies unavailable from %s: %s", case_db, exc)

    def get(self, position: int, path: str) -> tuple[str, bool, bool] | None:
        """``(body, cut, legacy)`` of the document at ``position`` of the docs output; one without a file record (an item of an
        Outlook mailbox) is known by its :func:`unfiled_document_key`.

        ``legacy`` marks an Office body stored without the current ``office_text_revision`` (flat text without deleted-revision
        labels or unreferenced shared strings)."""
        row = self._rows.get(os.path.normcase(path)) or self._rows.get(unfiled_document_key(position, Path(path).name))
        if row is None or self._connection is None:
            return None
        try:
            # SQLite text functions stop at NUL. Read enough bytes for one character beyond the cap.
            limit = 4 * (DOCUMENT_TEXT_MAX_CHARS + 1)
            raw = self._connection.execute(
                "SELECT substr(CAST(body AS BLOB), 1, ?) FROM indexed_document WHERE id = ?", (limit, row[0])
            ).fetchone()[0]
            body = self._decoder().decode(raw, final=len(raw) < limit)
        except (sqlite3.Error, UnicodeDecodeError) as exc:
            LOGGER.warning("search index: the text of document %s is unavailable: %s", row[0], exc)
            return None
        return body[:DOCUMENT_TEXT_MAX_CHARS], len(body) > DOCUMENT_TEXT_MAX_CHARS, row[1]

    def close(self) -> None:
        if self._connection is not None:
            self._connection.close()


def _legacy_empty_office_source(path: str, kind: str, row: Mapping[str, object], summary: Mapping[str, object]) -> bool:
    # WHY: evidence: a scanned PDF has no text either; reading each again for every index would find nothing new.
    kind = SAME_FORMAT_KINDS.get(kind, kind)
    status, reason = row.get("text_status"), str(row.get("text_reason") or "")
    # Older readers rejected every sheet or slide on one XML error, or all HWPX sections on a locked picture.
    # Do not retry unrelated read failures, in particular a file changed during collection.
    if not path or not (
        (status == "no-text" and kind in {"cell", "docx", "xlsx", "pptx", "show", "odp", "ods", "odt"})
        or (status == "error" and kind in {"cell", "xlsx", "pptx", "show"} and reason.startswith(("ParseError:", "LookupError:")))
        or (status == "encrypted" and kind == "hwpx" and reason == "암호화된 HWPX(manifest encryption-data)")
    ):
        return False
    source = summary.get("source")
    analysis_root = source.get("analysis_root") if isinstance(source, Mapping) else None
    try:
        resolved = Path(path).resolve()
        return any(
            isinstance(root, str) and root and resolved.is_relative_to(Path(root).resolve())
            for root in (summary.get("root"), summary.get("scan_scope_root"), analysis_root)
        )
    except (OSError, RuntimeError):
        return False


def _requires_office_text_rebuild(meta: Mapping[str, object], summary: Mapping[str, object]) -> bool:
    return meta.get("office_text_revision") != OFFICE_SEARCH_TEXT_VERSION and "docs" in run_outputs(summary)


DOC_BODY_UNAVAILABLE_SKIP = "doc-body-unavailable"
OUTSIDE_ROOTS_DOC_SKIP = "doc-outside-allowed-roots"
OUTSIDE_ROOTS_OUTPUT_SKIP = "output-outside-allowed-roots"
LEGACY_OFFICE_BODY_SKIP = "doc-body-legacy-office-text"
LEGACY_OFFICE_BODY_UNEXTRACTED_SKIP = "doc-body-legacy-office-text-unextracted"


def _skipped_count(meta: Mapping[str, object], key: str) -> int:
    summary = meta.get("summary") if isinstance(meta.get("summary"), Mapping) else {}
    skipped = summary.get("skipped") if isinstance(summary.get("skipped"), Mapping) else {}
    count = skipped.get(key)
    return count if isinstance(count, int) else 0


def _source_present(path: str) -> bool:
    try:
        return bool(path) and Path(path).is_file()
    except OSError:
        return False


def partial_document_text(reason: object) -> bool:
    """Saved candidates keep the reader's reason even when a readable section gave them status ok."""
    return isinstance(reason, str) and any(note in reason for note in (
        "읽지 못한 문서 부분", "읽지 못한 구역", "읽기 한도를 넘어 일부만", "참조한 공유 문자열을 읽지 못한",
    ))


def extract_document_body(path: str, kind: str) -> tuple[str, bool] | None:
    """Fallback without a case DB: re-extract the text (bounded); ``(body, cut)``."""
    try:
        source = Path(path)
        from ..docs import extract_document_text, extract_text
        from ..docs.archive_members import split_member_path

        if split_member_path(path) is None and (not source.is_file() or source.stat().st_size > DOC_BODY_MAX_FILE_BYTES):
            return None
        partial = False
        if SAME_FORMAT_KINDS.get(kind, kind) in {"xlsx", "cell", "pptx", "show", "docx", "hwpx"}:
            result = extract_document_text(source, kind, max_input_bytes=DOC_BODY_MAX_FILE_BYTES)
            if result.status not in {"ok", "no-text"}:
                return None
            text, partial = result.text, partial_document_text(result.reason)
        else:
            text = extract_text(source, kind, max_input_bytes=DOC_BODY_MAX_FILE_BYTES)
        return text[:DOCUMENT_TEXT_MAX_CHARS], partial or len(text) > DOCUMENT_TEXT_MAX_CHARS
    except Exception:  # extraction failures never stop the build
        return None


def run_outputs(summary: Mapping[str, object]) -> dict[str, Path]:
    outputs = summary.get("outputs") if isinstance(summary.get("outputs"), Mapping) else {}
    return {str(name): Path(str(value)) for name, value in outputs.items() if isinstance(value, str) and value}


def source_signature(path: Path) -> list[int] | None:
    try:
        stat = path.stat()
    except OSError:
        return None
    return [int(stat.st_size), int(stat.st_mtime_ns)]


def summary_sha256(summary: Mapping[str, object]) -> str:
    outputs = summary.get("outputs") if isinstance(summary.get("outputs"), Mapping) else {}
    return hashlib.sha256(json.dumps(outputs, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8", "backslashreplace")).hexdigest()


def indexable_analyses(
    output_dir: Path,
    load_state: Callable[[Path, str], Mapping[str, object] | None] | None = None,
    *,
    analysis_ids: Iterable[str] | None = None,
) -> list[dict[str, object]]:
    """Read terminal analyses by requested ID, or list them oldest first if unspecified."""
    output_dir = Path(output_dir)
    root = output_dir / "analyses"
    found: list[dict[str, object]] = []
    children: Iterable[Path]
    try:
        if analysis_ids is None:
            children = sorted(child for child in root.iterdir() if child.is_dir() and ANALYSIS_ID_RE.fullmatch(child.name))
        else:
            selected = {analysis_id for analysis_id in analysis_ids if ANALYSIS_ID_RE.fullmatch(analysis_id)}
            if not selected:
                return found
            # WHY: SQLite's analysis identity is case-sensitive even on case-insensitive evidence volumes.
            children = (root / name for name in selected.intersection(os.listdir(root)))
    except OSError:
        return found
    for child in children:
        state: Mapping[str, object] | None
        if load_state is not None:
            state = load_state(output_dir, child.name)
        else:
            state = read_analysis_state(child / STATE_FILE_NAME)
        if not isinstance(state, Mapping) or state.get("kind") == SEARCH_INDEX_KIND:
            continue
        if state.get("status") not in TERMINAL_STATUSES:
            continue
        row_count = int(state.get("row_count") or 0)
        found.append({
            "analysis_id": child.name,
            "kind": str(state.get("kind") or ""),
            "row_count": row_count,
            "status": state.get("status"),
            "rows_signature": source_signature(child / "rows.jsonl"),
        })
    return found
