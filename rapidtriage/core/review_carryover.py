"""Carry an earlier run's review decisions into its replay (``run --replay-audit``).

A colleague replays a run from its audit on another machine or another copy
of the selection; the analysis repeats, but the examiner's review decisions
(case-JSON bookmarks and case-DB review marks: status, tags, note, report
flag) live beside the original output. :func:`carry_review_decisions` takes
each decision's cited output row from the original run, finds the same row in
the replay -- equal content once the original input root and output folder
are read as the replay's -- and records the decision there: a mark in the
replay's case DB, a bookmark in its case JSON. A row that changed, vanished or
cannot be told apart is not carried and is listed with the reason in
``rapidtriage-review-carryover.json``.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sqlite3
import zlib
from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import replace
from pathlib import Path

from .artifact_profiles import (
    PROFILE_REF_KEY,
    PROFILES_PAYLOAD_KEY,
    expand_profile,
    iter_payload_records,
    resolve_records_path,
)
from .artifact_store import (
    ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES,
    evidence_details,
)
from .case import (
    CASE_SOURCE_EXTRA_ROWS,
    CASE_SOURCE_ROWS,
    CaseBookmarkError,
    create_or_update_case_payload,
    load_case_payload,
    load_source_payload,
    resolve_case_source_row,
    resolve_pointer_tokens,
    save_case_payload,
    source_row_sha256,
    split_json_pointer,
)
from .case_db import CaseDatabase, CaseDatabaseError
from .case_db.case_memory import (
    UNRESOLVED_TARGET,
    MemoryDraft,
    MemorySource,
    list_entries,
    memory_tables_present,
    relink_event,
    write_entries,
)
from .case_db.review_conflict import ACTIVE_MARK_SQL, mark_version
from .case_db.review_verdict import CarriedReviewOrigin, verdict_select_sql
from .case_db.run_attribution import RUN_IMPORTED_ACTION
from .case_db.run_locator import ARTIFACT_LOCATOR_KEY, RunLocatorIndex, location_source
from .case_db.schema import artifact_data_select_sql, artifact_row_data_json
from .json_stream import iter_jsonl_lines
from .run.persist import CASE_DB_FILE_NAME, legacy_run_case_ids, run_case_id
from .run_summary_file import imported_run_id
from .submission import iter_reference_rows

CARRYOVER_FILE_NAME = "rapidtriage-review-carryover.json"
CASE_JSON_FILE_NAME = "rapidtriage-case.json"
RUN_SUMMARY_FILE_NAME = "rapidtriage-run-summary.json"


class _Rows:
    """Source payloads of one run, read once, with paths normalized for comparison."""

    def __init__(self, output_dir: Path, recorded_output_dir: str, root: str) -> None:
        self.output_dir = output_dir
        self.recorded_output_dir = recorded_output_dir
        # Output folder first: it may sit inside the input root.
        prefixes = ((recorded_output_dir, "<OUTPUT>"), (str(output_dir), "<OUTPUT>"), (root, "<ROOT>"))
        self.replacements = [(prefix, token) for prefix, token in prefixes if prefix]
        self.payloads: dict[Path, dict[str, object]] = {}
        # WHY: a digest maps to row positions only, never row bodies, so a large JSONL output stays small.
        self.digest_indexes: dict[tuple[Path, str], dict[bytes, int | None]] = {}
        self.identity_groups: dict[tuple[Path, str], dict[bytes, list[int]]] = {}
        self.candidate_indexes: dict[tuple[Path, str], dict[bytes, int | list[int]] | None] = {}
        # WHY: the provenance keys like= can drop, spelled as this run's normalized row identity spells them.
        self.added_detail_keys = frozenset(self._normalize(key) for key in _COMPARISON_DETAIL_KEYS)
        self.details_key, self.sidecars_key, self.profile_key, self.reason_key = (
            self._normalize(key) for key in ("details", "preview_sidecars", "image_profile", "reason")
        )

    def forget(self, path: Path | None = None) -> None:
        """Drop the row indexes of one source payload (of every payload without ``path``)."""
        for cache in (self.digest_indexes, self.identity_groups, self.candidate_indexes):
            for key in [key for key in cache if path is None or key[0] == path]:
                del cache[key]

    def digest_index(self, path: Path, collection: str) -> dict[bytes, int | None]:
        """Saved row digest -> whole-row position in one collection, read once.
        A digest that occurs more than once has no unique position (``None``)."""
        key = (path, collection)
        if key not in self.digest_indexes:
            payload = self.payload(path)
            index: dict[bytes, int | None] = {}
            command = str(payload.get("command") or "")
            for location, row in iter_reference_rows(payload, command=command, pointer=f"/{collection}/0"):
                digest = bytes.fromhex(source_row_sha256(row))
                index[digest] = None if digest in index else int(location.rsplit("/", 1)[1])
            self.digest_indexes[key] = index
        return self.digest_indexes[key]

    def identity_positions(self, path: Path, collection: str, row: object) -> list[int]:
        """Positions of the rows of one collection that share ``row``'s whole-row comparable identity.
        The index keeps one fixed-size digest per distinct row and is read once per collection."""
        key = (path, collection)
        if key not in self.identity_groups:
            groups: dict[bytes, list[int]] = {}
            for position, item in self.iter_rows(path, collection):
                groups.setdefault(self._identity_digest(item), []).append(position)
            self.identity_groups[key] = groups
        return self.identity_groups[key].get(self._identity_digest(row), [])

    def _identity_digest(self, row: object) -> bytes:
        return hashlib.sha256(self.identity(row).encode("utf-8", "surrogatepass")).digest()

    def candidate_index(self, path: Path, collection: str) -> dict[bytes, int | list[int]] | None:
        """Comparison digest -> resolver positions of the rows of one collection, read once. Every row
        that can match an original row is filed under that row's :meth:`comparison_digest`.
        ``None``: the positions cannot be trusted, so the caller scans the rows."""
        key = (path, collection)
        if key not in self.candidate_indexes:
            self.candidate_indexes[key] = self._candidate_index(path, collection)
        return self.candidate_indexes[key]

    def _candidate_index(self, path: Path, collection: str) -> dict[bytes, int | list[int]] | None:
        index: dict[bytes, int | list[int]] = {}
        rows = 0
        for position, row in self.iter_rows(path, collection):
            rows += 1
            digests = {self.comparison_digest(self.normalized(row))}
            if (display := _legacy_display_form(row)) is not None:
                digests.add(self.comparison_digest(self.normalized(display)))
            for digest in digests:
                held = index.get(digest)
                if held is None:
                    index[digest] = position
                elif isinstance(held, list):
                    held.append(position)
                else:
                    index[digest] = [held, position]
        payload = self.payload(path)
        if payload.get("command") == "artifacts" and payload.get("records_path"):
            records = resolve_records_path(payload)
            # WHY: iteration skips JSONL records that are not rows, but the resolver counts them.
            if records is None or rows != sum(1 for _, line in iter_jsonl_lines(records) if line.strip()):
                return None
        return index

    def normalized(self, row: object) -> object:
        """``row`` as this run compares it, before any nested pointer or ``like=`` original."""
        return self._normalize(_without_engine_provenance(row))

    def comparison_digest(self, normalized: object) -> bytes:
        """Digest of a :meth:`normalized` row (of either run) without any key ``like=`` can drop from
        this run's rows. When this run's row, compared ``like=`` an original, equals that original
        (directly or as its legacy EVTX comparison), both rows have the same digest here."""
        details = normalized.get(self.details_key) if isinstance(normalized, dict) else None
        if isinstance(details, dict):
            kept = {key: value for key, value in details.items() if key not in self.added_detail_keys}
            sidecars = kept.get(self.sidecars_key)
            if isinstance(sidecars, list):
                kept[self.sidecars_key] = [
                    {**item, self.profile_key: {
                        key: value for key, value in item[self.profile_key].items() if key != self.reason_key
                    }}
                    if isinstance(item, dict) and isinstance(item.get(self.profile_key), dict)
                    else item
                    for item in sidecars
                ]
            normalized = {**normalized, self.details_key: kept}
        return hashlib.sha256(_canonical_json(normalized).encode("utf-8", "surrogatepass")).digest()

    def local(self, raw: str) -> Path:
        """A path the run recorded, read under where its output folder is now."""
        path = Path(raw)
        if self.recorded_output_dir:
            try:
                return self.output_dir / path.relative_to(self.recorded_output_dir)
            except ValueError:
                pass
        return path

    def payload(self, path: Path) -> dict[str, object]:
        if path not in self.payloads:
            payload = load_source_payload(path)
            if payload.get("records_file"):
                payload["records_path"] = str(path.parent / str(payload["records_file"]))
            self.payloads[path] = payload
        return self.payloads[path]

    def row(self, path: Path, pointer: str) -> dict[str, object]:
        payload = self.payload(path)
        return resolve_case_source_row(payload, source_command=str(payload.get("command") or ""), source_pointer=pointer)

    def iter_rows(self, path: Path, collection: str) -> Iterator[tuple[int, object]]:
        payload = self.payload(path)
        if payload.get("command") == "artifacts" and payload.get("records_path"):
            yield from enumerate(iter_payload_records(payload))
            return
        rows = payload.get(collection)
        yield from enumerate(rows if isinstance(rows, list) else [])

    def identity(
        self, row: object, suffix: list[str] | None = None, *, like: object = None,
    ) -> str:
        """Comparable parent and optional nested row, with documented legacy differences."""
        if like is not None:
            row = _without_keys_added_since(row, like)
        normalized = self.normalized(row)
        if suffix:
            value = resolve_pointer_tokens(row, suffix)
            if not isinstance(value, dict):
                raise CaseBookmarkError("artifact bookmark pointer must resolve to a JSON object row")
            event_details = (
                isinstance(row, Mapping)
                and str(row.get("artifact_type") or "").startswith("eventlog-")
                and suffix[0] == "details"
            )
            if event_details and len(suffix) > 1 and _event_payload_field(suffix[1]):
                nested = value
            else:
                if suffix == ["details"]:
                    artifact_type = row.get("artifact_type") if isinstance(row, Mapping) else None
                    value = _without_engine_provenance({"artifact_type": artifact_type, "details": value})["details"]
                nested = self._normalize(value, event_details=event_details and len(suffix) == 1)
            # WHY: Different events can contain identical EventData. A nested verdict belongs to its parent row.
            normalized = [normalized, nested]
        return _canonical_json(normalized)

    def _normalize(self, value: object, *, event_details: bool = False) -> object:
        if isinstance(value, str):
            for prefix, token in self.replacements:
                value = value.replace(prefix, token)
            return value
        if isinstance(value, Mapping):
            value = _digest_identity(value)
            copy_times = value.get("time_origin") == "acquisition-copy"
            event_row = str(value.get("artifact_type") or "").startswith("eventlog-")
            result = {}
            for key, item in value.items():
                # WHY: EventData is literal evidence, even when a field looks like a derived ID or scan path.
                if event_details and _event_payload_field(str(key)):
                    result[key] = item
                elif not _location_bound(str(key), copy_times):
                    result[self._normalize(key)] = self._normalize(item, event_details=event_row and key == "details")
            return result
        if isinstance(value, list):
            return [self._normalize(item) for item in value]
        return value


# Row fields that differ between two copies of the same selection: digests the
# parsers derive over row text that includes absolute paths, and the host
# file times of the acquisition copy (icat/copy writes new ones).
DERIVED_DIGEST_KEY_RE = re.compile(r"^(artifact_id|source_row_hashes|source_rows_head_hash)$|manifest_(hash|sha256)$")
COPY_TIME_KEYS = frozenset({"source_file_atime", "source_file_ctime", "source_file_mtime"})
DIGEST_ALGORITHMS = frozenset({"md5", "sha1", "sha256"})
SQLITE_SNAPSHOT_PROFILE = "sqlite-working-snapshot-v1"
# WHY: older EVTX rows omit these diagnostics. When both runs record them they must agree.
_LEGACY_EVTX_TIME = "evtx_legacy_display_timestamp"
ADDED_PROVENANCE_DETAIL_KEYS = frozenset(
    {
        "timestamp_source", "evtx_binxml_status", "evtx_channel_hint_source", _LEGACY_EVTX_TIME,
        "record_header_filetime", "timestamp_filetime",
    }
)
EVENT_ROW_TYPES = frozenset({"eventlog-event", "eventlog-detection"})
EXPORT_SOURCE_FORMATS = frozenset({"json", "jsonl", "ndjson", "csv"})
# WHY: the XML parser's raw_preview serializes the event element (Event, System, then Provider as its first
# child), so the GUID proof reads only the source record's own Provider.
_XML_SYSTEM_PROVIDER = re.compile(
    r"\s*<(?:[\w.-]+:)?Event\b[^>]*>\s*<(?:[\w.-]+:)?System\b[^>]*>\s*<(?:[\w.-]+:)?Provider\b([^>]*)>"
)
_XML_GUID_ATTRIBUTE = re.compile(r'\sGuid="([^"]*)"')
_SHA256 = re.compile(r"[0-9a-f]{64}")
# WHY: every details key _without_keys_added_since can drop from a row identity (it also drops a poster's reason).
_COMPARISON_DETAIL_KEYS = ADDED_PROVENANCE_DETAIL_KEYS | {"provider_guid"}


def _canonical_json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _event_payload_field(key: str) -> bool:
    return key in ("data", "event_data", "evtx_binxml", "binxml_system_fields") or key.startswith(
        ("event_data_", "binxml_event_data_", "binxml_user_data_")
    )


def _location_bound(key: str, copy_times: bool) -> bool:
    if DERIVED_DIGEST_KEY_RE.search(key) or key in COPY_TIME_KEYS:
        return True
    return copy_times and key in ("modified_at", "modified_epoch")


def _digest_identity(value: Mapping[str, object]) -> Mapping[str, object]:
    """``value`` as row identity sees it: a digest map by its SHA-256, a SQLite snapshot
    provenance without the copy digests that restate its database file's SHA-256."""
    # WHY: Newer collectors add MD5/SHA-1 beside a SHA-256 and copy digests to snapshot provenance; they hash
    # the same bytes, so a replay of the same evidence must still match rows recorded before they existed.
    if value.get("sha256") and set(value) <= DIGEST_ALGORITHMS:
        return {"sha256": value["sha256"]}
    if value.get("profile_version") == SQLITE_SNAPSHOT_PROFILE and "database_hashes" in value:
        return {key: item for key, item in value.items() if key != "database_hashes"}
    return value


def _without_keys_added_since(row: object, original: object) -> object:
    """Ignore only documented diagnostics that the original run did not record."""
    if not isinstance(row, Mapping):
        return row
    details = row.get("details")
    if not isinstance(details, Mapping):
        return row
    before = original.get("details") if isinstance(original, Mapping) else None
    before = before if isinstance(before, Mapping) else {}
    added = {key for key in ADDED_PROVENANCE_DETAIL_KEYS if key in details and key not in before}
    if "provider_guid" not in before and row.get("artifact_type") in EVENT_ROW_TYPES and _proven_export_guid(details):
        added.add("provider_guid")
    if added:
        details = {key: value for key, value in details.items() if key not in added}
    if row.get("artifact_type") in ("media-video", "media-audio"):
        details = _without_added_poster_reasons(details, before)
    return row if details is row.get("details") else {**row, "details": details}


def _legacy_display_form(row: object) -> object | None:
    """The display-time comparison :func:`_legacy_evtx_comparison` builds from ``row`` for any original
    that showed the legacy time: that branch reads only ``row``. Its other branch changes only
    ``timestamp_source``, which :meth:`_Rows.comparison_digest` drops."""
    if not isinstance(row, Mapping) or row.get("artifact_type") not in EVENT_ROW_TYPES:
        return None
    details = row.get("details")
    legacy_time = details.get(_LEGACY_EVTX_TIME) if isinstance(details, Mapping) else None
    if not isinstance(legacy_time, str) or not legacy_time:
        return None
    legacy = _legacy_evtx_comparison(row, {"artifact_type": row["artifact_type"], "details": {"timestamp": legacy_time}})
    return legacy[0] if legacy else None


def _proven_export_guid(details: Mapping) -> bool:
    """Older export rows lacked the promoted ProviderGuid. For JSON/CSV the one retained source payload
    (``data`` in full rows, ``event_data`` in triage rows), complete, must hold exactly that value; for XML
    the serialized event in ``raw_preview`` (full rows only) must carry it on System/Provider."""
    guid = details.get("provider_guid")
    if not isinstance(guid, str) or not guid:
        return False
    if details.get("source_format") == "xml":
        provider = _XML_SYSTEM_PROVIDER.match(str(details.get("raw_preview") or ""))
        return bool(provider) and _XML_GUID_ATTRIBUTE.findall(provider.group(1)) == [guid]
    if details.get("source_format") not in EXPORT_SOURCE_FORMATS:
        return False
    if any(details.get(flag) for flag in ("provider_guid_truncated", "event_data_truncated", "event_data_truncated_fields")):
        return False
    payloads = [details[key] for key in ("data", "event_data") if key in details]
    if len(payloads) != 1 or not isinstance(payloads[0], Mapping):
        return False
    columns = [value for key, value in payloads[0].items() if re.sub(r"[^a-z0-9]", "", str(key).lower()) == "providerguid"]
    return columns == [guid]


def _legacy_evtx_comparison(
    row: object, original: Mapping[str, object],
) -> tuple[Mapping[str, object], str] | None:
    """Reconstruct prior display or provenance fields for the same EVTX bytes."""
    if not isinstance(row, Mapping) or row.get("artifact_type") != original.get("artifact_type"):
        return None
    details, before = row.get("details"), original.get("details")
    if not isinstance(details, Mapping) or not isinstance(before, Mapping):
        return None
    if details.get("timestamp_source") != "record-header" or type(details.get("evtx_record_offset")) is not int:
        return None
    # WHY: old EVTX decoding labeled header fallback as System time without a typed TimeCreated.
    source_only = details.get("evtx_binxml_status") == "decoded" and before.get("timestamp_source") == "System/TimeCreated"
    legacy_time = details.get(_LEGACY_EVTX_TIME)
    if not source_only and (
        not isinstance(legacy_time, str) or not legacy_time
        or _LEGACY_EVTX_TIME in before or before.get("timestamp") != legacy_time
    ):
        return None
    if row["artifact_type"] == "eventlog-event":
        digest = details.get("evtx_record_sha256")
        if type(details.get("evtx_record_size")) is not int:
            return None
    elif row["artifact_type"] == "eventlog-detection":
        # WHY: legacy EVTX detections pin bytes by source digest and offset, not record digest.
        hashes = details.get("source_hashes")
        digest = hashes.get("sha256") if isinstance(hashes, Mapping) else None
    else:
        return None
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        return None
    if source_only:
        legacy_details = {**details, "timestamp_source": "System/TimeCreated"}
        return {**row, "details": legacy_details}, "same-evtx-record-provenance-corrected"
    legacy_details = {key: value for key, value in details.items() if key != _LEGACY_EVTX_TIME}
    legacy_details["timestamp"] = legacy_time
    if "event_created_at" in details:
        legacy_details["event_created_at"] = legacy_time
        profile_key = "event_semantics_profile"
        profile = details.get(profile_key)
        fields = profile.get("source_field_values") if isinstance(profile, Mapping) else None
        if (
            isinstance(fields, Mapping) and "event_created_at" in fields
            and fields["event_created_at"] == details["event_created_at"]
        ):
            # WHY: the analyst pivot repeats the normalized timestamp for some EVTX event types.
            legacy_details[profile_key] = {
                **profile, "source_field_values": {**fields, "event_created_at": legacy_time},
            }
    manifest_key = "evtx_report_citation_manifest"
    manifest = details.get(manifest_key)
    identity = manifest.get("row_identity") if isinstance(manifest, Mapping) else None
    display_time = details.get("timestamp")
    if isinstance(display_time, str) and isinstance(identity, Mapping) and identity.get("timestamp") == display_time:
        # WHY: full-detail citations repeat the timestamp; only the comparison copy may change.
        legacy_details[manifest_key] = {**manifest, "row_identity": {**identity, "timestamp": legacy_time}}
    # WHY: whole-row equality still requires the digest and byte locator to agree.
    return {**row, "details": legacy_details}, "same-evtx-record-display-time-corrected"


def _without_added_poster_reasons(details: Mapping, before: Mapping) -> Mapping:
    # WHY: older posters lack the limit diagnostic; existing paths, order and evidence digests must match.
    sidecars = details.get("preview_sidecars")
    previous = before.get("preview_sidecars")
    if not isinstance(sidecars, list) or not isinstance(previous, list) or len(sidecars) != len(previous):
        return details
    normalized = None
    for index, (current, old) in enumerate(zip(sidecars, previous, strict=True)):
        if not isinstance(current, Mapping) or not isinstance(old, Mapping):
            continue
        profile, old_profile = current.get("image_profile"), old.get("image_profile")
        if isinstance(profile, Mapping) and isinstance(old_profile, Mapping) and "reason" in profile and "reason" not in old_profile:
            if normalized is None:
                normalized = list(sidecars)
            normalized[index] = {**current, "image_profile": {key: item for key, item in profile.items() if key != "reason"}}
    return details if normalized is None else {**details, "preview_sidecars": normalized}


def _without_engine_provenance(row: object) -> object:
    """``row`` without the keys of its ``details`` naming the engine that decoded it (another
    installation may run the other engine): provenance, not content, left out where artifact ids
    leave it out. Evidence values nested deeper (EventData names) keep counting."""
    details = evidence_details(row) if isinstance(row, Mapping) and "details" in row else None
    if not isinstance(details, Mapping):
        return row
    kept = {key: value for key, value in details.items() if not str(key).startswith(ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES)}
    return {**row, "details": kept}


def carry_review_decisions(
    *,
    original_output: Path,
    recorded_output_dir: str,
    recorded_root: str,
    replay_output: Path,
    replay_summary: Mapping[str, object],
) -> dict[str, object]:
    """Carry the original run's review decisions into the replay and write the record.

    ``original_output`` is where the audited run's folder is now (the audit's
    folder); ``recorded_output_dir``/``recorded_root`` are the output folder and
    scan root the audit recorded."""
    original = _Rows(original_output, recorded_output_dir, recorded_root)
    replay = _Rows(replay_output, str(replay_output), str(replay_summary.get("scan_scope_root") or replay_summary.get("root") or ""))
    replay_outputs = replay_summary.get("outputs") if isinstance(replay_summary.get("outputs"), Mapping) else {}
    original_outputs = _original_outputs(original_output)
    marks = _carry_case_db_marks(original, replay, original_outputs, replay_outputs, replay_output)
    original.forget()
    replay.forget()
    bookmarks = _carry_case_bookmarks(original, replay, original_output, replay_output)
    # WHY: carry marks first so the memory events can also identify the replay's starting verdict versions.
    memory = _carry_case_memory(original, replay, original_outputs, replay_outputs, replay_output)
    record = {
        "command": "review-carryover",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "original_output_dir": str(original_output),
        "recorded_output_dir": recorded_output_dir,
        "replay_output_dir": str(replay_output),
        "summary": {"case_db_marks": _counts(marks), "case_bookmarks": _counts(bookmarks), "case_memory": _counts(memory)},
        "case_db_marks": marks,
        "case_bookmarks": bookmarks,
        "case_memory": memory,
    }
    (replay_output / CARRYOVER_FILE_NAME).write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return record


def _counts(entries: list[dict[str, object]]) -> dict[str, int]:
    carried = sum(1 for entry in entries if entry.get("carried"))
    return {"found": len(entries), "carried": carried, "not_carried": len(entries) - carried}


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
    original: _Rows, replay: _Rows, original_path: Path, replay_path: Path, pointer: str, expected: str
) -> tuple[str | None, str]:
    """The reviewed original row: the saved pointer while it still has the saved digest; for a whole-row
    bookmark, otherwise the one row of its collection that has it. Then find that row once in the replay."""
    parts = pointer.split("/", 3)
    if len(parts) < 3 or parts[0]:
        return None, "original-row-stale"
    try:
        int(parts[2])  # WHY: only the array-index spellings a bookmark can be created with name a row identity.
    except ValueError:
        return None, "original-row-stale"
    try:
        try:
            unmoved = source_row_sha256(original.row(original_path, pointer)) == expected
        except CaseBookmarkError:
            unmoved = False  # WHY: the original output lost the saved index; the row digest decides.
        matched: str | None = pointer
        if not unmoved:
            if len(parts) == 4:
                # WHY: a nested digest covers the sub-object only. Another event can hold the same payload,
                # and a nested verdict belongs to its parent row.
                return None, "original-row-stale"
            located = original.digest_index(original_path, parts[1])
            position = located.get(bytes.fromhex(expected), -1) if _SHA256.fullmatch(expected) else -1
            if position == -1:
                return None, "original-row-stale"
            if position is None:
                return None, "original-row-ambiguous"
            matched = f"/{parts[1]}/{position}"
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
        payload = rows.payload(path)
        index = int(pointer.rsplit("/", 1)[1])
        raw = next(iter_payload_records(payload, expand=False, offset=index, limit=1), None)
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


def _carry_case_db_marks(
    original: _Rows,
    replay: _Rows,
    original_outputs: Mapping[str, object],
    replay_outputs: Mapping[str, object],
    replay_output: Path,
) -> list[dict[str, object]]:
    database_path = original.output_dir / CASE_DB_FILE_NAME
    if not database_path.is_file():
        return []
    # WHY: like the notes, the review verdicts are read from a folder the replay cannot write
    # (_open_read_only), and a SQLite DB that still cannot be read is reported, not taken for a run without marks.
    try:
        source = _open_read_only(database_path)
    except sqlite3.Error as exc:
        return [{"citation_id": "", "carried": False, "reason": f"case-db-marks-unreadable: {exc}"}]
    source.row_factory = sqlite3.Row
    translated = {name: str(original.local(str(raw))) for name, raw in original_outputs.items() if raw}
    entries: list[dict[str, object]] = []
    try:
        try:
            rows = source.execute(
                "SELECT case_id, citation_id, target_type, target_id, status, verification_status, tags_json, note, "
                f"include_in_report, reviewer, assignee, priority, due_at, updated_at, {verdict_select_sql(source)} "
                f"FROM review_mark WHERE {ACTIVE_MARK_SQL} ORDER BY id"
            ).fetchall()
        except sqlite3.Error as exc:
            return [{"citation_id": "", "carried": False, "reason": f"case-db-marks-unreadable: {exc}"}]
        if not rows:
            return []
        replay_db = replay_output / CASE_DB_FILE_NAME
        replay_case = run_case_id(replay_output)
        target_db = CaseDatabase(replay_db) if replay_db.is_file() else None
        replay_connection = sqlite3.connect(f"{replay_db.resolve().as_uri()}?mode=ro", uri=True) if target_db else None
        if replay_connection is not None:
            replay_connection.row_factory = sqlite3.Row
        indexes: dict[str, RunLocatorIndex] = {}
        try:
            replay_index = (
                RunLocatorIndex(replay_connection, replay_case, replay_outputs, output_dir=replay_output)
                if replay_connection is not None
                else None
            )
            for row in rows:
                case_id, citation_id, target_type, target_id = (str(value) for value in row[:4])
                entry: dict[str, object] = {
                    "case_id": case_id,
                    "citation_id": citation_id,
                    "target_type": target_type,
                    "target_id": target_id,
                    "note": str(row[7] or ""),
                    "include_in_report": bool(row[8]),
                    "carried": False,
                }
                entries.append(entry)
                if case_id not in indexes:
                    indexes[case_id] = RunLocatorIndex(source, case_id, translated, output_dir=original.output_dir)
                location = indexes[case_id].locate(target_type, target_id)
                cited = location_source(location) if location is not None else None
                if cited is None:
                    entry["reason"] = "original-row-not-citable"
                    continue
                output_name, pointer = cited
                entry["locator"] = dict(location or {})
                if replay_index is None or target_db is None:
                    entry["reason"] = "replay-case-db-missing"
                    continue
                if output_name not in translated or output_name not in replay_outputs:
                    entry["reason"] = f"output-missing: {output_name}"
                    continue
                if location["collection"] == "artifacts" and not _matches_indexed_artifact(
                    source, target_id, original, Path(translated[output_name]), pointer,
                ):
                    entry["reason"] = "original-case-db-row-stale"
                    continue
                new_pointer, how = _find_row(
                    original, replay, Path(translated[output_name]), Path(str(replay_outputs[output_name])), pointer
                )
                if new_pointer is None:
                    entry["reason"] = how
                    continue
                resolved = replay_index.resolve(str(location["collection"]), new_pointer, str(location.get("kind") or ""))
                if resolved is None:
                    entry["reason"] = "replay-row-not-in-case-db"
                    continue
                if location["collection"] == "artifacts" and not _matches_indexed_artifact(
                    replay_connection, resolved[1], replay, Path(str(replay_outputs[output_name])), new_pointer,
                ):
                    entry["reason"] = "replay-case-db-row-stale"
                    continue
                try:
                    tags = json.loads(str(row[6] or "[]"))
                except json.JSONDecodeError:
                    tags = []
                try:
                    target_db.mark_review(
                        case_id=replay_case,
                        target_type=resolved[0],
                        target_id=resolved[1],
                        status=str(row[4] or "unreviewed"),
                        verification_status=str(row[5] or "unverified"),
                        tags=[str(tag) for tag in tags] if isinstance(tags, list) else [],
                        note=str(row[7] or ""),
                        include_in_report=bool(row[8]),
                        reviewer=str(row[9] or ""),
                        assignee=str(row[10] or ""),
                        priority=str(row[11] or "normal"),
                        due_at=str(row[12] or ""),
                        carry_origin=CarriedReviewOrigin(
                            case_id=case_id, citation_id=citation_id, updated_at=str(row["updated_at"] or ""),
                            status_by=str(row["status_by"] or ""), status_at=str(row["status_at"] or ""),
                        ),
                    )
                except CaseDatabaseError as exc:
                    entry["reason"] = f"replay-mark-failed: {exc}"
                    continue
                entry.update(carried=True, match=how, replay_locator=new_pointer, replay_case_id=replay_case)
        finally:
            if replay_connection is not None:
                replay_connection.close()
    finally:
        source.close()
    return entries


def _relink_source(
    original: _Rows,
    replay: _Rows,
    translated: Mapping[str, str],
    replay_outputs: Mapping[str, object],
    replay_index: RunLocatorIndex,
    source: Mapping[str, object],
) -> tuple[MemorySource | None, str]:
    """The replay's source for an original note's cited row (same content), or ``None`` and why."""
    if source.get("target_type") == UNRESOLVED_TARGET:
        return None, "unresolved-before"
    location = {key: str(source.get(key) or "") for key in ("collection", "kind", "locator")}
    cited = location_source(location)
    if cited is None:
        return None, "row-not-citable"
    output_name, pointer = cited
    if output_name not in translated or output_name not in replay_outputs:
        return None, f"output-missing: {output_name}"
    original_path, replay_path = Path(translated[output_name]), Path(str(replay_outputs[output_name]))
    # WHY: the note's own digest names the row it was written on: a rewritten original row is not followed.
    try:
        if source_row_sha256(original.row(original_path, pointer)) != source.get("row_sha256"):
            return None, "original-row-stale"
    except (OSError, CaseBookmarkError) as exc:
        return None, f"original-row-unreadable: {exc}"
    new_pointer, how = _find_row(original, replay, original_path, replay_path, pointer)
    if new_pointer is None:
        return None, how
    resolved = replay_index.resolve(location["collection"], new_pointer, location["kind"])
    if resolved is None:
        return None, "replay-row-not-in-case-db"
    try:
        row = replay.row(replay_path, new_pointer)
    except (OSError, CaseBookmarkError) as exc:
        return None, f"replay-row-unreadable: {exc}"
    return (
        MemorySource(
            collection=location["collection"],
            kind=location["kind"],
            locator=new_pointer,
            target_type=resolved[0],
            target_id=resolved[1],
            row_sha256=source_row_sha256(row),
            event_type=str(source.get("event_type") or ""),
            row_time=str(source.get("row_time") or ""),
        ),
        how,
    )


def _memory_case_ids(
    source: sqlite3.Connection, original: _Rows, outputs: Mapping[str, object]
) -> tuple[set[str], set[str]]:
    """Owners identified by the recorded run, and legacy imports with no provable API job id."""
    recorded = Path(original.recorded_output_dir.replace("\\", "/") or original.output_dir)
    owners: set[str] = set()
    for case_id in (run_case_id(recorded), *legacy_run_case_ids(recorded)):
        if source.execute("SELECT 1 FROM case_record WHERE case_id = ?", (case_id,)).fetchone():
            owners.add(case_id)
            break

    summary_path = str(outputs.get("summary") or "")
    uncertain: set[str] = set()
    if Path(summary_path.replace("\\", "/")) == recorded / RUN_SUMMARY_FILE_NAME:
        # WHY: use the original path spelling (the import provenance), even when replay runs on another OS or from a copy.
        owners.add(f"run-{imported_run_id(summary_path)}")
        for case_id, params_json in source.execute(
            "SELECT case_id, params_json FROM audit_event "
            "WHERE action = ? AND target_type = 'run-summary' AND target_id = ?",
            (RUN_IMPORTED_ACTION, summary_path),
        ):
            try:
                params = json.loads(params_json or "{}")
            except json.JSONDecodeError:
                params = {}
            job_id = params.get("api_run_id") if isinstance(params, Mapping) else None
            if job_id and case_id == f"run-{job_id}":
                owners.add(case_id)
            elif not job_id and re.fullmatch(r"run-[0-9a-f]{12}", case_id):
                # WHY: older imports record what was imported, but an independent case can
                # import the same summary. A generated-looking id alone cannot prove provenance.
                uncertain.add(case_id)
    return owners, uncertain - owners


def _open_read_only(database_path: Path) -> sqlite3.Connection:
    """The original case DB for reading, also from a folder the replay cannot write."""
    uri = database_path.resolve().as_uri()
    connection = sqlite3.connect(f"{uri}?mode=ro", uri=True)
    try:
        connection.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
        return connection
    except sqlite3.OperationalError:
        connection.close()
        # WHY: a WAL-mode SQLite DB in a read-only folder cannot create its -shm file. With no
        # pending -wal content the main file holds every note, so it is read as immutable;
        # otherwise the notes are reported as unreadable instead of being skipped.
        wal = database_path.with_name(database_path.name + "-wal")
        if wal.exists() and wal.stat().st_size:
            raise
        return sqlite3.connect(f"{uri}?mode=ro&immutable=1", uri=True)
    except BaseException:
        # WHY: a file that is not a SQLite DB raises DatabaseError here; an open handle would keep the
        # original evidence folder's case DB locked on Windows after it is reported unreadable.
        connection.close()
        raise


def _carry_case_memory(
    original: _Rows,
    replay: _Rows,
    original_outputs: Mapping[str, object],
    replay_outputs: Mapping[str, object],
    replay_output: Path,
) -> list[dict[str, object]]:
    """Active case-memory notes into the replay's case DB, their cited rows re-linked by content.

    A note keeps its author, kind, text and claim level; the created event names the note it was
    carried from. A cited row found at another locator is re-linked there, one not found stays
    cited as ``unresolved`` (its original locator and digest kept); either way the carried note
    gets a ``source-relinked`` event listing each such row. Closed notes are not carried."""
    database_path = original.output_dir / CASE_DB_FILE_NAME
    if not database_path.is_file():
        return []
    try:
        source = _open_read_only(database_path)
    except sqlite3.Error as exc:
        return [{"citation_id": "", "carried": False, "reason": f"case-memory-unreadable: {exc}"}]
    source.row_factory = sqlite3.Row
    entries: list[dict[str, object]] = []
    found = None
    try:
        if not memory_tables_present(source):
            return []
        owners, uncertain = _memory_case_ids(source, original, original_outputs)
        by_case = {}
        for case_id in sorted(owners | uncertain):
            notes = list_entries(source, case_id, states=("active",))
            if notes:
                by_case[case_id] = notes
        if not by_case:
            return []
        if len(by_case) > 1 or uncertain.intersection(by_case):
            return [
                {"case_id": case_id, "citation_id": note["citation_id"], "carried": False, "reason": "source-case-ambiguous"}
                for case_id, notes in by_case.items() for note in notes
            ]
        # WHY: oldest first, so the replay numbers the carried notes in their original order and their citation provenance stays readable.
        found = next(iter(by_case.values()))
        found.reverse()
        replay_db = replay_output / CASE_DB_FILE_NAME
        if not replay_db.is_file():
            return [{"citation_id": note["citation_id"], "carried": False, "reason": "replay-case-db-missing"} for note in found]
        replay_case = run_case_id(replay_output)
        translated = {name: str(original.local(str(raw))) for name, raw in original_outputs.items() if raw}
        target_db = CaseDatabase(replay_db)
        with target_db.write_transaction() as connection:
            replay_index = RunLocatorIndex(connection, replay_case, replay_outputs, output_dir=replay_output)
            for note in found:
                entry: dict[str, object] = {"citation_id": note["citation_id"], "carried": False}
                entries.append(entry)
                sources: list[MemorySource] = []
                relinked: list[dict[str, object]] = []
                for cited in note["sources"]:  # type: ignore[union-attr]
                    carried, how = _relink_source(original, replay, translated, replay_outputs, replay_index, cited)
                    if carried is None:
                        carried = MemorySource(
                            collection=str(cited["collection"]), kind=str(cited["kind"]), locator=str(cited["locator"]),
                            target_type=UNRESOLVED_TARGET, target_id="", row_sha256=str(cited["row_sha256"]),
                            event_type=str(cited["event_type"]), row_time=str(cited["row_time"]),
                        )
                        relinked.append({"ordinal": cited["ordinal"], "from": cited["locator"], "status": "unresolved", "reason": how})
                    elif carried.locator != cited["locator"]:
                        relinked.append({"ordinal": cited["ordinal"], "from": cited["locator"], "to": carried.locator, "status": "relinked"})
                    sources.append(replace(carried, original_verdict=(str(cited["verdict_status"]), int(cited["verdict_version"]))))
                draft = MemoryDraft(
                    kind=str(note["kind"]), text=str(note["text"]), claim_level=str(note["claim_level"]), sources=sources,
                    valid_from=str(note["valid_from"]), valid_to=str(note["valid_to"]),
                )
                origin = {
                    "carried_from": {
                        "citation_id": note["citation_id"], "created_at": note["created_at"], "database": str(database_path),
                        "replay_verdict_versions": [mark_version(connection, replay_case, s.target_type, s.target_id) for s in sources],
                    },
                }
                connection.execute("SAVEPOINT carry_case_memory")
                try:
                    written = write_entries(
                        connection, replay_case, [draft], author=str(note["author"]),
                        session_ref=str(note["session_ref"]), payloads=[origin],
                    )[0]
                    if relinked:
                        relink_event(connection, replay_case, str(written["citation_id"]), actor="carryover", relinked=relinked)
                except CaseDatabaseError as exc:
                    connection.execute("ROLLBACK TO SAVEPOINT carry_case_memory")
                    connection.execute("RELEASE SAVEPOINT carry_case_memory")
                    entry["reason"] = f"replay-memory-failed: {exc}"
                    continue
                connection.execute("RELEASE SAVEPOINT carry_case_memory")
                entry.update(carried=True, replay_citation_id=written["citation_id"], relinked=relinked)
    except (sqlite3.Error, CaseDatabaseError) as exc:
        # WHY: the replay's SQLite transaction rolled back, so no note was carried; each one is
        # reported so the replay exit status cannot hide withheld case-memory evidence notes.
        if found is None:
            return [{"citation_id": "", "carried": False, "reason": f"case-memory-unreadable: {exc}"}]
        return [{"citation_id": note["citation_id"], "carried": False, "reason": f"replay-memory-failed: {exc}"} for note in found]
    finally:
        source.close()
    return entries


def _carry_case_bookmarks(original: _Rows, replay: _Rows, original_output: Path, replay_output: Path) -> list[dict[str, object]]:
    case_path = original_output / CASE_JSON_FILE_NAME
    if not case_path.is_file():
        return []
    try:
        case_payload = load_case_payload(case_path)
    except (OSError, CaseBookmarkError):
        return []
    replay_case_path = replay_output / CASE_JSON_FILE_NAME
    entries: list[dict[str, object]] = []
    cited = [
        (bookmark, bookmark.get("reference") if isinstance(bookmark.get("reference"), Mapping) else {})
        for bookmark in case_payload.get("bookmarks") or []
        if isinstance(bookmark, Mapping)
    ]
    # WHY: a source's row digest indexes are dropped after the last bookmark that cites that output.
    remaining = Counter(str(reference.get("file") or "") for _, reference in cited)
    searched: dict[str, tuple[Path, Path]] = {}
    for bookmark, reference in cited:
        review = bookmark.get("review") if isinstance(bookmark.get("review"), Mapping) else {}
        entry: dict[str, object] = {
            "bookmark_id": str(bookmark.get("bookmark_id") or ""),
            "note": str(bookmark.get("note") or ""),
            "include_in_report": bool(review.get("include_in_report")),
            "carried": False,
        }
        entries.append(entry)
        raw_file, pointer = str(reference.get("file") or ""), str(reference.get("pointer") or "")
        remaining[raw_file] -= 1
        try:
            if not raw_file or not pointer:
                entry["reason"] = "original-reference-missing"
                continue
            original_path = original.local(raw_file)
            try:
                relative = original_path.relative_to(original_output)
            except ValueError:
                entry["reason"] = "original-source-outside-output"
                continue
            replay_path = replay_output / relative
            # WHY: the saved row digest names the reviewed row. Without it, or when no single row of the
            # original output still has it (the output was rewritten), nobody reviewed a known row.
            expected = str(reference.get("row_sha256") or "")
            if not expected:
                entry["reason"] = "original-row-digest-missing"
                continue
            searched[raw_file] = (original_path, replay_path)
            new_pointer, how = _find_bookmark_row(original, replay, original_path, replay_path, pointer, expected)
            if new_pointer is None:
                entry["reason"] = how
                continue
            try:
                payload = create_or_update_case_payload(
                    replay_case_path,
                    case_id=str(case_payload.get("case_id") or "") or None,
                    title=str(case_payload.get("title") or "") or None,
                    source_path=replay_path,
                    source_pointer=new_pointer,
                    bookmark_id=str(bookmark.get("bookmark_id") or "") or None,
                    tags=[str(tag) for tag in bookmark.get("tags") or []],
                    note=str(bookmark.get("note") or ""),
                    review_status=str(review.get("status") or "unreviewed"),
                    include_in_report=bool(review.get("include_in_report")),
                )
            except (OSError, CaseBookmarkError) as exc:
                entry["reason"] = f"replay-bookmark-failed: {exc}"
                continue
            save_case_payload(replay_case_path, payload)
            entry.update(carried=True, match=how, replay_pointer=new_pointer)
        finally:
            if not remaining[raw_file] and raw_file in searched:
                searched_original, searched_replay = searched.pop(raw_file)
                original.forget(searched_original)
                replay.forget(searched_replay)
    return entries
