from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any

from .evidence_json import decimal_number
from .json_safe import json_default
from .retired_details import without_retired_details
from .stream_digest import update_digests

ARTIFACT_RECORD_SCHEMA = "ArtifactRecordV1"
REQUIRED_ARTIFACT_RECORD_FIELDS = {
    "schema",
    "artifact_id",
    "artifact_family",
    "artifact_type",
    "parser",
    "parser_version",
    "source",
    "confidence",
    "validation_required",
    "commercial_grade_ready",
    "commercial_grade_blockers",
    "legal_limitations",
    "fields",
}
REQUIRED_SOURCE_FIELDS = {"case_id", "source_id", "source_path", "offset", "length", "hashes"}
LEGACY_ADAPTER_VERSION = "legacy-artifact-contract-adapter-v1"
ARTIFACT_RECORD_FIELDS_SOURCE = "details"
# WHY: provenance: these parsers read an export whose device is not at hand, or a browser store, mailbox or APK in part, so their
# rows are to be compared with the source; the rows of other parsers say so themselves (``validation_required``, confidence).
PARTIAL_READING_PARSERS = frozenset(
    {
        "android-apk",
        "android-app-data-export",
        "browser-ai-conversation-storage",
        "browser-ai-usage",
        "browser-history",
        "browser-storage-sensitive-inventory",
        "cloud-export",
        "email-artifacts",
        "macos-browser-history",
        "mobile-export",
    }
)
# WHY: file format: a Shell Link or a shellbag names an item by an ID list that is decoded in part; other rows of these parsers do not.
PARTIAL_READING_TYPES = frozenset(
    {
        "recent-shortcut",
        "recent-shortcut-invalid-content",
        "shell-shortcut",
        "shell-shortcut-invalid-content",
        "shellbag-entry",
    }
)
# WHY: provenance: artifact_id = "artifact-" + sha256(content)[:24] (+ "-N" for the N-th
# identical sibling in one output). Content = family, type, parser, source
# path/offset and the row's details without position/run-volatile keys, so
# inserting or removing another row never changes an id (r3; the r2 scheme
# hashed the row position), without decoder-engine provenance keys (v3;
# v2 hashed them), without the extracted copy's own identity (v4) and without
# the program's statements about the row (v5). See docs/rapidtriage-output-schemas.md.
ARTIFACT_ID_SCHEME = "content-sha256-v5"
"""v5 leaves out the parser version and what only the program says about a row (:func:`without_retired_details`); v4 hashed them."""
ARTIFACT_ID_SCHEME_V4 = "content-sha256-v4"
"""v4 leaves out what only identifies the extracted copy (:func:`without_copy_host_times`); v3 hashed it."""
ARTIFACT_ID_SCHEME_V3 = "content-sha256-v3"
ARTIFACT_ID_SCHEME_V2 = "content-sha256-v2"
ARTIFACT_ID_SCHEMES = (ARTIFACT_ID_SCHEME_V2, ARTIFACT_ID_SCHEME_V3, ARTIFACT_ID_SCHEME_V4, ARTIFACT_ID_SCHEME)
ARTIFACT_ID_VOLATILE_DETAIL_KEYS = frozenset(
    {
        "source_index",
        "row_index",
        "record_index",
        "output_index",
        "artifact_record",
        "generated_at",
        "collected_at",
        "scan_started_at",
        "scan_completed_at",
        "media_scan_provenance",  # WHY: legacy image artifact IDs never included producer metadata
        "duration_ms",
        "elapsed_ms",
    }
)
# Which engine decoded a row (python or a Rust build, see rapidtriage.core.native_engines) is
# provenance, not content: the same evidence gets the same id whichever engine this installation
# runs (both engines produce identical rows otherwise).
ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES = (
    "native_evtx_engine",
    "native_registry_engine",
    "native_mft_engine",
    "native_usn_engine",
    "native_e01_extract_engine",
    "native_memscan_engine",
)


# WHY: an extracted evidence file keeps its modification time only. The run that extracts it creates the copy (a new
# file number, creation time and folder time), and reading it moves its access time, so two runs of one image never
# agree on these.
COPY_HOST_TIME_KEYS: Mapping[str, frozenset[str]] = {
    "webshell_timeline_correlation": frozenset({"source_accessed_at", "source_metadata_changed_at"}),
}
"""Per block of a row's ``details``: the members that hold the access or creation time of the file that was read."""
COPY_HOST_DETAIL_KEYS = frozenset({"profile_modified_at"})
"""Members of ``details`` itself: the time of a user profile folder, which no extraction sets."""
COPY_HOST_FILE_KEYS = frozenset({"st_dev", "st_ino", "st_ctime_ns"})
BROWSER_ROW_BLOCKS = ("history", "downloads")
"""Lists in a browser summary's ``details`` whose rows name the database files they were read from (``sqlite_snapshot``)."""


def without_copy_host_times(details: dict[str, object]) -> dict[str, object]:
    """``details`` without what only identifies the copy that was read; the same object when it has none."""
    if not COPY_HOST_DETAIL_KEYS.isdisjoint(details):
        details = {key: value for key, value in details.items() if key not in COPY_HOST_DETAIL_KEYS}
    for block_name, names in COPY_HOST_TIME_KEYS.items():
        block = details.get(block_name)
        if isinstance(block, Mapping):
            details = {**details, block_name: _without(block, names)}
    for block_name in BROWSER_ROW_BLOCKS:
        rows = details.get(block_name)
        if isinstance(rows, list) and any(isinstance(row, Mapping) and "sqlite_snapshot" in row for row in rows):
            details = {**details, block_name: [_without_copied_files(row) for row in rows]}
    return details


def _without(members: Mapping[str, object], names: frozenset[str]) -> dict[str, object]:
    return {key: value for key, value in members.items() if key not in names}


def _without_copied_files(row: object) -> object:
    snapshot = row.get("sqlite_snapshot") if isinstance(row, Mapping) else None
    files = snapshot.get("files") if isinstance(snapshot, Mapping) else None
    if not isinstance(files, list):
        return row
    kept = [_without(item, COPY_HOST_FILE_KEYS) if isinstance(item, Mapping) else item for item in files]
    return {**row, "sqlite_snapshot": {**snapshot, "files": kept}}


def evidence_details(row: Mapping[str, object]) -> object:
    """Archived image rows may contain a producer dictionary alongside their evidence."""
    details = row.get("details", {})
    if (row.get("artifact_type") in ("media-image", "media-image-unreadable")
            and isinstance(details, Mapping) and "media_scan_provenance" in details):
        return {key: value for key, value in details.items() if key != "media_scan_provenance"}
    return details


class ArtifactIdAllocator:
    """Per-output id allocator: the first row with given content gets the
    plain content id, later identical rows ``-2``, ``-3`` ... in output order
    (deterministic for a deterministic provider). Holds one 96-bit int per
    distinct content (a few tens of MB for hundreds of thousands of rows)."""

    __slots__ = ("_repeats", "_seen")

    def __init__(self) -> None:
        self._seen: set[int] = set()
        self._repeats: dict[int, int] = {}

    def allocate(self, digest: str) -> str:
        base = f"artifact-{digest[:24]}"
        key = int(digest[:24], 16)
        if key not in self._seen:
            self._seen.add(key)
            return base
        occurrence = self._repeats.get(key, 1) + 1
        self._repeats[key] = occurrence
        return f"{base}-{occurrence}"


class ArtifactStoreError(ValueError):
    """Raised when a normalized artifact record cannot be stored safely."""


@dataclass(frozen=True)
class JsonlArtifactWriteResult:
    path: str
    manifest_path: str
    record_count: int
    rejected_count: int
    size_bytes: int
    sha256: str
    errors: list[dict[str, object]] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.path,
            "manifest_path": self.manifest_path,
            "record_count": self.record_count,
            "rejected_count": self.rejected_count,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "errors": self.errors,
        }


class JsonlArtifactStreamWriter:
    """Incrementally write normalized artifact records without buffering a full case in memory."""

    def __init__(
        self,
        *,
        output_path: Path,
        manifest_path: Path | None = None,
        reject_invalid: bool = True,
    ) -> None:
        self.output_path = output_path.expanduser().resolve()
        self.manifest_path = (
            manifest_path or self.output_path.with_suffix(self.output_path.suffix + ".manifest.json")
        ).expanduser().resolve()
        self.reject_invalid = reject_invalid
        self.record_count = 0
        self.rejected_count = 0
        self.errors: list[dict[str, object]] = []
        self._record_index = 0
        self._handle: IO[str] | None = None
        self._closed = False

    def __enter__(self) -> JsonlArtifactStreamWriter:
        self.open()
        return self

    def __exit__(self, _exc_type: object, _exc: object, _traceback: object) -> None:
        if not self._closed and self._handle is not None:
            self._handle.close()

    def open(self) -> None:
        if self._handle is not None:
            return
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.output_path.open("w", encoding="utf-8", errors="backslashreplace")

    def write(self, record: Mapping[str, object]) -> None:
        if self._closed:
            raise ArtifactStoreError("cannot write to a closed artifact stream")
        if self._handle is None:
            self.open()
        self._record_index += 1
        validation_errors = validate_artifact_record(record)
        if validation_errors:
            self.rejected_count += 1
            self.errors.append(
                {
                    "record_index": self._record_index,
                    "errors": validation_errors,
                    "artifact_id": str(record.get("artifact_id") or ""),
                }
            )
            if self.reject_invalid:
                return
        assert self._handle is not None
        self._handle.write(
            json.dumps(dict(record), ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=json_default)
        )
        self._handle.write("\n")
        self.record_count += 1

    def close(self) -> JsonlArtifactWriteResult:
        if self._closed:
            return build_jsonl_artifact_write_result(
                output_path=self.output_path,
                manifest_path=self.manifest_path,
                record_count=self.record_count,
                rejected_count=self.rejected_count,
                errors=self.errors,
            )
        if self._handle is None:
            self.open()
        assert self._handle is not None
        self._handle.close()
        self._closed = True
        return write_jsonl_artifact_manifest(
            output_path=self.output_path,
            manifest_path=self.manifest_path,
            record_count=self.record_count,
            rejected_count=self.rejected_count,
            errors=self.errors,
        )


def write_jsonl_artifacts(
    records: Iterable[Mapping[str, object]],
    *,
    output_path: Path,
    manifest_path: Path | None = None,
    reject_invalid: bool = True,
) -> JsonlArtifactWriteResult:
    with JsonlArtifactStreamWriter(
        output_path=output_path,
        manifest_path=manifest_path,
        reject_invalid=reject_invalid,
    ) as writer:
        for record in records:
            writer.write(record)
        return writer.close()


def build_jsonl_artifact_write_result(
    *,
    output_path: Path,
    manifest_path: Path,
    record_count: int,
    rejected_count: int,
    errors: list[dict[str, object]],
) -> JsonlArtifactWriteResult:
    digest = sha256_file(output_path)
    size = output_path.stat().st_size
    return JsonlArtifactWriteResult(
        path=str(output_path),
        manifest_path=str(manifest_path),
        record_count=record_count,
        rejected_count=rejected_count,
        size_bytes=size,
        sha256=digest,
        errors=errors,
    )


def write_jsonl_artifact_manifest(
    *,
    output_path: Path,
    manifest_path: Path,
    record_count: int,
    rejected_count: int,
    errors: list[dict[str, object]],
) -> JsonlArtifactWriteResult:
    result = build_jsonl_artifact_write_result(
        output_path=output_path,
        manifest_path=manifest_path,
        record_count=record_count,
        rejected_count=rejected_count,
        errors=errors,
    )
    manifest = {
        "command": "jsonl-artifact-store",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "schema": ARTIFACT_RECORD_SCHEMA,
        "path": str(output_path),
        "record_count": result.record_count,
        "rejected_count": result.rejected_count,
        "size_bytes": result.size_bytes,
        "sha256": result.sha256,
        "streaming_safe": True,
        "storage_role": "worker-jsonl-staging-before-parquet",
        "errors": errors[:100],
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2, default=json_default) + "\n", encoding="utf-8", errors="backslashreplace")
    return result


def validate_artifact_record(record: Mapping[str, object]) -> list[str]:
    errors: list[str] = []
    missing = sorted(field for field in REQUIRED_ARTIFACT_RECORD_FIELDS if field not in record)
    errors.extend(f"missing-field:{field}" for field in missing)
    if record.get("schema") != ARTIFACT_RECORD_SCHEMA:
        errors.append("schema-must-be-ArtifactRecordV1")
    source = record.get("source")
    if not isinstance(source, Mapping):
        errors.append("source-must-be-object")
    else:
        source_missing = sorted(field for field in REQUIRED_SOURCE_FIELDS if field not in source)
        errors.extend(f"source-missing-field:{field}" for field in source_missing)
    confidence = record.get("confidence")
    if not isinstance(confidence, (int, float)) or not 0 <= float(confidence) <= 1:
        errors.append("confidence-must-be-0-to-1")
    for boolean_field in ("validation_required", "commercial_grade_ready"):
        if boolean_field in record and not isinstance(record.get(boolean_field), bool):
            errors.append(f"{boolean_field}-must-be-boolean")
    for list_field in ("commercial_grade_blockers", "legal_limitations"):
        if list_field in record and not isinstance(record.get(list_field), list):
            errors.append(f"{list_field}-must-be-list")
    if "fields" in record and not isinstance(record.get("fields"), Mapping):
        errors.append("fields-must-be-object")
    return errors


def build_artifact_record_v1_from_legacy(
    row: Mapping[str, object],
    *,
    kind: str,
    provider_name: str,
    root: str | Path,
    index: int,
    case_id: str = "standalone-artifacts",
    source_id: str | None = None,
    include_fields: bool = True,
    id_allocator: ArtifactIdAllocator | None = None,
) -> dict[str, object]:
    """Adapt existing collector rows into the normalized ArtifactRecordV1 contract.

    Legacy collectors still return compact rows for backwards compatibility. This adapter
    gives search/review/report/columnar layers a stable contract without rewriting every
    parser at once.

    With ``include_fields=False`` the record is the normalized *envelope*
    only: ``fields`` (which embeds a full copy of ``details``) is omitted and
    ``fields_source: "details"`` marks that ``artifact_record_with_fields``
    rebuilds it from the row. Run outputs store envelopes so each record is
    serialized once (run-pipeline-mitigations §7 I10).
    """
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    artifact_type = str(row.get("artifact_type") or kind or "artifact")
    path = str(row.get("path") or details.get("source_path") or details.get("path") or root)
    source = build_artifact_source(details, root=root, path=path, case_id=case_id, source_id=source_id or kind)
    parser = str(details.get("parser") or provider_name or kind or "rapidtriage")
    parser_version = str(details.get("parser_version") or details.get("profile_version") or LEGACY_ADAPTER_VERSION)
    confidence = normalized_contract_confidence(row, details)
    blockers = normalized_string_list(details.get("commercial_grade_blockers") or [])
    legal_limitations = normalized_string_list(
        details.get("legal_limitations")
        or details.get("not_proof_of")
        or details.get("privacy_legal_warning")
        or details.get("limitation")
        or []
    )
    validation_required = normalized_bool(
        details.get("validation_required"),
        default=bool(blockers)
        or confidence < 0.99
        or details.get("parser") in PARTIAL_READING_PARSERS
        or artifact_type in PARTIAL_READING_TYPES,
    )
    commercial_ready = normalized_bool(
        details.get("commercial_grade_ready"),
        default=False,
    )
    record_core: dict[str, object] = {
        "schema": ARTIFACT_RECORD_SCHEMA,
        "artifact_family": str(kind or artifact_type),
        "artifact_type": artifact_type,
        "parser": parser,
        "parser_version": parser_version,
        "source": source,
        "confidence": confidence,
        "validation_required": validation_required,
        "commercial_grade_ready": commercial_ready,
        "commercial_grade_blockers": blockers,
        "legal_limitations": legal_limitations,
    }
    record_core["artifact_id"] = stable_artifact_id(record_core, details=details, allocator=id_allocator)
    if include_fields:
        record_core["fields"] = build_artifact_record_fields(
            row,
            details,
            artifact_type=artifact_type,
            provider_name=provider_name,
            path=path,
            validation_required=validation_required,
        )
    else:
        record_core["fields_source"] = ARTIFACT_RECORD_FIELDS_SOURCE
    return record_core


def build_artifact_record_fields(
    row: Mapping[str, object],
    details: Mapping[str, object],
    *,
    artifact_type: str,
    provider_name: str,
    path: str,
    validation_required: bool,
) -> dict[str, object]:
    """ArtifactRecordV1 ``fields``: a deterministic function of the legacy row."""
    return {
        "legacy_provider": str(row.get("provider") or provider_name),
        "legacy_supported": bool(row.get("supported", True)),
        "legacy_path": path,
        "details": dict(details),
        "review_contract": {
            "default_status": "unreviewed",
            "source_viewer_required": True,
            "include_in_report_allowed": not validation_required,
        },
        "gui_contract": {
            "primary_tab": "artifacts",
            "source_viewer": artifact_source_viewer(artifact_type, details),
            "filter_terms": artifact_filter_terms(artifact_type, details),
        },
    }


def artifact_record_with_fields(row: Mapping[str, object]) -> dict[str, object] | None:
    """Return the row's full ArtifactRecordV1, rebuilding ``fields`` from ``details``.

    Run outputs store the envelope only (``fields_source: "details"``);
    consumers that need ``fields`` (columnar sidecar, case DB import) call
    this on a profile-expanded row. Rows that still embed ``fields`` are
    returned as-is. Returns ``None`` when the row has no ArtifactRecordV1.
    """
    record = row.get("artifact_record")
    if not isinstance(record, Mapping) or record.get("schema") != ARTIFACT_RECORD_SCHEMA:
        return None
    if "fields" in record:
        return dict(record)
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    source = record.get("source") if isinstance(record.get("source"), Mapping) else {}
    artifact_type = str(record.get("artifact_type") or row.get("artifact_type") or "artifact")
    path = str(row.get("path") or details.get("source_path") or details.get("path") or source.get("source_path") or "")
    rebuilt = {key: value for key, value in record.items() if key != "fields_source"}
    rebuilt["fields"] = build_artifact_record_fields(
        row,
        details,
        artifact_type=artifact_type,
        provider_name=str(row.get("provider") or ""),
        path=path,
        validation_required=bool(record.get("validation_required")),
    )
    return rebuilt


def attach_artifact_record_contracts(
    payload: Mapping[str, object],
    *,
    kind: str,
    root: str | Path,
    case_id: str = "standalone-artifacts",
    include_fields: bool = True,
) -> dict[str, object]:
    """Attach an ArtifactRecordV1 to every row and summarize contract validity.

    Validation always runs on the complete record (with ``fields``);
    ``include_fields=False`` then stores the envelope only.
    """
    provider = payload.get("provider") if isinstance(payload.get("provider"), Mapping) else {}
    provider_name = str(provider.get("name") or kind)
    rows = payload.get("artifacts") if isinstance(payload.get("artifacts"), list) else []
    adapted_rows: list[object] = []
    valid_count = 0
    invalid_count = 0
    contract_errors: list[dict[str, object]] = []
    id_allocator = ArtifactIdAllocator()
    for index, row in enumerate(rows, start=1):
        adapted, errors = adapt_artifact_row(
            row,
            index=index,
            kind=kind,
            provider_name=provider_name,
            root=root,
            case_id=case_id,
            include_fields=include_fields,
            id_allocator=id_allocator,
        )
        adapted_rows.append(adapted)
        if errors is None:
            valid_count += 1
        else:
            invalid_count += 1
            contract_errors.append(errors)
    result = dict(payload)
    result["artifacts"] = adapted_rows
    result["artifact_record_contract"] = artifact_record_contract_summary(
        record_count=len(rows),
        valid_count=valid_count,
        invalid_count=invalid_count,
        errors=contract_errors,
    )
    summary = dict(result.get("summary")) if isinstance(result.get("summary"), Mapping) else {}
    summary["artifact_record_contract_valid_count"] = valid_count
    summary["artifact_record_contract_invalid_count"] = invalid_count
    result["summary"] = summary
    return result


def adapt_artifact_row(
    row: object,
    *,
    index: int,
    kind: str,
    provider_name: str,
    root: str | Path,
    case_id: str = "standalone-artifacts",
    include_fields: bool = True,
    id_allocator: ArtifactIdAllocator | None = None,
) -> tuple[object, dict[str, object] | None]:
    """Attach the ArtifactRecordV1 (or envelope) to one row.

    Returns ``(row, contract_error)``; ``contract_error`` is ``None`` when the
    full record validates. Used per row by streaming collection.
    """
    if not isinstance(row, Mapping):
        return row, {"index": index, "errors": ["artifact-row-must-be-object"]}
    artifact_record = build_artifact_record_v1_from_legacy(
        row,
        kind=kind,
        provider_name=provider_name,
        root=root,
        index=index,
        case_id=case_id,
        source_id=kind,
        include_fields=include_fields,
        id_allocator=id_allocator,
    )
    # WHY: a stored artifact envelope lacks only ``fields``, an object that its readers rebuild from the row.
    errors = validate_artifact_record(artifact_record if include_fields else {**artifact_record, "fields": {}})
    adapted = dict(row)
    adapted["artifact_record"] = artifact_record
    if errors:
        return adapted, {"index": index, "errors": errors, "artifact_type": row.get("artifact_type")}
    return adapted, None


def artifact_record_contract_summary(
    *,
    record_count: int,
    valid_count: int,
    invalid_count: int,
    errors: list[dict[str, object]],
) -> dict[str, object]:
    return {
        "profile_version": "artifact-output-contract-v1",
        "schema": ARTIFACT_RECORD_SCHEMA,
        "adapter_version": LEGACY_ADAPTER_VERSION,
        "artifact_id_scheme": ARTIFACT_ID_SCHEME,
        "record_count": record_count,
        "valid_count": valid_count,
        "invalid_count": invalid_count,
        "gui_usable": invalid_count == 0,
        "errors": errors[:100],
    }


def build_artifact_source(
    details: Mapping[str, object],
    *,
    root: str | Path,
    path: str,
    case_id: str,
    source_id: str,
) -> dict[str, object]:
    return {
        "case_id": str(case_id),
        "source_id": str(source_id),
        "source_path": str(details.get("source_path") or path or root),
        "offset": normalized_optional_int(first_present(details, "offset", "source_offset")),
        "length": normalized_optional_int(first_present(details, "length", "size", "size_bytes")),
        "hashes": normalized_hashes(details),
    }


def normalized_contract_confidence(row: Mapping[str, object], details: Mapping[str, object]) -> float:
    for value in (
        row.get("confidence"),
        details.get("parser_confidence"),
        details.get("confidence"),
        details.get("reportability_score"),
    ):
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return min(1.0, max(0.0, float(value)))
    return 1.0 if bool(row.get("supported", True)) else 0.4


def normalized_bool(value: object, *, default: bool) -> bool:
    if isinstance(value, bool):
        return value
    return default


def normalized_optional_int(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, float) and value >= 0 and value.is_integer():
        return int(value)
    return decimal_number(value.strip()) if isinstance(value, str) else None


def first_present(details: Mapping[str, object], *keys: str) -> object:
    for key in keys:
        if key in details and details[key] is not None:
            return details[key]
    return None


def normalized_hashes(details: Mapping[str, object]) -> dict[str, str]:
    hashes = details.get("hashes")
    if isinstance(hashes, Mapping):
        return {str(key): str(value) for key, value in hashes.items() if value}
    output: dict[str, str] = {}
    for key in ("md5", "sha1", "sha256", "source_sha256", "file_sha256"):
        value = details.get(key)
        if value:
            output[key.replace("source_", "").replace("file_", "")] = str(value)
    return output


def normalized_string_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, Mapping):
        return [json.dumps(dict(value), ensure_ascii=False, sort_keys=True)]
    if isinstance(value, Iterable) and not isinstance(value, (bytes, bytearray)):
        return [str(item) for item in value if str(item)]
    return [str(value)] if str(value) else []


def artifact_source_viewer(artifact_type: str, details: Mapping[str, object]) -> str:
    haystack = " ".join([artifact_type, " ".join(str(key) for key in details.keys())]).lower()
    if any(token in haystack for token in ("sqlite", "database", "edb", "ese")):
        return "sqlite-db-viewer"
    if any(token in haystack for token in ("eventlog", "evtx", "etl")):
        return "eventlog-viewer"
    if any(token in haystack for token in ("registry", "shellbag", "sam", "ntuser", "usrclass")):
        return "registry-viewer"
    if any(token in haystack for token in ("image", "video", "audio", "media")):
        return "media-viewer"
    if any(token in haystack for token in ("email", "mail", "mbox", "eml")):
        return "email-viewer"
    return "source-viewer"


def artifact_filter_terms(artifact_type: str, details: Mapping[str, object]) -> list[str]:
    terms = {artifact_type}
    for key in ("parser", "service", "browser", "provider", "app", "tool"):
        value = details.get(key)
        if value:
            terms.add(str(value))
    return sorted(terms)


def artifact_content_digest(
    record_core: Mapping[str, Any],
    details: Mapping[str, object] | None = None,
    *,
    scheme: str = ARTIFACT_ID_SCHEME,
) -> str:
    """sha256 over the row content that identifies it (no row position). ``scheme``
    ``content-sha256-v4`` keeps the parser version and the program's statements about the row
    (ids written before v5), ``content-sha256-v3`` also the host times of an extracted copy (ids written before v4),
    ``content-sha256-v2`` also the decoder-engine provenance keys (ids written before v3)."""
    keep_engine_keys = scheme == ARTIFACT_ID_SCHEME_V2
    source = record_core.get("source") if isinstance(record_core.get("source"), Mapping) else {}
    stable_details = {
        str(key): value
        for key, value in (details or {}).items()
        if str(key) not in ARTIFACT_ID_VOLATILE_DETAIL_KEYS
        and (keep_engine_keys or not str(key).startswith(ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES))
    }
    if scheme in (ARTIFACT_ID_SCHEME, ARTIFACT_ID_SCHEME_V4):
        stable_details = without_copy_host_times(stable_details)
    if scheme == ARTIFACT_ID_SCHEME:
        stable_details = without_retired_details(stable_details)
    material = {
        "family": record_core.get("artifact_family"),
        "type": record_core.get("artifact_type"),
        "parser": record_core.get("parser"),
        "source_path": source.get("source_path"),
        "offset": source.get("offset"),
        "details": stable_details,
    }
    encoded = json.dumps(material, ensure_ascii=False, sort_keys=True, default=json_default, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8", "backslashreplace")).hexdigest()


def stable_artifact_id(
    record_core: Mapping[str, Any],
    *,
    details: Mapping[str, object] | None = None,
    allocator: ArtifactIdAllocator | None = None,
) -> str:
    """Content-derived id (``ARTIFACT_ID_SCHEME``); ``allocator`` adds the
    ``-N`` suffix for repeated identical content within one output."""
    digest = artifact_content_digest(record_core, details)
    if allocator is None:
        return f"artifact-{digest[:24]}"
    return allocator.allocate(digest)


def rekey_artifact_ids(rows: Iterable[Mapping[str, object]]) -> Iterator[dict[str, object]]:
    """Per stored row of one output (in output order), its id under each scheme.

    ``rows`` are profile-expanded rows of one per-kind output (``iter_artifact_output_rows``).
    Yields ``row_index``, ``stored_artifact_id``, the ``content-sha256-v2``, ``-v3``, ``-v4`` and
    ``-v5`` ids (``-N`` suffixes replayed per scheme) and ``stored_matches``: the
    schemes whose id equals the stored one. Rows without an ArtifactRecordV1 are skipped."""
    allocators = {scheme: ArtifactIdAllocator() for scheme in ARTIFACT_ID_SCHEMES}
    for index, row in enumerate(rows):
        record = row.get("artifact_record")
        if not isinstance(record, Mapping):
            continue
        details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
        stored = str(record.get("artifact_id") or "")
        ids = {
            scheme: allocator.allocate(artifact_content_digest(record, details, scheme=scheme))
            for scheme, allocator in allocators.items()
        }
        yield {
            "row_index": index,
            "stored_artifact_id": stored,
            **ids,
            "stored_matches": [scheme for scheme, value in ids.items() if value == stored],
        }


def read_jsonl_artifacts(path: Path) -> Iterable[dict[str, object]]:
    with path.expanduser().resolve().open("r", encoding="utf-8") as handle:
        for line_number, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            payload = json.loads(line)
            if not isinstance(payload, dict):
                raise ArtifactStoreError(f"line {line_number} is not a JSON object")
            yield payload


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        update_digests(handle, digest)
    return digest.hexdigest()
