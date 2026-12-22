"""Rows from CSV and JSON exports of $MFT and $UsnJrnl parsers."""

from __future__ import annotations

import csv
import errno
import io
import json
from collections.abc import Generator, Iterable, Mapping
from contextlib import closing
from pathlib import Path
from typing import BinaryIO

from ....core import collection_index
from ....core.models import ArtifactRecord
from .constants import NTFS_FILESYSTEM_CAPABILITIES, PARSER_VERSION, PROVIDER_NAME
from .review import (
    mft_full_parser_profile,
    ntfs_analyst_review_profile,
    ntfs_commercial_uplift_evidence,
    ntfs_core_accuracy_gates,
    ntfs_native_depth_readiness_profile,
    ntfs_report_grade_assessment,
    ntfs_validation_matrix,
    usn_journal_replay_profile,
)
from .source_files import (
    _import_paths_match,
    _import_source_version,
    _ImportSnapshot,
    file_hashes,
)
from .values import first_value, normalize_key, truthy

SUPPORTED_SUFFIXES = {".csv", ".json", ".jsonl", ".ndjson"}
MFT_HINTS = ("mft", "mftexcmd", "$mft")
USN_HINTS = ("usn", "usnjrnl", "$j")


def artifact_family(path: Path) -> str:
    lowered = str(path).lower()
    if any(hint in lowered for hint in MFT_HINTS):
        return "mft"
    if any(hint in lowered for hint in USN_HINTS):
        return "usn"
    return ""


def iter_csv_rows(path: Path) -> Iterable[Mapping[str, object]]:
    try:
        with path.open("r", encoding="utf-8-sig", newline="") as handle:
            yield from csv.DictReader(handle)
    except (OSError, UnicodeError, csv.Error):
        return


def iter_json_rows(path: Path) -> Iterable[Mapping[str, object]]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        return
    yield from _json_rows(path, text)


def _json_rows(path: Path, text: str) -> Iterable[Mapping[str, object]]:
    if path.suffix.lower() in {".jsonl", ".ndjson"}:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, Mapping):
                yield row
        return
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return
    rows = payload if isinstance(payload, list) else payload.get("rows", []) if isinstance(payload, Mapping) else []
    for row in rows:
        if isinstance(row, Mapping):
            yield row


def _import_rows(path: Path, stream: BinaryIO) -> Generator[Mapping[str, object], None, None]:
    stream.seek(0)
    csv_input = path.suffix.lower() == ".csv"
    text = io.TextIOWrapper(stream, encoding="utf-8-sig", newline="" if csv_input else None)
    try:
        if csv_input:
            yield from csv.DictReader(text)
        else:
            yield from _json_rows(path, text.read())
    finally:
        # WHY: The caller owns the snapshot bytes and can read them again after decoding.
        text.detach()


def _collect_import_records(path: Path, family: str, root: Path) -> Iterable[ArtifactRecord]:
    next_index = 0
    minimum_rows = 0
    stalled_at = None
    observed_source = False
    reason = "changed during collection"
    error_number = errno.EIO
    scratch = collection_index.snapshot_scratch_directory(path, root)
    while True:
        try:
            source_path = Path(path).resolve()
            version = _import_source_version(source_path.stat())
            observed_source = True
            with closing(_ImportSnapshot(path, version, scratch)) as snapshot:
                hashes = file_hashes(snapshot)
                if not snapshot.sha256:
                    # WHY: Rows can still be decoded after a hash failure if their bytes pass the version check.
                    with collection_index.open_content(path) as raw:
                        snapshot.capture(raw)
                start = next_index
                with closing(_import_rows(path, snapshot.content)) as rows:
                    for index, row in enumerate(rows):
                        if index < next_index:
                            continue
                        if not hashes and index > start:
                            hashes = file_hashes(snapshot)
                        if not _import_paths_match(path, source_path, version):
                            if next_index and collection_index.index_for(path) is None:
                                # WHY: Pending source records would be lost if a shorter replacement counted
                                # as complete.
                                minimum_rows = max(minimum_rows, index + 1 + sum(1 for _ in rows))
                            break
                        next_index = index + 1
                        yield build_filesystem_record(
                            path, family, row, index, source_hashes=hashes, source_path=source_path,
                        )
                    else:
                        if _import_paths_match(path, source_path, version):
                            if next_index < minimum_rows:
                                break
                            return
                if collection_index.index_for(path) is not None:
                    collection_index.note_changed(path)
                    snapshot.refresh_indexed_growth(source_path)
                    for index, row in enumerate(_import_rows(path, snapshot.content)):
                        if index >= next_index:
                            record = build_filesystem_record(
                                path, family, row, index, source_hashes={}, source_path=source_path,
                            )
                            record.details.update(parser_error=True, reason=reason, errno=errno.EIO)
                            yield record
                    return
        except collection_index.ChangedDuringCollectionError:
            pass
        except (UnicodeError, csv.Error):
            if minimum_rows or stalled_at is not None:
                break
            return
        except (FileNotFoundError, NotADirectoryError):
            if not observed_source:
                return
            break
        except OSError as exc:
            reason = exc.strerror or str(exc)
            error_number = exc.errno
            break
        if stalled_at == next_index:
            break
        stalled_at = next_index
    if reason == "changed during collection":
        collection_index.note_changed(path)
    name = str(path.absolute())
    yield ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="collection-error",
        path=name,
        supported=True,
        details={
            "source_path": name, "parser_error": True, "reason": reason, "errno": error_number,
            "collection_status": "unreadable-partial",
        },
    )


def build_filesystem_record(
    path: Path,
    family: str,
    row: Mapping[str, object],
    index: int,
    *,
    source_hashes: Mapping[str, str] | None = None,
    source_path: Path | None = None,
) -> ArtifactRecord:
    resolved = str(source_path if source_path is not None else path.resolve())
    lowered = {normalize_key(key): value for key, value in row.items()}
    artifact_type = "mft-record" if family == "mft" else "usn-record"
    file_path = str(first_value(lowered, "fullpath", "path", "filename", "name") or "")
    record_number = str(first_value(lowered, "entrynumber", "recordnumber", "filerecordnumber", "frn") or "")
    parent_reference = str(first_value(lowered, "parententrynumber", "parentfrn", "parentfilereference") or "")
    deleted = truthy(first_value(lowered, "deleted", "isinuse", "inuse", "flags"))
    timestamp = str(
        first_value(
            lowered,
            "timestamp",
            "standardinformationmodified",
            "created0x10",
            "created",
            "sitimecreated",
            "eventtime",
            "timestampdate",
        )
        or ""
    ).replace("Z", "+00:00")
    details = {
        "parser": "windows-filesystem-import",
        "parser_version": PARSER_VERSION,
        "coverage_status": "mapped",
        "reportability": "triage",
        "source_path": resolved,
        "source_format": path.suffix.lower().lstrip("."),
        "source_hashes": dict(source_hashes) if source_hashes is not None else file_hashes(path),
        "source_index": index,
        "artifact_family": family,
        "record_number": record_number,
        "parent_reference": parent_reference,
        "file_path": file_path,
        "timestamp": timestamp,
        "deleted_hint": deleted if family == "mft" else False,
        "reason": str(first_value(lowered, "reason", "reasonflags", "usnreason") or ""),
        "raw": dict(row),
        "raw_preview": json.dumps(row, ensure_ascii=False, sort_keys=True)[:2000],
    }
    validation_checks = {
        "has_record_number": bool(record_number),
        "has_file_path": bool(file_path),
        "has_timestamp": bool(timestamp),
        "source_tool_export_validation_required": True,
    }
    details["validation_required"] = False
    details["validation_checks"] = validation_checks
    details["core_accuracy_gates"] = ntfs_core_accuracy_gates(artifact_type, details)
    details["ntfs_validation_matrix"] = ntfs_validation_matrix(validation_checks)
    details["ntfs_report_grade_assessment"] = ntfs_report_grade_assessment(
        details["ntfs_validation_matrix"],
        validation_required=False,
        gap_ids=["#12"] if family == "mft" else ["#13"],
        blockers=["source-tool-export-validation-required"],
    )
    details["ntfs_native_capabilities"] = NTFS_FILESYSTEM_CAPABILITIES
    if family == "mft":
        details["mft_full_parser_profile"] = mft_full_parser_profile("trusted-export-row", details)
    else:
        details["usn_journal_replay_profile"] = usn_journal_replay_profile("trusted-export-row", details)
    details["ntfs_native_depth_readiness_profile"] = ntfs_native_depth_readiness_profile(
        family,
        "trusted-export-row",
        details,
    )
    details["commercial_grade_ready"] = False
    details["commercial_grade_blockers"] = details["ntfs_report_grade_assessment"]["blockers"]
    details["commercial_uplift_evidence"] = ntfs_commercial_uplift_evidence(family, details)
    details["ntfs_analyst_review_profile"] = ntfs_analyst_review_profile(family, "trusted-export-row", details)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=resolved,
        supported=True,
        details=details,
    )
