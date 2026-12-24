"""Rows from CSV and JSON exports of $MFT and $UsnJrnl parsers."""

from __future__ import annotations

import contextlib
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
from ....core.ntfs_indx import ARTIFACT_TYPE_ALLOCATED, ARTIFACT_TYPE_SLACK
from ..._shared import CSV_EXTRA_FIELDS_KEY
from ..row_values import first_value, normalized_fields
from .constants import NTFS_FILESYSTEM_CAPABILITIES, PARSER_VERSION, PROVIDER_NAME
from .mftecmd_exports import (
    is_other_mftecmd_output,
    mftecmd_family,
    mftecmd_reason_fields,
    mftecmd_time_fields,
)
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
from .values import (
    exported_deleted_hint,
    exported_file_path,
    exported_time,
    whole_number,
)

SUPPORTED_SUFFIXES = {".csv", ".json", ".jsonl", ".ndjson"}
MFT_HINTS = ("mft", "mftexcmd", "$mft")
USN_HINTS = ("usn", "usnjrnl", "$j")


def artifact_family(path: Path, root: Path | None = None) -> str:
    """``mft``/``usn`` from the export's file name, then from its folders inside the evidence root.

    Folders above ``root`` (the case or mount name) say nothing about the file. MFTECmd names every
    output after itself (``..._MFTECmd_$J_Output.csv``), so its own name decides only when nothing else does.
    """
    if root is None:
        parents = path.parent
    else:
        try:
            parents = path.parent.relative_to(root)
        except ValueError:
            parents = Path()
    for text in (path.name.lower(), str(parents).lower()):
        rest = text.replace("mftecmd", "")
        if any(hint in rest for hint in MFT_HINTS):
            return "mft"
        if any(hint in rest for hint in USN_HINTS):
            return "usn"
        if rest != text:
            return "mft"
    return ""


def iter_json_rows(path: Path) -> Iterable[Mapping[str, object]]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeError):
        return
    with contextlib.suppress(json.JSONDecodeError):
        yield from _json_rows(_json_layout(path, text), text)


def _json_layout(path: Path, text: str) -> Path:
    """``path``, named as JSON Lines when a ``.json`` file holds one object per line, as MFTECmd ``--json`` writes it."""
    try:
        first = json.loads(text.lstrip().split("\n", 1)[0])
    except json.JSONDecodeError:
        return path
    return path.with_suffix(".jsonl") if isinstance(first, Mapping) and "rows" not in first else path


def _json_rows(path: Path, text: str) -> Iterable[Mapping[str, object]]:
    if path.suffix.lower() in {".jsonl", ".ndjson"}:
        for line in text.split("\n"):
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
    payload = json.loads(text)
    rows = payload.get("rows") if isinstance(payload, Mapping) else payload
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, Mapping):
            yield row


def _import_rows(path: Path, stream: BinaryIO) -> Generator[Mapping[str, object], None, None]:
    stream.seek(0)
    csv_input = path.suffix.lower() == ".csv"
    text = io.TextIOWrapper(stream, encoding="utf-8-sig", newline="" if csv_input else None)
    try:
        if csv_input:
            yield from csv.DictReader(text, restkey=CSV_EXTRA_FIELDS_KEY)
        else:
            content = text.read()
            yield from _json_rows(_json_layout(path, content), content)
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
                        if is_other_mftecmd_output(normalized_fields(row)):
                            return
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
        except (UnicodeError, csv.Error, json.JSONDecodeError, RecursionError) as exc:
            if not (minimum_rows or stalled_at is not None):
                reason = f"export-undecodable-after-{next_index}-rows: {type(exc).__name__}"
                error_number = errno.EILSEQ
            break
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
    lowered = normalized_fields(row)
    # WHY: Every MFTECmd output name holds "mft", so the export format is known from its columns, not from the file name.
    family = mftecmd_family(lowered, family)
    if family == "indx":
        return build_index_export_record(path, resolved, row, lowered, index, source_hashes)
    artifact_type = "mft-record" if family == "mft" else "usn-record"
    file_path = exported_file_path(lowered)
    record_number = str(first_value(lowered, "entrynumber", "recordnumber", "filerecordnumber", "frn") or "")
    parent_reference = str(first_value(lowered, "parententrynumber", "parentfrn", "parentfilereference") or "")
    deleted = exported_deleted_hint(family, lowered)
    timestamp = exported_time(
        first_value(
            lowered,
            "timestamp",
            "updatetimestamp",
            "standardinformationmodified",
            "created0x10",
            "created",
            "sitimecreated",
            "eventtime",
            "timestampdate",
        )
    )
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
        "sequence_number": whole_number(first_value(lowered, "sequencenumber")),
        "parent_reference": parent_reference,
        "file_path": file_path,
        "timestamp": timestamp,
        "deleted_hint": deleted,
        "file_size": whole_number(first_value(lowered, "filesize")),
        "file_attribute_names": [name for name in str(first_value(lowered, "siflags", "fileattributes")).split("|") if name],
        **(mftecmd_time_fields(lowered) if family == "mft" else mftecmd_reason_fields(lowered)),
        "reason": str(first_value(lowered, "reason", "reasonflags", "usnreason", "updatereasons") or ""),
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


def build_index_export_record(
    path: Path,
    resolved: str,
    row: Mapping[str, object],
    fields: Mapping[str, object],
    index: int,
    source_hashes: Mapping[str, str] | None,
) -> ArtifactRecord:
    """One row of an MFTECmd ``$I30`` export; ``fields`` is ``row`` keyed by normalized name."""
    slack = str(first_value(fields, "fromslack")).strip().lower() == "true"
    name, directory = str(first_value(fields, "filename")), str(first_value(fields, "parentpath"))
    times = {
        key: exported_time(first_value(fields, column))
        for key, column in (
            ("fn_created_at", "createdon"),
            ("fn_modified_at", "contentmodifiedon"),
            ("fn_mft_modified_at", "recordmodifiedon"),
            ("fn_accessed_at", "lastaccessedon"),
        )
    }
    timestamp = times["fn_modified_at"] or times["fn_created_at"]
    attributes = [flag for flag in str(first_value(fields, "flags")).split("|") if flag]
    details = {
        "parser": "windows-filesystem-import",
        "parser_version": PARSER_VERSION,
        "coverage_status": "mapped",
        "reportability": "triage",
        "source_path": resolved,
        "source_format": path.suffix.lower().lstrip("."),
        "source_hashes": dict(source_hashes) if source_hashes is not None else file_hashes(path),
        "source_index": index,
        "artifact_family": "indx",
        "index_directory": directory,
        "file_name": name,
        "file_path": exported_file_path(fields),
        "record_number": str(first_value(fields, "selfmftentry")),
        "sequence_number": whole_number(first_value(fields, "selfmftsequence")),
        "parent_reference_decoded": {
            "record_number": whole_number(first_value(fields, "parentmftentry")),
            "sequence_number": whole_number(first_value(fields, "parentmftsequence")),
        },
        "timestamp": timestamp,
        "timestamp_source": "$FILE_NAME(INDX)" if timestamp else "not_available_indx_entry",
        **times,
        "allocated_size": whole_number(first_value(fields, "physicalsize")),
        "file_size": whole_number(first_value(fields, "logicalsize")),
        "file_attribute_names": attributes,
        "in_use": None if slack else True,
        # WHY: A slack entry can be an old copy of a name still in the index; the export format does not say which.
        "deleted_hint": None if slack else False,
        "entry_region": "slack" if slack else "allocated",
        "entry_offset": whole_number(first_value(fields, "offset")),
        "validation_required": True,
        "raw": dict(row),
        "raw_preview": json.dumps(row, ensure_ascii=False, sort_keys=True)[:2000],
    }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=ARTIFACT_TYPE_SLACK if slack else ARTIFACT_TYPE_ALLOCATED,
        path=resolved,
        supported=True,
        details=details,
    )
