"""Artifact rows for exported $I30 directory indexes and names left in node slack."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.models import ArtifactRecord
from ....core.ntfs_indx import ARTIFACT_TYPE_ALLOCATED as ARTIFACT_TYPE_INDX_ALLOCATED
from ....core.ntfs_indx import ARTIFACT_TYPE_SLACK as ARTIFACT_TYPE_INDX_SLACK
from ....core.ntfs_indx import PARSER_VERSION as INDX_PARSER_VERSION
from ....core.ntfs_indx import IndxScan, has_indx_signature, parse_indx_blob
from ....core.recovery import (
    CANDIDATE_KIND_DELETED_ENTRY,
    CANDIDATE_KIND_EXISTING,
    build_recovery_record,
)
from ..._coverage import isolated_files
from ..._shared import flag_names
from ..._walk import sorted_evidence_files
from ..common import build_forensic_review
from .constants import NTFS_FILE_ATTRIBUTE_NAMES, PARSER_VERSION, PROVIDER_NAME
from .source_files import hashes_or_refusal, read_prefix

INDX_SCAN_LIMIT = 64 * 1024 * 1024
INDX_ENTRY_LOCATOR_MIN_BYTES = 0x52  # entry header + $FILE_NAME header: enough to see the entry
INDX_REPORT_GRADE_BLOCKERS = [
    "bounded-indx-export-scan-not-full-volume-index-walk",
    "indx-slack-entry-not-cross-checked-against-mft-record-reuse",
    "indx-trusted-parser-diff-required",
]


def is_native_indx_path(path: Path) -> bool:
    """A ``$I30`` directory-index export: ``$I30``, ``<directory>_$I30`` / ``.$I30``, or ``*.indx``."""
    name = path.name.lower()
    if name.endswith((".csv", ".json", ".jsonl", ".ndjson")):
        # WHY: Export formats of a parser ("..._MFTECmd_$I30_Output.csv") hold rows, not index buffers.
        return False
    return "$i30" in name or name == "$indx" or name.endswith(".indx")


def indx_directory_name(path: Path) -> str:
    """The directory an exported ``$I30`` stream indexes, from the export file name."""
    name = path.name
    lowered = name.lower()
    if lowered.endswith(".indx"):
        stem = name[: -len(".indx")]
    else:
        cut = lowered.rfind("$i30")
        stem = name[:cut] if cut >= 0 else name
    stem = stem.rstrip("._-: ")
    return stem or path.parent.name


def collect_ntfs_indx_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    """``$I30`` index buffers: allocated entries plus the deleted names left in node slack."""
    yield from isolated_files(PROVIDER_NAME, filter(is_native_indx_path, sorted_evidence_files(root)), _indx_file_rows)


def _indx_file_rows(path: Path) -> Iterable[ArtifactRecord]:
    if not path.is_file():
        return
    source_size = path.stat().st_size
    blob = read_prefix(path, INDX_SCAN_LIMIT)
    source_hashes, refusals = hashes_or_refusal(path)
    directory_name = indx_directory_name(path)
    if not has_indx_signature(blob):
        empty = IndxScan(source_size=source_size, scan_bytes=len(blob))
        empty.scan_truncated = source_size > len(blob)
        yield build_indx_inventory_record(path, [], empty, source_hashes, directory_name)
        yield from refusals
        return
    rows, scan = parse_indx_blob(blob, source_size=source_size)
    yield build_indx_inventory_record(path, rows, scan, source_hashes, directory_name)
    for index, row in enumerate(rows):
        yield build_indx_entry_record(path, row, index, scan, source_hashes, directory_name)
    yield from refusals


def indx_name_left_index(row: Mapping[str, object]) -> bool:
    """A slack entry whose file (record and sequence number) no used entry of the index names any more."""
    return row.get("entry_region") == "slack" and not row.get("also_in_allocated") and not row.get("current_file_name")


def indx_entry_recovery_record(row: Mapping[str, object], deleted: bool) -> dict[str, object]:
    """Classify an index entry in the unified taxonomy.

    A slack entry is deleted-*entry* evidence: the name and its ``$FILE_NAME``
    times survived the directory node, but nothing about the file's data is
    asserted (the clusters may have been reallocated long ago).
    """
    if deleted:
        return build_recovery_record(
            CANDIDATE_KIND_DELETED_ENTRY,
            subtype="indx-node-slack-entry",
            confidence="medium",
            deletion_state="index-entry-in-node-slack",
            source_record_id=row.get("file_record_number"),
            source_offset=row.get("entry_offset"),
            limitation=(
                "Name and $FILE_NAME timestamps carved from directory index slack; "
                "the MFT record may have been reused and file content is not recoverable from this row. "
                "The $INDEX_ROOT of the directory is not part of this stream and can still list the name."
            ),
        )
    if row.get("current_file_name"):
        return build_recovery_record(
            CANDIDATE_KIND_EXISTING,
            subtype="indx-former-name-of-live-file",
            confidence="high",
            deletion_state="index-entry-in-node-slack",
            source_record_id=row.get("file_record_number"),
            source_offset=row.get("entry_offset"),
            limitation=f"Former name of a file that the index still lists as {row['current_file_name']}.",
        )
    return build_recovery_record(
        CANDIDATE_KIND_EXISTING,
        subtype="indx-allocated-entry",
        confidence="high",
        deletion_state="index-entry-allocated",
        source_record_id=row.get("file_record_number"),
        source_offset=row.get("entry_offset"),
        limitation="Directory index entry; $FILE_NAME times are the index copy, not $STANDARD_INFORMATION.",
    )


def build_indx_entry_record(
    path: Path,
    row: Mapping[str, object],
    index: int,
    scan: IndxScan,
    source_hashes: Mapping[str, str],
    directory_name: str,
) -> ArtifactRecord:
    slack = str(row.get("entry_region")) == "slack"
    deleted = indx_name_left_index(row)
    file_name = str(row.get("file_name") or "")
    file_path = f"{directory_name}\\{file_name}" if directory_name else file_name
    created = str(row.get("created_at") or "")
    modified = str(row.get("modified_at") or "")
    timestamp = modified or created
    file_attributes = int(row.get("file_attributes") or 0)
    warnings = [str(item) for item in row.get("warnings") or []]
    details = {
        "parser": "windows-ntfs-indx-native",
        "parser_version": PARSER_VERSION,
        "indx_parser_version": INDX_PARSER_VERSION,
        "coverage_status": "indx-node-slack-carve" if slack else "indx-node-allocated-entry",
        "reportability": "triage",
        "source_path": str(path.resolve()),
        "source_format": "ntfs-index-allocation",
        "source_hashes": dict(source_hashes),
        "source_index": index,
        "artifact_family": "indx",
        "index_directory": directory_name,
        "file_name": file_name,
        "file_path": file_path,
        "namespace": str(row.get("namespace") or ""),
        "record_number": str(row.get("file_record_number") or ""),
        "sequence_number": row.get("file_sequence_number", 0),
        "file_reference": str(row.get("file_reference") or ""),
        "parent_reference": str(row.get("parent_reference") or ""),
        "parent_reference_decoded": {
            "record_number": row.get("parent_record_number", 0),
            "sequence_number": row.get("parent_sequence_number", 0),
        },
        "timestamp": timestamp,
        "timestamp_source": "$FILE_NAME(INDX)" if timestamp else "not_available_indx_entry",
        "fn_created_at": created,
        "fn_modified_at": modified,
        "fn_mft_modified_at": str(row.get("mft_modified_at") or ""),
        "fn_accessed_at": str(row.get("accessed_at") or ""),
        "allocated_size": row.get("allocated_size", 0),
        "file_size": row.get("file_size", 0),
        "file_attributes": file_attributes,
        "file_attribute_names": flag_names(file_attributes, NTFS_FILE_ATTRIBUTE_NAMES),
        "directory": bool(row.get("directory")),
        "in_use": None if slack else True,
        "deleted_hint": deleted,
        "entry_region": str(row.get("entry_region") or ""),
        "also_in_allocated": bool(row.get("also_in_allocated")),
        "current_file_name": str(row.get("current_file_name") or ""),
        "entry_offset": row.get("entry_offset", 0),
        "entry_length": row.get("entry_length", 0),
        "index_buffer_offset": row.get("buffer_offset", 0),
        "index_buffer_vcn": row.get("index_buffer_vcn", 0),
        "usa_fixup_applied": bool(row.get("usa_fixup_applied")),
        "scan_truncated": bool(scan.scan_truncated),
        "recovery": indx_entry_recovery_record(row, deleted),
        "validation_warnings": warnings,
        "validation_status": "valid" if not warnings else "valid-with-warnings",
        "validation_checks": {
            "usa_fixup_applied": bool(row.get("usa_fixup_applied")),
            "parent_reference_present": bool(row.get("parent_record_number")),
            "file_name_decoded": bool(file_name),
            "four_file_name_timestamps_plausible": all(
                bool(row.get(key))
                for key in ("created_at", "modified_at", "mft_modified_at", "accessed_at")
            ),
            "mft_record_cross_check_available": False,
            "full_volume_index_walk_available": False,
        },
        "source_locator": {
            "viewer": "source-hex-range",
            "path": str(path.resolve()),
            "byte_offset": int(row.get("entry_offset") or 0),
            "byte_length": max(int(row.get("consumed_bytes") or 0), INDX_ENTRY_LOCATOR_MIN_BYTES),
        },
        "validation_required": True,
        "validation_guidance": (
            "Directory index ($I30) rows decode the index copy of $FILE_NAME. A slack row is a name that "
            "was removed from the node; confirm the deletion and the file's fate against $MFT, $UsnJrnl and "
            "$LogFile, and reparse with INDXParse/MFTECmd before reporting."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": list(INDX_REPORT_GRADE_BLOCKERS),
    }
    details["forensic_review"] = build_forensic_review(
        gap_id="#12",
        artifact_goal="$I30 directory index entry (deleted file name recovery)",
        primary_evidence=[
            f"name={file_name}" if file_name else "",
            f"region={details['entry_region']}",
            f"fn_created={created}" if created else "",
            f"record={details['record_number']}" if details["record_number"] else "",
        ],
        validation_required=True,
        commercial_grade_ready=False,
        blockers=INDX_REPORT_GRADE_BLOCKERS,
        caveats=[
            "Slack entries are former index entries; the MFT record they name may have been reused.",
            "Parent path is the exported directory name, not a volume-wide path reconstruction.",
        ],
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=ARTIFACT_TYPE_INDX_SLACK if slack else ARTIFACT_TYPE_INDX_ALLOCATED,
        path=str(path.resolve()),
        supported=True,
        details=details,
    )


def build_indx_inventory_record(
    path: Path,
    rows: Sequence[Mapping[str, object]],
    scan: IndxScan,
    source_hashes: Mapping[str, str],
    directory_name: str,
) -> ArtifactRecord:
    stat_result = path.stat()
    deleted_rows = [row for row in rows if indx_name_left_index(row)]
    details = {
        "parser": "windows-ntfs-indx-inventory",
        "parser_version": PARSER_VERSION,
        "indx_parser_version": INDX_PARSER_VERSION,
        "coverage_status": "indx-node-walk-and-slack-carve" if scan.buffers else "no-indx-signature",
        "reportability": "inventory-only",
        "source_path": str(path.resolve()),
        "source_format": "ntfs-index-allocation",
        "source_hashes": dict(source_hashes),
        "artifact_family": "indx",
        "index_directory": directory_name,
        "size": stat_result.st_size,
        "modified_at": dt.datetime.fromtimestamp(stat_result.st_mtime, dt.timezone.utc).isoformat(),
        **scan.summary(),
        "deleted_name_count": len(deleted_rows),
        "deleted_name_samples": [str(row.get("file_name") or "") for row in deleted_rows[:50]],
        "recovery_candidate_inventory": {
            "schema": "candidate-kind-v1",
            "scope": "bounded-index-buffer-scan",
            "candidate_kind_counts": {
                "existing": scan.allocated_entries,
                "deleted-entry": len(deleted_rows),
            },
            "limitation": (
                "Index slack names only; the MFT record of a slack name may have been reused and "
                "file content recoverability is not asserted."
            ),
        },
        "recommended_parsers": ["INDXParse.py", "MFTECmd (-f $I30)", "The Sleuth Kit/fls"],
        "validation_required": True,
        "validation_checks": {
            "has_indx_buffers": bool(scan.buffers),
            "all_buffers_fixup_valid": scan.buffers > 0 and scan.fixup_failed_buffers == 0,
            "all_buffer_headers_plausible": scan.buffers > 0 and scan.malformed_buffers == 0,
            "bounded_scan_completed": not scan.scan_truncated,
            "mft_record_cross_check_available": False,
            "full_volume_index_walk_available": False,
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": list(INDX_REPORT_GRADE_BLOCKERS),
        "validation_guidance": (
            "Bounded $I30 scan: index buffers found by their INDX signature, fixups applied, node slack "
            "carved at 8-byte alignment. Validate recovered names with INDXParse/MFTECmd and correlate "
            "with $MFT/$UsnJrnl before reporting a deletion."
        ),
    }
    details["forensic_review"] = build_forensic_review(
        gap_id="#12",
        artifact_goal="$I30 directory index inventory",
        primary_evidence=[
            f"directory={directory_name}" if directory_name else "",
            f"buffers={scan.buffers}",
            f"allocated={scan.allocated_entries}",
            f"slack={scan.slack_entries}",
        ],
        validation_required=True,
        commercial_grade_ready=False,
        blockers=INDX_REPORT_GRADE_BLOCKERS,
        caveats=["Only exported $I30 streams are scanned; index buffers inside a raw image are not carved."],
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="indx-file",
        path=str(path.resolve()),
        supported=False,
        details=details,
    )
