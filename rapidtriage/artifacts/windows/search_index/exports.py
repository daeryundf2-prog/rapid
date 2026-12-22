"""Rows imported from Windows Search CSV and JSON exports."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import BinaryIO

from ....core.models import ArtifactRecord
from .citation import windows_edb_report_citation_manifest
from .constants import PARSER_VERSION, PROVIDER_NAME, WINDOWS_SEARCH_CAPABILITIES
from .review import (
    finalize_windows_search_details,
    search_index_report_grade_assessment,
    search_index_validation_matrix,
    windows_search_analyst_review_profile,
    windows_search_core_accuracy_gates,
)
from .values import (
    extension_from_name,
    filename_from_path,
    first_value,
    normalize_key,
    normalize_timestamp,
)


def build_search_index_entry(
    path: Path,
    row: Mapping[str, object],
    index: int,
    source_hashes: Mapping[str, str],
) -> ArtifactRecord:
    lowered = {normalize_key(key): value for key, value in row.items()}
    item_path = str(
        first_value(
            lowered,
            "System.ItemPathDisplay",
            "ItemPathDisplay",
            "ItemPath",
            "Path",
            "FilePath",
            "URL",
        )
        or ""
    )
    title = str(first_value(lowered, "System.Title", "Title", "Subject", "DisplayName") or "")
    file_name = str(first_value(lowered, "System.FileName", "FileName", "Name") or "") or filename_from_path(item_path)
    content = str(first_value(lowered, "System.Search.Contents", "Contents", "Content", "Text", "Snippet") or "")
    validation_checks = {
        "has_item_path": bool(item_path),
        "has_file_name": bool(file_name),
        "has_content": bool(content),
        "has_timestamp": bool(
            first_value(lowered, "System.DateCreated", "DateCreated", "Created", "CreationTime")
            or first_value(lowered, "System.DateModified", "DateModified", "Modified", "LastModified")
            or first_value(lowered, "System.DateAccessed", "DateAccessed", "Accessed", "LastAccessed")
        ),
        "source_tool_export_validation_required": True,
    }
    report_grade = search_index_report_grade_assessment(
        search_index_validation_matrix(validation_checks),
        validation_required=False,
        extra_blockers=["source-tool-export-validation-required"],
    )
    details = {
        "parser": "windows-search-index-import",
        "parser_version": PARSER_VERSION,
        "coverage_status": "mapped",
        "reportability": "triage",
        "source_path": str(path.resolve()),
        "source_format": path.suffix.lower().lstrip("."),
        "source_hashes": dict(source_hashes),
        "source_index": index,
        "entry_id": str(first_value(lowered, "DocID", "DocumentID", "EntryID", "ID") or ""),
        "item_path": item_path,
        "file_name": file_name,
        "extension": extension_from_name(file_name or item_path),
        "url": str(first_value(lowered, "URL", "System.ItemUrl", "ItemUrl") or ""),
        "title": title,
        "author": str(first_value(lowered, "System.Author", "Author") or ""),
        "content_snippet": content[:1000],
        "created_at": normalize_timestamp(first_value(lowered, "System.DateCreated", "DateCreated", "Created", "CreationTime")),
        "modified_at": normalize_timestamp(first_value(lowered, "System.DateModified", "DateModified", "Modified", "LastModified")),
        "accessed_at": normalize_timestamp(first_value(lowered, "System.DateAccessed", "DateAccessed", "Accessed", "LastAccessed")),
        "size": str(first_value(lowered, "System.Size", "Size", "FileSize") or ""),
        "store": str(first_value(lowered, "Store", "Catalog", "Scope") or ""),
        "windows_edb_report_citation_manifest": windows_edb_report_citation_manifest(
            source_path=str(path.resolve()),
            source_hashes=dict(source_hashes),
            artifact_type="windows-search-index-entry",
            artifact_scope="source-tool-export",
            source_format=path.suffix.lower().lstrip("."),
            source_index=index,
            item_path=item_path,
            url=str(first_value(lowered, "URL", "System.ItemUrl", "ItemUrl") or ""),
            content_snippet=content[:1000],
            table_family=str(first_value(lowered, "Store", "Catalog", "Scope") or "source-tool-export"),
            timestamp=normalize_timestamp(
                first_value(lowered, "System.DateModified", "DateModified", "Modified", "LastModified")
                or first_value(lowered, "System.DateCreated", "DateCreated", "Created", "CreationTime")
            ),
            deleted_state=str(first_value(lowered, "IsDeleted", "Deleted", "DeletedState", "IndexState") or "not-provided"),
            page_locator={},
            row_cluster_evidence={
                "property_fields": list(lowered),
                "entry_id": str(first_value(lowered, "DocID", "DocumentID", "EntryID", "ID") or ""),
            },
            report_grade=report_grade,
        ),
        "validation_required": False,
        "validation_checks": validation_checks,
        "core_accuracy_gates": windows_search_core_accuracy_gates(
            "windows-search-index-entry",
            {
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "source_index": index,
                "item_path": item_path,
                "url": str(first_value(lowered, "URL", "System.ItemUrl", "ItemUrl") or ""),
                "content_snippet": content,
                "property_fields": list(lowered),
                "validation_checks": validation_checks,
            },
        ),
        "search_index_validation_matrix": search_index_validation_matrix(validation_checks),
        "search_index_report_grade_assessment": report_grade,
        "search_index_native_capabilities": WINDOWS_SEARCH_CAPABILITIES,
        "windows_search_analyst_review_profile": windows_search_analyst_review_profile(
            artifact_type="windows-search-index-entry",
            source_format=path.suffix.lower().lstrip("."),
            validation_checks=validation_checks,
            report_grade=report_grade,
            evidence_fields={
                "item_path": item_path,
                "file_name": file_name,
                "url": str(first_value(lowered, "URL", "System.ItemUrl", "ItemUrl") or ""),
                "content_snippet": content[:1000],
                "modified_at": normalize_timestamp(first_value(lowered, "System.DateModified", "DateModified", "Modified", "LastModified")),
            },
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": report_grade["blockers"],
        "raw": dict(row),
        "raw_preview": json.dumps(row, ensure_ascii=False, sort_keys=True)[:2000],
    }
    details = finalize_windows_search_details("windows-search-index-entry", details)
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-search-index-entry",
        path=str(path.resolve()),
        supported=True,
        details=details,
    )


def iter_csv_rows(stream: BinaryIO) -> Iterable[Mapping[str, object]]:
    try:
        with io.TextIOWrapper(stream, encoding="utf-8-sig", newline="") as handle:
            yield from csv.DictReader(handle)
    except (OSError, UnicodeError, csv.Error):
        return


def iter_json_rows(data: bytes, *, json_lines: bool) -> Iterable[Mapping[str, object]]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        return
    if json_lines:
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
