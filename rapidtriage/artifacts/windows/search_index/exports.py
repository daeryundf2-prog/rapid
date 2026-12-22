"""Rows imported from Windows Search CSV and JSON exports."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import BinaryIO

from ....core.models import ArtifactRecord
from ..._shared import CSV_EXTRA_FIELDS_KEY, normalize_key
from ..row_values import first_value
from .citation import windows_edb_report_citation_manifest
from .constants import PARSER_VERSION, PROVIDER_NAME, WINDOWS_SEARCH_CAPABILITIES
from .review import (
    finalize_windows_search_details,
    search_index_report_grade_assessment,
    search_index_validation_matrix,
    windows_search_analyst_review_profile,
)
from .values import extension_from_name, filename_from_path, normalize_timestamp


def build_search_index_entry(
    path: Path,
    row: Mapping[str, object],
    index: int,
    source_hashes: Mapping[str, str],
) -> ArtifactRecord:
    source_path = str(path.resolve())
    source_format = path.suffix.lower().lstrip(".")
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
    url = str(first_value(lowered, "URL", "System.ItemUrl", "ItemUrl") or "")
    entry_id = str(first_value(lowered, "DocID", "DocumentID", "EntryID", "ID") or "")
    store = first_value(lowered, "Store", "Catalog", "Scope")
    created = first_value(lowered, "System.DateCreated", "DateCreated", "Created", "CreationTime")
    modified = first_value(lowered, "System.DateModified", "DateModified", "Modified", "LastModified")
    accessed = first_value(lowered, "System.DateAccessed", "DateAccessed", "Accessed", "LastAccessed")
    validation_checks = {
        "has_item_path": bool(item_path),
        "has_file_name": bool(file_name),
        "has_content": bool(content),
        "has_timestamp": bool(created or modified or accessed),
        "source_tool_export_validation_required": True,
    }
    validation_matrix = search_index_validation_matrix(validation_checks)
    report_grade = search_index_report_grade_assessment(
        validation_matrix,
        validation_required=False,
        extra_blockers=["source-tool-export-validation-required"],
    )
    details = {
        "parser": "windows-search-index-import",
        "parser_version": PARSER_VERSION,
        "coverage_status": "mapped",
        "reportability": "triage",
        "source_path": source_path,
        "source_format": source_format,
        "source_hashes": dict(source_hashes),
        "source_index": index,
        "entry_id": entry_id,
        "item_path": item_path,
        "file_name": file_name,
        "extension": extension_from_name(file_name or item_path),
        "url": url,
        "title": title,
        "author": str(first_value(lowered, "System.Author", "Author") or ""),
        "content_snippet": content[:1000],
        "created_at": normalize_timestamp(created),
        "modified_at": normalize_timestamp(modified),
        "accessed_at": normalize_timestamp(accessed),
        "size": str(first_value(lowered, "System.Size", "Size", "FileSize") or ""),
        "store": str(store or ""),
        "windows_edb_report_citation_manifest": windows_edb_report_citation_manifest(
            source_path=source_path,
            source_hashes=dict(source_hashes),
            artifact_type="windows-search-index-entry",
            artifact_scope="source-tool-export",
            source_format=source_format,
            source_index=index,
            item_path=item_path,
            url=url,
            content_snippet=content[:1000],
            table_family=str(store or "source-tool-export"),
            timestamp=normalize_timestamp(modified or created),
            deleted_state=str(first_value(lowered, "IsDeleted", "Deleted", "DeletedState", "IndexState") or "not-provided"),
            page_locator={},
            row_cluster_evidence={
                "property_fields": list(lowered),
                "entry_id": entry_id,
            },
            report_grade=report_grade,
        ),
        "validation_required": False,
        "validation_checks": validation_checks,
        "core_accuracy_gates": [],
        "search_index_validation_matrix": validation_matrix,
        "search_index_report_grade_assessment": report_grade,
        "search_index_native_capabilities": WINDOWS_SEARCH_CAPABILITIES,
        "windows_search_analyst_review_profile": windows_search_analyst_review_profile(
            artifact_type="windows-search-index-entry",
            source_format=source_format,
            validation_checks=validation_checks,
            report_grade=report_grade,
            evidence_fields={
                "item_path": item_path,
                "file_name": file_name,
                "url": url,
                "content_snippet": content[:1000],
                "modified_at": normalize_timestamp(modified),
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
        path=source_path,
        supported=True,
        details=details,
    )


def iter_csv_rows(stream: BinaryIO) -> Iterable[Mapping[str, object]]:
    try:
        with io.TextIOWrapper(stream, encoding="utf-8-sig", newline="") as handle:
            yield from csv.DictReader(handle, restkey=CSV_EXTRA_FIELDS_KEY)
    except (OSError, UnicodeError, csv.Error):
        return


def iter_json_rows(data: bytes, *, json_lines: bool) -> Iterable[Mapping[str, object]]:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeError:
        return
    if json_lines:
        for line in io.StringIO(text, newline=""):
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
