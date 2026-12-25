"""Rows imported from Windows Search CSV and JSON exports."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import normalize_key
from ..row_values import first_value
from .constants import (
    EDB_SEMANTICS_WARNINGS,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .values import (
    extension_from_name,
    filename_from_path,
    normalize_timestamp,
)


def build_search_index_entry(
    path: Path,
    row: Mapping[str, object],
    index: int,
    source_hashes: Mapping[str, str],
    source_encoding: str,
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
    details = {
        "artifact_type": "windows-search-index-entry",
        "parser": "windows-search-index-import",
        "parser_version": PARSER_VERSION,
        "coverage_status": "mapped",
        "reportability": "triage",
        "source_path": source_path,
        "source_format": source_format,
        "source_encoding": source_encoding,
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
        "edb_semantics_warning": EDB_SEMANTICS_WARNINGS["source-tool-export"],
        "legal_limitations": [
            "An index entry does not show that the file existed when the evidence was acquired; that needs the file system.",
            "Whether an entry is deleted is stated by the exporting tool and needs a check against the index itself.",
        ],
        "validation_required": False,
        "validation_checks": validation_checks,
        "raw": dict(row),
        "raw_preview": json.dumps(row, ensure_ascii=False, sort_keys=True)[:2000],
    }
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="windows-search-index-entry",
        path=source_path,
        supported=True,
        details=details,
    )
