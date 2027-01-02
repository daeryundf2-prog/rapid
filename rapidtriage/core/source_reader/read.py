"""Source read entry point and its text rendering."""

from __future__ import annotations

import datetime as dt
import json
from collections.abc import Mapping
from pathlib import Path

from ..e01_lazy import left_without_content
from ..files.recorded_times import file_modified
from ..pst.mailbox import split_item_path, split_mailbox_path
from ..source_paths import is_relative_to
from ..submission import compute_hashes
from ..zip_members import ARCHIVED_SOURCE_SEPARATOR, SourceReadError
from .citation import build_source_citation_package, build_source_locator
from .constants import (
    DEFAULT_MAX_HEX_BYTES,
    DEFAULT_MAX_TEXT_CHARS,
    DEFAULT_SQLITE_ROW_LIMIT,
    MAX_SOURCE_READ_HEX_BYTES,
    MAX_SOURCE_READ_TEXT_CHARS,
    SOURCE_READ_PROFILE_VERSION,
)
from .locate import (
    load_summary_or_raise,
    parse_archived_source_request,
    resolve_source_read_path,
    source_analysis_root,
    summary_source,
)
from .previews import (
    build_archived_source_preview,
    build_mailbox_item_preview,
    build_source_read_preview,
    forensic_read_profile,
)
from .sqlite_tables import build_sqlite_table_preview
from .values import normalize_limit


def run_source_read(
    run_summary: Mapping[str, object] | Path,
    raw_path: str,
    *,
    include_hashes: bool = False,
    max_chars: int = DEFAULT_MAX_TEXT_CHARS,
    hex_bytes: int = DEFAULT_MAX_HEX_BYTES,
    sqlite_table: str | None = None,
    sqlite_offset: int = 0,
    sqlite_limit: int = DEFAULT_SQLITE_ROW_LIMIT,
    sqlite_where_column: str | None = None,
    sqlite_where_contains: str | None = None,
) -> dict[str, object]:
    summary = load_summary_or_raise(run_summary)
    source = summary_source(summary)
    analysis_root = source_analysis_root(summary)
    item = split_item_path(raw_path)
    mailbox_path, mailbox_member = split_mailbox_path(item[0]) if item else ("", "")
    mailbox_item = raw_path[len(str(item[0])) + len(ARCHIVED_SOURCE_SEPARATOR) :] if item else ""
    archive_request = None if mailbox_item else parse_archived_source_request(raw_path)
    source_path = resolve_source_read_path(
        mailbox_path if mailbox_item else archive_request["archive_path"] if archive_request else raw_path,
        analysis_root=analysis_root,
    )

    if not source_path.is_file():
        raise SourceReadError(f"source file not found or not a regular file: {source_path}")
    if not is_relative_to(source_path, analysis_root):
        raise SourceReadError(f"source file is outside the run analysis root: {source_path}")

    try:
        with source_path.open("rb") as stream:
            stream.read(1)
        problem = left_without_content(source_path)
    except OSError as exc:
        problem = exc.strerror or str(exc)
    if problem:
        raise SourceReadError(f"{problem} ({source_path})")
    stat = source_path.stat()
    max_chars = normalize_limit(max_chars, default=DEFAULT_MAX_TEXT_CHARS, maximum=MAX_SOURCE_READ_TEXT_CHARS)
    hex_bytes = normalize_limit(hex_bytes, default=DEFAULT_MAX_HEX_BYTES, maximum=MAX_SOURCE_READ_HEX_BYTES)
    archive_entry: dict[str, object] | None = None
    if sqlite_table and (archive_request or mailbox_item):
        raise SourceReadError("sqlite table preview is not supported for archived source entries")
    if mailbox_item:
        mailbox = Path(f"{source_path}{ARCHIVED_SOURCE_SEPARATOR}{mailbox_member}") if mailbox_member else source_path
        preview, archive_entry = build_mailbox_item_preview(mailbox, mailbox_item, max_chars=max_chars)
    elif archive_request:
        preview, archive_entry = build_archived_source_preview(
            source_path,
            entry_name=str(archive_request["entry_name"]),
            max_chars=max_chars,
            hex_bytes=hex_bytes,
            masked=True,
        )
    elif sqlite_table:
        if bool(sqlite_where_column) != bool(sqlite_where_contains):
            raise SourceReadError("--sqlite-where-column and --sqlite-where-contains must be used together")
        preview = build_sqlite_table_preview(
            source_path,
            table=sqlite_table,
            offset=sqlite_offset,
            limit=sqlite_limit,
            where_column=sqlite_where_column,
            where_contains=sqlite_where_contains,
        )
    else:
        preview = build_source_read_preview(source_path, max_chars=max_chars, hex_bytes=hex_bytes)
    hashes = compute_hashes(source_path) if include_hashes else {}

    source_locator = build_source_locator(preview)
    relative_path = source_path.relative_to(analysis_root).as_posix()
    display_relative_path = (
        f"{relative_path}{ARCHIVED_SOURCE_SEPARATOR}{archive_entry['archive_entry_name']}"
        if archive_entry
        else relative_path
    )
    return {
        "command": "source-read",
        "profile_version": SOURCE_READ_PROFILE_VERSION,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_summary": str(summary.get("outputs", {}).get("summary") or ""),
        "source": source,
        "analysis_root": str(analysis_root),
        "path": str(source_path),
        "relative_path": display_relative_path,
        "container_relative_path": relative_path if archive_entry else "",
        "name": Path(str(archive_entry["archive_entry_name"])).name if archive_entry else source_path.name,
        "extension": Path(str(archive_entry["archive_entry_name"])).suffix.lower() if archive_entry else source_path.suffix.lower(),
        "size": int(archive_entry["archive_entry_size"]) if archive_entry else stat.st_size,
        "container_size": stat.st_size if archive_entry else 0,
        **(
            {
                "modified_at": str(archive_entry["archive_entry_modified_at"]),
                **file_modified(source_path, stat).fields("container_modified_at"),
            }
            if archive_entry
            else {**file_modified(source_path, stat).fields("modified_at"), "container_modified_at": ""}
        ),
        "archive_entry": archive_entry or {},
        "hashes": hashes,
        "preview": preview,
        "source_locator": source_locator,
        "source_citation_package": build_source_citation_package(
            relative_path=display_relative_path,
            source_path=source_path,
            preview=preview,
            source_locator=source_locator,
            hashes=hashes,
            include_hashes=include_hashes,
        ),
        "forensic_read_profile": forensic_read_profile(
            source_path=source_path,
            analysis_root=analysis_root,
            preview=preview,
            hashes=hashes,
            include_hashes=include_hashes,
        ),
        "reportability_decision": {
            "decision": "source-preview-is-review-aid-not-standalone-proof",
            "allowed_use": "analyst-source-verification-and-review",
            "required_before_report": [
                "verify source file hash",
                "record review status and note",
                "cite path plus line/offset/table locator where applicable",
                "preserve original evidence image/container provenance",
            ],
        },
    }


def render_source_read_text(payload: Mapping[str, object]) -> str:
    preview = payload.get("preview") if isinstance(payload.get("preview"), Mapping) else {}
    lines = [
        f"Source: {payload.get('relative_path') or payload.get('path')}",
        f"Type: {preview.get('preview_type')}  Size: {payload.get('size')} bytes",
    ]
    if preview.get("redacted"):
        lines.append("비밀 값을 가렸습니다. 가린 내용은 원본 파일에서 확인하세요.")
    hashes = payload.get("hashes") if isinstance(payload.get("hashes"), Mapping) else {}
    if hashes:
        lines.extend(f"{name.upper()}: {value}" for name, value in sorted(hashes.items()))
    if preview.get("preview_type") == "text":
        lines.append("")
        lines.append(str(preview.get("text") or ""))
    elif preview.get("preview_type") == "sqlite-table":
        lines.append("")
        lines.append(
            f"SQLite table: {preview.get('table')}  Rows: {preview.get('row_count')}/{preview.get('total_matching_rows')}"
        )
        for row in preview.get("rows", []) if isinstance(preview.get("rows"), list) else []:
            if not isinstance(row, Mapping):
                continue
            lines.append(f"- {row.get('citation_text')}: {json.dumps(row.get('values', {}), ensure_ascii=False)}")
    elif preview.get("preview_type") == "hex":
        lines.append("")
        lines.append(str(preview.get("hex") or ""))
        lines.append("")
        lines.append(str(preview.get("ascii") or ""))
    else:
        lines.append(str(preview.get("message") or "No preview available."))
    return "\n".join(lines)
