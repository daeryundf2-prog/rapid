"""Keyword search inside one source file or ZIP member, with citations."""

from __future__ import annotations

import hashlib
import mimetypes
import sqlite3
from collections.abc import Mapping, MutableMapping, Sequence
from pathlib import Path

from fastapi import HTTPException

from ....core.docs import (
    SUPPORTED_DOC_EXTS,
    TEXT_EXTS,
    extract_document_text,
    extract_text,
)
from ....core.docs.mail_text import BOUNDED_MAIL_CONTAINER_SCAN_LIMIT
from ....core.large_case_controls import build_source_search_full_cursor_contract
from ....core.source_reader import SourceReadError
from ....core.source_reader import (
    build_archived_source_preview as build_archived_source_read_preview,
)
from ..constants import (
    HEX_PREVIEW_MAX_BYTES,
    MAX_SOURCE_SEARCH_ARCHIVE_TEXT_CHARS,
    SOURCE_TEXT_MAX_BYTES,
    SQLITE_SOURCE_SEARCH_ROW_SCAN_LIMIT,
)
from ..helpers import is_probably_binary, is_sqlite_candidate, optional_int_for_api
from ..search import source_search_citation, source_search_locator
from ..sqlite import search_sqlite_file, sqlite_row_review_note_citation
from .resume_tokens import (
    decode_source_search_file_resume_token,
    decode_source_search_resume_token,
    encode_source_search_file_resume_token,
    encode_source_search_resume_token,
)
from .text_scan import (
    search_binary_file,
    search_large_byte_window_file,
    search_plain_text_file,
    search_text_content,
    text_encoding_diagnostics,
)


def _search_sqlite(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
    row_scan_limit: int | None,
    resume_token: str | None,
) -> tuple[list[dict[str, object]], bool, dict[str, object]]:
    """``search_sqlite_file`` continued from, and leaving, a resume token."""
    resume_state = (
        decode_source_search_resume_token(resume_token, source_path=source_path, keywords=keywords) if resume_token else None
    )
    matches, truncated, diagnostics = search_sqlite_file(
        source_path,
        keywords,
        limit=limit,
        context=context,
        row_scan_limit=row_scan_limit,
        resume_state=resume_state,
    )
    if diagnostics.get("sqlite_resume_state"):
        token = encode_source_search_resume_token(
            source_path=source_path, keywords=keywords, state=diagnostics["sqlite_resume_state"]
        )
        diagnostics["sqlite_resume_token"] = token
        diagnostics["sqlite_resume_token_hash"] = hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()
    return matches, truncated or len(matches) >= limit, diagnostics


def _search_byte_window(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int,
    context: int,
    max_scan_bytes: int,
    resume_token: str | None,
) -> tuple[list[dict[str, object]], bool, dict[str, object]]:
    """``search_large_byte_window_file`` continued from, and leaving, a resume token."""
    resume_state = (
        decode_source_search_file_resume_token(resume_token, source_path=source_path, keywords=keywords)
        if resume_token
        else None
    )
    matches, truncated, diagnostics = search_large_byte_window_file(
        source_path,
        keywords,
        limit=limit,
        context=context,
        max_scan_bytes=max_scan_bytes,
        resume_state=resume_state,
    )
    if diagnostics.get("file_resume_state"):
        token = encode_source_search_file_resume_token(
            source_path=source_path, keywords=keywords, state=diagnostics["file_resume_state"]
        )
        diagnostics["file_resume_token"] = token
        diagnostics["file_resume_token_hash"] = hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()
    return matches, truncated, diagnostics


def build_source_search(
    source_path: Path,
    keywords: Sequence[str],
    *,
    limit: int = 100,
    context: int = 120,
    max_plain_text_bytes: int = 50_000_000,
    sqlite_row_scan_limit: int | None = SQLITE_SOURCE_SEARCH_ROW_SCAN_LIMIT,
    sqlite_resume_token: str | None = None,
    file_resume_token: str | None = None,
) -> dict[str, object]:
    normalized = [item.strip().lower() for item in keywords if item.strip()]
    if not normalized:
        raise HTTPException(status_code=400, detail="at least one keyword is required")

    stat = source_path.stat()
    # WHY: past what the console shows as text, a hit is useful only by its byte offset in the source.
    whole_text_bytes = min(max_plain_text_bytes, SOURCE_TEXT_MAX_BYTES)
    suffix = source_path.suffix.lower()
    mime_type = mimetypes.guess_type(source_path.name)[0] or "application/octet-stream"
    matches: list[dict[str, object]] = []
    truncated = False
    search_diagnostics: dict[str, object] = {"max_plain_text_bytes": max_plain_text_bytes}
    searchable = True
    message = "File search completed."

    if mime_type.startswith("image/"):
        searchable = False
        message = "Image files are not text-searchable in the file viewer. Use OCR from the full evidence search."
    elif is_sqlite_candidate(source_path, suffix):
        try:
            matches, truncated, search_diagnostics = _search_sqlite(
                source_path,
                normalized,
                limit=limit,
                context=context,
                row_scan_limit=sqlite_row_scan_limit,
                resume_token=sqlite_resume_token,
            )
            message = "SQLite text search completed."
        except sqlite3.DatabaseError as exc:
            searchable = False
            message = f"SQLite search failed: {exc}"
    elif suffix in SUPPORTED_DOC_EXTS:
        try:
            kind = suffix.lstrip(".")
            if file_resume_token or (stat.st_size > whole_text_bytes and kind in TEXT_EXTS):
                matches, truncated, search_diagnostics = _search_byte_window(
                    source_path,
                    normalized,
                    limit=limit,
                    context=context,
                    max_scan_bytes=max_plain_text_bytes,
                    resume_token=file_resume_token,
                )
                message = "Large text file byte-window search completed."
            else:
                text = extract_text(
                    source_path,
                    kind,
                    max_input_bytes=max_plain_text_bytes,
                    max_archive_member_bytes=max_plain_text_bytes,
                    max_archive_total_bytes=max_plain_text_bytes,
                    max_pdf_stream_decompressed_bytes=max_plain_text_bytes,
                )
                matches = search_text_content(text, normalized, limit=limit, context=context)
                if kind in TEXT_EXTS:
                    search_diagnostics = text_encoding_diagnostics(source_path)
                elif kind in {"msg", "ost", "pst"} and stat.st_size > BOUNDED_MAIL_CONTAINER_SCAN_LIMIT:
                    truncated = True
                    message = f"Only the first {BOUNDED_MAIL_CONTAINER_SCAN_LIMIT:,} bytes of this mail container were searched."
                elif not text and stat.st_size:
                    # WHY: an encrypted or scanned document yields no text; zero hits in it is not evidence of absence.
                    extracted = extract_document_text(source_path, kind, max_input_bytes=max_plain_text_bytes)
                    if extracted.status != "ok":
                        searchable = False
                        message = f"No searchable text ({extracted.status}): {extracted.reason}"
        except HTTPException:
            raise
        except Exception as exc:
            searchable = False
            message = f"Text extraction failed: {exc}"
    elif stat.st_size <= max_plain_text_bytes and is_probably_binary(source_path):
        try:
            matches, truncated = search_binary_file(source_path, normalized, limit=limit, context=context)
            message = "Binary/hex byte search completed."
        except OSError as exc:
            searchable = False
            message = f"Binary search failed: {exc}"
    elif stat.st_size <= whole_text_bytes:
        try:
            matches, truncated = search_plain_text_file(source_path, normalized, limit=limit, context=context)
            search_diagnostics = text_encoding_diagnostics(source_path)
        except UnicodeError as exc:
            searchable = False
            message = f"Text decoding failed: {exc}"
    else:
        try:
            matches, truncated, search_diagnostics = _search_byte_window(
                source_path,
                normalized,
                limit=limit,
                context=context,
                max_scan_bytes=max_plain_text_bytes,
                resume_token=file_resume_token,
            )
            message = "Large file byte-window search completed."
        except OSError as exc:
            searchable = False
            message = f"Large file search failed: {exc}"

    search_diagnostics.setdefault("max_plain_text_bytes", max_plain_text_bytes)
    return {
        "command": "source-search",
        "path": str(source_path),
        "name": source_path.name,
        "extension": suffix,
        "size": stat.st_size,
        "mime_type": mime_type,
        "keywords": normalized,
        "searchable": searchable,
        "truncated": truncated or len(matches) >= limit,
        "message": message,
        "summary": {
            "match_count": len(matches),
            "limit": limit,
            **search_diagnostics,
        },
        "source_search_profile": source_search_profile(
            source_path=source_path,
            searchable=searchable,
            truncated=truncated or len(matches) >= limit,
            match_count=len(matches),
            limit=limit,
            context=context,
            diagnostics=search_diagnostics,
        ),
        "source_search_full_cursor_contract": build_source_search_full_cursor_contract(),
        "matches": enrich_source_search_matches(source_path, matches),
    }


def build_archived_source_search(
    archive_path: Path,
    entry_name: str,
    keywords: Sequence[str],
    *,
    limit: int = 100,
    context: int = 120,
    sqlite_resume_token: str | None = None,
    file_resume_token: str | None = None,
) -> dict[str, object]:
    if sqlite_resume_token or file_resume_token:
        raise HTTPException(status_code=400, detail="resume tokens are not supported for ZIP entry source-search")
    normalized = [item.strip().lower() for item in keywords if item.strip()]
    if not normalized:
        raise HTTPException(status_code=400, detail="at least one keyword is required")
    try:
        preview, archive_entry = build_archived_source_read_preview(
            archive_path,
            entry_name=entry_name,
            max_chars=MAX_SOURCE_SEARCH_ARCHIVE_TEXT_CHARS,
            hex_bytes=HEX_PREVIEW_MAX_BYTES,
        )
    except SourceReadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    displayed_entry = str(archive_entry["archive_entry_name"])
    display_path = f"{archive_path}::{displayed_entry}"
    entry_path = Path(displayed_entry)
    suffix = entry_path.suffix.lower()
    mime_type = mimetypes.guess_type(entry_path.name)[0] or "application/octet-stream"
    searchable = preview.get("preview_type") == "text"
    matches: list[dict[str, object]] = []
    if searchable:
        matches = search_text_content(str(preview.get("text") or ""), normalized, limit=limit, context=context)
        for match in matches:
            match["archive_entry_name"] = displayed_entry
            match["archive_entry_crc32"] = archive_entry.get("archive_entry_crc32", "")
            match["source_viewer_locator"] = {
                "profile_version": "zip-entry-source-viewer-locator-v1",
                "locator_type": "zip-entry-text-preview",
                "container_path": str(archive_path),
                "archive_entry_name": displayed_entry,
                "archive_entry_index": archive_entry.get("archive_entry_index"),
                "archive_entry_crc32": archive_entry.get("archive_entry_crc32"),
                "line": match.get("line"),
                "offset": match.get("offset"),
                "keyword": match.get("keyword"),
            }
    truncated = bool(preview.get("truncated")) or len(matches) >= limit
    diagnostics = {
        "max_plain_text_bytes": MAX_SOURCE_SEARCH_ARCHIVE_TEXT_CHARS,
        "file_search_mode": "bounded-zip-entry-text" if searchable else "zip-entry-not-text-searchable",
        "archive_entry_name": displayed_entry,
        "archive_entry_crc32": archive_entry.get("archive_entry_crc32", ""),
        "archive_entry_size": archive_entry.get("archive_entry_size", 0),
        "container_path": str(archive_path),
        "container_type": "zip",
        "zip_entry_search": True,
    }
    enriched = enrich_source_search_matches(archive_path, matches)
    for item in enriched:
        item["source_path"] = display_path
        item["source_name"] = entry_path.name
        item["container_path"] = str(archive_path)
        item["archive_entry"] = archive_entry
        item["citation"] = (
            f"{archive_path.name}::{displayed_entry} line {item.get('line')} "
            f"offset {item.get('offset')} keyword {item.get('keyword')}"
        )
        if isinstance(item.get("citation_profile"), MutableMapping):
            item["citation_profile"]["source_path"] = display_path
            item["citation_profile"]["source_name"] = entry_path.name
            item["citation_profile"]["container_path"] = str(archive_path)
    return {
        "command": "source-search",
        "path": display_path,
        "container_path": str(archive_path),
        "archive_entry": archive_entry,
        "name": entry_path.name,
        "extension": suffix,
        "size": int(archive_entry["archive_entry_size"]),
        "container_size": archive_path.stat().st_size,
        "mime_type": mime_type,
        "keywords": normalized,
        "searchable": searchable,
        "truncated": truncated,
        "message": "ZIP entry text search completed." if searchable else "ZIP entry is not text-searchable in the bounded viewer.",
        "summary": {
            "match_count": len(matches),
            "limit": limit,
            **diagnostics,
        },
        "source_search_profile": source_search_profile(
            source_path=archive_path,
            searchable=searchable,
            truncated=truncated,
            match_count=len(matches),
            limit=limit,
            context=context,
            diagnostics=diagnostics,
        ),
        "source_search_full_cursor_contract": build_source_search_full_cursor_contract(),
        "matches": enriched,
    }


def source_search_profile(
    *,
    source_path: Path,
    searchable: bool,
    truncated: bool,
    match_count: int,
    limit: int,
    context: int,
    diagnostics: Mapping[str, object] | None = None,
) -> dict[str, object]:
    diagnostics = diagnostics or {}
    return {
        "profile_version": "current-file-search-v1",
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 17,
        "qc_prep_item_number": 56,
        "qc_prep_profile": "source-search-full-cursor-scan-v1",
        "source_search_full_cursor_contract": build_source_search_full_cursor_contract(),
        "source_path": str(source_path),
        "searchable": searchable,
        "match_count": match_count,
        "bounded_context_chars": context,
        "large_data_controls": {
            "result_limit": limit,
            "truncated": truncated,
            "document_extraction_limits": {
                "max_plain_text_bytes": max_plain_text_bytes_for_profile(diagnostics),
                "max_archive_member_bytes": max_plain_text_bytes_for_profile(diagnostics),
                "max_archive_total_bytes": max_plain_text_bytes_for_profile(diagnostics),
                "max_pdf_stream_decompressed_bytes": max_plain_text_bytes_for_profile(diagnostics),
                "limits_visible_to_gui": True,
            },
            "sqlite_row_scan_limit": diagnostics.get("sqlite_row_scan_limit"),
            "sqlite_scanned_row_count": diagnostics.get("sqlite_scanned_row_count"),
            "sqlite_scan_truncated": diagnostics.get("sqlite_scan_truncated"),
            "sqlite_full_cursor_scan": diagnostics.get("sqlite_full_cursor_scan"),
            "sqlite_result_limit_reached": diagnostics.get("sqlite_result_limit_reached"),
            "sqlite_resume_state": diagnostics.get("sqlite_resume_state"),
            "sqlite_resume_requested": diagnostics.get("sqlite_resume_requested"),
            "sqlite_resume_token": diagnostics.get("sqlite_resume_token"),
            "sqlite_resume_token_hash": diagnostics.get("sqlite_resume_token_hash"),
            "file_search_mode": diagnostics.get("file_search_mode"),
            "file_scan_start_offset": diagnostics.get("file_scan_start_offset"),
            "file_scan_end_offset": diagnostics.get("file_scan_end_offset"),
            "file_scanned_bytes": diagnostics.get("file_scanned_bytes"),
            "file_scan_truncated": diagnostics.get("file_scan_truncated"),
            "file_result_limit_reached": diagnostics.get("file_result_limit_reached"),
            "file_resume_state": diagnostics.get("file_resume_state"),
            "file_resume_requested": diagnostics.get("file_resume_requested"),
            "file_resume_token": diagnostics.get("file_resume_token"),
            "file_resume_token_hash": diagnostics.get("file_resume_token_hash"),
            "full_case_reindex_not_required": True,
            "sqlite_table_search_uses_limit": bool(diagnostics.get("sqlite_row_scan_limit")),
            "binary_search_is_bounded": True,
        },
        "reportability_decision": {
            "decision": "do-not-report-current-file-search-hit-without-viewer-citation",
            "allowed_use": "current-file-verification-pivot",
            "required_before_report": [
                "preserve line/offset/table locator",
                "copy citation into review note",
                "verify source hash if item is selected for report",
            ],
        },
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "large-file-search-benchmark-required",
            "source-search-trusted-locator-diff-required",
        ],
    }


def max_plain_text_bytes_for_profile(diagnostics: Mapping[str, object]) -> int:
    value = diagnostics.get("max_plain_text_bytes")
    return optional_int_for_api(value) or 50_000_000


def enrich_source_search_matches(source_path: Path, matches: Sequence[dict[str, object]]) -> list[dict[str, object]]:
    enriched: list[dict[str, object]] = []
    for index, match in enumerate(matches):
        locator = source_search_locator(match)
        citation = source_search_citation(source_path, match, locator)
        match_id = hashlib.sha256(f"{source_path}|{index}|{citation}|{match.get('snippet', '')}".encode("utf-8", "surrogatepass")).hexdigest()[:16]
        citation_profile = source_search_citation_profile(source_path, match, locator, citation)
        item = dict(match)
        item.update(
            {
                "match_id": match_id,
                "match_index": index,
                "pointer": f"source-search:/matches/{index}",
                "source_path": str(source_path),
                "source_name": source_path.name,
                "locator": locator,
                "citation": citation,
                "citation_profile": citation_profile,
                "source_viewer_locator": citation_profile.get("source_viewer_locator", {}),
                "review_note_citation": citation_profile.get("review_note_citation", {}),
                "review_hint": "Use this citation in the viewer review note, then verify source hashes before reporting.",
                "compare_preview": f"{citation}\n{match.get('snippet', '')}",
            }
        )
        enriched.append(item)
    return enriched


def source_search_citation_profile(
    source_path: Path,
    match: Mapping[str, object],
    locator: Mapping[str, object],
    citation: str,
) -> dict[str, object]:
    locator_type = "sqlite-table-row" if locator.get("table") else "byte-offset" if locator.get("offset_hex") else "text-line-offset"
    source_viewer_locator = (
        locator.get("source_viewer_locator")
        if isinstance(locator.get("source_viewer_locator"), Mapping)
        else {}
    )
    review_note = (
        match.get("review_note_citation")
        if isinstance(match.get("review_note_citation"), Mapping)
        else sqlite_row_review_note_citation(source_viewer_locator)
        if source_viewer_locator
        else {}
    )
    return {
        "profile_version": "current-file-search-citation-v1",
        "item_number": 17,
        "qc_prep_item": 11 if locator_type == "sqlite-table-row" else 17,
        "source_path": str(source_path),
        "source_name": source_path.name,
        "locator_type": locator_type,
        "citation": citation,
        "keyword": str(match.get("keyword") or ""),
        "line": locator.get("line"),
        "offset": locator.get("offset"),
        "offset_hex": locator.get("offset_hex", ""),
        "table": locator.get("table", ""),
        "column": locator.get("column", ""),
        "row_number": locator.get("row_number", ""),
        "rowid": locator.get("rowid", ""),
        "primary_key_values": locator.get("primary_key_values", {}),
        "source_viewer_locator": dict(source_viewer_locator),
        "review_note_citation": dict(review_note),
        "report_draft_profile": source_search_report_draft_profile(
            source_path=source_path,
            match=match,
            locator=locator,
            citation=citation,
            review_note=review_note if isinstance(review_note, Mapping) else {},
        ),
        "ready_for_review_note": bool(citation and match.get("snippet")),
        "ready_for_report": False,
        "required_before_report": [
            "verify source file hash",
            "confirm locator in source viewer",
            "attach analyst review status",
        ],
        "commercial_grade_blockers": [
            "source-search-trusted-locator-diff-required",
            "source-hash-verification-required-for-report",
        ],
    }


def source_search_report_draft_profile(
    *,
    source_path: Path,
    match: Mapping[str, object],
    locator: Mapping[str, object],
    citation: str,
    review_note: Mapping[str, object],
) -> dict[str, object]:
    locator_payload = (
        locator.get("source_viewer_locator")
        if isinstance(locator.get("source_viewer_locator"), Mapping)
        else {}
    )
    return {
        "profile_version": "current-file-search-report-draft-profile-v1",
        "qc_prep_item": 14,
        "source_name": source_path.name,
        "citation": citation,
        "structured_citation": str(review_note.get("text") or ""),
        "source_locator_hash": str(locator_payload.get("locator_sha256") or ""),
        "snippet_sha256": hashlib.sha256(str(match.get("snippet") or "").encode("utf-8", errors="replace")).hexdigest()
        if match.get("snippet")
        else "",
        "ready_for_review_note": bool(citation and match.get("snippet")),
        "ready_for_report_draft": bool(citation and match.get("snippet")),
        "report_note_prefixes": ["Current-file hit:", "Structured citation:", "Source locator:", "Snippet:", "Review hint:"],
        "required_before_report": [
            "save source-search hit to review note",
            "verify source hash",
            "confirm locator in source viewer",
            "mark include_in_report intentionally",
        ],
    }
