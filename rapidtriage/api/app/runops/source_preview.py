"""Source previews and metadata: files, ZIP members, directories and run outputs."""

from __future__ import annotations

import datetime as dt
import mimetypes
from pathlib import Path
from urllib.parse import quote

from fastapi import HTTPException

from ....core.archive_entry import (
    ArchiveEntry,
    SourceFile,
    entry_image_size,
    open_source,
    resolve_archive_entry,
    source_size,
)
from ....core.doc_text import decode_text_with, detect_and_decode_text
from ....core.docs import (
    SUPPORTED_DOC_EXTS,
    extract_redacted_text,
    redact_document_text,
)
from ....core.hash_cache import compute_hashes_fresh, hash_cache_assessment
from ....core.pst.errors import PstError
from ....core.source_reader import SourceReadError, build_source_locator
from ....core.source_reader import (
    build_archived_source_preview as build_archived_source_read_preview,
)
from ..archive_entries import entry_in_memory, resolve_entry_or_raise
from ..constants import (
    DOCUMENT_PREVIEW_MAX_BYTES,
    HEX_PREVIEW_MAX_BYTES,
    SOURCE_TEXT_MAX_BYTES,
    SOURCE_TEXT_REDACTION_MARGIN_BYTES,
    SOURCE_VIEWER_VERSION,
)
from ..email import build_email_preview
from ..helpers import dt_from_epoch, is_probably_binary, is_sqlite_candidate
from ..hex import build_hex_preview
from ..image import build_image_preview
from ..mailbox_items import describe_rebuilt_mail, is_msg_file, msg_item_file
from ..media import build_media_preview
from ..previews import (
    build_json_preview,
    build_json_preview_from_text,
    build_plist_preview,
    build_xml_preview,
)
from ..sqlite import build_sqlite_preview
from ..viewer_core import (
    archived_source_viewer_actions,
    source_analyst_workbench_profile,
    source_compare_pin_profile,
    source_compare_workflow_metadata,
    source_review_evidence_tray_profile,
    source_review_workflow_metadata,
    source_viewer_actions,
    source_viewer_limitations,
    source_viewer_sandbox,
    source_viewer_specialization_profile,
)


def build_run_output_preview(*, run_id: str, output_name: str, output_path: Path) -> dict[str, object]:
    payload = build_source_preview(run_id, output_path)
    preview_limit = int(payload.get("viewer_sandbox", {}).get("max_inline_text_chars") or 20000)
    payload.update(
        {
            "command": "run-output-preview",
            "output_name": output_name,
            "download_url": f"/api/runs/{run_id}/outputs/{quote(output_name)}/file",
            "metadata_url": f"/api/runs/{run_id}/outputs/{quote(output_name)}/preview",
            "search_url": "",
            "viewer_actions": [
                {
                    "id": "download-output",
                    "label": "Download output",
                    "url": f"/api/runs/{run_id}/outputs/{quote(output_name)}/file",
                    "purpose": "Open the run output file that backs this workflow stage.",
                    "heavy": False,
                },
                {
                    "id": "open-run-summary",
                    "label": "Open run summary",
                    "url": f"/api/runs/{run_id}/summary",
                    "purpose": "Check workflow stage status and output provenance before citing this output.",
                    "heavy": False,
                },
            ],
            "output_preview_profile": {
                "profile_version": "run-output-preview-v1",
                "output_name": output_name,
                "output_path": str(output_path),
                "preview_type": payload.get("preview_type") or "binary",
                "bounded": True,
                "max_inline_text_chars": preview_limit,
                "download_url": f"/api/runs/{run_id}/outputs/{quote(output_name)}/file",
                "reportability_decision": {
                    "decision": "run-output-preview-is-review-aid",
                    "allowed_use": "analyst-output-verification-and-workflow-handoff",
                    "required_before_report": [
                        "verify source row or artifact provenance inside the output",
                        "check workflow stage warning_messages and parser limitations",
                        "cite source evidence rather than this preview when possible",
                    ],
                },
            },
        }
    )
    payload["viewer_limitations"] = [
        "Run output preview is bounded and read-only.",
        "Download or open the full output when the preview is truncated.",
        "Report citations should point to source rows/provenance, not only this preview.",
    ]
    return payload


def _source_viewer_profiles(
    run_id: str, source_path: Path, *, suffix: str, mime_type: str, max_chars: int
) -> dict[str, object]:
    """The sandbox, specialization, review, compare and workbench blocks of a source preview."""
    return {
        "viewer_sandbox": source_viewer_sandbox(source_path, suffix=suffix, mime_type=mime_type, max_chars=max_chars),
        "source_viewer_specialization_profile": source_viewer_specialization_profile(
            run_id=run_id,
            source_path=source_path,
            suffix=suffix,
            mime_type=mime_type,
            max_chars=max_chars,
        ),
        "review_evidence_tray_profile": source_review_evidence_tray_profile(run_id=run_id, source_path=source_path),
        "review_workflow": source_review_workflow_metadata(),
        "compare_workflow": source_compare_workflow_metadata(),
        "compare_pin_profile": source_compare_pin_profile(run_id=run_id, source_path=source_path),
        "analyst_workbench_profile": source_analyst_workbench_profile(
            run_id=run_id,
            source_path=source_path,
            suffix=suffix,
            mime_type=mime_type,
            max_chars=max_chars,
        ),
    }


def build_archived_source_api_preview(run_id: str, archive_path: Path, entry_name: str, *, max_chars: int = 20000) -> dict[str, object]:
    try:
        preview, archive_entry = build_archived_source_read_preview(
            archive_path,
            entry_name=entry_name,
            max_chars=max_chars,
            hex_bytes=HEX_PREVIEW_MAX_BYTES,
        )
    except SourceReadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    stat = archive_path.stat()
    displayed_entry = str(archive_entry["archive_entry_name"])
    display_path = f"{archive_path}::{displayed_entry}"
    entry_path = Path(displayed_entry)
    suffix = entry_path.suffix.lower()
    mime_type = mimetypes.guess_type(entry_path.name)[0] or "application/octet-stream"
    # The entry's text is masked as a file of that name would be; zip_entry carries the same text.
    entry_text = str(preview.get("text") or "")
    if entry_text:
        preview["text"] = redact_document_text(entry_path, entry_text)
    quoted_archive_path = quote(str(archive_path))
    quoted_display_path = quote(display_path)
    source_locator = build_source_locator(preview)
    viewer_limitations = source_viewer_limitations(archive_path, suffix=suffix, mime_type=mime_type, max_chars=max_chars)
    viewer_limitations.extend(
        [
            "ZIP entry preview is read in-memory without extraction and is capped to one bounded archive member.",
            "Archive completeness, original container provenance, nested archives, and encrypted entries require separate validation.",
        ]
    )
    entry_metadata = {
        "container_type": "zip",
        "container_path": str(archive_path),
        "archive_entry_name": displayed_entry,
        "archive_entry_crc32": archive_entry.get("archive_entry_crc32"),
        "archive_entry_size": archive_entry.get("archive_entry_size"),
        "source_preview_path": display_path,
        "source_preview_url": f"/api/runs/{run_id}/source-preview?path={quoted_display_path}",
    }
    payload: dict[str, object] = {
        "path": display_path,
        "container_path": str(archive_path),
        "name": entry_path.name,
        "extension": suffix,
        "size": int(archive_entry["archive_entry_size"]),
        "container_size": stat.st_size,
        "modified_at": archive_entry.get("archive_entry_modified_at") or "",
        "container_modified_at": dt.datetime.fromtimestamp(stat.st_mtime, dt.timezone.utc).isoformat(),
        "mime_type": mime_type,
        "download_url": f"/api/runs/{run_id}/source-file?path={quoted_archive_path}",
        "metadata_url": f"/api/runs/{run_id}/source-metadata?path={quoted_archive_path}&hash=true",
        "search_url": f"/api/runs/{run_id}/source-search?path={quoted_display_path}",
        "viewer_actions": archived_source_viewer_actions(run_id, archive_path, display_path),
        "viewer_limitations": viewer_limitations,
        **_source_viewer_profiles(run_id, archive_path, suffix=suffix, mime_type=mime_type, max_chars=max_chars),
        "preview_type": preview.get("preview_type", "binary"),
        "text": preview.get("text", ""),
        "hex": preview.get("hex", {}),
        "truncated": bool(preview.get("truncated", False)),
        "redacted": bool(entry_text) and preview["text"] != entry_text,
        "message": preview.get("message", "ZIP entry preview is available."),
        "archive_entry": archive_entry,
        "zip_entry": preview,
        "source_locator": source_locator,
        "viewer_metadata": {
            "source_format": suffix.lstrip(".") or "archive-entry",
            "strategy": preview.get("strategy", "bounded-zip-entry"),
            "preview_status": "available",
            "parser": "rapidtriage.source-viewer.zip-entry",
            "parser_version": SOURCE_VIEWER_VERSION,
            **entry_metadata,
        },
    }
    if preview.get("preview_type") != "text" and mime_type.startswith(("image/", "audio/", "video/")):
        # The member's bytes are served by source-file, so it opens in the image/media views like a file.
        kind = "image" if mime_type.startswith("image/") else "media"
        payload["preview_type"] = kind
        payload[kind] = {"mime_type": mime_type}
        if kind == "image":
            payload["image"].update(entry_image_size(resolve_archive_entry(archive_path, displayed_entry)))
    if suffix in {".eml", ".mbox"}:
        mail = entry_in_memory(resolve_entry_or_raise(archive_path, displayed_entry))
        payload.update(build_email_preview(mail, suffix, run_id=run_id))
        payload["viewer_metadata"].update(entry_metadata)
    if is_msg_file(entry_path) and _add_msg_preview(payload, run_id, resolve_entry_or_raise(archive_path, displayed_entry)):
        payload["viewer_metadata"].update(entry_metadata)
    if suffix in {".json", ".jsonl", ".ndjson"} and preview.get("preview_type") == "text":
        # The entry's own text: the JSON builder masks it (and its parsed strings) and sets `redacted`.
        payload.update(build_json_preview_from_text(entry_text, suffix, path=entry_path))
        payload["viewer_metadata"].update(
            {
                "parser": "rapidtriage.source-viewer.zip-entry-json",
                **entry_metadata,
            }
        )
    return payload


def _add_msg_preview(payload: dict[str, object], run_id: str, source: SourceFile) -> bool:
    """Show the item of a .msg file as a mail; ``False``, with the reason in ``payload``, when it cannot be read."""
    try:
        held = msg_item_file(source)
    except (PstError, OSError) as exc:
        reason = f"MSG 파일을 메일로 읽지 못했습니다: {exc}"
        payload["viewer_limitations"] = [reason, *payload["viewer_limitations"]]
        return False
    payload.update(build_email_preview(held, ".eml", run_id=run_id))
    describe_rebuilt_mail(payload, held)
    return True


def build_source_preview(run_id: str, source_path: Path, *, max_chars: int = 20000) -> dict[str, object]:
    stat = source_path.stat()
    suffix = source_path.suffix.lower()
    mime_type = mimetypes.guess_type(source_path.name)[0] or "application/octet-stream"
    quoted_path = quote(str(source_path))
    payload: dict[str, object] = {
        "path": str(source_path),
        "name": source_path.name,
        "extension": suffix,
        "is_directory": False,
        "size": stat.st_size,
        "modified_at": source_path.stat().st_mtime,
        "mime_type": mime_type,
        "download_url": f"/api/runs/{run_id}/source-file?path={quoted_path}",
        "metadata_url": f"/api/runs/{run_id}/source-metadata?path={quoted_path}",
        "search_url": f"/api/runs/{run_id}/source-search?path={quoted_path}",
        "viewer_actions": source_viewer_actions(run_id, source_path),
        "viewer_limitations": source_viewer_limitations(source_path, suffix=suffix, mime_type=mime_type, max_chars=max_chars),
        **_source_viewer_profiles(run_id, source_path, suffix=suffix, mime_type=mime_type, max_chars=max_chars),
        "preview_type": "binary",
        "text": "",
        "truncated": False,
        # Masking (redact_document_text) changed the text this preview shows: the console says so.
        "redacted": False,
        "message": "No inline preview is available for this file type.",
        "viewer_metadata": {
            "source_format": suffix.lstrip(".") or "unknown",
            "strategy": "binary-fallback",
            "preview_status": "not-available",
            "parser": "rapidtriage.source-viewer",
            "parser_version": SOURCE_VIEWER_VERSION,
        },
    }
    if mime_type.startswith("image/"):
        payload.update(build_image_preview(source_path, image_url=str(payload["download_url"]), run_id=run_id))
        return payload
    if is_sqlite_candidate(source_path, suffix):
        payload.update(build_sqlite_preview(source_path, run_id=run_id))
        return payload
    if suffix in {".json", ".jsonl", ".ndjson"}:
        payload.update(build_json_preview(source_path, suffix))
        return payload
    if suffix == ".plist":
        payload.update(build_plist_preview(source_path))
        return payload
    if suffix == ".xml":
        payload.update(build_xml_preview(source_path))
        return payload
    if suffix in {".eml", ".mbox"}:
        payload.update(build_email_preview(source_path, suffix, run_id=run_id))
        return payload
    if is_msg_file(source_path) and _add_msg_preview(payload, run_id, source_path):
        return payload
    if mime_type.startswith(("audio/", "video/")):
        payload.update(build_media_preview(source_path, mime_type=mime_type, run_id=run_id))
        return payload

    text = ""
    redacted = False
    if suffix in SUPPORTED_DOC_EXTS:
        try:
            text, redacted = extract_redacted_text(
                source_path,
                suffix.lstrip("."),
                max_input_bytes=DOCUMENT_PREVIEW_MAX_BYTES,
                max_archive_member_bytes=DOCUMENT_PREVIEW_MAX_BYTES,
                max_archive_total_bytes=DOCUMENT_PREVIEW_MAX_BYTES,
                include_layout=True,
            )
        except Exception as exc:
            payload["message"] = f"Text extraction failed: {exc}"
            return payload
    elif stat.st_size <= 2_000_000 and not is_probably_binary(source_path):
        try:
            raw = source_path.read_text(encoding="utf-8", errors="ignore")
        except UnicodeError as exc:
            payload["message"] = f"Text decoding failed: {exc}"
            return payload
        text = redact_document_text(source_path, raw)
        redacted = text != raw

    if text:
        payload["preview_type"] = "text"
        payload["text"] = text[:max_chars]
        payload["truncated"] = len(text) > max_chars
        payload["message"] = "Text preview is available."
        payload["redacted"] = redacted
        payload["viewer_metadata"] = {
            "source_format": suffix.lstrip(".") or "text",
            "strategy": "bounded-text",
            "preview_status": "available",
            "parser": "rapidtriage.source-viewer.text",
            "parser_version": SOURCE_VIEWER_VERSION,
            "max_chars": max_chars,
        }
        return payload
    payload.update(build_hex_preview(source_path, run_id=run_id))
    return payload


def build_source_text(source_path: SourceFile, *, max_bytes: int = SOURCE_TEXT_MAX_BYTES) -> dict[str, object]:
    """The first ``max_bytes`` of a file as text for the console, its secrets masked as the text
    preview masks them (:func:`~rapidtriage.core.docs.redact_document_text`); the raw bytes stay
    behind ``source-file`` (원본 열기).

    Decoded in the preview's order (:func:`~rapidtriage.core.doc_text.detect_and_decode_text`); a
    character the cap cuts in two is left out. A secret the cap cuts in two (a recovery password,
    a saved-password value) is not recognised in the prefix alone, so up to
    SOURCE_TEXT_REDACTION_MARGIN_BYTES past the cap are read and redacted as well, and the text ends
    where the two redactions part: before the cut secret, never with part of it.
    """
    size = source_size(source_path)
    window_bytes = max_bytes + SOURCE_TEXT_REDACTION_MARGIN_BYTES
    with open_source(source_path) as handle:
        data = handle.read(window_bytes)
    complete = len(data) <= max_bytes
    shown, codec = detect_and_decode_text(data[:max_bytes], final=complete)
    # A member is masked as a file of that name would be.
    redaction_path = source_path.entry_path if isinstance(source_path, ArchiveEntry) else source_path
    text = redact_document_text(redaction_path, shown)
    if not complete:
        window = decode_text_with(data, codec, final=len(data) < window_bytes)
        text = text[: _common_prefix_length(text, redact_document_text(redaction_path, window))]
    return {
        "path": str(source_path),
        "name": source_path.name,
        "size": size,
        "max_bytes": max_bytes,
        "bytes_read": min(len(data), max_bytes),
        "complete": complete,
        "text": text,
        # Masked or cut before a secret: the console says so next to the text.
        "redacted": text != shown,
    }


def _common_prefix_length(left: str, right: str) -> int:
    # Binary search on slice equality: a C comparison per step instead of a Python loop per character.
    low, high = 0, min(len(left), len(right))
    while low < high:
        middle = (low + high + 1) // 2
        if left[:middle] == right[:middle]:
            low = middle
        else:
            high = middle - 1
    return low


DIRECTORY_PREVIEW_MESSAGE = "디렉터리는 미리보기가 없습니다. 디렉터리 안의 파일을 선택하세요."


def build_directory_metadata(source_path: Path) -> dict[str, object]:
    """``source-metadata`` for a directory: 200 with ``is_directory: true``, no size/hashes."""
    stat = source_path.stat()
    return {
        "command": "source-metadata",
        "path": str(source_path),
        "name": source_path.name,
        "extension": "",
        "is_directory": True,
        "size": None,
        "modified_at": dt_from_epoch(stat.st_mtime),
        "created_at": dt_from_epoch(getattr(stat, "st_birthtime", stat.st_ctime)),
        "mime_type": "inode/directory",
        "hashes": {},
        "hash_status": "not-applicable-directory",
    }


def build_directory_preview(run_id: str, source_path: Path) -> dict[str, object]:
    """``source-preview`` for a directory: 200, ``preview_type: "directory"``, no content preview."""
    return {
        "run_id": run_id,
        "path": str(source_path),
        "name": source_path.name,
        "extension": "",
        "is_directory": True,
        "size": None,
        "modified_at": source_path.stat().st_mtime,
        "mime_type": "inode/directory",
        "metadata_url": f"/api/runs/{run_id}/source-metadata?path={quote(str(source_path))}",
        "preview_type": "directory",
        "text": "",
        "truncated": False,
        "message": DIRECTORY_PREVIEW_MESSAGE,
        "viewer_metadata": {
            "source_format": "directory",
            "strategy": "directory-no-preview",
            "preview_status": "not-applicable",
            "parser": "rapidtriage.source-viewer",
            "parser_version": SOURCE_VIEWER_VERSION,
        },
    }


def build_source_metadata(source_path: Path, *, include_hashes: bool) -> dict[str, object]:
    stat = source_path.stat()
    mime_type = mimetypes.guess_type(source_path.name)[0] or "application/octet-stream"
    payload: dict[str, object] = {
        "command": "source-metadata",
        "path": str(source_path),
        "name": source_path.name,
        "extension": source_path.suffix.lower(),
        "is_directory": False,
        "size": stat.st_size,
        "modified_at": dt_from_epoch(stat.st_mtime),
        "created_at": dt_from_epoch(getattr(stat, "st_birthtime", stat.st_ctime)),
        "mime_type": mime_type,
        "hashes": {},
        "hash_status": "not-requested",
        "hash_cache_assessment": hash_cache_assessment(),
    }
    if include_hashes:
        # WHY: the viewer displays this as the source hash of the evidence; read the bytes now instead of
        # the metadata-keyed cache, which misses a same-size rewrite with a restored mtime timestamp.
        payload["hashes"] = compute_hashes_fresh(source_path)
        payload["hash_source"] = "fresh-file-read"
        payload["hash_status"] = "computed"
        payload["hash_cache_assessment"] = hash_cache_assessment()
    return payload
