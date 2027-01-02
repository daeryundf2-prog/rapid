"""Text and hex previews of a source file or archived entry."""

from __future__ import annotations

import hashlib
import zipfile
from collections.abc import Mapping
from pathlib import Path

from ..docs import SUPPORTED_DOC_EXTS, extract_text
from ..docs.redaction import mask_shown_text
from ..source_paths import is_relative_to
from ..zip_members import ARCHIVED_SOURCE_SEPARATOR, SourceReadError, find_zip_entry
from ..zip_names import (
    ZIP_DIRECTORY_ERRORS,
    ZIP_DOS_TIMEZONE,
    zip_datetime_iso,
    zip_entry_name,
)
from .citation import build_source_locator
from .constants import (
    DEFAULT_MAX_TEXT_CHARS,
    MAX_ARCHIVED_SOURCE_ENTRY_BYTES,
    SOURCE_READ_PROFILE_VERSION,
)
from .values import is_probably_binary, is_probably_binary_bytes


def build_source_read_preview(source_path: Path, *, max_chars: int, hex_bytes: int) -> dict[str, object]:
    suffix = source_path.suffix.lower()
    if suffix in SUPPORTED_DOC_EXTS:
        try:
            text = extract_text(source_path, suffix.lstrip("."), preserve_cells=True)
            return text_preview_payload(text, max_chars=max_chars, strategy="document-text-extract")
        except Exception as exc:
            return {
                "preview_type": "error",
                "strategy": "document-text-extract",
                "message": f"text extraction failed: {exc}",
                "truncated": False,
            }

    if source_path.stat().st_size <= max_chars and not is_probably_binary(source_path):
        try:
            text = source_path.read_text(encoding="utf-8", errors="replace")
            return _masked_preview(source_path, text, max_chars=max_chars, strategy="bounded-plain-text")
        except OSError as exc:
            return {
                "preview_type": "error",
                "strategy": "bounded-plain-text",
                "message": f"text read failed: {exc}",
                "truncated": False,
            }

    return hex_preview_payload(source_path, hex_bytes=hex_bytes)


def build_archived_source_preview(
    archive_path: Path,
    *,
    entry_name: str,
    max_chars: int,
    hex_bytes: int,
    masked: bool = False,
) -> tuple[dict[str, object], dict[str, object]]:
    """The preview of one ZIP member and its locator. ``masked``: its text with secrets masked as a file of the
    member's name would be (:func:`~rapidtriage.core.docs.redaction.mask_shown_text`); else the member's own text."""
    try:
        with zipfile.ZipFile(archive_path) as archive:
            entry_index, info = find_zip_entry(archive, entry_name.replace("\\", "/"))
            if info.is_dir():
                raise SourceReadError(f"archive entry is a directory: {entry_name}")
            whole = info.file_size <= MAX_ARCHIVED_SOURCE_ENTRY_BYTES
            # Past the cap only the head is read: enough for the hex preview, never the whole member.
            with archive.open(info) as handle:
                blob = handle.read(info.file_size if whole else hex_bytes)
    except NotImplementedError as exc:
        raise SourceReadError(f"unsupported zip feature ({exc}): {archive_path}") from exc
    except ZIP_DIRECTORY_ERRORS as exc:
        raise SourceReadError(f"invalid zip archive: {archive_path}") from exc
    except KeyError as exc:
        raise SourceReadError(f"archive entry not found: {entry_name}") from exc
    except RuntimeError as exc:
        # zipfile's answer to an encrypted member opened without a password.
        raise SourceReadError(f"archive entry is encrypted and cannot be read: {entry_name}") from exc
    except OSError as exc:
        raise SourceReadError(f"failed to read archive entry {entry_name}: {exc}") from exc

    entry_hashes = (
        {
            "sha256": hashlib.sha256(blob).hexdigest(),
            "md5": hashlib.md5(blob).hexdigest(),
            "sha1": hashlib.sha1(blob).hexdigest(),
        }
        if whole
        else {}
    )
    entry_metadata = {
        "container_type": "zip",
        "archive_path": str(archive_path),
        "archive_entry_name": zip_entry_name(info)[0],
        "archive_entry_index": entry_index,
        "archive_entry_size": info.file_size,
        "archive_entry_compressed_size": info.compress_size,
        "archive_entry_crc32": f"{info.CRC:08x}",
        "archive_entry_modified_at": zip_datetime_iso(info),
        "archive_entry_modified_at_timezone": ZIP_DOS_TIMEZONE,
        "entry_hashes": entry_hashes,
        "source_path": f"{archive_path}{ARCHIVED_SOURCE_SEPARATOR}{zip_entry_name(info)[0]}",
        "large_data_controls": {
            "max_entry_bytes": MAX_ARCHIVED_SOURCE_ENTRY_BYTES,
            "extraction_mode": "in-memory-bounded-single-entry",
            "writes_extracted_files": False,
        },
    }

    if whole and len(blob) <= max_chars and not is_probably_binary_bytes(blob):
        text = blob.decode("utf-8", errors="replace")
        strategy = "bounded-zip-entry-text"
        if masked:
            preview = _masked_preview(Path(zip_entry_name(info)[0]), text, max_chars=max_chars, strategy=strategy)
        else:
            preview = text_preview_payload(text, max_chars=max_chars, strategy=strategy)
    else:
        preview = hex_preview_payload_from_bytes(blob, hex_bytes=hex_bytes, total_size=info.file_size)
    preview.update(entry_metadata)
    preview["core_accuracy_gates"] = {
        "component": "source-read-zip-entry-locator",
        "satisfied_checks": [
            "zip entry read without extraction",
            "entry size cap enforced",
            "entry crc and hashes emitted",
            "container path and entry locator preserved",
        ],
        "remaining_blockers": [
            "archive completeness and original evidence container provenance must be validated separately",
            "nested archives and encrypted zip entries are not expanded by source-read",
        ],
    }
    return preview, entry_metadata


def build_mailbox_item_preview(
    container: Path, name: str, *, max_chars: int
) -> tuple[dict[str, object], dict[str, object]]:
    """Text of one item of an Outlook mailbox (``folder/0x200024``) with its attached documents."""
    path = f"{container}{ARCHIVED_SOURCE_SEPARATOR}{name}"
    try:
        text = extract_text(Path(path), container.suffix.lower().lstrip("."))
    except (ValueError, OSError) as exc:
        raise SourceReadError(f"failed to read mailbox item {name}: {exc}") from exc
    preview = text_preview_payload(text, max_chars=max_chars, strategy="outlook-item-text")
    entry = {
        "container_type": "outlook-mailbox",
        "archive_path": str(container),
        "archive_entry_name": name,
        "archive_entry_size": len(text.encode("utf-8", errors="replace")),
        "archive_entry_modified_at": "",
        "source_path": path,
    }
    preview.update(entry)
    return preview, entry


def _masked_preview(path: Path, text: str, *, max_chars: int, strategy: str) -> dict[str, object]:
    """:func:`text_preview_payload` of ``text`` with its secrets masked, marked ``redacted`` when there are any."""
    shown = mask_shown_text(path, text)
    preview = text_preview_payload(shown, max_chars=max_chars, strategy=strategy)
    if shown != text:
        preview["redacted"] = True
    return preview


def text_preview_payload(text: str, *, max_chars: int, strategy: str) -> dict[str, object]:
    preview = text[:max_chars]
    return {
        "preview_type": "text",
        "strategy": strategy,
        "text": preview,
        "text_length": len(text),
        "preview_length": len(preview),
        "text_sha256": hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest(),
        "truncated": len(text) > len(preview),
        "line_count": text.count("\n") + (1 if text else 0),
        "message": "Text preview is available.",
    }


def hex_preview_payload(source_path: Path, *, hex_bytes: int) -> dict[str, object]:
    with source_path.open("rb") as handle:
        blob = handle.read(hex_bytes)
    return hex_preview_payload_from_bytes(blob, hex_bytes=hex_bytes, total_size=source_path.stat().st_size)


def hex_preview_payload_from_bytes(blob: bytes, *, hex_bytes: int, total_size: int) -> dict[str, object]:
    blob = blob[:hex_bytes]
    ascii_preview = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in blob)
    return {
        "preview_type": "hex",
        "strategy": "bounded-hex",
        "offset": 0,
        "byte_count": len(blob),
        "hex": blob.hex(),
        "ascii": ascii_preview,
        "preview_sha256": hashlib.sha256(blob).hexdigest() if blob else "",
        "truncated": total_size > len(blob),
        "message": "Binary/large-file hex preview is available.",
    }


def forensic_read_profile(
    *,
    source_path: Path,
    analysis_root: Path,
    preview: Mapping[str, object],
    hashes: Mapping[str, str],
    include_hashes: bool,
) -> dict[str, object]:
    return {
        "profile_version": SOURCE_READ_PROFILE_VERSION,
        "read_mode": "read-only-bounded-preview",
        "source_scope": "completed-run-analysis-root",
        "path_inside_analysis_root": is_relative_to(source_path, analysis_root),
        "preview_type": str(preview.get("preview_type") or ""),
        "source_locator_type": str(build_source_locator(preview).get("locator_type") or ""),
        "container_type": str(preview.get("container_type") or ""),
        "archive_entry_name": str(preview.get("archive_entry_name") or ""),
        "hashes_computed": bool(hashes),
        "hash_algorithms": sorted(hashes) if hashes else [],
        "hashes_requested": include_hashes,
        "safe_for_large_case": preview.get("preview_type") == "sqlite-table"
        or bool(preview.get("truncated"))
        or source_path.stat().st_size <= DEFAULT_MAX_TEXT_CHARS,
        "limitations": [
            "Preview may be truncated to keep analysis responsive.",
            "Source preview does not replace original evidence image/container provenance.",
            "Binary preview is a bounded hex sample unless a dedicated parser/viewer exists.",
        ],
    }
