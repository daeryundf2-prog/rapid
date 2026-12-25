"""Text and hex previews of a source file or archived entry."""

from __future__ import annotations

import hashlib
import zipfile
from pathlib import Path

from ..docs import SUPPORTED_DOC_EXTS, extract_text
from ..zip_members import ARCHIVED_SOURCE_SEPARATOR, SourceReadError, find_zip_entry
from ..zip_names import (
    ZIP_DIRECTORY_ERRORS,
    ZIP_DOS_TIMEZONE,
    zip_datetime_iso,
    zip_entry_name,
)
from .constants import (
    MAX_ARCHIVED_SOURCE_ENTRY_BYTES,
)
from .values import is_probably_binary, is_probably_binary_bytes


def build_source_read_preview(source_path: Path, *, max_chars: int, hex_bytes: int) -> dict[str, object]:
    suffix = source_path.suffix.lower()
    if suffix in SUPPORTED_DOC_EXTS:
        try:
            text = extract_text(source_path, suffix.lstrip("."))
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
            return text_preview_payload(text, max_chars=max_chars, strategy="bounded-plain-text")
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
) -> tuple[dict[str, object], dict[str, object]]:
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
        preview = text_preview_payload(text, max_chars=max_chars, strategy="bounded-zip-entry-text")
    else:
        preview = hex_preview_payload_from_bytes(blob, hex_bytes=hex_bytes, total_size=info.file_size)
    preview.update(entry_metadata)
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
