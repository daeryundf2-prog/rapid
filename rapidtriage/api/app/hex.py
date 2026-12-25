from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi import HTTPException

from ...core.archive_entry import (
    SourceFile,
    hash_source,
    open_source,
    source_size,
)
from .constants import (
    HEX_PREVIEW_MAX_BYTES,
    HEX_PREVIEW_ROW_WIDTH,
    HEX_RANGE_EXPORT_MAX_BYTES,
    SOURCE_VIEWER_VERSION,
)
from .helpers import compute_hashes_for_bytes
from .viewer_core import structured_viewer_metadata


def build_hex_preview(source_path: Path) -> dict[str, object]:
    try:
        with source_path.open("rb") as handle:
            data = handle.read(HEX_PREVIEW_MAX_BYTES + 1)
    except OSError as exc:
        return {
            "preview_type": "binary",
            "message": f"Hex preview failed: {exc}",
            "viewer_metadata": structured_viewer_metadata("binary", "hex-preview-failed", "parse-failed"),
            "hex": {"error": str(exc)},
        }
    preview = data[:HEX_PREVIEW_MAX_BYTES]
    preview_hashes = compute_hashes_for_bytes(preview)
    rows = build_hex_rows(preview)
    return {
        "preview_type": "hex",
        "message": "Bounded hex preview is available.",
        "text": "",
        "truncated": len(data) > HEX_PREVIEW_MAX_BYTES,
        "viewer_metadata": {
            "source_format": source_path.suffix.lower().lstrip(".") or "binary",
            "strategy": "bounded-hex-preview",
            "preview_status": "available",
            "parser": "rapidtriage.source-viewer.hex",
            "parser_version": SOURCE_VIEWER_VERSION,
            "max_bytes": HEX_PREVIEW_MAX_BYTES,
            "row_width": HEX_PREVIEW_ROW_WIDTH,
        },
        "hex": {
            "offset_base": 0,
            "bytes_read": len(preview),
            "max_bytes": HEX_PREVIEW_MAX_BYTES,
            "row_width": HEX_PREVIEW_ROW_WIDTH,
            "preview_sha256": preview_hashes["sha256"],
            "source_hash_status": "available-on-demand-via-source-metadata",
            "first_offset_hex": "0x00000000" if preview else "",
            "last_offset_hex": f"0x{max(len(preview) - 1, 0):08x}" if preview else "",
            "rows": rows,
            "truncated": len(data) > HEX_PREVIEW_MAX_BYTES,
            "safety": "read-only bounded preview; use source hashes before reporting byte offsets",
        },
    }


def build_hex_rows(data: bytes, *, base_offset: int = 0) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for relative_offset in range(0, len(data), HEX_PREVIEW_ROW_WIDTH):
        chunk = data[relative_offset : relative_offset + HEX_PREVIEW_ROW_WIDTH]
        absolute_offset = base_offset + relative_offset
        rows.append(
            {
                "offset": absolute_offset,
                "relative_offset": relative_offset,
                "offset_hex": f"0x{absolute_offset:08x}",
                "hex": " ".join(f"{byte:02x}" for byte in chunk),
                "ascii": "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk),
            }
        )
    return rows


def build_hex_range_citation_package(
    *,
    run_id: str,
    source_path: SourceFile,
    offset: int,
    length: int,
    include_source_hashes: bool,
) -> dict[str, object]:
    size = source_size(source_path)
    if offset >= size:
        raise HTTPException(status_code=416, detail="offset is outside the source file")
    read_length = min(length, HEX_RANGE_EXPORT_MAX_BYTES, max(size - offset, 0))
    with open_source(source_path) as handle:
        handle.seek(offset)
        data = handle.read(read_length)
    range_hashes = compute_hashes_for_bytes(data)
    rows = build_hex_rows(data, base_offset=offset)
    end_exclusive = offset + len(data)
    citation_id = hashlib.sha256(
        f"{run_id}|{source_path}|{size}|{offset}|{end_exclusive}|{range_hashes['sha256']}".encode("utf-8", "surrogatepass")
    ).hexdigest()[:16]
    source_hashes: dict[str, str] = {}
    if include_source_hashes:
        # WHY: a cited source hash must describe the evidence bytes read now; the metadata-keyed cache
        # misses a same-size rewrite whose mtime timestamp was restored.
        source_hashes = hash_source(source_path)
    return {
        "command": "source-hex-range",
        "profile_version": "hex-range-citation-package-v1",
        "citation_id": citation_id,
        "path": str(source_path),
        "name": source_path.name,
        "size": size,
        "offset": offset,
        "offset_hex": f"0x{offset:08x}",
        "end_offset_exclusive": end_exclusive,
        "end_offset_exclusive_hex": f"0x{end_exclusive:08x}",
        "length_requested": length,
        "length_returned": len(data),
        "max_export_bytes": HEX_RANGE_EXPORT_MAX_BYTES,
        "truncated": length > len(data),
        "range_hashes": range_hashes,
        "source_hashes": source_hashes,
        "source_hash_status": "computed" if include_source_hashes else "available-on-demand",
        "source_hash_source": "fresh-file-read" if include_source_hashes else "not-computed",
        "rows": rows,
        "citation": (
            f"{source_path.name} bytes {offset}-{max(end_exclusive - 1, offset)} "
            f"({f'0x{offset:08x}'}-{f'0x{max(end_exclusive - 1, offset):08x}'}) "
            f"sha256={range_hashes['sha256']}"
        ),
        "copy_safe_citation": {
            "text": (
                f"Source={source_path.name}; range={offset}-{max(end_exclusive - 1, offset)}; "
                f"offset_hex=0x{offset:08x}; length={len(data)}; range_sha256={range_hashes['sha256']}; "
                f"citation_id={citation_id}"
            ),
            "redacts_full_path": True,
            "full_path_available_in_authorized_payload": True,
        },
    }
