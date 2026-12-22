"""Values an import reads from run output rows."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

from ...json_stream import JsonStreamError, iter_array_items
from ..fts import sync_fts_row_nfc
from ..helpers import optional_str


def recorded_candidate_hashes(row: Mapping[str, object]) -> dict[str, str]:
    """Hashes a file candidate already carries (``hashes`` map or top-level keys)."""
    nested = row.get("hashes")
    source = nested if isinstance(nested, Mapping) else row
    return {
        algorithm: str(source[algorithm])
        for algorithm in ("md5", "sha1", "sha256")
        if isinstance(source.get(algorithm), str) and source.get(algorithm)
    }


# Key added to imported artifact rows: which run output row they came from.
ARTIFACT_SOURCE_LOCATOR_KEY = "source_locator"


def iter_output_member(
    outputs: Mapping[str, object], name: str, member: str, *, on_unread: Callable[[str], None] | None = None
) -> Iterator[object]:
    """Stream the ``member`` array of a run output file (bounded memory).

    ``on_unread`` gets ``name`` when the file is missing or damaged; the rows before the damage still come.
    """
    raw_path = outputs.get(name)
    if not raw_path:
        return
    path = Path(str(raw_path)).expanduser()
    if not path.is_file():
        if on_unread is not None:
            on_unread(name)
        return
    try:
        yield from iter_array_items(path, member)
    except (JsonStreamError, OSError):
        if on_unread is not None:
            on_unread(name)


_FILE_TIME_ORIGINS_WITH_EVIDENCE_TIMES = {"filesystem", "listing"}


def file_record_times(row: Mapping[str, object]) -> dict[str, str | None]:
    """Filesystem times of a files.json candidate (never acquisition-copy times).

    ``fs_*`` win; a legacy candidate without provenance keeps ``modified_at``;
    an acquisition copy's host time stays out of ``file_record``.
    """
    origin = str(row.get("modified_at_origin") or "")
    legacy = "modified_at_origin" not in row and "time_origin" not in row
    modified = row.get("fs_modified_at")
    if not modified and (legacy or origin in _FILE_TIME_ORIGINS_WITH_EVIDENCE_TIMES):
        modified = row.get("modified_at")
    return {
        "created_at": optional_str(row.get("fs_created_at")),
        "modified_at": optional_str(modified),
        "accessed_at": optional_str(row.get("fs_accessed_at")),
        "changed_at": optional_str(row.get("fs_changed_at")),
    }


def file_record_mime_type(row: Mapping[str, object]) -> str:
    import mimetypes

    signature = row.get("file_signature") if isinstance(row.get("file_signature"), Mapping) else {}
    detected = str(signature.get("detected") or "")
    by_signature = {
        "pdf": "application/pdf",
        "jpeg": "image/jpeg",
        "png": "image/png",
        "gif": "image/gif",
        "windows-pe": "application/vnd.microsoft.portable-executable",
        "ole-cfb": "application/x-ole-storage",
        "zip-ooxml": "application/zip",
        "sqlite": "application/vnd.sqlite3",
    }
    if detected in by_signature:
        return by_signature[detected]
    guessed, _encoding = mimetypes.guess_type(str(row.get("name") or row.get("path") or ""), strict=False)
    return guessed or ""


def sync_artifact_fts_nfc(
    connection: sqlite3.Connection,
    artifact_id: int,
    title: str,
    summary: str,
    data_json: str,
) -> None:
    """NFC the artifact_fts row the insert trigger copied from ``artifact``."""
    sync_fts_row_nfc(
        connection,
        "artifact_fts",
        artifact_id,
        {"title": title, "summary": summary, "metadata": data_json},
    )
