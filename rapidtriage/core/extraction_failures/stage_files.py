"""File names of the E01 extraction stage and long-path-safe file helpers."""

from __future__ import annotations

import hashlib
import json
import os
import unicodedata
from collections.abc import Mapping
from pathlib import Path

from ..stream_digest import update_digests

E01_EXTRACT_DIR_NAME = "fs"
E01_LEGACY_EXTRACT_DIR_NAMES = ("filesystem",)
E01_STAGE_STATUS_NAME = "rapidtriage-e01-stage-status.json"
RAW_IMAGE_STAGE_STATUS_NAME = "rapidtriage-raw-image-stage-status.json"
SYSTEM_DIR_NAME = "_system"
DELETED_SWEEP_DIR = "_deleted_mft"
"""Folder below the extraction root that holds only deleted files, as ``<record>-<name>``."""

TSK_RECOVER_STDERR_LOG_NAME = "tsk_recover-stderr.log"
EXTRACTION_FAILURES_NAME = "extraction-failures.json"
FLS_LISTING_NAME = "fls-rpl.txt"
DELETED_POSSIBLY_REUSED_NAME = "deleted-possibly-reused.json"
EXTRACTION_INODE_MAP_NAME = "extraction-inode-map.jsonl"
LONG_PATH_DIR_NAME = "long"
LONG_PATH_MAP_NAME = "long-path-map.json"
ZERO_BYTE_LISTING_NAME = "zero-byte-listing.json"
ADS_DIR_NAME = "ads"
ADS_MAP_NAME = "ads-map.json"
GAP_RECOVERY_SUMMARY_NAME = "extraction-gap-recovery.json"

GAP_RECOVERY_PROFILE_VERSION = "e01-extraction-gap-recovery-v1"
WINDOWS_MAX_PATH = 260
WINDOWS_MAX_DIR_PATH = 248

LONG_PATH_SOURCE_ID = "icat-long-path-fallback"
ZERO_BYTE_SOURCE_ID = "fls-listing-zero-byte"
ADS_SOURCE_ID = "icat-ads-stream"
NATIVE_ADS_SOURCE_ID = "native-ads-stream"
# WHY: icat ended without an error, but the evidence file system lists another size than the copy has.
SIZE_MISMATCH_STATUS = "size-mismatch"
CONTENT_STATUSES = frozenset({"recovered", SIZE_MISMATCH_STATUS})


# --------------------------------------------------------------------------
# Paths
# --------------------------------------------------------------------------


def extended_length_path(path: Path | str) -> str:
    """Return a ``\\\\?\\`` extended-length form of an absolute Windows path.

    On non-Windows hosts the path is returned unchanged. Extended paths bypass
    ``MAX_PATH`` so recovering a long-path file cannot itself hit the limit.
    """
    text = str(path)
    if os.name != "nt":
        return text
    if text.startswith("\\\\?\\"):
        return text
    absolute = os.path.abspath(text)
    if absolute.startswith("\\\\"):
        return "\\\\?\\UNC\\" + absolute[2:]
    return "\\\\?\\" + absolute


def windows_path_length(text: str) -> int:
    """UTF-16 code-unit length, which is what ``MAX_PATH`` counts."""
    return len(text.encode("utf-16-le", errors="surrogatepass")) // 2


def normalize_relative_key(path: str) -> str:
    """Comparison key for relative paths: '/' separators, NFC, casefolded."""
    cleaned = path.replace("\\", "/").strip("/")
    return unicodedata.normalize("NFC", cleaned).casefold()


# --------------------------------------------------------------------------
# On-disk checks and hashing
# --------------------------------------------------------------------------


def _hash_file(path: Path) -> tuple[int, str]:
    digest = hashlib.sha256()
    with open(extended_length_path(path), "rb") as handle:
        size = update_digests(handle, digest)
    return size, digest.hexdigest()


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(extended_length_path(tmp), "w", encoding="utf-8", errors="surrogateescape") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=1)
    os.replace(extended_length_path(tmp), extended_length_path(path))


def _json_text(value: str) -> str:
    """Make a surrogateescape string JSON/UTF-8 safe (lone surrogates -> ``?``)."""
    return value.encode("utf-8", errors="replace").decode("utf-8")


def _load_json(path: Path) -> Mapping[str, object] | None:
    try:
        with open(extended_length_path(path), encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, ValueError):
        return None
    return payload if isinstance(payload, Mapping) else None
