"""File readers and row builders shared by the R5 system collectors."""

from __future__ import annotations

import codecs
import hashlib
import re
import uuid
from collections.abc import Iterator
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import read_prefix
from ..common import evidence_profile_folder, isoformat_from_timestamp

PARSER = "windows-system-extras"
PARSER_VERSION = "system-extras-v1"
MAX_KEY_FILE_BYTES = 1024 * 1024
MAX_CONFIG_BYTES = 4 * 1024 * 1024
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_HASH_BYTES = 256 * 1024 * 1024
MAX_DIR_FILES = 2_000

APPDATA_ROAMING = ("AppData", "Roaming")
APPDATA_LOCAL = ("AppData", "Local")



def folder_entries(folder: Path) -> list[Path]:
    """Direct children of ``folder`` in case-insensitive name order, at most ``MAX_DIR_FILES``."""
    return sorted(folder.iterdir(), key=lambda item: item.name.lower())[:MAX_DIR_FILES]


def file_size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None


def file_mtime(path: Path) -> str:
    try:
        return isoformat_from_timestamp(path.stat().st_mtime) or ""
    except OSError:
        return ""


def sha256_of(path: Path) -> dict[str, str]:
    size = file_size(path)
    if size is None or size > MAX_HASH_BYTES:
        return {}
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return {}
    return {"sha256": digest.hexdigest()}


def decode_text(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    if data[:3] == b"\xef\xbb\xbf":
        return data[3:].decode("utf-8", errors="replace")
    if len(data) >= 4 and data[1] == 0 and data[3] == 0 and data[0] != 0:
        return data.decode("utf-16-le", errors="replace")
    try:
        # WHY: evidence encoding: a read that stops inside a character is still UTF-8, not cp949.
        return codecs.getincrementaldecoder("utf-8")("strict").decode(data)
    except UnicodeDecodeError:
        return data.decode("cp949", errors="replace")


def read_text(path: Path, limit: int = MAX_CONFIG_BYTES) -> str:
    return decode_text(read_prefix(path, limit))


def user_of(path: Path, root: Path) -> str:
    """Evidence user of ``path``: the profile folder below ``root`` (:func:`evidence_profile_folder`)."""
    try:
        profile = evidence_profile_folder(path.resolve(), root.resolve())
    except OSError:
        return ""
    return profile.name if profile is not None else ""


def base_details(path: Path, *, source_format: str, recovery_method: str = "parsed", hashes: bool = True) -> dict[str, object]:
    resolved = str(path.resolve())
    return {
        "parser": PARSER,
        "parser_version": PARSER_VERSION,
        "coverage_status": "mapped",
        "reportability": "triage",
        "recovery_method": recovery_method,
        "source_path": resolved,
        "source_format": source_format,
        "source_hashes": sha256_of(path) if hashes and path.is_file() else {},
    }


def make_record(provider: str, artifact_type: str, path: Path, details: dict[str, object]) -> ArtifactRecord:
    details.setdefault("timestamp", "")
    details.setdefault("risk_flags", [])
    return ArtifactRecord(provider=provider, artifact_type=artifact_type, path=str(path.resolve()), supported=True, details=details)


def iter_lines(text: str, limit: int = 100_000) -> Iterator[tuple[int, str]]:
    """Lines numbered as an editor numbers them: only CR LF, LF or CR ends one (U+2028, U+0085, form feed do not)."""
    yield from enumerate(re.split(r"\r\n|\n|\r", text)[:limit], start=1)


def _is_guid(name: str) -> bool:
    try:
        uuid.UUID(name.strip("{}"))
    except ValueError:
        return False
    return len(name.strip("{}")) == 36
