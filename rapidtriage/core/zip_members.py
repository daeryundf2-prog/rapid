"""Names, times and lookup of ZIP members, and how a member is addressed (``archive.zip::member``)."""

from __future__ import annotations

import datetime as dt
import zipfile

ARCHIVED_SOURCE_SEPARATOR = "::"
AMBIGUOUS_ENTRY_MESSAGE = "이름이 일치하는 ZIP 항목이 여러 개여서 원본을 특정할 수 없습니다"


class SourceReadError(ValueError):
    """Raised when a source file cannot be safely read from a completed run."""


def zip_entry_name(info: zipfile.ZipInfo) -> tuple[str, str]:
    """Entry name and its encoding: UTF-8 flag (0x800) honoured, otherwise the raw bytes are
    re-read as cp949 (Korean Windows zips) instead of Python's cp437 default."""
    if info.flag_bits & 0x800:
        return info.filename, "utf-8"
    try:
        raw = info.filename.encode("cp437")
    except UnicodeEncodeError:
        return info.filename, "unknown"
    if raw.isascii():
        return info.filename, "ascii"
    for encoding in ("utf-8", "cp949"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    return info.filename, "cp437"


def find_zip_entry(
    archive: zipfile.ZipFile, entry_name: str, *, exact_only: bool = False
) -> tuple[int, zipfile.ZipInfo]:
    # WHY: getinfo(name) selects the last duplicate, but a name-only locator cannot say
    # which row was reviewed. Bind the index and bytes to one central-directory record.
    infos = archive.infolist()
    matches = ((i, info) for i, info in enumerate(infos) if info.filename == entry_name)
    match = next(matches, None)
    if match is None:
        matches = ((i, info) for i, info in enumerate(infos) if zip_entry_name(info)[0] == entry_name)
        match = next(matches, None)
    if match is None and not exact_only:
        lower = entry_name.lower()
        matches = ((i, info) for i, info in enumerate(infos) if info.filename.lower() == lower)
        match = next(matches, None)
    if match is None:
        raise KeyError(entry_name)
    if next(matches, None) is not None:
        raise SourceReadError(AMBIGUOUS_ENTRY_MESSAGE)
    return match


def zip_info_modified_at(info: zipfile.ZipInfo) -> str:
    try:
        return dt.datetime(*info.date_time, tzinfo=dt.timezone.utc).isoformat()
    except (TypeError, ValueError):
        return ""
