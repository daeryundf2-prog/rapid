"""Lookup of ZIP members, and how a member is addressed (``archive.zip::member``)."""

from __future__ import annotations

import zipfile

from .zip_names import zip_entry_name

ARCHIVED_SOURCE_SEPARATOR = "::"
AMBIGUOUS_ENTRY_MESSAGE = "이름이 일치하는 ZIP 항목이 여러 개여서 원본을 특정할 수 없습니다"


class SourceReadError(ValueError):
    """Raised when a source file cannot be safely read from a completed run."""


def entry_names(info: zipfile.ZipInfo) -> tuple[str, ...]:
    """Names a member can be addressed by: the decoded one, and the one :mod:`zipfile` gives when it differs."""
    if info.filename.isascii():
        return (info.filename,)
    decoded = zip_entry_name(info)[0]
    return (decoded,) if decoded == info.filename else (decoded, info.filename)


def find_zip_entry(
    archive: zipfile.ZipFile, entry_name: str, *, exact_only: bool = False, zip_index: int | None = None
) -> tuple[int, zipfile.ZipInfo]:
    """Identify a member by ordinal and exact name, or by a unique name when no ordinal was recorded."""
    # WHY: getinfo(name) selects the last duplicate, but a name-only locator cannot say
    # which row was reviewed. Bind the index and bytes to one central-directory record.
    infos = archive.infolist()
    if zip_index is not None:
        if not 0 <= zip_index < len(infos) or entry_name not in entry_names(infos[zip_index]):
            raise SourceReadError("ZIP 항목 순번 또는 이름이 수집 당시와 다릅니다")
        return zip_index, infos[zip_index]
    matches = ((i, info) for i, info in enumerate(infos) if entry_name in entry_names(info))
    match = next(matches, None)
    if match is None and not exact_only:
        # WHY: ZIP evidence can contain both spellings. Only an unmatched locator may use a path alias.
        if "\\" in entry_name:
            return find_zip_entry(archive, entry_name.replace("\\", "/"))
        lower = entry_name.lower()
        matches = ((i, info) for i, info in enumerate(infos) if any(name.lower() == lower for name in entry_names(info)))
        match = next(matches, None)
    if match is None:
        raise KeyError(entry_name)
    if next(matches, None) is not None:
        raise SourceReadError(AMBIGUOUS_ENTRY_MESSAGE)
    return match
