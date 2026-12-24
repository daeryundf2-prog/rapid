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


def _slashed_names(info: zipfile.ZipInfo) -> list[str]:
    return [name.replace("\\", "/") for name in entry_names(info)]


def find_zip_entry(
    archive: zipfile.ZipFile, entry_name: str, *, exact_only: bool = False
) -> tuple[int, zipfile.ZipInfo]:
    """The one member ``entry_name`` names (see :func:`entry_names`); more than one is refused, never chosen from."""
    # WHY: getinfo(name) selects the last duplicate, but a name-only locator cannot say
    # which row was reviewed. Bind the index and bytes to one central-directory record.
    infos = archive.infolist()
    # WHY: old .NET ZIP writers store "dir\a.txt"; a locator spells the separator "/", so both spellings name the member.
    wanted = entry_name.replace("\\", "/")
    matches = ((i, info) for i, info in enumerate(infos) if wanted in _slashed_names(info))
    match = next(matches, None)
    if match is None and not exact_only:
        lower = wanted.lower()
        matches = ((i, info) for i, info in enumerate(infos) if any(name.lower() == lower for name in _slashed_names(info)))
        match = next(matches, None)
    if match is None:
        raise KeyError(entry_name)
    if next(matches, None) is not None:
        raise SourceReadError(AMBIGUOUS_ENTRY_MESSAGE)
    return match
