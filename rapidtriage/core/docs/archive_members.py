"""Documents and mails inside ZIP files, addressed as ``archive.zip::member``, and the containers a scan keeps open."""

from __future__ import annotations

import re
import zipfile
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .. import collection_index
from ..archive_entry import (
    ENCRYPTED_ENTRY_MESSAGE,
    MISSING_ENTRY_MESSAGE,
    ArchiveEntryError,
    entry_kind,
    open_zip_archive,
    refusal_reason,
)
from ..collector_errors import failed_read_reason, is_empty_file, is_recycle_record
from ..memory_file import MemoryFile
from ..models import DocumentCandidate
from ..no_content import is_companion_entry
from ..pst.mailbox import MailboxItems
from ..zip_members import ARCHIVED_SOURCE_SEPARATOR, SourceReadError, find_zip_entry
from ..zip_names import zip_datetime_iso, zip_entry_name
from .formats import MAX_EXTRACT_TEXT_BYTES, SUPPORTED_DOC_EXTS, TextExtractionTooLarge

# WHY: configuration, log and markup files inside a ZIP are program content (installers, web exports), thousands per
# archive; they are counted as unread members, not listed as documents.
ARCHIVED_DOC_EXTS = SUPPORTED_DOC_EXTS - {
    ".cfg", ".conf", ".htm", ".html", ".ini", ".json", ".jsonl", ".log", ".md", ".xml", ".yaml", ".yml",
}
ZIP_ENTRY_TIME_ORIGIN = "zip-entry-local-time"
_MEMBER_PATH = re.compile(rf"(.+?\.zip){re.escape(ARCHIVED_SOURCE_SEPARATOR)}(.+)", re.IGNORECASE | re.DOTALL)
_UNREADABLE_LISTED = 20


class EncryptedMemberError(ArchiveEntryError):
    def __init__(self) -> None:
        super().__init__(ENCRYPTED_ENTRY_MESSAGE, status=422)


def split_member_path(path: Path | str) -> tuple[Path, str] | None:
    """``(archive, member)`` of ``archive.zip::member``; ``None`` for the path of an ordinary file."""
    match = _MEMBER_PATH.fullmatch(str(path))
    if match is None or isinstance(path, MemoryFile):
        return None
    return Path(match[1]), match[2]


class ContainerDocuments:
    """Reads ZIP members into memory; the last ZIP and the last Outlook mailbox (``mailboxes``) stay open, so a scan in
    container order opens each one once."""

    def __init__(self) -> None:
        self._path: Path | None = None
        self._context = None
        self._archive: zipfile.ZipFile | None = None
        self.mailboxes = MailboxItems()

    def __enter__(self) -> ContainerDocuments:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def close(self) -> None:
        self.mailboxes.close()
        self._close_archive()

    def _close_archive(self) -> None:
        context, self._context, self._path, self._archive = self._context, None, None, None
        if context is not None:
            context.__exit__(None, None, None)

    def archive(self, path: Path) -> zipfile.ZipFile:
        if self._archive is None or self._path != path:
            self._close_archive()
            context = open_zip_archive(path)
            self._archive = context.__enter__()
            self._context, self._path = context, path
        return self._archive

    def document(self, path: Path | str, *, zip_index: int | None = None, max_bytes: int = MAX_EXTRACT_TEXT_BYTES) -> Path:
        """``path`` itself, or the bytes of the ZIP member it names (:class:`MemoryFile`)."""
        member = split_member_path(path)
        if member is None:
            return Path(path) if isinstance(path, str) else path
        archive = self.archive(member[0])
        try:
            index, info = find_zip_entry(archive, member[1], exact_only=True)
            if zip_index is not None and index != zip_index:
                raise SourceReadError("ZIP 항목 순번이 수집 당시와 다릅니다")
        except KeyError as exc:
            raise ArchiveEntryError(MISSING_ENTRY_MESSAGE, status=404) from exc
        except SourceReadError as exc:
            raise ArchiveEntryError(str(exc), status=422) from exc
        if info.flag_bits & 0x1:
            raise EncryptedMemberError()
        reason = refusal_reason(info)
        if reason is not None:
            raise ArchiveEntryError(reason, status=422)
        if 0 < max_bytes < info.file_size:
            raise TextExtractionTooLarge(f"{info.file_size:,}-byte ZIP member exceeds text extraction size limit")
        return MemoryFile.holding(path, archive.read(info))


@dataclass
class ZipDocumentCandidate(DocumentCandidate):
    """Only a ZIP member has an ordinal in the central directory."""

    zip_index: int = 0

    def to_dict(self) -> dict[str, object]:
        return {**super().to_dict(), "zip_index": self.zip_index}


@dataclass
class ArchiveScan:
    """What the document scan did with the ZIP files it met, for the run report."""

    archive_count: int = 0
    document_count: int = 0
    unread_members: Counter[str] = field(default_factory=Counter)
    unreadable: list[dict[str, str]] = field(default_factory=list)
    unreadable_count: int = 0

    def candidates(self, path: Path, archives: ContainerDocuments) -> Iterator[DocumentCandidate]:
        """The documents of the ZIP ``path``; every other member is counted by its kind."""
        self.archive_count += 1
        try:
            archive = archives.archive(path)
            infos = archive.infolist()
        except (OSError, ValueError, NotImplementedError, collection_index.ChangedDuringCollectionError) as exc:
            if is_empty_file(path) or is_recycle_record(path):
                return
            self.unreadable_count += 1
            if len(self.unreadable) < _UNREADABLE_LISTED:
                self.unreadable.append({"path": str(path), "reason": failed_read_reason(path, exc) if isinstance(exc, OSError) else f"{exc}"})
            return
        for index, info in enumerate(infos):
            if info.is_dir():
                continue
            name = zip_entry_name(info)[0]
            if is_companion_entry(archive, info, name):
                continue
            suffix = Path(name).suffix.lower()
            if suffix not in ARCHIVED_DOC_EXTS:
                if info.file_size:
                    self.unread_members[entry_kind(name, is_directory=False)] += 1
                continue
            self.document_count += 1
            yield ZipDocumentCandidate(
                path=f"{path}{ARCHIVED_SOURCE_SEPARATOR}{name}",
                kind=suffix.lstrip("."),
                size=info.file_size,
                zip_index=index,
                modified_at=zip_datetime_iso(info),
                modified_at_origin=ZIP_ENTRY_TIME_ORIGIN,
            )

    def summary(self) -> dict[str, object]:
        return {
            "archive_count": self.archive_count,
            "document_count": self.document_count,
            "unread_member_kind_counts": dict(sorted(self.unread_members.items())),
            "unreadable_count": self.unreadable_count,
            "unreadable": self.unreadable,
        }
