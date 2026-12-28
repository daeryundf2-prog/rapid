"""What an import reads from the evidence before it takes the write lock of the case DB.

Hashing files and extracting document texts takes as long as the evidence is large. Done inside the import's
transaction it would keep every review mark waiting; the transaction itself only writes what was read here.
"""

from __future__ import annotations

import logging
import os
import re
import uuid
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

from ...audit import try_lock_file
from ...docs.archive_members import split_member_path
from ...private_files import OWNER_ONLY
from ...scan_identity import scan_identity
from ..helpers import hash_existing_file, safe_extract_text
from .run_rows import iter_output_member, recorded_candidate_hashes

NOT_ALLOWED = "document outside the run's allowed roots was not read"

LOGGER = logging.getLogger(__name__)
_TEXTS_SUFFIX = ".texts.tmp"

_Stamp = tuple[int, int] | None
"""Size and modification time; ``None`` for a file that cannot be read."""


class EvidenceReader:
    """Digests and document texts of a run's evidence files, each used only while its file is unchanged."""

    def __init__(self, locate: Callable[[str], str], allowed: Callable[[str], bool] | None) -> None:
        self.changed: set[str] = set()
        # Same size, other modification time: read as usual, and named in the import record.
        self.time_changed: set[str] = set()
        self._locate = locate
        self._allowed = allowed
        self._hashes: dict[str, tuple[_Stamp, dict[str, str]]] = {}
        self._documents: dict[str, _Stamp] = {}
        self._texts: Path | None = None
        self._held: int | None = None

    def allowed(self, path: str) -> bool:
        return self._allowed is None or self._allowed(path)

    def _stamp(self, path: str) -> _Stamp:
        member = split_member_path(path)
        try:
            info = Path(self._locate(str(member[0]) if member else path)).stat()
        except (OSError, ValueError):
            return None
        return info.st_size, info.st_mtime_ns

    def read_ahead(self, outputs: Mapping[str, object], database: Path, *, hash_files: bool, texts: bool) -> None:
        """Read what the import of ``outputs`` will ask for; the texts go to a file next to ``database``."""
        from ...run.persist import DocumentTextSpool

        # Even without adding hashes, compare any existing digest before linking
        # newly extracted text to the recorded file. Do not rehash unrelated files.
        documents = set()
        if texts and not hash_files:
            for path in _paths(outputs, "docs"):
                member = split_member_path(path)
                documents.add(str(member[0]) if member else path)
        if hash_files or documents:
            for row in _rows(outputs, "files"):
                path = str(row.get("path") or "")
                if not (hash_files or path in documents) or not self.allowed(path):
                    continue
                if path not in self._hashes and (hash_files or recorded_candidate_hashes(row)):
                    stamp = self._stamp(path)
                    self._hashes[path] = (stamp, hash_existing_file(self._locate(path)))
                self.changed_since_scan(row, self._hashes[path][1] if path in self._hashes else None)
        if texts:
            _remove_left_texts(database)
            self._texts = database.with_name(f".{database.name}.{uuid.uuid4().hex}{_TEXTS_SUFFIX}")
            self._held = _create_held(self._texts)
            with DocumentTextSpool(self._texts) as spool:
                for row in _rows(outputs, "docs"):
                    path = str(row.get("path") or "")
                    self._documents[path] = self._stamp(path)
                    if self.changed_since_scan(row):
                        spool.write(path, "", "스캔 뒤 원본 변경")
                    else:
                        spool.write(path, *self.extract(path, str(row.get("kind") or "")))

    def close(self) -> None:
        if self._held is not None:
            os.close(self._held)
            self._held = None
        if self._texts is not None:
            self._texts.unlink(missing_ok=True)

    def changed_since_scan(self, row: Mapping[str, object], hashes: dict[str, str] | None = None) -> bool:
        path = str(row.get("path") or "")
        member = split_member_path(path)
        if member:
            return str(member[0]) in self.changed
        if path in self.changed:
            return True
        if self.allowed(path) and (stamp := self._stamp(path)) is not None:
            identity = scan_identity(row, *stamp, hashes or {})
            if identity == "changed":
                self.changed.add(path)
                return True
            if identity == "time-changed":
                self.time_changed.add(path)
        return False

    def hashes(self, path: str) -> dict[str, str]:
        known = self._hashes.get(path)
        # WHY: the digest of a case row must be the digest of the evidence file as the import finds it.
        if known is not None and known[0] == self._stamp(path):
            return known[1]
        return hash_existing_file(self._locate(path))

    def texts(self) -> Iterator[tuple[str, str, str | None]] | None:
        """The texts read ahead, in the order of the docs candidates."""
        from ...run.persist import iter_document_text_spool

        return iter_document_text_spool(self._texts) if self._texts is not None else None

    def text_is_current(self, path: str) -> bool:
        """Whether a supplied text still belongs to its file (always for a text the caller supplied)."""
        return path not in self._documents or self._documents[path] == self._stamp(path)

    def extract(self, path: str, kind: str) -> tuple[str, str]:
        if not self.allowed(path):
            return "", NOT_ALLOWED
        member = split_member_path(path)
        if member:
            return safe_extract_text(f"{self._locate(str(member[0]))}::{member[1]}", kind)
        return safe_extract_text(Path(self._locate(path)), kind)


def _create_held(path: Path) -> int:
    """Create ``path`` for this account only. While the descriptor is open, no other import takes the file for a left one:
    Windows refuses to delete an open file, elsewhere the lock says so."""
    descriptor = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, OWNER_ONLY)
    if os.name != "nt":
        import fcntl

        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return descriptor


def _remove_left_texts(database: Path) -> None:
    """Delete the evidence texts a killed import of ``database`` left; those of a running one stay."""
    name = re.compile(re.escape(f".{database.name}.") + "[0-9a-f]{32}" + re.escape(_TEXTS_SUFFIX))
    for path in database.parent.iterdir():
        if name.fullmatch(path.name) is None or path.is_symlink():
            continue
        try:
            descriptor = try_lock_file(path) if os.name != "nt" else None
            if os.name == "nt" or descriptor is not None:
                path.unlink(missing_ok=True)
            if descriptor is not None:
                os.close(descriptor)
        except OSError as exc:
            LOGGER.warning("texts of an unfinished import stay in %s: %s", path, exc)


def _rows(outputs: Mapping[str, object], name: str) -> Iterator[Mapping[str, object]]:
    return (row for row in iter_output_member(outputs, name, "candidates") if isinstance(row, Mapping))


def _paths(outputs: Mapping[str, object], name: str) -> Iterator[str]:
    return (str(row.get("path") or "") for row in _rows(outputs, name))
