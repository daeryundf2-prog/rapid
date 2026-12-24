"""One output path per recovered MFT record."""

from __future__ import annotations

import contextlib
import os
from pathlib import Path
from typing import Any

_INVALID_NAME_CHARS = '<>:"/\\|?*'
_WINDOWS_DEVICE_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", *(f"{port}{n}" for port in ("COM", "LPT") for n in "0123456789¹²³")}
)


def _is_windows_device_name(name: str) -> bool:
    """Win32 opens the device, not a file in the output folder, for ``CON``, ``nul.txt``,
    ``COM1 .log``, ... (the name before the first dot, trailing spaces ignored)."""
    return name.split(".", 1)[0].rstrip(" ").upper() in _WINDOWS_DEVICE_NAMES


def _safe_component(name: str) -> str:
    cleaned = "".join("_" if ch in _INVALID_NAME_CHARS or ord(ch) < 0x20 else ch for ch in name)
    cleaned = cleaned.rstrip(" .") or "_"
    if os.name == "nt" and _is_windows_device_name(cleaned):
        cleaned = "_" + cleaned
    return cleaned[:180]


# Output tree names (``_OutputNames``). Each recovered file or directory is one (output directory,
# MFT record) pair; when its name is taken (two records whose names _safe_component makes equal,
# or that the output drive folds together: case, Unicode normalization, 8.3 aliases), the later
# record in walk order gets a tagged name instead of overwriting or merging into the first.
DELETED_SWEEP_DIR = "_deleted_mft"
# Names one record tries (the plain name, then tagged ones) before it is reported unresolved.
_OUTPUT_NAME_ATTEMPTS = 32
# Entries kept in ``output_name_collisions``; the stats count every collision.
OUTPUT_NAME_COLLISION_REPORT_LIMIT = 1000
_O_BINARY = getattr(os, "O_BINARY", 0)


def _tagged_name(base: str, segment: int | None, attempt: int, tag_name: str = "mft") -> str:
    """``base``, then ``<stem>~mft<segment>[-<attempt>]<extension>`` within 180 characters; the
    extension (up to 16 characters) is kept so parsers that select files by suffix still see it."""
    if attempt == 0:
        return base
    tag = f"~{tag_name}{'' if segment is None else segment}" + (f"-{attempt}" if attempt > 1 else "")
    dot = base.rfind(".")
    extension = base[dot:] if 0 < dot and len(base) - dot <= 16 else ""
    stem = base[: len(base) - len(extension)]
    return stem[: max(1, 180 - len(tag) - len(extension))] + tag + extension


def _file_identity(status: os.stat_result) -> tuple[int, int] | None:
    """The output drive's identity of a file or directory; None where the drive reports none."""
    return (status.st_dev, status.st_ino) if status.st_ino else None


class _OutputEntry:
    """One recovered file or directory: the source record it stands for and, once written, its path."""

    __slots__ = ("base", "children", "identity", "names", "parent", "path", "segment", "sequence", "source_name", "source_path")

    def __init__(
        self,
        names: _OutputNames,
        parent: _OutputEntry | None,
        base: str,
        rec: Any,
        source_name: str,
        source_path: str | None,
    ) -> None:
        self.names = names
        self.parent = parent
        self.base = base
        self.segment: int | None = getattr(rec, "segment", None)
        try:
            self.sequence: int | None = int(rec.header.SequenceNumber)
        except (AttributeError, TypeError, ValueError):
            self.sequence = None
        self.source_name = source_name
        self.source_path = source_path
        self.path: Path | None = None
        self.identity: tuple[int, int] | None = None
        self.children: dict[object, _OutputEntry] = {}

    def child(self, base: str, rec: Any, source_name: str) -> _OutputEntry:
        """The entry of ``rec`` below this directory: one per MFT record, whatever name reached it
        (a record without a segment number, which dissect always sets, by its output name)."""
        segment = getattr(rec, "segment", None)
        key: object = segment if segment is not None else ("name", base)
        found = self.children.get(key)
        if found is None:
            source_path = None if self.source_path is None else "/".join(filter(None, (self.source_path, source_name)))
            found = self.children[key] = _OutputEntry(self.names, self, base, rec, source_name, source_path)
        return found


class _OutputNames:
    """Gives every recovered record its own output file or directory (see ``_tagged_name``).

    A name is taken when another record was given the same path in this run, or when the drive
    resolves the path to a file or directory written for another record (checked before writing;
    the drive decides what it folds). Renamed records are listed in ``report`` with their source
    path and MFT identity; one that runs out of names is reported ``unresolved`` and not written.
    ``tag`` names what ``segment`` counts: ``mft`` records, or ``fat`` directory entries.
    """

    def __init__(self, root: Path, stats: dict[str, int], *, reserve_deleted_dir: bool = False, tag: str = "mft") -> None:
        self.stats = stats
        self.tag = tag
        self.root = _OutputEntry(self, None, "", None, "", "")
        self.root.path = root
        self._root_made = False
        self._paths: dict[str, _OutputEntry] = {}
        self._live: dict[tuple[int, int], _OutputEntry] = {}
        self.report: list[dict[str, object]] = []
        self.uninitialized: list[dict[str, object]] = []
        self.undecoded: list[dict[str, object]] = []
        # The deleted-record sweep folder; its records have no source directory.
        self.deleted_dir = _OutputEntry(self, self.root, DELETED_SWEEP_DIR, None, DELETED_SWEEP_DIR, None)
        if reserve_deleted_dir:
            self._paths[os.fspath(root / DELETED_SWEEP_DIR)] = self.deleted_dir

    def _taken(self, path: Path, entry: _OutputEntry) -> bool:
        if self._paths.setdefault(os.fspath(path), entry) is not entry:
            return True
        try:
            identity = _file_identity(os.lstat(path))
        except OSError:
            return False
        return identity is not None and self._live.get(identity, entry) is not entry

    def _claim(self, entry: _OutputEntry, path: Path, identity: tuple[int, int] | None, kind: str, attempt: int) -> bool:
        if identity is not None and self._live.get(identity, entry) is not entry:
            return False
        if identity is not None:
            self._live[identity] = entry
        entry.path, entry.identity = path, identity
        if attempt:
            self.stats["name_collision_renames"] = self.stats.get("name_collision_renames", 0) + 1
            self._record(entry, kind, "renamed", path)
        return True

    def _record(self, entry: _OutputEntry, kind: str, status: str, path: Path | None) -> None:
        if len(self.report) < OUTPUT_NAME_COLLISION_REPORT_LIMIT:
            root = self.root.path
            assert root is not None
            self.report.append(
                {
                    "status": status,
                    "kind": kind,
                    "output_path": None if path is None else path.relative_to(root).as_posix(),
                    "source_name": entry.source_name,
                    "source_path": entry.source_path,
                    **self._identity(entry),
                }
            )

    def _identity(self, entry: _OutputEntry) -> dict[str, object]:
        if self.tag == "mft":
            return {"mft_segment": entry.segment, "mft_sequence": entry.sequence}
        return {"fat_entry": entry.segment}

    def unresolved(self, entry: _OutputEntry) -> None:
        """``entry`` (a file) was not written: no name was left for it or for its directory."""
        self.stats["name_collisions_unresolved"] = self.stats.get("name_collisions_unresolved", 0) + 1
        self._record(entry, "file", "unresolved", None)

    def uninitialized_tail(self, entry: _OutputEntry, size: int, valid_data_length: int) -> None:
        """``entry`` (a file) was written with zeros behind its valid data length."""
        if len(self.uninitialized) < OUTPUT_NAME_COLLISION_REPORT_LIMIT:
            self.uninitialized.append(
                {
                    "source_name": entry.source_name,
                    "source_path": entry.source_path,
                    **self._identity(entry),
                    "size": size,
                    "valid_data_length": valid_data_length,
                }
            )

    def undecoded_compressed(self, entry: _OutputEntry, size: int, undecoded: int, first_offset: int | None) -> None:
        """``entry`` (a compressed file) was written with zeros for ``undecoded`` bytes that cannot be decoded."""
        if len(self.undecoded) < OUTPUT_NAME_COLLISION_REPORT_LIMIT:
            self.undecoded.append(
                {
                    "source_name": entry.source_name,
                    "source_path": entry.source_path,
                    **self._identity(entry),
                    "size": size,
                    "undecoded_bytes": undecoded,
                    "first_undecoded_offset": first_offset,
                }
            )

    def directory(self, entry: _OutputEntry) -> Path | None:
        """``entry``'s output directory, created with its parents; None when no name is left."""
        if entry.parent is None:
            assert entry.path is not None
            if not self._root_made:
                entry.path.mkdir(parents=True, exist_ok=True)
                self._root_made = True
            return entry.path
        if entry.path is not None:
            return entry.path
        parent = self.directory(entry.parent)
        if parent is None:
            return None
        for attempt in range(_OUTPUT_NAME_ATTEMPTS):
            path = parent / _tagged_name(entry.base, entry.segment, attempt, self.tag)
            if self._taken(path, entry):
                continue
            path.mkdir(exist_ok=True)  # a file in the folder before the run raises (counted by the caller)
            if self._claim(entry, path, _file_identity(os.stat(path)), "directory", attempt):
                return path
        return None

    def create_file(self, entry: _OutputEntry, parent: Path) -> int | None:
        """Open ``entry``'s output file in ``parent`` for writing (``entry.path``); None when no
        name is left. An ``OSError`` leaves ``entry.path`` at the name that could not be opened."""
        for attempt in range(_OUTPUT_NAME_ATTEMPTS):
            path = parent / _tagged_name(entry.base, entry.segment, attempt, self.tag)
            if self._taken(path, entry):
                continue
            entry.path = path
            # Not truncated before the check: the path may reach another record's file.
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | _O_BINARY, 0o666)
            try:
                claimed = self._claim(entry, path, _file_identity(os.fstat(fd)), "file", attempt)
                if claimed:
                    os.ftruncate(fd, 0)
                    return fd
            except BaseException:
                os.close(fd)
                raise
            os.close(fd)
        return None

    def discard(self, entry: _OutputEntry) -> None:
        """Remove ``entry``'s file after a failed copy; its name stays taken."""
        if entry.identity is not None:
            self._live.pop(entry.identity, None)
            entry.identity = None
        if entry.path is not None:
            with contextlib.suppress(OSError):
                entry.path.unlink(missing_ok=True)
