"""Collect structured Unified Log events from offline evidence directories."""

from __future__ import annotations

import errno
import mmap
import os
import re
import stat
import sys
from collections.abc import Callable, Iterator
from itertools import islice
from pathlib import Path

from ..core.models import ArtifactRecord
from ._coverage import with_unread_files
from .unified_sidecars import SidecarError, Sidecars
from .unified_trace import parse_trace

FORMAT_REFERENCE = "https://github.com/mandiant/macos-UnifiedLogs/blob/main/ARCHITECTURE.md"
MAX_FILES = 1024
MAX_FILE_BYTES = 64 << 20
MAX_BYTES = 128 << 20
# WHY: evidence size: a shared cache string file of macOS 11 to 26 has 80 to 190 MB; it is mapped, not read.
MAX_CACHE_FILE_BYTES = 1 << 30
MAX_ROWS = 50_000
# WHY: evidence size: a Windows 10 disk has 180,707 entries; the search ended inside its Windows folder and said that a
# Unified Log was partly read.
MAX_DIRECTORY_ENTRIES = 5_000_000
# WHY: a whole trace holds chunks and entries of kinds this reader does not decode, and bytes left over from older
# entries; a row of its own names each, but none of them means that the file was cut or damaged.
UNDECODED_KINDS = ("unsupported-entry", "unsupported-chunk", "unsupported-inner-chunk", "unparsed-firehose-remnant")
RAW_TREE = ("private", "var", "db", "diagnostics")
HEX_UUID = re.compile(r"[0-9a-fA-F]{32}")


class _Issue(ValueError):
    def __init__(self, reason: str, path: Path):
        super().__init__(reason)
        self.path = path


class _Budget:
    def __init__(self):
        self.visits = MAX_DIRECTORY_ENTRIES
        self.files = MAX_FILES
        self.bytes = MAX_BYTES
        # WHY: an evidence folder that a walk could not list is reported by whoever reads the walk; the walk goes on with the next one.
        self.unreadable: list[tuple[Path, OSError]] = []

    def walk(self, root: Path, descend: Callable[[Path], bool]) -> Iterator[tuple[Path, bool]]:
        """Sort bounded directory batches and never follow evidence symlinks."""
        pending = [root]
        while pending:
            directory = pending.pop()
            children = []
            try:
                with os.scandir(directory) as entries:
                    batch = list(islice(entries, self.visits + 1))
            except OSError as exc:
                # WHY: evidence completeness: one unreadable folder must not hide the folders after it.
                self.unreadable.append((directory, exc))
                continue
            if len(batch) > self.visits:
                raise _Issue("directory-entry-limit", directory)
            self.visits -= len(batch)
            for entry in sorted(batch, key=lambda item: item.name):
                path = Path(entry.path)
                if entry.is_dir(follow_symlinks=False):
                    yield path, True
                    if descend(path):
                        children.append(path)
                elif entry.is_file(follow_symlinks=False):
                    yield path, False
            pending.extend(reversed(children))

    def read(self, path: Path) -> bytes:
        if self.files == 0:
            raise _Issue("file-count-limit", path)
        self.files -= 1
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as handle:
            member = os.fstat(handle.fileno())
            if not stat.S_ISREG(member.st_mode):
                raise _Issue("non-regular-file", path)
            if member.st_size > MAX_FILE_BYTES:
                raise _Issue("file-size-limit", path)
            if member.st_size > self.bytes:
                raise _Issue("byte-limit", path)
            self.bytes -= member.st_size
            data = handle.read(member.st_size)
            if len(data) != member.st_size:
                raise _Issue("short-read", path)
            return data

    def map(self, path: Path) -> mmap.mmap | bytes:
        if self.files == 0:
            raise _Issue("file-count-limit", path)
        self.files -= 1
        with path.open("rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            if size > MAX_CACHE_FILE_BYTES:
                raise _Issue("file-size-limit", path)
            return mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) if size else b""


def _is_store(path: Path) -> bool:
    return path.suffix.lower() == ".logarchive" or path.parts[-4:] == RAW_TREE


def _stores(root: Path, budget: _Budget) -> Iterator[Path]:
    if _is_store(root):
        yield root
        return
    member = root
    for part in RAW_TREE:
        member = member / part
        if member.is_symlink() or not member.is_dir():
            break
    else:
        yield member
    for path, directory in budget.walk(root, lambda p: not _is_store(p) and p.name != "uuidtext"):
        if directory and _is_store(path) and path != root.joinpath(*RAW_TREE):
            yield path


def _record(path: Path, fields: dict) -> ArtifactRecord:
    details = fields.copy()
    diagnostic = details.pop("diagnostic", "")
    if diagnostic:
        details["reason"] = diagnostic
        details["format_reference"] = FORMAT_REFERENCE
    details.update(parser="macos-unified-log", parser_version="unified-log-v5",
                   coverage_status="partial", reportability="triage", source_path=str(path),
                   source_offset=details.pop("offset", 0), source_offset_unit="byte")
    kind = "diagnostic" if diagnostic else "event"
    return ArtifactRecord("macos-unified-log", "macos-unified-log-" + kind, str(path),
                          not diagnostic, details)


def _unreadable(budget: _Budget) -> Iterator[ArtifactRecord]:
    while budget.unreadable:
        path, exc = budget.unreadable.pop(0)
        row = _read_error(path, exc)
        row.details["unread_directory"] = True
        yield row


def _read_error(path: Path, exc: Exception) -> ArtifactRecord:
    if isinstance(exc, OSError) and exc.filename:
        path = Path(exc.filename)
    elif isinstance(exc, _Issue):
        path = exc.path
    if isinstance(exc, OSError):
        return _record(path, {"diagnostic": "read-error", "offset": 0, "errno": exc.errno or errno.EIO})
    return _record(path, {"diagnostic": str(exc), "offset": getattr(exc, "offset", 0)})


def _costs_events(diagnostic: ArtifactRecord) -> bool:
    if diagnostic.details["reason"] in UNDECODED_KINDS:
        return False
    # WHY: the search for archives walks every folder of the evidence; one that refuses outside a log store holds no
    # Unified Log as far as anyone knows, and the file list already names it.
    path = Path(diagnostic.path)
    return not diagnostic.details.get("unread_directory") or any(map(_is_store, (path, *path.parents)))


def _newest_first(path: Path) -> tuple[bool, int, bool, str]:
    """logd numbers its files upwards, and ``logdata.LiveData`` holds what no numbered file has yet."""
    number = re.fullmatch(r"[0-9a-fA-F]{16}", path.stem)
    return bool(number), -int(path.stem, 16) if number else 0, path.parent.name != "Persist", str(path)


class _Archive:
    def __init__(self, store: Path, evidence: Path, budget: _Budget):
        self.store = store
        self.budget = budget
        self.sidecars = Sidecars()
        self.attempted: set[tuple[str, str]] = set()
        self.issues: list[ArtifactRecord] = []
        self.string_paths: dict[tuple[str, str], str] = {}
        self.maps: list[mmap.mmap] = []
        self.traces_left = 0
        if store.parts[-4:] == RAW_TREE:
            sibling = store.with_name("uuidtext")
            self.string_roots = [sibling] if sibling.is_relative_to(evidence) else []
        else:
            self.string_roots = [store, store / "uuidtext"]

    def resolve(self, kind: str, uuid: str, address: int) -> tuple[str, str]:
        key = (kind, uuid.lower())
        if key not in self.attempted and HEX_UUID.fullmatch(uuid):
            self.attempted.add(key)
            self._load_strings(*key)
        return self.sidecars.resolve(kind, uuid, address)

    def _load_strings(self, kind: str, uuid: str) -> None:
        for root in self.string_roots:
            if root.is_symlink():
                continue
            prefixes = ["dsc"] if kind == "dsc" else [uuid[:2].upper(), uuid[:2]]
            name = uuid if kind == "dsc" else uuid[2:]
            for prefix in dict.fromkeys(prefixes):
                parent = root / prefix
                if parent.is_symlink():
                    continue
                for filename in dict.fromkeys((name.upper(), name)):
                    path = parent / filename
                    if path.is_symlink() or not path.is_file():
                        continue
                    try:
                        data = self.budget.map(path) if kind == "dsc" else self.budget.read(path)
                        if isinstance(data, mmap.mmap):
                            self.maps.append(data)
                        self.sidecars.add_strings(kind, uuid, data)
                        self.string_paths[kind, uuid] = str(path)
                    except (OSError, _Issue, SidecarError) as exc:
                        self.issues.append(_read_error(path, exc))
                    return

    def records(self) -> Iterator[ArtifactRecord]:
        traces = []
        truncated = False

        # UUID dictionaries may contain thousands of files. Read only referenced UUIDs.
        def descend(path: Path) -> bool:
            return (not _is_store(path) and path.name not in {"dsc", "uuidtext"} and
                    not (path.parent == self.store and re.fullmatch(r"[0-9a-fA-F]{2}", path.name)))

        try:
            for path, directory in self.budget.walk(self.store, descend):
                if directory:
                    continue
                if path.suffix.lower() == ".tracev3":
                    if len(traces) == MAX_FILES:
                        if not truncated:
                            yield _record(path, {"diagnostic": "trace-file-limit"})
                            truncated = True
                    else:
                        traces.append(path)
                elif path.suffix.lower() == ".timesync":
                    try:
                        self.sidecars.add_timesync(self.budget.read(path), str(path))
                    except (OSError, _Issue, SidecarError) as exc:
                        yield _read_error(path, exc)
        except (OSError, _Issue) as exc:
            yield _read_error(self.store, exc)
        yield from _unreadable(self.budget)

        traces.sort(key=_newest_first)
        for self.traces_left, path in zip(range(len(traces) - 1, -1, -1), traces, strict=True):
            try:
                data = self.budget.read(path)
            except (OSError, _Issue) as exc:
                yield _read_error(path, exc)
                if self.budget.files == 0:
                    break
                continue
            for fields in parse_trace(data, self.resolve, self.sidecars.wall_time):
                yield from self.issues
                self.issues.clear()
                string_path = self.string_paths.get((fields.get("format_source"), fields.get("format_uuid")))
                if string_path:
                    fields["format_source_path"] = string_path
                if "continuous_time" in fields:
                    fields["continuous_time_raw"] = str(fields["continuous_time"])
                if "timestamp" in fields:
                    source, offset = self.sidecars.clock_source(fields["boot_uuid"], fields["continuous_time"])
                    fields.update(timesync_source_path=source, timesync_source_offset=offset)
                yield _record(path, fields)
            # An empty Firehose can reference a damaged process dictionary
            # without producing an event on which to flush its diagnostic.
            yield from self.issues
            self.issues.clear()


class UnifiedLogProvider:
    name = "macos-unified-log"
    collector_kind = "macos-unified-log"
    description = "Structured events from offline macOS Unified Log archives"
    target_platform = "macos"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterator[ArtifactRecord]:
        yield from with_unread_files(self.name, self._rows(root), subject_ko="통합 로그를", is_loss=_costs_events)

    def _rows(self, root: Path) -> Iterator[ArtifactRecord]:
        if root.is_symlink() or not root.is_dir():
            return
        root = root.resolve()
        # Never let offline discovery descend into the running Mac's log stores.
        if sys.platform == "darwin":
            for live in (Path("/private/var/db"), Path("/System/Volumes/Data/private/var/db")):
                if (root in live.parents or root == live or root.is_relative_to(live / "diagnostics")
                        or root.is_relative_to(live / "uuidtext")):
                    return
        budget = _Budget()
        count = 0
        first = last = ""
        try:
            for store in _stores(root, budget):
                yield from _unreadable(budget)
                archive = _Archive(store, root, budget)
                try:
                    for row in archive.records():
                        if count == MAX_ROWS:
                            # WHY: evidence completeness: the reader must know which part of the log the rows cover.
                            yield _record(Path(row.path), {"diagnostic": "row-limit", "offset": row.details["source_offset"],
                                                           "row_limit": MAX_ROWS, "unread_trace_files": archive.traces_left,
                                                           "earliest_event_read": first, "latest_event_read": last})
                            return
                        if stamp := row.details.get("timestamp"):
                            first, last = min(first or stamp, stamp), max(last, stamp)
                        yield row
                        count += 1
                finally:
                    for mapped in archive.maps:
                        mapped.close()
            yield from _unreadable(budget)
        except (OSError, _Issue) as exc:
            yield _read_error(root, exc)
