from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .projfs import (
    ProjectedTree,
    TreeEntry,
    mark_root,
    new_instance_id,
    projfs_available,
)

MATERIALIZE_ENV = "RAPIDTRIAGE_E01_MATERIALIZE"
PLAN_FILE_NAME = "rapidtriage-lazy-tree.sqlite"
PLAN_VERSION = "e01-lazy-tree-v1"
_STREAM_CACHE = 64
_ROW = tuple[int, int | None, str, str, int, int | None, int, int | None, int | None]
_LOG = logging.getLogger(__name__)


def plan_path_for(extract_dir: Path) -> Path:
    return extract_dir.parent / PLAN_FILE_NAME


def lazy_materialization_choice(extract_dir: Path) -> tuple[bool, str]:
    """``(lazy, reason)``: lazy unless the user asked for full copies, the Projected File System is
    unavailable, or the output folder already holds files (a resumed full extraction)."""
    mode = (os.environ.get(MATERIALIZE_ENV) or "auto").strip().lower()
    if mode == "full":
        return False, f"{MATERIALIZE_ENV}=full"
    if not projfs_available():
        return False, "Windows Projected File System (Client-ProjFS) is not enabled"
    if extract_dir.exists() and any(extract_dir.iterdir()):
        return False, "the output folder is not empty"
    return True, "on-demand (Windows Projected File System)"


class PlanNames:
    """``_OutputNames`` for a plan: the same names, tags and collision report as a full extraction,
    with the output drive's case-insensitive folding standing in for its file identities."""

    def __init__(self, stats: dict[str, int], *, reserve_deleted_dir: bool = False) -> None:
        from .e01_native import DELETED_SWEEP_DIR, _OutputEntry

        self.stats = stats
        self.root = _OutputEntry(self, None, "", None, "", "")  # type: ignore[arg-type]
        self.root.path = 0  # type: ignore[assignment]
        self.rows: list[_ROW] = [(0, None, "", "", 1, None, 0, None, None)]
        self.report: list[dict[str, object]] = []
        self._owners: dict[tuple[int, str], Any] = {}
        self._relpaths: dict[int, str] = {0: ""}
        self.deleted_dir = _OutputEntry(self, self.root, DELETED_SWEEP_DIR, None, DELETED_SWEEP_DIR, None)  # type: ignore[arg-type]
        if reserve_deleted_dir:
            self._owners[(0, DELETED_SWEEP_DIR.upper())] = self.deleted_dir

    def _claim(self, entry: Any, parent_id: int, kind: str, segment: int | None, size: int, times: tuple[int, int] | None) -> int | None:
        from .e01_native import _OUTPUT_NAME_ATTEMPTS, _tagged_name

        for attempt in range(_OUTPUT_NAME_ATTEMPTS):
            name = _tagged_name(entry.base, entry.segment, attempt)
            if self._owners.setdefault((parent_id, name.upper()), entry) is not entry:
                continue
            entry_id = len(self.rows)
            atime, mtime = times if times is not None else (None, None)
            self.rows.append((entry_id, parent_id, name, name.upper(), 1 if kind == "directory" else 0, segment, size, atime, mtime))
            entry.path = entry_id
            parent_rel = self._relpaths[parent_id]
            relpath = f"{parent_rel}/{name}" if parent_rel else name
            if kind == "directory":
                self._relpaths[entry_id] = relpath
            if attempt:
                self.stats["name_collision_renames"] = self.stats.get("name_collision_renames", 0) + 1
                self._record(entry, kind, "renamed", relpath)
            return entry_id
        return None

    def _record(self, entry: Any, kind: str, status: str, relpath: str | None) -> None:
        from .e01_native import OUTPUT_NAME_COLLISION_REPORT_LIMIT

        if len(self.report) < OUTPUT_NAME_COLLISION_REPORT_LIMIT:
            self.report.append(
                {
                    "status": status,
                    "kind": kind,
                    "output_path": relpath,
                    "source_name": entry.source_name,
                    "source_path": entry.source_path,
                    "mft_segment": entry.segment,
                    "mft_sequence": entry.sequence,
                }
            )

    def unresolved(self, entry: Any) -> None:
        self.stats["name_collisions_unresolved"] = self.stats.get("name_collisions_unresolved", 0) + 1
        self._record(entry, "file", "unresolved", None)

    def directory(self, entry: Any) -> int | None:
        if entry.parent is None:
            return 0
        if entry.path is not None:
            return int(entry.path)
        parent_id = self.directory(entry.parent)
        if parent_id is None:
            return None
        return self._claim(entry, parent_id, "directory", entry.segment, 0, None)

    def place_file(self, entry: Any, parent_id: int, size: int, times: tuple[int, int] | None) -> int | None:
        return self._claim(entry, parent_id, "file", entry.segment, size, times)


def plan_ntfs_record(rec: Any, entry: Any, stats: dict[str, int], guard: Any = None) -> None:
    """The plan counterpart of ``_dump_ntfs_record``: same checks and counters, no bytes copied."""
    from .e01_native import _record_times_ns

    del guard
    try:
        size = int(rec.size())
    except Exception:
        stats["errors"] += 1
        return
    names = entry.names
    parent_id = names.directory(entry.parent)
    if parent_id is None:
        names.unresolved(entry)
        stats["errors"] += 1
        return
    try:
        rec.open()
    except Exception:
        stats["errors"] += 1
        return
    if names.place_file(entry, parent_id, size, _record_times_ns(rec)) is None:
        names.unresolved(entry)
        stats["errors"] += 1
        return
    stats["files"] += 1
    stats["bytes"] += size


def write_plan(path: Path, rows: Sequence[_ROW], meta: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        con.execute(
            "CREATE TABLE entries (id INTEGER PRIMARY KEY, parent INTEGER, name TEXT NOT NULL, upper TEXT NOT NULL,"
            " is_dir INTEGER NOT NULL, segment INTEGER, size INTEGER NOT NULL, atime_ns INTEGER, mtime_ns INTEGER)"
        )
        con.executemany("INSERT INTO meta VALUES (?, ?)", [(key, json.dumps(value)) for key, value in meta.items()])
        con.executemany("INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        con.execute("CREATE INDEX entries_by_parent ON entries (parent, upper)")
        con.commit()
    finally:
        con.close()


def read_plan_meta(path: Path) -> dict[str, Any]:
    con = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        return {key: json.loads(value) for key, value in con.execute("SELECT key, value FROM meta")}
    finally:
        con.close()


class ImageRecordReader:
    """Reads one MFT record's data from the image; dissect is not thread-safe, so one read at a time."""

    def __init__(self, segments: Sequence[Path], byte_offset: int, size: int) -> None:
        self._segments = [Path(item) for item in segments]
        self._byte_offset = int(byte_offset)
        self._size = int(size)
        self._lock = threading.Lock()
        self._fs: Any = None
        self._handle: Any = None
        self._streams: OrderedDict[int, Any] = OrderedDict()

    def _filesystem(self) -> Any:
        if self._fs is None:
            from dissect.ntfs import NTFS

            from .e01_native import EwfSectorReader, open_ewf_segments

            self._handle = open_ewf_segments(self._segments)
            reader = EwfSectorReader(self._handle, base=self._byte_offset, size=self._size)
            self._fs = NTFS(reader)
        return self._fs

    def read(self, segment: int, offset: int, length: int) -> bytes:
        with self._lock:
            stream = self._streams.pop(segment, None)
            if stream is None:
                stream = self._filesystem().mft.get(segment).open()
            self._streams[segment] = stream
            while len(self._streams) > _STREAM_CACHE:
                self._streams.popitem(last=False)
            stream.seek(offset)
            return stream.read(length)

    def close(self) -> None:
        with self._lock:
            self._streams.clear()
            if self._handle is not None:
                close = getattr(self._handle, "close", None)
                if callable(close):
                    close()
            self._handle = self._fs = None


class PlanTree:
    def __init__(self, plan_path: Path, reader: ImageRecordReader) -> None:
        self._con = sqlite3.connect(f"file:{plan_path.as_posix()}?mode=ro", uri=True, check_same_thread=False)
        self._lock = threading.Lock()
        self._reader = reader
        self._segments: dict[int, int | None] = {}
        self._lookups: dict[tuple[str, ...], TreeEntry | None] = {}
        self._root = TreeEntry(0, "", True, 0, None, None)

    def _entry(self, row: Sequence[Any]) -> TreeEntry:
        entry_id, name, is_dir, segment, size, atime, mtime = row
        self._segments[int(entry_id)] = segment
        return TreeEntry(int(entry_id), str(name), bool(is_dir), int(size), atime, mtime)

    def lookup(self, parts: Sequence[str]) -> TreeEntry | None:
        key = tuple(part.upper() for part in parts)
        with self._lock:
            if key in self._lookups:
                return self._lookups[key]
            current: TreeEntry | None = self._root
            for part in key:
                assert current is not None
                row = self._con.execute(
                    "SELECT id, name, is_dir, segment, size, atime_ns, mtime_ns FROM entries WHERE parent = ? AND upper = ?",
                    (current.entry_id, part),
                ).fetchone()
                if row is None:
                    current = None
                    break
                current = self._entry(row)
            self._lookups[key] = current
            return current

    def children(self, entry: TreeEntry) -> list[TreeEntry]:
        with self._lock:
            rows = self._con.execute(
                "SELECT id, name, is_dir, segment, size, atime_ns, mtime_ns FROM entries WHERE parent = ?", (entry.entry_id,)
            ).fetchall()
            return [self._entry(row) for row in rows]

    def read(self, entry: TreeEntry, offset: int, length: int) -> bytes:
        with self._lock:
            segment = self._segments.get(entry.entry_id)
        if segment is None:
            raise OSError(f"no MFT record behind entry {entry.entry_id}")
        return self._reader.read(int(segment), offset, length)

    def close(self) -> None:
        with self._lock:
            self._con.close()


_TREES: dict[str, tuple[ProjectedTree, PlanTree, ImageRecordReader]] = {}
_TREES_LOCK = threading.Lock()


def _start(extract_dir: Path, meta: Mapping[str, Any]) -> ProjectedTree:
    reader = ImageRecordReader([Path(item) for item in meta["segments"]], int(meta["byte_offset"]), int(meta["partition_size"]))
    tree = PlanTree(plan_path_for(extract_dir), reader)
    provider = ProjectedTree(str(extract_dir), tree, created_ns=int(meta["created_ns"]))
    result = provider.start()
    if result != 0:
        tree.close()
        reader.close()
        raise OSError(f"PrjStartVirtualizing failed (HRESULT 0x{result & 0xFFFFFFFF:08X}) for {extract_dir}")
    _TREES[os.fspath(extract_dir)] = (provider, tree, reader)
    return provider


def project_planned_tree(
    extract_dir: Path,
    names: PlanNames,
    *,
    segments: Sequence[Path],
    byte_offset: int,
    partition_size: int,
) -> dict[str, object]:
    created_ns = time.time_ns()
    instance_id = new_instance_id()
    meta = {
        "version": PLAN_VERSION,
        "extract_dir": os.fspath(extract_dir),
        "segments": [os.fspath(item) for item in segments],
        "byte_offset": int(byte_offset),
        "partition_size": int(partition_size),
        "created_ns": created_ns,
        "instance_id": instance_id.hex(),
        "entries": len(names.rows),
    }
    plan_path = plan_path_for(extract_dir)
    write_plan(plan_path, names.rows, meta)
    extract_dir.mkdir(parents=True, exist_ok=True)
    marked = mark_root(os.fspath(extract_dir), instance_id)
    if marked != 0:
        raise OSError(f"PrjMarkDirectoryAsPlaceholder failed (HRESULT 0x{marked & 0xFFFFFFFF:08X}) for {extract_dir}")
    with _TREES_LOCK:
        _start(extract_dir, meta)
    return {"mode": "lazy", "plan": os.fspath(plan_path), "entries": len(names.rows), "version": PLAN_VERSION}


def ensure_lazy_tree(extract_dir: Path) -> bool:
    plan_path = plan_path_for(extract_dir)
    if not plan_path.is_file() or not projfs_available():
        return False
    with _TREES_LOCK:
        if os.fspath(extract_dir) in _TREES:
            return True
        _start(extract_dir, read_plan_meta(plan_path))
    return True


def ensure_lazy_trees_below(output_dir: Path) -> int:
    started = 0
    for plan in (*output_dir.glob(PLAN_FILE_NAME), *output_dir.glob(f"*/{PLAN_FILE_NAME}")):
        try:
            started += ensure_lazy_tree(Path(str(read_plan_meta(plan)["extract_dir"])))
        except Exception as exc:
            _LOG.warning("on-demand tree for %s is not served: %s", plan.parent, exc)
    return started


def lazy_tree_stats(extract_dir: Path) -> dict[str, int] | None:
    with _TREES_LOCK:
        found = _TREES.get(os.fspath(extract_dir))
    if found is None:
        return None
    stats = found[0].stats
    return {"placeholders": stats.placeholders, "files_read": stats.files_read, "bytes_read": stats.bytes_read, "read_errors": stats.read_errors}


def stop_lazy_tree(extract_dir: Path) -> None:
    with _TREES_LOCK:
        found = _TREES.pop(os.fspath(extract_dir), None)
    if found is not None:
        provider, tree, reader = found
        provider.stop()
        tree.close()
        reader.close()
