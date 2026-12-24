"""On-demand E01 trees: the extraction folder as a Windows Projected File System root.

With ``RAPIDTRIAGE_E01_MATERIALIZE=lazy`` the prepare stage reads the image once (the Rust
physical-order catalog pass, :func:`run_e01_catalog`) instead of copying every file. The folder
then shows every path, size and time a full extraction would write, from the Rust planning walk
(``rapid_extract_native.CatalogImage``), and a file's bytes are read from the image only when a
collector opens it. ``collection_index`` takes hashes and heads from the catalog, so listing and
hashing hydrate nothing.
"""

from __future__ import annotations

import json
import logging
import os
import posixpath
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import Future
from pathlib import Path
from typing import Any

from .e01_extract_engine import E01_MATERIALIZE_ENV, load_extract_extension
from .extraction_failures.stage_files import (
    E01_EXTRACT_DIR_NAME,
    E01_LEGACY_EXTRACT_DIR_NAMES,
)
from .projfs import (
    ProjectedTree,
    TreeEntry,
    mark_root,
    new_instance_id,
    projfs_available,
)
from .source_paths import recorded_path
from .sqlite_files import sqlite_file_uri

PLAN_FILE_NAME = "rapidtriage-lazy-tree.sqlite"
_TREE_NAMES = (E01_EXTRACT_DIR_NAME, *E01_LEGACY_EXTRACT_DIR_NAMES)
STATS_FILE_NAME = "rapidtriage-lazy-tree-stats.json"
SERVER_LOG_NAME = "rapidtriage-lazy-tree.log"
_STATS_INTERVAL_SECONDS = 5
_STOP_WAIT_SECONDS = 60
PLAN_VERSION = "e01-lazy-tree-v2"
_FILETIME_UNIX_EPOCH_TICKS = 116_444_736_000_000_000
# WHY: the same NTFS output floors as the Rust extraction (engines/rust/crates/rapid-extract/src/names.rs):
# without the Windows long-path opt-in, mkdir fails from 248 characters and open from MAX_PATH.
_DIR_PATH_FLOOR = 248
_FILE_PATH_FLOOR = 260
_EARLY_FLAG = "--early"
_PLAN_LINE = b"PLAN\n"
_IMAGE_MOVED = (
    "이 파일의 내용은 사본을 두지 않고 원본 이미지에서 바로 읽는데, 이미지가 처리할 때의 위치에 없습니다: {image}. "
    "이미지 파일을 조각까지 모두 그 위치에 다시 두고 Rapid을 다시 시작하십시오. "
    "그 위치에 둘 수 없으면 이미지를 지금 위치에서 다시 처리하십시오."
)
_PROJFS_OFF = (
    "이 파일의 내용은 사본을 두지 않고 원본 이미지에서 바로 읽는데, 이 PC에는 그 기능(Windows Projected File System)이 꺼져 있습니다. "
    "Windows 기능 켜기/끄기에서 켠 뒤 Rapid을 다시 시작하십시오."
)
_ROW = tuple[int, int | None, str, str, int, str, int, int | None, int | None]
_LOG = logging.getLogger(__name__)


def plan_path_for(extract_dir: Path) -> Path:
    return extract_dir.parent / PLAN_FILE_NAME


def lazy_requested() -> bool:
    return (os.environ.get(E01_MATERIALIZE_ENV) or "").strip().lower() == "lazy"


def lazy_materialization_choice(extract_dir: Path) -> tuple[bool, str]:
    """``(lazy, reason)``: lazy only when ``RAPIDTRIAGE_E01_MATERIALIZE=lazy`` and the Projected File
    System, the Rust extension and an empty output folder are all there; otherwise a full copy."""
    if not lazy_requested():
        return False, f"{E01_MATERIALIZE_ENV} is not lazy"
    if getattr(sys, "frozen", False):
        return False, "a frozen build cannot start the on-demand tree server"
    if not projfs_available():
        return False, "Windows Projected File System (Client-ProjFS) is not enabled"
    module, problem = load_extract_extension()
    if module is None or not hasattr(module, "CatalogImage"):
        return False, f"the Rust E01 extension cannot serve an on-demand tree: {problem or 'no CatalogImage'}"
    if extract_dir.exists() and any(extract_dir.iterdir()):
        return False, "the output folder is not empty"
    return True, "on-demand (Windows Projected File System)"


def _ticks_to_ns(ticks: int | None) -> int | None:
    return None if ticks is None else (int(ticks) - _FILETIME_UNIX_EPOCH_TICKS) * 100


def catalog_sizes(catalog_path: Path) -> dict[str, int | None]:
    """``{relative path: bytes a full extraction writes}`` from the catalog, ``None`` for a row
    that reports a read error (a full extraction does not produce that file either). A record
    whose runs end before its declared size yields only the bytes actually read."""
    sizes: dict[str, int | None] = {}
    with catalog_path.open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            sizes[str(row["path"])] = None if row.get("error") is not None else int(row["size"])
    return sizes


def _long_paths_blocked() -> bool:
    if os.name != "nt":
        return False
    import ctypes

    return not ctypes.WinDLL("ntdll").RtlAreLongPathsEnabled()


def _path_length(extract_dir: Path, relpath: str) -> int:
    absolute = os.path.abspath(os.path.join(extract_dir, *relpath.split("/")))
    return len(absolute.encode("utf-16-le")) // 2


def plan_rows(
    entries: Iterable[Sequence[Any]], sizes: Mapping[str, int | None], *, extract_dir: Path | None = None
) -> list[_ROW]:
    """Plan rows from ``CatalogImage.entries()`` (directories before their contents), with file
    sizes from :func:`catalog_sizes`, leaving out unreadable files and creating any parent
    directory the walk did not list. Under ``extract_dir`` on Windows without the long-path
    opt-in, a directory from 248 or a file from 260 characters (and everything below such a
    directory) is left out too: a full extraction cannot create it either."""
    rows: list[_ROW] = [(0, None, "", "", 1, "", 0, None, None)]
    ids: dict[str, int] = {"": 0}
    limited_root = extract_dir if extract_dir is not None and _long_paths_blocked() else None

    def refused(relpath: str, floor: int) -> bool:
        return limited_root is not None and _path_length(limited_root, relpath) >= floor

    def directory(relpath: str, atime: int | None = None, mtime: int | None = None) -> int:
        known = ids.get(relpath)
        if known is not None:
            return known
        parent = directory(posixpath.dirname(relpath))
        name = posixpath.basename(relpath)
        entry_id = len(rows)
        rows.append((entry_id, parent, name, name.upper(), 1, relpath, 0, atime, mtime))
        ids[relpath] = entry_id
        return entry_id

    for path, is_dir, size, modified_ticks, accessed_ticks in entries:
        relpath = str(path)
        atime, mtime = _ticks_to_ns(accessed_ticks), _ticks_to_ns(modified_ticks)
        if is_dir:
            if not refused(relpath, _DIR_PATH_FLOOR):
                directory(relpath, atime, mtime)
            continue
        produced = sizes.get(relpath, int(size))
        parent_relpath = posixpath.dirname(relpath)
        if produced is None or refused(relpath, _FILE_PATH_FLOOR):
            continue
        if parent_relpath and refused(parent_relpath, _DIR_PATH_FLOOR):
            continue
        parent = directory(parent_relpath)
        name = posixpath.basename(relpath)
        rows.append((len(rows), parent, name, name.upper(), 0, relpath, produced, atime, mtime))
    return rows


def write_plan(path: Path, rows: Sequence[_ROW], meta: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    con = sqlite3.connect(path)
    try:
        con.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        con.execute(
            "CREATE TABLE entries (id INTEGER PRIMARY KEY, parent INTEGER, name TEXT NOT NULL, upper TEXT NOT NULL,"
            " is_dir INTEGER NOT NULL, relpath TEXT NOT NULL, size INTEGER NOT NULL, atime_ns INTEGER, mtime_ns INTEGER)"
        )
        con.executemany("INSERT INTO meta VALUES (?, ?)", [(key, json.dumps(value)) for key, value in meta.items()])
        con.executemany("INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
        con.execute("CREATE INDEX entries_by_parent ON entries (parent, upper)")
        con.commit()
    finally:
        con.close()


def read_plan_meta(path: Path) -> dict[str, Any]:
    con = sqlite3.connect(sqlite_file_uri(path), uri=True)
    try:
        return {key: json.loads(value) for key, value in con.execute("SELECT key, value FROM meta")}
    finally:
        con.close()


def open_catalog_image(meta: Mapping[str, Any]) -> Any:
    module, problem = load_extract_extension()
    if module is None or not hasattr(module, "CatalogImage"):
        raise OSError(f"the Rust E01 extension cannot read the image: {problem or 'no CatalogImage'}")
    return module.CatalogImage(
        [str(item) for item in meta["segments"]],
        int(meta["byte_offset"]),
        int(meta["partition_size"]),
        include_deleted=bool(meta["include_deleted"]),
    )


class PlanTree:
    """The planned tree, held in memory: the provider answers every Projected File System callback
    (one per directory listing and per path first opened) from dictionaries, not plan queries.
    The image behind file reads opens in the background: listings never wait for it."""

    def __init__(self, plan_path: Path, open_image: Callable[[], Any]) -> None:
        self._image: Any = None
        self._image_error: Exception | None = None
        self._image_ready = threading.Event()

        def opening() -> None:
            try:
                self._image = open_image()
            except Exception as exc:
                self._image_error = exc  # WHY: raised to every EWF reader below, as the OSError ProjFS reports
            finally:
                self._image_ready.set()

        # WHY: opening the EWF image re-plans the whole NTFS volume (minutes on a real disk); only
        # file reads need it, and the run lists and indexes the tree meanwhile.
        threading.Thread(target=opening, name="rapidtriage-lazy-tree-image", daemon=True).start()
        self._root = TreeEntry(0, "", True, 0, None, None)
        self._relpaths: dict[int, str] = {0: ""}
        self._by_name: dict[tuple[int, str], TreeEntry] = {}
        self._children: dict[int, list[TreeEntry]] = {}
        con = sqlite3.connect(sqlite_file_uri(plan_path), uri=True)
        try:
            rows = con.execute(
                "SELECT id, parent, name, upper, is_dir, relpath, size, atime_ns, mtime_ns FROM entries WHERE parent IS NOT NULL"
            ).fetchall()
        finally:
            con.close()
        for entry_id, parent, name, upper, is_dir, relpath, size, atime, mtime in rows:
            entry = TreeEntry(int(entry_id), str(name), bool(is_dir), int(size), atime, mtime)
            self._relpaths[entry.entry_id] = str(relpath)
            self._by_name[(int(parent), str(upper))] = entry
            self._children.setdefault(int(parent), []).append(entry)

    def lookup(self, parts: Sequence[str]) -> TreeEntry | None:
        current: TreeEntry | None = self._root
        for part in parts:
            assert current is not None
            current = self._by_name.get((current.entry_id, part.upper()))
            if current is None:
                return None
        return current

    def children(self, entry: TreeEntry) -> list[TreeEntry]:
        return list(self._children.get(entry.entry_id, ()))

    def read(self, entry: TreeEntry, offset: int, length: int) -> bytes:
        relpath = self._relpaths.get(entry.entry_id)
        if relpath is None or entry.is_dir:
            raise OSError(f"no image file behind entry {entry.entry_id}")
        self._image_ready.wait()
        if self._image_error is not None:
            raise OSError(f"the image behind the on-demand tree did not open: {self._image_error}")
        return bytes(self._image.read(relpath, int(offset), int(length)))

    def close(self) -> None:
        self._by_name.clear()
        self._children.clear()


_SERVERS: dict[str, subprocess.Popen[bytes]] = {}
_SERVERS_LOCK = threading.Lock()


def _in_background(function: Callable[[], Any], name: str) -> Future:
    future: Future = Future()

    def run() -> None:
        try:
            future.set_result(function())
        except Exception as exc:
            future.set_exception(exc)  # WHY: the EWF open error is raised to whoever waits on the image

    threading.Thread(target=run, name=name, daemon=True).start()
    return future


def _launch(extract_dir: Path, early_meta: Mapping[str, object] | None = None) -> subprocess.Popen[bytes]:
    # WHY: the evidence provider runs in its own process; in the collector process a Win32 call made while
    # holding the interpreter lock (os.listdir's FindClose) waits for a ProjFS callback that needs that lock.
    package_root = os.fspath(Path(__file__).resolve().parents[2])
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, (package_root, os.environ.get("PYTHONPATH"))))}
    command = [sys.executable, "-m", "rapidtriage.core.e01_lazy", os.path.abspath(extract_dir)]
    if early_meta is not None:
        command += [_EARLY_FLAG, json.dumps(dict(early_meta))]
    with (extract_dir.parent / SERVER_LOG_NAME).open("ab") as log:
        return subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=log,
            env=env,
            cwd=package_root,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )


def _await_ready(extract_dir: Path, process: subprocess.Popen[bytes]) -> None:
    assert process.stdout is not None
    answer = process.stdout.readline().decode("utf-8", "replace").strip()
    if answer != "READY":
        process.kill()
        process.wait()
        raise OSError(f"on-demand tree server for {extract_dir} did not start: {answer or 'no answer'}")
    _SERVERS[os.fspath(extract_dir)] = process


def _start(extract_dir: Path) -> None:
    _await_ready(extract_dir, _launch(extract_dir))


class PreparedTree:
    """An on-demand tree whose image is already opening, in this process and in its provider
    process, while the catalog pass reads the volume: each open re-plans the whole NTFS volume."""

    def __init__(self, extract_dir: Path, meta: dict[str, object]) -> None:
        self.extract_dir = extract_dir
        self.meta = meta
        self.image = _in_background(lambda: open_catalog_image(meta), "rapidtriage-lazy-tree-plan")
        self.server = _launch(extract_dir, meta)

    def abandon(self) -> None:
        """Stop the provider process that was waiting for a plan."""
        if self.server.poll() is None:
            assert self.server.stdin is not None
            self.server.stdin.close()
            try:
                self.server.wait(timeout=_STOP_WAIT_SECONDS)
            except subprocess.TimeoutExpired:
                self.server.kill()
                self.server.wait()
        if self.server.stdout is not None:
            self.server.stdout.close()


def prepare_catalog_tree(
    extract_dir: Path,
    *,
    segments: Sequence[Path],
    byte_offset: int,
    partition_size: int,
    include_deleted: bool,
) -> PreparedTree:
    """Start opening the image for an on-demand tree; call before the catalog pass so both opens
    overlap it, then :func:`project_catalog_tree` (or ``abandon`` without a catalog)."""
    extract_dir.parent.mkdir(parents=True, exist_ok=True)
    return PreparedTree(
        extract_dir,
        {
            "version": PLAN_VERSION,
            "extract_dir": os.fspath(extract_dir),
            "segments": [os.fspath(item) for item in segments],
            "byte_offset": int(byte_offset),
            "partition_size": int(partition_size),
            "include_deleted": bool(include_deleted),
        },
    )


def project_catalog_tree(
    prepared: PreparedTree,
    catalog_path: Path,
    *,
    mft_path: Path | None = None,
) -> dict[str, object]:
    """Plan the on-demand tree from the image's own walk and the catalog written for it, mark
    ``extract_dir`` as the virtualization root and start its provider process."""
    from .e01_native import DELETED_SWEEP_DIR

    extract_dir = prepared.extract_dir
    try:
        instance_id = new_instance_id()
        meta: dict[str, object] = {
            **prepared.meta, "created_ns": time.time_ns(), "instance_id": instance_id.hex()
        }
        sizes = catalog_sizes(catalog_path)
        image = prepared.image.result()
        rows = plan_rows(image.entries(), sizes, extract_dir=extract_dir)
        mft_bytes = None
        if mft_path is not None:
            mft_path.parent.mkdir(parents=True, exist_ok=True)
            mft_bytes = int(image.write_mft(str(mft_path)))
        del image
        files = [row for row in rows if not row[4]]
        meta["entries"] = len(rows)
        plan_path = plan_path_for(extract_dir)
        write_plan(plan_path, rows, meta)
        extract_dir.mkdir(parents=True, exist_ok=True)
        marked = mark_root(os.fspath(extract_dir), instance_id)
        if marked != 0:
            raise OSError(
                f"PrjMarkDirectoryAsPlaceholder failed (HRESULT 0x{marked & 0xFFFFFFFF:08X}) for {extract_dir}"
            )
        assert prepared.server.stdin is not None
        prepared.server.stdin.write(_PLAN_LINE)
        prepared.server.stdin.flush()
        with _SERVERS_LOCK:
            _await_ready(extract_dir, prepared.server)
    except BaseException:
        prepared.abandon()
        raise
    deleted_prefix = DELETED_SWEEP_DIR + "/"
    return {
        "mode": "lazy",
        "plan": os.fspath(plan_path),
        "entries": len(rows),
        "version": PLAN_VERSION,
        "files": len(files),
        "bytes": sum(row[6] for row in files),
        "deleted_files": sum(1 for row in files if row[5].startswith(deleted_prefix)),
        "unreadable_files": sum(1 for size in sizes.values() if size is None),
        "mft_bytes": mft_bytes,
    }


def ensure_lazy_tree(extract_dir: Path) -> bool:
    plan_path = plan_path_for(extract_dir)
    if not plan_path.is_file() or not projfs_available():
        return False
    with _SERVERS_LOCK:
        running = _SERVERS.get(os.fspath(extract_dir))
        if running is not None and running.poll() is None:
            return True
        _start(extract_dir)
    return True


def _served_beside(plan: Path) -> Path:
    """The tree a plan describes: it stays beside its plan when the run folder is moved or renamed."""
    return plan.parent / recorded_path(str(read_plan_meta(plan)["extract_dir"])).name


def _planned(plan: Path, relpath: str) -> bool:
    con = sqlite3.connect(sqlite_file_uri(plan), uri=True)
    try:
        return con.execute("SELECT 1 FROM entries WHERE relpath = ? COLLATE NOCASE", (relpath,)).fetchone() is not None
    finally:
        con.close()


def on_demand_problem(path: Path) -> str:
    """Why the bytes of an on-demand evidence file cannot be read here, in Korean; empty for any other file."""
    tree = next((folder for folder in path.parents if folder.name in _TREE_NAMES and plan_path_for(folder).is_file()), None)
    if tree is None or path.is_dir():
        return ""
    try:
        with path.open("rb") as stream:
            stream.read(1)
        return ""
    except OSError:
        plan = plan_path_for(tree)
    if not _planned(plan, path.relative_to(tree).as_posix()):
        return ""
    image = next((str(item) for item in read_plan_meta(plan)["segments"] if not Path(str(item)).is_file()), None)
    if image is not None:
        return _IMAGE_MOVED.format(image=image)
    return "" if projfs_available() else _PROJFS_OFF


def ensure_lazy_trees_below(output_dir: Path) -> int:
    started = 0
    for plan in (*output_dir.glob(PLAN_FILE_NAME), *output_dir.glob(f"*/{PLAN_FILE_NAME}")):
        try:
            started += ensure_lazy_tree(_served_beside(plan))
        except Exception as exc:
            _LOG.warning("on-demand tree for %s is not served: %s", plan.parent, exc)
    return started


def lazy_tree_stats(extract_dir: Path) -> dict[str, int] | None:
    path = extract_dir.parent / STATS_FILE_NAME
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def stop_lazy_tree(extract_dir: Path) -> None:
    with _SERVERS_LOCK:
        process = _SERVERS.pop(os.fspath(extract_dir), None)
    if process is None:
        return
    assert process.stdin is not None
    process.stdin.close()
    try:
        process.wait(timeout=_STOP_WAIT_SECONDS)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
    if process.stdout is not None:
        process.stdout.close()


def _write_stats(extract_dir: Path, provider: ProjectedTree, base: Mapping[str, int] | None = None) -> None:
    stats = provider.stats
    counts = {"placeholders": stats.placeholders, "files_read": stats.files_read, "bytes_read": stats.bytes_read, "read_errors": stats.read_errors, "short_reads": stats.short_reads}
    payload = {key: int((base or {}).get(key, 0)) + value for key, value in counts.items()}
    target = extract_dir.parent / STATS_FILE_NAME
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(json.dumps(payload), encoding="utf-8", errors="backslashreplace")
    os.replace(temporary, target)


def serve(extract_dir: Path, early_meta: Mapping[str, object] | None = None) -> int:
    """Serve one planned tree until standard input closes (the parent stopped it or exited). With
    ``early_meta`` the image opens at once and the tree waits for the parent's plan line."""
    plan_path = plan_path_for(extract_dir)
    if early_meta is not None:
        image = _in_background(lambda: open_catalog_image(early_meta), "rapidtriage-lazy-tree-image")
        if sys.stdin.buffer.readline() != _PLAN_LINE:
            # WHY: the parent abandoned the tree; the EWF image may still be opening in Rust, so the
            # process ends without waiting for that thread.
            sys.stdout.flush()
            os._exit(0)
        meta = read_plan_meta(plan_path)
    else:
        meta = read_plan_meta(plan_path)
        image = _in_background(lambda: open_catalog_image(meta), "rapidtriage-lazy-tree-image")
    tree = PlanTree(plan_path, image.result)
    provider = ProjectedTree(os.fspath(extract_dir), tree, created_ns=int(meta["created_ns"]))
    result = provider.start()
    if result != 0:
        print(f"PrjStartVirtualizing failed (HRESULT 0x{result & 0xFFFFFFFF:08X})", flush=True)
        return 1
    print("READY", flush=True)
    stopping = threading.Event()
    # WHY: a provider restarted for an earlier run (server restart, resume) starts its counters at 0;
    # the run's evidence read totals in the stats file are carried on, never overwritten with 0.
    base = None if early_meta is not None else lazy_tree_stats(extract_dir)

    def report() -> None:
        while not stopping.wait(_STATS_INTERVAL_SECONDS):
            _write_stats(extract_dir, provider, base)

    threading.Thread(target=report, name="rapidtriage-lazy-tree-stats", daemon=True).start()
    sys.stdin.buffer.read()
    stopping.set()
    provider.stop()
    _write_stats(extract_dir, provider, base)
    tree.close()
    return 0


if __name__ == "__main__":
    _early = json.loads(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[2] == _EARLY_FLAG else None
    raise SystemExit(serve(Path(sys.argv[1]), _early))
