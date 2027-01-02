"""On-demand E01 trees: a run that copies no evidence file out of the image.

The prepare stage reads the image once (the Rust physical-order catalog pass,
:func:`run_e01_catalog`) instead of copying every file. The extraction folder then holds a placeholder
(:mod:`.placeholder_files`) for every file a full extraction would write, with its size and times. The content of a file is
read from the image when something opens it (:mod:`.on_demand_open`), compared with the digest of the catalog pass, and
given back afterwards. ``collection_index`` takes hashes and heads from the catalog, so listing and hashing read nothing.

A server process per tree owns the image and is the only writer of the tree.
"""

from __future__ import annotations

import base64
import contextlib
import contextvars
import ctypes
import errno
import functools
import hashlib
import json
import logging
import os
import posixpath
import secrets
import shutil
import sqlite3
import string
import subprocess
import sys
import threading
import time
import uuid
import zlib
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from itertools import islice, zip_longest
from multiprocessing.connection import Connection, Listener
from pathlib import Path
from typing import Any, NamedTuple

from . import on_demand_open, placeholder_files
from .e01_extract_engine import (
    E01_CATALOG_FILE_NAME,
    E01_EXTRACT_ENGINE_ENV,
    catalog_head,
    load_extract_extension,
)
from .ewf_chunks import EwfDamageError, structure_digest
from .extraction_failures.recovery import extraction_path_too_long
from .extraction_failures.stage_files import (
    DELETED_SWEEP_DIR,
    E01_EXTRACT_DIR_NAME,
    E01_LEGACY_EXTRACT_DIR_NAMES,
    WINDOWS_MAX_DIR_PATH,
    WINDOWS_MAX_PATH,
    windows_path_length,
)
from .local_paths import lexically_within, names_remote_or_device, path_within
from .native_engines import E01_MATERIALIZE_ENV, PYTHON
from .source_paths import recorded_path
from .sqlite_files import sqlite_file_uri

PLAN_FILE_NAME = "rapidtriage-lazy-tree.sqlite"
TREE_NAMES = (E01_EXTRACT_DIR_NAME, *E01_LEGACY_EXTRACT_DIR_NAMES)
STATS_FILE_NAME = "rapidtriage-lazy-tree-stats.json"
FILLED_FILE_NAME = "rapidtriage-lazy-tree.filled"
UNREAD_FILE_NAME = "rapidtriage-lazy-tree-unread.jsonl"
"""There while a server may have files filled in; found at the start of a server, it means the last one was cut off."""
SERVER_LOG_NAME = "rapidtriage-lazy-tree.log"
_STATS_INTERVAL_SECONDS = 5
_STOP_WAIT_SECONDS = 600
"""A hard disk empties about 100 files a second when their directory entries are no longer in memory."""
PLAN_VERSION = "e01-lazy-tree-v5"
_FILETIME_UNIX_EPOCH_TICKS = 116_444_736_000_000_000
_KEY_ENV = "RAPIDTRIAGE_ON_DEMAND_KEY"
_CREATE_THREADS = 8
_READ_CHUNK = 8 << 20
_BLOCK_BYTES = 4096
AHEAD_BYTES = 512 << 20
AHEAD_FILE_BYTES = 16 << 20
_AHEAD_FILES = 4000
"""How much :meth:`OnDemandTree.fill_ahead` keeps filled before its turn, and how many files it puts in image order at once.
A file of more than ``AHEAD_FILE_BYTES`` waits for its turn, so that it does not hold up the small ones."""
FILLED_LIMIT_BYTES = 4 << 30
"""Filled files beyond this are given back, the longest unused first; one larger file may exceed it alone."""
REVIEW_IDLE_SECONDS = 600
"""A server started to show files of a finished run ends after this long without a request; opening one starts it again."""
IDLE_SECONDS = 60
"""A file unused for this long is given back while its directory entry is still in memory."""
_ENDING_SECONDS = 30
"""How long an ending server waits for programs that still read its files."""
_BUSY_SECONDS = 120
_IMAGE_MOVED = (
    "이 파일의 내용은 사본을 두지 않고 원본 이미지에서 바로 읽는데, 이미지가 처리할 때의 위치에 없습니다: {image}. "
    "이미지 파일을 조각까지 모두 그 위치에 다시 두고 Rapid을 다시 시작하십시오. "
    "그 위치에 둘 수 없으면 이미지를 지금 위치에서 다시 처리하십시오."
)
_HELD_ELSEWHERE = (
    "다른 프로그램이 결과 폴더의 이 파일을 잠그고 있어 내용을 채우지 못했습니다. "
    "백신, 백업, 동기화 프로그램의 검사 대상에서 결과 폴더를 빼십시오."
)
_ANOTHER_IMAGE = (
    "처리할 때와 다른 이미지가 그 위치에 있어 읽지 않았습니다: {image}. 조각의 크기, 표, 이미지에 저장된 취득 해시 가운데 다른 것이 있습니다. "
    "처리한 이미지를 그 위치에 다시 두고 Rapid을 다시 시작하십시오."
)
_IMAGE_CHANGED = (
    "원본 이미지에서 읽은 내용이 처리할 때 기록한 해시와 다릅니다. 이미지가 바뀌었거나 읽기에 실패했습니다. "
    "이 내용은 쓰지 않았습니다."
)
_IN_EVIDENCE = (
    "이 결과 폴더는 증거로 지정한 폴더({folder}) 안에 있습니다. 증거를 바꾸지 않으려고 이미지에서 파일을 꺼내지 않았습니다. "
    "결과 폴더를 증거 밖으로 옮긴 뒤 여십시오."
)
_FOREIGN_CONTENT = "결과 폴더의 파일이 원본 이미지의 내용과 다릅니다. 이미지에 없는 내용을 지우지 않으려고 이 결과의 파일을 열지 않았습니다: {name}"
_LEFT_EMPTY = (
    "처리 결과의 자리 파일이라 원본 내용이 아니라 빈 값(0)이 들어 있습니다. 내용을 내주지 않았습니다. "
    "그 결과를 콘솔에서 열거나, 명령에 그 결과 폴더를 지정하거나, 원본 이미지를 쓰십시오."
)
_LOG = logging.getLogger(__name__)


def remember_evidence(path: str | os.PathLike[str]) -> None:
    """From now on this process changes nothing below ``path``, which was given as evidence, whatever lies in it."""
    _evidence_folders.add(os.path.abspath(path))
    if not names_remote_or_device(os.fspath(path)):
        _evidence_folders.add(os.path.realpath(path))
    for server in _reading_below(path):
        # WHY: evidence: the files that this process filled for a look go back now, before anything reads them as evidence, and not meanwhile.
        if server.reviewing:
            stop_lazy_tree(server.extract_dir)
            serve_when_needed(server.extract_dir)


def _evidence_around(extract_dir: Path) -> str:
    places = {os.path.abspath(extract_dir), os.path.realpath(extract_dir)}
    return next((folder for folder in sorted(_evidence_folders) if any(lexically_within(place, folder) for place in places)), "")


def _refuse_in_evidence(extract_dir: Path) -> None:
    """Every process that writes into a tree, and the tree itself, is made after this."""
    if folder := _evidence_around(extract_dir):
        raise OSError(errno.EIO, _IN_EVIDENCE.format(folder=folder), os.fspath(extract_dir))


def _reading_below(folder: str | os.PathLike[str]) -> list[_Server]:
    with _SERVERS_LOCK:
        running = [server for server in _SERVERS.values() if server.process.poll() is None]
    return [server for server in running if path_within(os.fspath(server.extract_dir), os.fspath(folder))]


def processed_below(folder: Path) -> Path | None:
    """A tree below ``folder`` that a run of this process is made from at the moment."""
    return next((server.extract_dir for server in _reading_below(folder) if not server.reviewing), None)


def plan_path_for(extract_dir: Path) -> Path:
    return extract_dir.parent / PLAN_FILE_NAME


STAGE_FOLDERS = ("_e01", "_disk_image")
"""Where a run keeps what it took out of its image, below its output folder. A plan anywhere else is evidence, or a copy of it."""
_evidence_folders: set[str] = set()
_NOT_CHOSEN = "이미지에서 바로 읽기를 고르지 않음"
_replacing: contextvars.ContextVar[bool] = contextvars.ContextVar("rapidtriage_replaces_image_files", default=False)
_asked: contextvars.ContextVar[bool] = contextvars.ContextVar("rapidtriage_read_image_on_demand", default=False)


@contextlib.contextmanager
def reading_images_on_demand(asked: bool, *, replacing: bool = False) -> Iterator[None]:
    """Leave the files of the images that are prepared or checked meanwhile where they are, when the examiner asked for it.

    ``replacing``: the run takes the place of an earlier one, whose files are prepared anew when it had them the other way."""
    token, replaced = _asked.set(asked), _replacing.set(replacing)
    try:
        yield
    finally:
        _asked.reset(token)
        _replacing.reset(replaced)


def prepared_the_other_way(extract_dir: Path, materialization: Mapping[str, object]) -> bool:
    """Whether a run that replaces an earlier one has to prepare the image anew, because the examiner chose the other way now.

    WHY: evidence: an examiner who believes that the files were copied may give the image away, and could not see them any more."""
    if not _replacing.get():
        return False
    if plan_path_for(extract_dir).is_file():
        return not on_demand_asked()
    return materialization.get("reason") == _NOT_CHOSEN and lazy_materialization_choice(extract_dir.parent / "rapidtriage-way-check")[0]


def on_demand_asked() -> bool:
    """Whether the examiner, or ``RAPIDTRIAGE_E01_MATERIALIZE=lazy``, wants the files read from the image."""
    return _asked.get() or _materialize_setting() == "lazy"


def _materialize_setting() -> str:
    return (os.environ.get(E01_MATERIALIZE_ENV) or "").strip().lower()


def lazy_materialization_choice(extract_dir: Path) -> tuple[bool, str]:
    """``(lazy, reason)``: every file is copied unless the examiner asked for the other way, and also then when the output drive keeps no
    placeholders, the Rust extension is missing or the output folder is not empty."""
    if not on_demand_asked():
        return False, _NOT_CHOSEN
    if problem := _cannot_serve():
        return False, problem
    if _evidence_around(extract_dir):
        return False, "결과 폴더가 증거로 지정한 폴더 안에 있음"
    if extract_dir.exists() and any(extract_dir.iterdir()):
        return False, "꺼낸 파일의 폴더가 비어 있지 않음"
    extract_dir.parent.mkdir(parents=True, exist_ok=True)
    unsupported = placeholder_files.unsupported_reason(extract_dir.parent)
    if unsupported:
        return False, unsupported
    return True, "이미지에서 필요할 때 읽음"


def _cannot_serve() -> str:
    """Why this process cannot read the files of an image on demand, or an empty text."""
    if _materialize_setting() == "full":
        return f"전부 꺼내도록 설정함 ({E01_MATERIALIZE_ENV}=full)"
    if (os.environ.get(E01_EXTRACT_ENGINE_ENV) or "").strip().lower() == PYTHON:
        return f"전부 꺼내는 엔진으로 설정함 ({E01_EXTRACT_ENGINE_ENV}=python)"
    if getattr(sys, "frozen", False):
        return "이 설치본은 이미지를 읽는 프로세스를 따로 띄울 수 없음"
    module, problem = load_extract_extension()
    if module is None or not hasattr(module, "CatalogImage"):
        return f"이미지 읽기 엔진(Rust)을 쓸 수 없음: {problem or 'no CatalogImage'}"
    return ""


def tree_resume_problem(extract_dir: Path, recorded_files: object, added: Sequence[Path] = ()) -> str:
    """Why a finished on-demand tree cannot be read again by a resumed run, or an empty text; the tree is served then.

    WHY: evidence: a resumed run takes over rows that were read from this tree, so the image, the plan, the catalog and the number and sizes
    of the placeholders are compared first. What is read later is compared with the digests of the catalog pass, file by file. ``added``
    names the files that the extraction itself put into the tree beside the plan."""
    if problem := _cannot_serve():
        return f"앞 처리는 파일을 꺼내지 않고 이미지에서 읽었는데, 이번에는 그렇게 할 수 없습니다({problem})"
    plan_path = plan_path_for(extract_dir)
    try:
        meta = read_plan_meta(plan_path)
        if meta.get("version") not in (PLAN_VERSION, "e01-lazy-tree-v4") or os.path.normcase(str(meta.get("extract_dir"))) != os.path.normcase(os.fspath(extract_dir)):
            return "준비한 파일 목록이 다른 버전이나 다른 폴더의 것입니다"
        with contextlib.closing(_open_plan(plan_path)) as con:
            if con.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
                return "준비한 파일 목록이 손상되었습니다"
            files, size, heads_end = con.execute(
                "SELECT count(*) FILTER (WHERE NOT is_dir), coalesce(sum(size), 0), coalesce(max(head_offset + head_stored), 0) FROM entries"
            ).fetchone()
        catalog = extract_dir.parent / E01_CATALOG_FILE_NAME
        if recorded_files not in (None, files) or catalog.stat().st_size < heads_end:
            return "준비한 파일 목록이 끝까지 적히지 않았습니다"
        if meta["version"] == "e01-lazy-tree-v4":
            # v4 did not count files left out by the Windows path limit. The catalog still lists them.
            readable = 0
            for row in catalog_rows(catalog):
                if not isinstance(row.fields, dict) or not row.fields.get("path"):
                    return "이전 파일 목록을 확인할 수 없습니다. 새 출력 폴더에 다시 처리하세요"
                readable += row.fields.get("error") is None
            if readable != files:
                return "이전 버전에서 긴 경로 등으로 빠진 파일이 있을 수 있습니다. 경로가 짧은 새 출력 폴더에 다시 처리하세요"
    except (OSError, sqlite3.Error, ValueError, KeyError) as exc:
        return f"준비한 파일 목록을 읽을 수 없습니다({type(exc).__name__})"
    if missing := missing_segment(meta):
        return _IMAGE_MOVED.format(image=missing)
    if not _is_the_image(image_segments(meta), meta):
        return "원본 이미지가 앞 처리 때와 다릅니다"
    own = [item.stat().st_size for item in added if item.is_file()]
    if len(own) != len(added) or _placed_files(extract_dir) != (files + len(own), size + sum(own)):
        return "준비한 자리 파일의 수나 크기가 앞 처리 때와 다릅니다"
    try:
        ensure_lazy_tree(extract_dir, reviewing=False)
    except OSError as exc:
        return exc.strerror or str(exc)
    return ""


def _placed_files(extract_dir: Path) -> tuple[int, int]:
    """The number and the size of the files in the tree, from the folder listings alone."""
    count = size = 0
    waiting = [os.fspath(extract_dir)]
    while waiting:
        with os.scandir(waiting.pop()) as entries:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    waiting.append(entry.path)
                else:
                    count += 1
                    size += entry.stat(follow_symlinks=False).st_size
    return count, size


def _ticks_to_ns(ticks: int | None) -> int | None:
    return None if ticks is None else (int(ticks) - _FILETIME_UNIX_EPOCH_TICKS) * 100


def _long_paths_blocked() -> bool:
    return not ctypes.WinDLL("ntdll").RtlAreLongPathsEnabled() if sys.platform == "win32" else False


class PlanEntry(NamedTuple):
    """A planned file or folder, with what the catalog pass found in it.

    ``digest`` is the SHA-256 of its first ``digest_length`` bytes: all of them, or only the head of a file that states
    more than its volume holds, which has no ``md5`` and ``sha1`` then. The head is ``head_length`` bytes, kept in the catalog file.
    """

    relpath: str
    is_dir: bool
    size: int
    atime_ns: int | None = None
    mtime_ns: int | None = None
    digest: bytes = b""
    digest_length: int = 0
    md5: bytes = b""
    sha1: bytes = b""
    head_length: int = 0
    head_offset: int = 0
    head_stored: int = 0
    record: int = 0
    """The MFT record by which the image reader finds the content."""


class CatalogRow(NamedTuple):
    fields: dict[str, Any]
    head_offset: int = 0
    head_stored: int = 0


_HEAD_FIELD = b'"head_z":"'


def catalog_rows(catalog_path: Path) -> Iterator[CatalogRow]:
    """The rows of a catalog, each with the place of its head in the file."""
    with catalog_path.open("rb") as stream:
        position = 0
        for line in stream:
            start = line.find(_HEAD_FIELD)
            if start < 0:
                yield CatalogRow(json.loads(line))
            else:
                start += len(_HEAD_FIELD)
                stored = line.index(b'"', start) - start
                yield CatalogRow(json.loads(line), position + start, stored)
            position += len(line)


def plan_entries(
    folders: Iterable[str], catalog: Iterable[CatalogRow], *, extract_dir: Path | None = None, counts: Counter[str] | None = None,
) -> Iterator[PlanEntry]:
    """The folders, then the files of the catalog rows; a file that could not be read is left out, as in a full extraction.

    A record whose runs end before its declared size yields only the bytes the catalog pass read. Under ``extract_dir`` on
    Windows without the long-path opt-in, a folder from 248 or a file from 260 characters is left out too: a full extraction
    cannot create it either.
    """
    limited_root = Path(os.path.abspath(extract_dir)) if extract_dir is not None and _long_paths_blocked() else None
    if counts is None:
        counts = Counter()
    known = {""}

    def folder_and_parents(relpath: str) -> Iterator[PlanEntry]:
        if relpath not in known:
            known.add(relpath)
            yield from folder_and_parents(posixpath.dirname(relpath))
            yield PlanEntry(relpath, True, 0)

    for relpath in folders:
        if limited_root is None or windows_path_length(os.path.join(limited_root, relpath)) < WINDOWS_MAX_DIR_PATH:
            yield from folder_and_parents(relpath)
    for row, head_offset, head_stored in catalog:
        relpath = str(row["path"])
        failed = row.get("error") is not None
        if failed or (limited_root is not None and extraction_path_too_long(limited_root, relpath)):
            deleted = relpath.startswith(DELETED_SWEEP_DIR + "/")
            counts["errors"] += 1
            counts["deleted_read_errors"] += deleted
            if not failed:
                counts["long_path_skips"] += 1
                if not deleted and limited_root is not None:
                    # A parent can reach the mkdir limit while the file name still fits MAX_PATH.
                    if windows_path_length(os.path.join(limited_root, relpath)) >= WINDOWS_MAX_PATH:
                        key, units = "shortest_skipped_path_units", windows_path_length(relpath)
                    else:
                        key, units = "shortest_skipped_parent_units", windows_path_length(posixpath.dirname(relpath))
                    counts[key] = min(units, counts.get(key, units))
            continue
        if "declared_size" in row:
            counts["short_files"] += 1
        yield from folder_and_parents(posixpath.dirname(relpath))
        size = int(row["size"])
        entry = PlanEntry(
            relpath, False, size, _ticks_to_ns(row.get("accessed_ticks")), _ticks_to_ns(row.get("modified_ticks")),
            head_length=int(row.get("head_len") or 0), head_offset=head_offset, head_stored=head_stored, record=int(row["record"]),
        )
        if row.get("hash_skipped"):
            head = catalog_head(row)
            yield entry._replace(digest=hashlib.sha256(head).digest(), digest_length=len(head))
        else:
            digests = {name: bytes.fromhex(row[name]) for name in ("md5", "sha1")}
            yield entry._replace(digest=bytes.fromhex(row["sha256"]), digest_length=size, **digests)


@functools.lru_cache(maxsize=1)
def _upper_case_table() -> dict[int, int]:
    """The characters that Windows compares as another one. WHY: format: NTFS compares each UTF-16 unit on its own, so ``str.upper``, which
    makes one letter of ``\u03c2`` and ``\u03c3`` and two of ``\u00df``, took two evidence files for one."""
    if sys.platform == "win32":
        upper = ctypes.WinDLL("ntdll").RtlUpcaseUnicodeChar
        upper.argtypes, upper.restype = [ctypes.c_uint16], ctypes.c_uint16
        return {unit: found for unit in range(0x10000) if (found := upper(unit)) != unit}
    return {unit: ord(found) for unit in range(0x10000) if len(found := chr(unit).upper()) == 1 and ord(found) != unit}


def folded_name(relpath: str) -> str:
    """The spelling by which the output drive finds a file."""
    return relpath.upper() if relpath.isascii() else relpath.translate(_upper_case_table())


def write_plan(path: Path, entries: Iterable[PlanEntry], meta: Mapping[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    with contextlib.closing(sqlite3.connect(path)) as con:
        con.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        # WHY: format: ``folded`` is the name as Windows compares it, so that a caller's spelling finds the one entry it opens.
        con.execute(
            "CREATE TABLE entries (folded TEXT PRIMARY KEY, relpath TEXT NOT NULL, is_dir INTEGER NOT NULL,"
            " size INTEGER NOT NULL, atime_ns INTEGER, mtime_ns INTEGER, digest BLOB NOT NULL, digest_length INTEGER NOT NULL,"
            " md5 BLOB NOT NULL, sha1 BLOB NOT NULL, head_length INTEGER NOT NULL, head_offset INTEGER NOT NULL,"
            " head_stored INTEGER NOT NULL, record INTEGER NOT NULL) WITHOUT ROWID"
        )
        con.executemany("INSERT INTO meta VALUES (?, ?)", [(key, json.dumps(value)) for key, value in meta.items()])
        con.executemany(
            f"INSERT INTO entries VALUES (?{', ?' * len(PlanEntry._fields)})", ((folded_name(entry.relpath), *entry) for entry in entries)
        )
        con.commit()


def _open_plan(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(sqlite_file_uri(path), uri=True, check_same_thread=False)


def read_plan_meta(path: Path) -> dict[str, Any]:
    with contextlib.closing(_open_plan(path)) as con:
        return {key: json.loads(value) for key, value in con.execute("SELECT key, value FROM meta")}


_ENTRY_COLUMNS = ", ".join(PlanEntry._fields)


def _planned_entry(con: sqlite3.Connection, relpath: str) -> PlanEntry | None:
    row = con.execute(f"SELECT {_ENTRY_COLUMNS} FROM entries WHERE folded = ?", (folded_name(relpath),)).fetchone()
    return None if row is None else PlanEntry(*row)


class StoredHead(NamedTuple):
    """The head of a file in the catalog of its tree."""

    path: str
    offset: int
    stored: int

    def read(self) -> bytes:
        if not self.stored:
            return b""
        with open(self.path, "rb") as stream:
            stream.seek(self.offset)
            return zlib.decompress(base64.b64decode(stream.read(self.stored)))


class PlannedContent(NamedTuple):
    size: int
    head: StoredHead
    head_length: int
    hashes: tuple[str, str, str] | None
    """MD5, SHA-1 and SHA-256 of the whole file; None for one that states more than its volume holds."""


class TreePlan:
    """What the catalog pass found in the files of an on-demand tree, looked up by path."""

    def __init__(self, extract_dir: Path) -> None:
        self._prefix = os.path.join(extract_dir, "")
        self._catalog = os.fspath(extract_dir.parent / E01_CATALOG_FILE_NAME)
        self._plan = _open_plan(plan_path_for(extract_dir))
        self._lock = threading.Lock()

    def content(self, path: Path) -> PlannedContent | None:
        name = os.fspath(path)
        if not name.startswith(self._prefix):
            return None
        with self._lock:
            entry = _planned_entry(self._plan, name[len(self._prefix):].replace(os.sep, "/"))
        if entry is None or entry.is_dir:
            return None
        hashes = (entry.md5.hex(), entry.sha1.hex(), entry.digest.hex()) if entry.md5 else None
        head = StoredHead(self._catalog, entry.head_offset, entry.head_stored)
        return PlannedContent(entry.size, head, entry.head_length, hashes)

    def close(self) -> None:
        self._plan.close()


def create_placeholders(plan_path: Path, extract_dir: Path) -> None:
    """The planned tree on disk: every folder, and a placeholder for every file."""
    root = placeholder_files.extended_path(extract_dir)
    os.makedirs(root, exist_ok=True)

    def create(entries: Sequence[PlanEntry]) -> None:
        for entry in entries:
            placeholder_files.create(os.path.join(root, *entry.relpath.split("/")), entry.size, entry.atime_ns, entry.mtime_ns)

    with contextlib.closing(_open_plan(plan_path)) as con:
        for (relpath,) in con.execute("SELECT relpath FROM entries WHERE is_dir ORDER BY length(relpath)"):
            os.makedirs(os.path.join(root, *relpath.split("/")), exist_ok=True)
        files = map(PlanEntry._make, con.execute(f"SELECT {_ENTRY_COLUMNS} FROM entries WHERE NOT is_dir"))
        with ThreadPoolExecutor(_CREATE_THREADS) as pool:
            # WHY: evidence: a row stream of millions of files is handed out piecewise, so the whole plan is never in memory.
            while group := [part for _ in range(_CREATE_THREADS * 4) if (part := list(islice(files, 500)))]:
                list(pool.map(create, group))


class SameNameError(OSError):
    """The output drive has one name for two planned files, by a short name of its own for example. Nothing is left of the tree.

    WHY: evidence: the second file would be missing without a word; a full extraction sees each name on the drive and gives it another one."""


class ImageChangedError(OSError):
    """What is read is not the image of the run."""


def open_catalog_image(extract_dir: Path, meta: Mapping[str, Any]) -> Any:
    module, problem = load_extract_extension()
    if module is None or not hasattr(module, "CatalogImage"):
        raise OSError(f"the Rust E01 extension cannot read the image: {problem or 'no CatalogImage'}")
    segments = image_segments(meta)
    if all(map(os.path.exists, segments)) and not _is_the_image(segments, meta):
        raise ImageChangedError(_ANOTHER_IMAGE.format(image=segments[0]))
    return module.CatalogImage(
        segments,
        int(meta["byte_offset"]),
        int(meta["partition_size"]),
        None if meta["mft_copy"] is None else str(extract_dir.parent / meta["mft_copy"]),
    )


@dataclass
class _Filled:
    entry: PlanEntry
    filling: threading.Lock = field(default_factory=threading.Lock)
    there: bool = False
    asked: int = 0
    used: float = 0.0
    ahead_for: object | None = None
    """The loop it was filled for before its turn (:meth:`OnDemandTree.fill_ahead`)."""


class OnDemandTree:
    """Fills and empties the files of one tree. Every change of a file's content goes through here."""

    def __init__(self, extract_dir: Path, image: Callable[[], Any], *, limit_bytes: int = FILLED_LIMIT_BYTES, reviewing: bool = False) -> None:
        self.extract_dir = extract_dir
        self._reviewing = reviewing
        self.stats = dict.fromkeys(("files_read", "bytes_read", "read_errors", "filled_bytes_peak"), 0)
        self._root = placeholder_files.extended_path(extract_dir)
        self._image = image
        self._limit = limit_bytes
        self._marker = extract_dir.parent / FILLED_FILE_NAME
        self._lock = threading.Lock()
        self._filled: OrderedDict[str, _Filled] = OrderedDict()
        self._asked_at = time.monotonic()
        self._filled_bytes = 0
        self._kept_shut: set[str] = set()
        """Files that another program did not share for the whole wait: the next reader does not wait as long again."""
        self._ahead_bytes = 0
        self._ahead_taken = threading.Condition(self._lock)
        cut_off = self._marker.exists()
        with contextlib.ExitStack() as opening:
            self._claim = self._claim_tree(cut_off)
            opening.callback(self._claim.close)
            self._plan = _open_plan(plan_path_for(extract_dir))
            opening.callback(self._plan.close)
            if cut_off:
                self._empty_all()
            opening.pop_all()

    def _claim_tree(self, cut_off: bool) -> placeholder_files.Handle:
        try:
            return placeholder_files.Handle(
                self._marker, placeholder_files.READ_WRITE, placeholder_files.SHARE_NONE, create=not cut_off
            )
        except (FileExistsError, PermissionError) as exc:
            raise OSError(None, "다른 Rapid이 이 결과의 원본 이미지를 읽고 있습니다", os.fspath(self._marker)) from exc

    def _path(self, entry: PlanEntry) -> str:
        return os.path.join(self._root, *entry.relpath.split("/"))

    def _empty_all(self) -> None:
        def refuse_incomplete_walk(error: OSError) -> None:
            raise error

        # WHY: provenance: a file filled before a crash or power cut may hold zeros where its data never reached the disk, and nothing on
        # it says so. WHY: evidence: nothing is emptied that the image does not hold, whatever folder this process was started for.
        for folder, _folders, names in os.walk(self._root, onerror=refuse_incomplete_walk):
            for name in names:
                path = os.path.join(folder, name)
                if getattr(os.lstat(path), "st_reparse_tag", 0) == placeholder_files.PLACEHOLDER_TAG:
                    continue
                entry = _planned_entry(self._plan, os.path.relpath(path, self._root).replace(os.sep, "/"))
                if entry is None:
                    continue
                if self._is_whole(entry):
                    self._filled[entry.relpath] = _Filled(entry, there=True, used=time.monotonic())
                    self._filled_bytes += entry.size
                else:
                    self._empty(entry, self._opened(placeholder_files.open_alone, entry))

    def _is_whole(self, entry: PlanEntry) -> bool:
        """Whether a file that was left filled holds what the image does; ``OSError`` when it holds anything else than that and zeros."""
        whole = True
        with self._opened(lambda path: open(path, "rb"), entry) as stream:
            for chunk in self._content(entry):
                left = stream.read(len(chunk))
                if left == chunk:
                    continue
                whole = False
                for found, wanted in zip_longest(_blocks(left), _blocks(chunk), fillvalue=b""):
                    if found != wanted[: len(found)] and found.strip(b"\0"):
                        raise OSError(errno.EIO, _FOREIGN_CONTENT.format(name=entry.relpath))
            if stream.read(1):
                raise OSError(errno.EIO, _FOREIGN_CONTENT.format(name=entry.relpath))
        return whole

    def _opened(self, opener: Callable[[str], Any], entry: PlanEntry) -> Any:
        """``opener`` on the file, tried again while a virus scanner or a backup refuses to share it."""
        deadline = time.monotonic() + (0 if entry.relpath in self._kept_shut else _BUSY_SECONDS)
        while True:
            try:
                handle = opener(self._path(entry))
            except PermissionError:
                if time.monotonic() > deadline:
                    self._kept_shut.add(entry.relpath)
                    raise
                time.sleep(0.05)
            else:
                self._kept_shut.discard(entry.relpath)
                return handle

    def _empty(self, entry: PlanEntry, handle: placeholder_files.Handle | None = None) -> None:
        with handle or placeholder_files.open_alone(self._path(entry)) as alone:
            placeholder_files.empty(alone, entry.size, entry.atime_ns)

    def _content(self, entry: PlanEntry) -> Iterator[bytes]:
        """The bytes of a file; an error when they are fewer than, or not, those the catalog pass read."""
        image = self._image()
        digest = hashlib.sha256()
        position = 0
        while position < entry.size:
            chunk = bytes(image.read(entry.record, position, min(_READ_CHUNK, entry.size - position)))
            if not chunk:
                break
            digest.update(chunk[: max(0, entry.digest_length - position)])
            position += len(chunk)
            yield chunk
        if position != entry.size or digest.digest() != entry.digest:
            raise ImageChangedError(_IMAGE_CHANGED)

    def take(self, relpath: str) -> str:
        """Fill the file and keep it until :meth:`release`; the reason in Korean when it cannot be read."""
        with self._lock:
            self._asked_at = time.monotonic()
            entry = _planned_entry(self._plan, relpath)
            if entry is None or entry.is_dir:
                return "이 파일은 처리할 때의 목록에 없습니다"
            filled = self._filled.get(entry.relpath) or self._added(entry)
            self._not_ahead(filled)
            self._filled.move_to_end(entry.relpath)
            filled.asked += 1
        # WHY: provenance: a reader waits for its own file, not for a page file that another one asked for.
        with filled.filling:
            problem = "" if filled.there else self._fill_or_problem(filled)
        with self._lock:
            filled.used = time.monotonic()
            if problem:
                filled.asked -= 1
                self._forget_unfilled(filled)
        return problem

    def _added(self, entry: PlanEntry) -> _Filled:
        self._make_room(entry.size)
        filled = self._filled[entry.relpath] = _Filled(entry)
        self._filled_bytes += entry.size
        self.stats["filled_bytes_peak"] = max(self.stats["filled_bytes_peak"], self._filled_bytes)
        return filled

    def _not_ahead(self, filled: _Filled) -> None:
        if filled.ahead_for is not None:
            filled.ahead_for = None
            self._ahead_bytes -= filled.entry.size
            self._ahead_taken.notify_all()

    def fill_ahead(self, relpaths: Sequence[str], ended: Callable[[], bool]) -> None:
        """Fill the files of a loop before their turn, each group of them in the order they lie in the image, until
        ``ended``. One file after another in the order of the loop is a seek per file on a hard disk."""
        loop = object()
        try:
            for group in self._groups(relpaths):
                for entry in sorted(group, key=lambda entry: entry.head_offset):
                    with self._lock:
                        while self._ahead_bytes and self._ahead_bytes + entry.size > AHEAD_BYTES and not ended():
                            self._ahead_taken.wait(1)
                        if ended():
                            return
                        if entry.relpath in self._filled:
                            continue
                        filled = self._added(entry)
                        filled.ahead_for = loop
                        filled.used = time.monotonic()
                        self._ahead_bytes += entry.size
                    with filled.filling:
                        problem = "" if filled.there else self._fill_or_problem(filled)
                    if problem:
                        # WHY: provenance: the loop asks for the file itself and is told the problem then.
                        with self._lock:
                            self._not_ahead(filled)
                            self._forget_unfilled(filled)
            with self._lock:
                while self._ahead_bytes and not ended():
                    self._ahead_taken.wait(1)
        finally:
            with self._lock:
                for filled in self._filled.values():
                    if filled.ahead_for is loop:
                        self._not_ahead(filled)

    def _groups(self, relpaths: Sequence[str]) -> Iterator[list[PlanEntry]]:
        group: list[PlanEntry] = []
        size = 0
        for relpath in relpaths:
            with self._lock:
                entry = _planned_entry(self._plan, relpath)
            if entry is None or entry.is_dir or entry.size > AHEAD_FILE_BYTES:
                continue
            group.append(entry)
            size += entry.size
            if size > AHEAD_BYTES // 2 or len(group) == _AHEAD_FILES:
                yield group
                group, size = [], 0
        yield group

    def _fill_or_problem(self, filled: _Filled) -> str:
        entry = filled.entry
        try:
            self._fill(entry)
        except Exception as exc:
            # WHY: the image reader reports damaged evidence, a missing segment and a Rust panic alike; each is
            # told to the process that asked, which records it as an error of that file.
            if filled.ahead_for is None:
                self.stats["read_errors"] += 1
                _LOG.warning("%s was not filled", entry.relpath, exc_info=True)
            problem = self.problem(exc)
            # WHY: provenance: the list is a result of the run with a hash in its audit; what a later look at the file meets is told there.
            if filled.ahead_for is None and not self._reviewing:
                with self._lock, (self.extract_dir.parent / UNREAD_FILE_NAME).open("a", encoding="utf-8") as unread:
                    unread.write(json.dumps({"path": entry.relpath, "reason": problem}) + "\n")
            return problem
        filled.there = True
        with self._lock:
            self.stats["files_read"] += 1
            self.stats["bytes_read"] += entry.size
        return ""

    def _forget_unfilled(self, filled: _Filled) -> None:
        if not filled.asked and not filled.there:
            del self._filled[filled.entry.relpath]
            self._filled_bytes -= filled.entry.size

    def problem(self, exc: Exception) -> str:
        missing = missing_segment(read_plan_meta(plan_path_for(self.extract_dir)))
        if missing:
            return _IMAGE_MOVED.format(image=missing)
        if isinstance(exc, ImageChangedError):
            return str(exc)
        if isinstance(exc, PermissionError):
            return _HELD_ELSEWHERE
        if isinstance(exc, OSError) and exc.errno == errno.ENOSPC:
            return "결과 폴더가 있는 드라이브에 남은 공간이 없어 이 파일의 내용을 이미지에서 꺼내지 못했습니다."
        return f"원본 이미지에서 내용을 읽지 못했습니다: {exc.strerror or exc if isinstance(exc, OSError) else exc}"

    def _fill(self, entry: PlanEntry) -> None:
        # WHY: provenance: no reader of ours has a placeholder open, while a virus scanner or a backup may hold the file it
        # was before; waiting for them made a collector report the evidence file as unreadable.
        with self._opened(placeholder_files.open_for_filling, entry) as handle:
            try:
                placeholder_files.fill(handle, self._content(entry))
            except BaseException:
                placeholder_files.empty(handle, entry.size, entry.atime_ns)
                raise

    def release(self, relpath: str) -> None:
        with self._lock:
            entry = _planned_entry(self._plan, relpath)
            if entry is not None and entry.relpath in self._filled:
                filled = self._filled[entry.relpath]
                filled.asked -= 1
                self._forget_unfilled(filled)

    def _make_room(self, size: int) -> None:
        for relpath, filled in list(self._filled.items()):
            if self._filled_bytes + size <= self._limit:
                return
            if not filled.asked and filled.ahead_for is None:
                self._give_back(relpath)

    @property
    def idle_seconds(self) -> float:
        """How long nothing was asked for; 0 while a file is still filled."""
        return 0.0 if self._filled else time.monotonic() - self._asked_at

    def give_back_idle(self, seconds: float = IDLE_SECONDS) -> None:
        with self._lock:
            before = time.monotonic() - seconds
            idle = [relpath for relpath, filled in self._filled.items() if filled.used < before and not filled.asked and filled.ahead_for is None]
        for relpath in idle:
            # WHY: provenance: the lock is taken per file, so that a reader waits for one file at most.
            with self._lock:
                filled = self._filled.get(relpath)
                if filled is not None and filled.used < before and not filled.asked and filled.ahead_for is None:
                    self._give_back(relpath)

    def _give_back(self, relpath: str) -> bool:
        """Empty one filled file; False while a program still reads it."""
        entry = self._filled[relpath].entry
        try:
            self._empty(entry)
        except FileNotFoundError:
            # WHY: provenance: a virus scanner may take a filled file away; its entry stays in the listing of the evidence.
            placeholder_files.create(self._path(entry), entry.size, entry.atime_ns, entry.mtime_ns)
        except PermissionError:
            return False
        del self._filled[relpath]
        self._filled_bytes -= entry.size
        return True

    def close(self) -> None:
        """Give every file back. The marker stays when one could not be, so that the next server empties it."""
        deadline = time.monotonic() + _ENDING_SECONDS
        with self._lock:
            # WHY: provenance: Windows closes the pipe of an ending client before the files it still has open.
            while kept := [relpath for relpath in list(self._filled) if not self._give_back(relpath)]:
                if time.monotonic() > deadline:
                    break
                time.sleep(0.2)
            self._plan.close()
        self._claim.close()
        if not kept:
            self._marker.unlink(missing_ok=True)


def image_segments(meta: Mapping[str, Any]) -> list[str]:
    """Where the image of a tree is now: as recorded, or at the same place on a drive that got another letter."""
    recorded = [str(item) for item in meta["segments"]]
    if all(map(os.path.exists, recorded)) or not meta["image_structure"] or not os.path.splitdrive(recorded[0])[0].endswith(":"):
        return recorded
    for letter in string.ascii_uppercase:
        moved = [f"{letter}:{os.path.splitdrive(item)[1]}" for item in recorded]
        if _is_the_image(moved, meta):
            return moved
    return recorded


def _is_the_image(segments: Sequence[str], meta: Mapping[str, Any]) -> bool:
    """Whether the files look like the image of the run. WHY: evidence: sizes, tables and the stored acquisition hash are compared,
    not the sector data; what is read from the image is compared with the digests of the catalog pass."""
    try:
        sizes = [os.stat(item).st_size for item in segments]
        return sizes == meta["segment_sizes"] and _image_structure(segments) == meta["image_structure"]
    except OSError:
        return False


def _image_structure(segments: Sequence[str | Path]) -> str | None:
    """The digest of what an E01 holds beside its sector data; ``None`` for an image without tables of its own."""
    try:
        return str(structure_digest([Path(item) for item in segments])["sha256"])
    except EwfDamageError:
        return None


def missing_segment(meta: Mapping[str, Any]) -> str:
    return next((item for item in image_segments(meta) if not Path(item).is_file()), "")


def _answer(connection: Connection, tree: OnDemandTree) -> None:
    """One reading thread of a client: a path in, a reason or nothing out, and a word when the file is open there."""
    with contextlib.suppress(EOFError, ConnectionError, BrokenPipeError), connection:
        while True:
            relpath = connection.recv()
            if not isinstance(relpath, str):
                tree.fill_ahead(relpath, lambda: connection.poll(0))
                return
            problem = tree.take(relpath)
            try:
                connection.send(problem)
                if not problem:
                    connection.recv()
            finally:
                if not problem:
                    tree.release(relpath)


def _listen(listener: Listener, tree: OnDemandTree) -> None:
    while True:
        try:
            connection = listener.accept()
        except Exception as exc:
            _LOG.warning("a process was not let in to the on-demand tree: %s", exc)
            continue
        threading.Thread(target=_answer, args=(connection, tree), name="rapidtriage-lazy-tree-client", daemon=True).start()


def _in_background(function: Callable[[], Any], name: str) -> Future:
    future: Future = Future()

    def run() -> None:
        try:
            future.set_result(function())
        except Exception as exc:
            future.set_exception(exc)  # WHY: the EWF open error is raised to whoever waits on the image

    threading.Thread(target=run, name=name, daemon=True).start()
    return future


class _Server:
    """The process that owns the image of one tree."""

    def __init__(self, extract_dir: Path, *, reviewing: bool) -> None:
        """``reviewing``: the server shows files of a finished run, ends when it is idle and adds nothing to the results."""
        _refuse_in_evidence(extract_dir)
        package_root = os.fspath(Path(__file__).resolve().parents[2])
        self.extract_dir = extract_dir
        self.reviewing = reviewing
        self.pipe = rf"\\.\pipe\rapidtriage-{uuid.uuid4().hex}"
        self.key = secrets.token_hex(32)
        env = {**os.environ, "PYTHONPATH": os.pathsep.join(filter(None, (package_root, os.environ.get("PYTHONPATH")))), _KEY_ENV: self.key}
        env.pop(on_demand_open.TREES_ENV, None)
        command = [sys.executable, "-m", "rapidtriage.core.e01_lazy", os.path.abspath(extract_dir), self.pipe, str(int(reviewing))]
        with (extract_dir.parent / SERVER_LOG_NAME).open("ab") as log:
            self.process = subprocess.Popen(
                command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, env=env, cwd=package_root,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )

    def answer(self) -> dict[str, Any]:
        """The server's next line; ``OSError`` with its reason when it cannot go on."""
        assert self.process.stdout is not None
        line = self.process.stdout.readline().decode("utf-8", "replace").strip()
        answer = json.loads(line) if line else {"problem": "읽는 프로세스가 답하지 않음"}
        if "problem" in answer:
            self.stop()
            raise OSError(errno.EIO, f"원본 이미지에서 파일을 읽을 준비를 하지 못했습니다: {answer['problem']}", os.fspath(self.extract_dir))
        return answer

    def serve(self) -> None:
        """Wait until the tree can be read, then let this process and its children read it."""
        self.answer()
        on_demand_open.attach(self.extract_dir, self.pipe, self.key)
        _SERVERS[os.fspath(self.extract_dir)] = self

    def stop(self) -> None:
        assert self.process.stdin is not None and self.process.stdout is not None
        with contextlib.suppress(OSError):
            self.process.stdin.close()
        try:
            self.process.wait(timeout=_STOP_WAIT_SECONDS)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()


_SERVERS: dict[str, _Server] = {}
_SERVERS_LOCK = threading.Lock()


def project_catalog_tree(
    extract_dir: Path,
    catalog_path: Path,
    catalog: Mapping[str, Any],
    *,
    segments: Sequence[Path],
    byte_offset: int,
    partition_size: int,
    mft_path: Path | None,
) -> dict[str, object]:
    """Lay the tree of a catalog pass (:func:`run_e01_catalog`'s answer) out in ``extract_dir`` and serve it; what it holds."""
    meta = {
        "version": PLAN_VERSION,
        "extract_dir": os.fspath(extract_dir),
        "segments": [os.fspath(item) for item in segments],
        "segment_sizes": [os.stat(item).st_size for item in segments],
        "image_structure": _image_structure(segments),
        "byte_offset": int(byte_offset),
        "partition_size": int(partition_size),
        "mft_copy": None if mft_path is None else os.path.relpath(mft_path, extract_dir.parent),
    }
    _refuse_in_evidence(extract_dir)
    planned = _lay_out(extract_dir, meta, catalog_path, catalog)
    with _SERVERS_LOCK:
        _Server(extract_dir, reviewing=False).serve()
    return {"mode": "lazy", "plan": os.fspath(plan_path_for(extract_dir)), "version": PLAN_VERSION, **planned}


def ensure_lazy_tree(extract_dir: Path, *, reviewing: bool) -> bool:
    if not plan_path_for(extract_dir).is_file():
        return False
    with _SERVERS_LOCK:
        running = _SERVERS.get(os.fspath(extract_dir))
        if running is not None and running.reviewing and not reviewing:
            # WHY: evidence: it ends while a long step reads other files, and does not note what the run could not read.
            running.stop()
        if running is None or running.process.poll() is not None:
            _Server(extract_dir, reviewing=reviewing).serve()
    return True


def serve_when_needed(extract_dir: Path) -> bool:
    """Let this process read the tree; its server, which holds the volume's file list in memory, starts at the first file."""
    if not plan_path_for(extract_dir).is_file():
        return False
    with _SERVERS_LOCK:
        running = _SERVERS.get(os.fspath(extract_dir))
        if running is None or running.process.poll() is not None:
            on_demand_open.attach_when_needed(
                extract_dir, lambda: ensure_lazy_tree(extract_dir, reviewing=True), cut_off=extract_dir.parent / FILLED_FILE_NAME
            )
    return True


def _served_beside(plan: Path) -> Path:
    """The tree a plan describes: it stays beside its plan when the run folder is moved or renamed."""
    name = recorded_path(str(read_plan_meta(plan)["extract_dir"])).name
    if name not in TREE_NAMES:
        raise ValueError(f"no extraction folder: {name}")
    return plan.parent / name


def on_demand_problem(path: Path) -> str:
    """Why the bytes of an on-demand evidence file cannot be read here, in Korean; empty for any other file."""
    tree = on_demand_open.tree_root(path)
    if tree is None or path.is_dir():
        return ""
    try:
        with path.open("rb") as stream:
            stream.read(1)
        return ""
    except OSError as exc:
        plan = plan_path_for(tree)
        with contextlib.closing(_open_plan(plan)) as con:
            if _planned_entry(con, path.relative_to(tree).as_posix()) is None:
                return ""
        missing = missing_segment(read_plan_meta(plan))
        return _IMAGE_MOVED.format(image=missing) if missing else exc.strerror or str(exc)


@contextlib.contextmanager
def serving_results(output_dir: Path | None) -> Iterator[None]:
    """Serve the trees of the run folder that a command was given as a result, for as long as the command runs."""
    plans = [] if output_dir is None else plans_below(output_dir)
    if output_dir is not None:
        ensure_lazy_trees_below(output_dir)
    try:
        yield
    finally:
        for plan in plans:
            with contextlib.suppress(OSError, sqlite3.Error, ValueError, KeyError):
                stop_lazy_tree(_served_beside(plan))


def left_without_content(path: Path) -> str:
    """Why the bytes of ``path`` must not be taken for evidence, or an empty text: a reader of an image that was cut off left zeros in it.

    Only looks. WHY: evidence: the names beside the file say what it could be; that it lacks what the plan lists and holds zeros says it is."""
    for folder in path.parents:
        plan = plan_path_for(folder)
        if folder.name not in TREE_NAMES or not plan.is_file() or on_demand_open.tree_root(path) is not None:
            continue
        try:
            # WHY: evidence: without "immutable", SQLite may write beside a database.
            with contextlib.closing(sqlite3.connect(sqlite_file_uri(plan, "mode=ro&immutable=1"), uri=True)) as con:
                entry = _planned_entry(con, path.relative_to(folder).as_posix())
            if entry is not None and not entry.is_dir and _lacks_content(path, entry):
                note = _LEFT_EMPTY
                on_demand_open.note_refused(path, note)
                return note
        except (OSError, sqlite3.Error, TypeError):
            continue
    return ""


def _lacks_content(path: Path, entry: PlanEntry) -> bool:
    digest, zeros, left = hashlib.sha256(), False, entry.digest_length
    with path.open("rb") as stream:
        while chunk := stream.read(min(_READ_CHUNK, left)):
            digest.update(chunk)
            left -= len(chunk)
            zeros = zeros or any(not piece.strip(b"\0") for piece in _blocks(chunk))
    return zeros and digest.digest() != entry.digest


def _blocks(data: bytes) -> Iterator[bytes]:
    return (data[start : start + _BLOCK_BYTES] for start in range(0, len(data), _BLOCK_BYTES))


def plans_below(output_dir: Path) -> list[Path]:
    """The plans of the on-demand trees in the results of a run."""
    return [plan for stage in STAGE_FOLDERS if (plan := output_dir / stage / PLAN_FILE_NAME).is_file()]


def trees_unreadable(output_dir: Path) -> str:
    """Why the files of the on-demand trees in ``output_dir`` cannot all be read here, or an empty text; they are served then."""
    for plan in plans_below(output_dir):
        try:
            meta = read_plan_meta(plan)
            if missing := missing_segment(meta):
                return _IMAGE_MOVED.format(image=missing)
            if not _is_the_image(segments := image_segments(meta), meta):
                return _ANOTHER_IMAGE.format(image=segments[0])
            serve_when_needed(_served_beside(plan))
        except (OSError, sqlite3.Error, ValueError, KeyError) as exc:
            return f"이미지에서 바로 읽는 파일의 목록을 읽을 수 없습니다({type(exc).__name__})"
    return ""


def ensure_lazy_trees_below(output_dir: Path) -> int:
    started = 0
    for plan in plans_below(output_dir):
        try:
            started += serve_when_needed(_served_beside(plan))
        except Exception as exc:
            _LOG.warning("on-demand tree for %s is not served: %s", plan.parent, exc)
    return started


def finish_run_reading(output_dir: Path) -> None:
    """Show the trees of a run that ended from now on with servers that leave its results alone and end when nobody looks."""
    for plan in plans_below(output_dir):
        try:
            tree = _served_beside(plan)
            stop_lazy_tree(tree)
            serve_when_needed(tree)
        except Exception as exc:
            _LOG.warning("on-demand tree for %s is not served for review: %s", plan.parent, exc)


def lazy_tree_stats(extract_dir: Path) -> dict[str, int] | None:
    path = extract_dir.parent / STATS_FILE_NAME
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def forget_unread_files(extract_dir: Path) -> None:
    (extract_dir.parent / UNREAD_FILE_NAME).unlink(missing_ok=True)


def unread_files(extract_dir: Path) -> dict[str, str]:
    """The files that the image did not give to a program that opened them, each with its last reason in Korean."""
    path = extract_dir.parent / UNREAD_FILE_NAME
    if not path.is_file():
        return {}
    rows = map(json.loads, path.read_text(encoding="utf-8").splitlines())
    return {str(row["path"]): str(row["reason"]) for row in rows}


def stop_lazy_tree(extract_dir: Path) -> None:
    on_demand_open.detach(extract_dir)
    with _SERVERS_LOCK:
        server = _SERVERS.pop(os.fspath(extract_dir), None)
    if server is not None:
        server.stop()


def _write_stats(tree: OnDemandTree, base: Mapping[str, int]) -> None:
    payload = {key: max(int(base.get(key, 0)), value) if key.endswith("_peak") else int(base.get(key, 0)) + value for key, value in tree.stats.items()}
    target = tree.extract_dir.parent / STATS_FILE_NAME
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(json.dumps(payload), encoding="utf-8", errors="backslashreplace")
    os.replace(temporary, target)


def _say(answer: Mapping[str, object]) -> None:
    sys.stdout.write(json.dumps(answer) + "\n")
    sys.stdout.flush()


def _lay_out(extract_dir: Path, meta: Mapping[str, object], catalog_path: Path, catalog: Mapping[str, Any]) -> dict[str, object]:
    """Write the plan and the placeholders of a tree; what the tree holds."""
    started = time.monotonic()
    plan_path = plan_path_for(extract_dir)
    read: Counter[str] = Counter()

    rows = catalog_rows(catalog_path)
    try:
        write_plan(plan_path, plan_entries(catalog["folders"], rows, extract_dir=extract_dir, counts=read), meta)
        planned_at = time.monotonic()
        create_placeholders(plan_path, extract_dir)
    except (sqlite3.IntegrityError, FileExistsError) as exc:
        rows.close()  # type: ignore[attr-defined]
        plan_path.unlink(missing_ok=True)
        catalog_path.unlink(missing_ok=True)
        shutil.rmtree(placeholder_files.extended_path(extract_dir), ignore_errors=True)
        raise SameNameError(f"the output drive takes two evidence files for one: {exc}") from exc
    placed_at = time.monotonic()
    with contextlib.closing(_open_plan(plan_path)) as con:
        planned, files, size, deleted = con.execute(
            "SELECT count(*), count(*) FILTER (WHERE NOT is_dir), coalesce(sum(size), 0),"
            " count(*) FILTER (WHERE NOT is_dir AND substr(relpath, 1, ?) = ?) FROM entries",
            (len(DELETED_SWEEP_DIR) + 1, DELETED_SWEEP_DIR + "/"),
        ).fetchone()
    # WHY: provenance: the walk counts every file as copied; what the pass over the image could not read is added here.
    report = catalog["report"]
    stats = {**report["stats"], "files": files, "bytes": size, "deleted_files": deleted}
    for name, count in read.items():
        stats[name] = stats.get(name, 0) + count
    seconds = {"plan": round(planned_at - started, 1), "placeholders": round(placed_at - planned_at, 1)}
    return {"entries": planned, "mft_bytes": catalog["mft_bytes"], "seconds": seconds, "report": {**report, "stats": stats}}


def main(extract_dir: Path, pipe: str, *, reviewing: bool) -> int:
    """Serve one planned tree until standard input closes (the parent stopped it or exited)."""
    meta = read_plan_meta(plan_path_for(extract_dir))
    image = _in_background(lambda: open_catalog_image(extract_dir, meta), "rapidtriage-lazy-tree-image")
    try:
        listener = Listener(pipe, authkey=bytes.fromhex(os.environ.pop(_KEY_ENV)))
        tree = OnDemandTree(extract_dir, image.result, reviewing=reviewing)
    except Exception as exc:
        # WHY: the parent copies the evidence or reports the reason; a traceback in the server log alone would hide it.
        _LOG.exception("the on-demand tree is not served")
        missing = missing_segment(meta)
        _say({"problem": _IMAGE_MOVED.format(image=missing) if missing else getattr(exc, "strerror", None) or f"{type(exc).__name__}: {exc}"})
        return 1
    threading.Thread(target=_listen, args=(listener, tree), name="rapidtriage-lazy-tree-listener", daemon=True).start()
    _say({})
    stopping = threading.Event()
    # WHY: a server started again for an earlier run (server restart, resume) counts from 0; the run's evidence read
    # totals in the stats file are carried on, never overwritten with 0.
    base = lazy_tree_stats(extract_dir) or {}

    def report() -> None:
        while not stopping.wait(_STATS_INTERVAL_SECONDS):
            _write_stats(tree, base)
            tree.give_back_idle()
            if reviewing and tree.idle_seconds > REVIEW_IDLE_SECONDS:
                finish()

    finishing = threading.Lock()

    def finish() -> None:
        # WHY: provenance: the parent's end and the idle limit can meet; the files are given back once.
        with finishing:
            stopping.set()
            tree.close()
            _write_stats(tree, base)
            # WHY: provenance: client threads may still wait in the image reader (Rust); every file is given back, so nothing is lost.
            os._exit(0)

    threading.Thread(target=report, name="rapidtriage-lazy-tree-stats", daemon=True).start()
    sys.stdin.buffer.read()
    finish()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(Path(sys.argv[1]), sys.argv[2], reviewing=sys.argv[3] == "1"))
