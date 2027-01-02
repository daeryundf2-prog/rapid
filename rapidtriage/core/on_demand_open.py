"""Fill a placeholder of an on-demand E01 tree just before this process opens it.

Python announces every ``open``, SQLite connection and child process through its audit events before it acts. The hook here
asks the tree's server for the content of a file named there and holds the file, so that the server cannot take the content
back in between. Native code that opens a path itself is given :func:`hold` by its caller; without it the open fails.
"""

from __future__ import annotations

import errno
import json
import os
import sys
import threading
from collections.abc import Callable, Iterable, Iterator
from contextlib import ExitStack, contextmanager
from multiprocessing.connection import Client, Connection
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import url2pathname

from .placeholder_files import Handle, open_shared
from .read_log import note_reading
from .unread_evidence import current_watch, note_unread

TREES_ENV = "RAPIDTRIAGE_ON_DEMAND_TREES"
"""The served trees of this process as JSON ``{root: [pipe name, key]}``; child processes inherit it."""
_SQLITE_COMPANIONS = ("-wal", "-shm", "-journal")

_trees: dict[str, tuple[str, str, str]] = {}
_starters: dict[str, Callable[[], object]] = {}
"""Per tree root, what starts its server at the first file that is opened."""
_cut_off: dict[str, Path] = {}
"""Per tree root without a server, the file that is there when the last server was cut off with content in the tree."""
_refused: dict[str, str] | None = None
"""For a command that wants to know: the files that could not be given, each with its first reason in Korean."""
_local = threading.local()
_held: dict[int, list[tuple[str, Handle]]] = {}
"""Per thread, the files it named last, as (tree root, handle)."""
_held_lock = threading.Lock()
_start_lock = threading.Lock()
_hooked = False


def _folded(path: str) -> str:
    return os.path.normcase(os.path.abspath(path))


def _install() -> None:
    global _hooked
    if not _hooked:
        _hooked = True
        sys.addaudithook(_before_open)


def _remember(root: str, pipe: str, key: str) -> None:
    for spelling in {_folded(root), _folded(os.path.realpath(root))}:
        _trees[spelling + os.sep] = (root, pipe, key)


def attach(root: Path, pipe: str, key: str) -> None:
    """Read files below ``root`` through the server at ``pipe``, in this process and those it starts."""
    _remember(os.fspath(root), pipe, key)
    _publish()
    _install()


def attach_when_needed(root: Path, start: Callable[[], object], *, cut_off: Path) -> None:
    """Have ``start`` attach the tree when a file below ``root`` is first opened, and again after its server ended.

    While ``cut_off`` is there, nothing of the tree is opened before the server emptied what the last one left."""
    _starters[os.fspath(root)] = start
    _cut_off[os.fspath(root)] = cut_off
    _remember(os.fspath(root), "", "")
    _install()


@contextmanager
def noting_refused() -> Iterator[dict[str, str]]:
    """Every evidence file that could not be given meanwhile, with its reason; a command may have gone on past it."""
    global _refused
    before, _refused = _refused, {}
    try:
        yield _refused
    finally:
        _refused = before


def note_refused(path: str | os.PathLike[str], reason: str) -> None:
    if _refused is not None:
        _refused.setdefault(os.fspath(path), reason)


def detach(root: Path) -> None:
    _starters.pop(os.fspath(root), None)
    _cut_off.pop(os.fspath(root), None)
    for prefix in [prefix for prefix, tree in _trees.items() if tree[0] == os.fspath(root)]:
        del _trees[prefix]
    _publish()
    with _held_lock:
        for thread, files in list(_held.items()):
            for tree_root, handle in files:
                if tree_root == os.fspath(root):
                    handle.close()
            _held[thread] = [item for item in files if item[0] != os.fspath(root)]


def _publish() -> None:
    known = {root: (pipe, key) for root, pipe, key in _trees.values() if pipe}
    if known:
        os.environ[TREES_ENV] = json.dumps(known)
    else:
        os.environ.pop(TREES_ENV, None)


def is_tree(path: str | os.PathLike[str]) -> bool:
    """Whether the folder ``path`` is an attached tree. WHY: evidence: a folder that only looks like one is evidence with files of its own."""
    return bool(_trees) and _folded(os.fspath(path)) + os.sep in _trees


def tree_root(path: str | os.PathLike[str]) -> Path | None:
    """The attached tree that ``path`` is, or lies in."""
    found = _located(os.path.join(path, "x"))
    return None if found is None else Path(found[0][0])


def serves(root: Path) -> bool:
    """Whether evidence below ``root`` is read from an image."""
    folded = _folded(os.fspath(root)) + os.sep
    return any(prefix.startswith(folded) or folded.startswith(prefix) for prefix in _trees)


def attach_inherited() -> None:
    """Take over the trees that the parent process serves."""
    for root, (pipe, key) in json.loads(os.environ[TREES_ENV]).items():
        _remember(root, pipe, key)
    _install()


def _before_open(event: str, arguments: tuple[Any, ...]) -> None:
    if not _trees:
        return
    # WHY: provenance: shutil.copy2 has Windows copy the file, which opens it without Python.
    if event in ("open", "_winapi.CopyFile2"):
        _hold_named(arguments[0])
    elif event == "sqlite3.connect":
        database = _database_path(arguments[0])
        if database is not None:
            _hold_paths([database, *(database + suffix for suffix in _SQLITE_COMPANIONS)])
    elif event == "subprocess.Popen":
        command = arguments[1]
        _hold_paths([part for part in ([command] if isinstance(command, (str, bytes)) else command) if isinstance(part, (str, os.PathLike))])


def _database_path(database: object) -> str | None:
    if not isinstance(database, (str, bytes, os.PathLike)):
        return None
    name = os.fsdecode(database)
    return url2pathname(urlsplit(name).path) if name.startswith("file:") else name


def _hold_named(name: object) -> None:
    if isinstance(name, (str, bytes, os.PathLike)):
        try:
            _hold_paths([os.fsdecode(name)])
        except OSError as exc:
            # WHY: provenance: the open ends here, before anything else can see that the collector asked for the file.
            note_unread(os.fsdecode(name), exc)
            raise


def _located(path: str) -> tuple[tuple[str, str, str], str] | None:
    """The tree of ``path`` and the path inside it."""
    if path.startswith("\\\\?\\") and path[5:6] == ":":
        path = path[4:]
    absolute = os.path.abspath(path)
    folded = os.path.normcase(absolute)
    # WHY: provenance: another thread may attach a tree meanwhile.
    for prefix, tree in list(_trees.items()):
        if folded.startswith(prefix):
            # WHY: format: a name after ":" is another stream of the file, which a placeholder does not have; the file itself
            # is filled, and the open then says what it says of a full copy.
            return tree, absolute[len(prefix):].split(":")[0].replace(os.sep, "/")
    return None


def _hold_paths(paths: Iterable[str | os.PathLike[str]]) -> None:
    """Keep the named files filled until this thread names others."""
    if getattr(_local, "asking", False):
        return
    wanted = [(os.fspath(path), found) for path in paths if (found := _located(os.fspath(path))) is not None]
    if not wanted:
        return
    note_reading(getattr(current_watch(), "kind", ""), wanted[0][0], wanted[0][1][0][0])
    with ExitStack() as opening:
        held = [(tree[0], handle) for path, (tree, inner) in wanted if (handle := _filled(path, tree, inner, opening)) is not None]
        with _held_lock:
            before = _held.get(threading.get_ident(), [])
            _held[threading.get_ident()] = held
            opening.pop_all()
            for _root, handle in before:
                handle.close()


def _filled(path: str, tree: tuple[str, str, str], inner: str, opening: ExitStack) -> Handle | None:
    try:
        return _with_content(path, tree, inner, opening)
    except OSError as exc:
        note_refused(path, exc.strerror or str(exc))
        raise


def _with_content(path: str, tree: tuple[str, str, str], inner: str, opening: ExitStack) -> Handle | None:
    """A handle on the file with its content in place; None for a folder, or a name that is not there."""
    path = path[:2] + path[2:].split(":")[0] if not path.startswith("\\\\?\\") else path
    if not tree[1] and tree[0] in _cut_off and _cut_off[tree[0]].exists():
        # WHY: evidence: after a power cut a filled file can hold zeros where its content never reached the disk, and nothing on it says so.
        if not os.path.lexists(path) or os.path.isdir(path):
            return None
        tree = _started(tree)
    try:
        handle = open_shared(path)
    except FileNotFoundError:
        return None
    except PermissionError:
        # WHY: provenance: the server has the file alone while it fills or empties it, and it answers when that is done.
        if os.path.isdir(path):
            return None
    else:
        try:
            placeholder = handle.is_placeholder()
        except BaseException:
            handle.close()
            raise
        if not placeholder:
            opening.callback(handle.close)
            return handle
        handle.close()
    _local.asking = True
    try:
        connection, problem = _asked(tree, inner)
        if problem:
            raise OSError(errno.EIO, problem, path)
        try:
            handle = open_shared(path)
            opening.callback(handle.close)
            return handle
        finally:
            connection.send(None)
    except _SERVER_GONE as exc:
        raise OSError(errno.EIO, "원본 이미지에서 내용을 읽는 프로세스가 끝나 파일을 열 수 없습니다", path) from exc
    finally:
        _local.asking = False


_SERVER_GONE = (EOFError, ConnectionError, FileNotFoundError)


def _asked(tree: tuple[str, str, str], inner: str) -> tuple[Connection, str]:
    """The server's answer to a request for one file, with the connection that waits for the word that it is open."""
    root, pipe, _key = tree
    start = _starters.get(root)
    try:
        if pipe:
            connection = _connection(tree)
            connection.send(inner)
            return connection, connection.recv()
    except _SERVER_GONE:
        _connections().pop(pipe, None)
        if start is None:
            raise
    if start is None:
        raise EOFError(root)
    connection = _connection(_started(tree))
    connection.send(inner)
    return connection, connection.recv()


def _started(tree: tuple[str, str, str]) -> tuple[str, str, str]:
    """The tree with a server that runs, unlike that of ``tree``; ``OSError`` with the reason in Korean when none starts."""
    root, pipe, _key = tree
    with _start_lock:
        current = next((known for known in _trees.values() if known[0] == root), tree)
        if current[1] == pipe:
            before, _local.asking = getattr(_local, "asking", False), True
            try:
                _starters[root]()
            finally:
                _local.asking = before
            current = next(known for known in _trees.values() if known[0] == root)
    return current


def _connections() -> dict[str, Connection]:
    if not hasattr(_local, "connections"):
        _local.connections = {}
    return _local.connections


def _connection(tree: tuple[str, str, str]) -> Connection:
    _root, pipe, key = tree
    known = _connections()
    if pipe not in known:
        known[pipe] = Client(pipe, authkey=bytes.fromhex(key))
    return known[pipe]


@contextmanager
def filled_ahead(paths: Iterable[str | os.PathLike[str]]) -> Iterator[None]:
    """Have the evidence files that a loop is about to read, in the order it reads them, filled before their turn."""
    found = [located for path in paths if (located := _located(os.fspath(path))) is not None] if _trees else []
    pipe = found[0][0] if found else None
    if pipe is None or not pipe[1]:
        yield
        return
    _root, address, key = pipe
    with Client(address, authkey=bytes.fromhex(key)) as connection:
        connection.send([inner for tree, inner in found if tree == pipe])
        yield


@contextmanager
def hold(*paths: Path) -> Iterator[None]:
    """Keep evidence files filled while native code opens them by path."""
    with ExitStack() as opening:
        for path in paths if _trees else ():
            found = _located(os.fspath(path))
            if found is not None:
                _filled(os.fspath(path), *found, opening)
        yield
