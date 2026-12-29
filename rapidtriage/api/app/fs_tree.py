"""File-system explorer index over the files output (plan r4 §2.2 V2).

``GET /api/runs/{id}/fs-tree`` serves one folder level of the run's scanned
files; ``GET /api/runs/{id}/files?path_prefix=&recursive=`` lists the rows of
the selected folder. Both read the same index, so a folder's counts always
equal the grid's totals for that folder.

* **Folder of a row.** ``relative_path`` (relative to the scan root, the files
  step's own field) when it is a clean relative path; else ``path`` relative to
  one of the files output's roots (``scan_scope_root``, ``root``). A row that
  is neither (absolute path outside every root, ``..`` segments) is outside the
  evidence root: it is never placed in the tree and counted in
  ``index.outside_root``. Folders group case-insensitively (NTFS semantics);
  the first spelling seen is displayed. Two spellings that are two folders on
  the scanned medium (a case-sensitive file system) stay two folders.
* **Counts.** Per scope (``candidates`` | ``inventory``): direct files and
  their size sum, and recursive totals (the folder and every subfolder).
* **Bounds.** At most ``FS_TREE_MAX_ROWS`` rows per scope and
  ``FS_TREE_MAX_DIRS`` folders are indexed; past that the index reports
  ``truncated`` with a Korean reason and unindexed rows count as outside.
* **Cache.** One index per (run, files output path, size, mtime) -- a rewritten
  files output builds a new one; ``FS_TREE_CACHE_RUNS`` runs are kept.
* **Paths.** API paths are folder paths relative to the volume root with ``/``
  separators (``""`` = root). ``..``/``.`` segments and control characters are
  a Korean 422; an absolute path is accepted only inside the run's evidence
  roots (made relative), otherwise a Korean 403.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import threading
from array import array
from bisect import bisect_right
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import HTTPException

from ...core.carving.allocation import UNALLOCATED_CANDIDATE
from ...core.jobs import Revision, RunJobStore, open_file_revision
from .helpers import get_named_output, get_output_path
from .index_cache import SingleFlightIndexCache
from .json_rows import StaleIndexError

FS_TREE_MAX_ROWS = 3_000_000
FS_TREE_MAX_DIRS = 1_000_000
FS_TREE_CACHE_RUNS = 4
FS_TREE_DEFAULT_LIMIT = 200
FS_TREE_MAX_LIMIT = 1000
# Folder row-position lists kept per index (``/files?path_prefix`` paging re-uses them).
FS_RESTRICTION_CACHE_ENTRIES = 32
FS_RESTRICTION_CACHE_MAX_POSITIONS = 4_000_000
FS_PATH_MAX_CHARS = 4096
SCOPES = ("candidates", "inventory")
SPECIAL_IDS = ("orphan", "unallocated", "slack")
SPECIAL_LABELS = {"orphan": "고아 파일", "unallocated": "미할당 공간", "slack": "슬랙"}
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
OUTSIDE_ROOT_MESSAGE = "처리 작업의 증거 루트 밖 경로입니다"


def _fold(text: str) -> str:
    return text.casefold()


def _clean_parts(text: str) -> tuple[str, ...] | None:
    """Relative path segments, or ``None`` when ``..`` (escape) appears."""
    parts: list[str] = []
    for part in text.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    return tuple(parts)


def _norm_root(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return os.path.abspath(value).replace("\\", "/").rstrip("/")


def files_roots(payload: Mapping[str, object]) -> list[str]:
    """Evidence roots of the files output, each also in its resolved form (symlinks such as
    macOS ``/var`` -> ``/private/var`` and Windows 8.3 names give two spellings of one folder)."""
    roots: list[str] = []
    for key in ("scan_scope_root", "root"):
        value = payload.get(key)
        root = _norm_root(value)
        if not root:
            continue
        for candidate in (root, _norm_root(os.path.realpath(value))):  # type: ignore[arg-type]
            if candidate and candidate not in roots:
                roots.append(candidate)
    return roots


def _absolute_variants(text: str) -> list[str]:
    """``abspath`` and ``realpath`` spellings of an absolute path typed by the examiner."""
    variants = [os.path.abspath(text)]
    try:
        resolved = os.path.realpath(text)
    except (OSError, ValueError):
        resolved = ""
    if resolved and resolved not in variants:
        variants.append(resolved)
    return variants


def _relative_to_roots(raw: str, roots: Sequence[str]) -> tuple[str, ...] | None:
    text = raw.replace("\\", "/")
    parts = text.split("/")
    for root in roots:
        # WHY: folded text can be longer ("ß" -> "ss"), so the root is taken off an evidence path by its folders, never by its folded length.
        above = root.split("/")
        if len(parts) > len(above) and [_fold(part) for part in parts[: len(above)]] == [_fold(part) for part in above]:
            return _clean_parts("/".join(parts[len(above) :]))
    return None


def _separate_folders(roots: Sequence[str], parent: str, name: str, other: str) -> bool:
    """Whether two spellings of a folder below ``parent`` are two folders on the scanned medium; ``False`` when it cannot tell."""
    for root in roots:
        try:
            first, second = (os.stat(os.path.join(root, parent, spelling)) for spelling in (name, other))
        except (OSError, ValueError):
            continue
        return not os.path.samestat(first, second)
    return False


def row_parts(row: Mapping[str, object], roots: Sequence[str]) -> tuple[str, ...] | None:
    """Path segments of a files row relative to the volume root; ``None`` = outside the root."""
    relative = row.get("relative_path")
    if isinstance(relative, str) and relative.strip() and not _DRIVE.match(relative) and not relative.startswith(("/", "\\")):
        parts = _clean_parts(relative)
        if parts:
            return parts
    path = row.get("path")
    if isinstance(path, str) and path:
        parts = _relative_to_roots(os.path.abspath(path), roots)
        if parts:
            return parts
    return None


def _row_size(row: Mapping[str, object]) -> int:
    value = row.get("size")
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


@dataclass
class FsIndex:
    """Folders (ids; 0 = volume root) with per-scope direct/recursive counts and sizes."""

    key: tuple[object, ...]
    roots: list[str]
    names: list[str] = field(default_factory=lambda: [""])
    parents: array = field(default_factory=lambda: array("i", [-1]))
    children: dict[int, list[int]] = field(default_factory=dict)
    lookup: dict[tuple[int, str], int] = field(default_factory=dict)
    # WHY: a case-sensitive evidence medium can hold folders whose names differ only in case, so a spelling other than the first one
    # seen leads to that folder or to its own one.
    spellings: dict[tuple[int, str], int] = field(default_factory=dict)
    split: set[tuple[int, str]] = field(default_factory=set)
    # [scope] -> per folder: direct count/size, recursive count/size
    direct_n: dict[str, array] = field(default_factory=dict)
    direct_size: dict[str, array] = field(default_factory=dict)
    total_n: dict[str, array] = field(default_factory=dict)
    total_size: dict[str, array] = field(default_factory=dict)
    # [scope] -> folder id per row (-1 = outside the root / not indexed)
    row_dirs: dict[str, array] = field(default_factory=dict)
    outside: dict[str, int] = field(default_factory=dict)
    row_counts: dict[str, int] = field(default_factory=dict)
    # DFS order: folder f's subtree = folders with pre[f] <= pre[x] < post[f]
    pre: array = field(default_factory=lambda: array("i"))
    post: array = field(default_factory=lambda: array("i"))
    truncated: bool = False
    truncated_reason: str | None = None
    # [scope][special id] -> row positions of the special node (orphan / unallocated / slack)
    special_rows: dict[str, dict[str, list[int]]] = field(default_factory=dict)
    # (scope, folder, recursive) -> row positions; the index itself is keyed by run + files output signature.
    restrictions: OrderedDict[tuple[str, int, bool], array] = field(default_factory=OrderedDict, repr=False)
    restrictions_lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def child(self, parent: int, name: str) -> int | None:
        key = (parent, _fold(name))
        found = self.lookup.get(key)
        if found is None or self.names[found] == name:
            return found
        return self.spellings.get((parent, name), None if key in self.split else found)

    def ensure_dir(self, parent: int, name: str) -> int | None:
        key = (parent, _fold(name))
        found = self.lookup.get(key)
        if found is not None:
            if self.names[found] == name:
                return found
            spelled = self.spellings.get((parent, name))
            if spelled is not None:
                return spelled
            if not _separate_folders(self.roots, self.path_of(parent), name, self.names[found]):
                self.spellings[parent, name] = found
                return found
        if len(self.names) >= FS_TREE_MAX_DIRS:
            return None
        node = len(self.names)
        self.names.append(name)
        self.parents.append(parent)
        if found is None:
            self.lookup[key] = node
        else:
            self.spellings[parent, name] = node
            self.split.add(key)
        self.children.setdefault(parent, []).append(node)
        return node

    def path_of(self, node: int) -> str:
        parts: list[str] = []
        while node > 0:
            parts.append(self.names[node])
            node = self.parents[node]
        return "/".join(reversed(parts))

    def find(self, parts: Sequence[str]) -> int | None:
        node = 0
        for part in parts:
            found = self.child(node, part)
            if found is None:
                return None
            node = found
        return node

    def breadcrumb(self, node: int) -> list[dict[str, str]]:
        chain: list[int] = []
        while node > 0:
            chain.append(node)
            node = self.parents[node]
        return [{"name": self.names[item], "path": self.path_of(item)} for item in reversed(chain)]


def build_fs_index(key: tuple[object, ...], payload: Mapping[str, object]) -> FsIndex:
    roots = files_roots(payload)
    index = FsIndex(key=key, roots=roots)
    folder_rows: dict[str, list[tuple[int, int]]] = {}
    for scope in SCOPES:
        rows = payload.get(scope)
        # A list, or the lazily parsed rows of a large output (``json_rows.LazyRows``).
        rows = rows if isinstance(rows, Sequence) and not isinstance(rows, (str, bytes)) else []
        dirs = array("i", [-1]) * len(rows)
        placed: list[tuple[int, int]] = []
        outside = 0
        specials: dict[str, list[int]] = {special: [] for special in SPECIAL_IDS}
        index.special_rows[scope] = specials
        for position, row in enumerate(rows):
            kind = special_kind(row) if isinstance(row, Mapping) else None
            if kind is not None:
                specials[kind].append(position)
            if position >= FS_TREE_MAX_ROWS:
                index.truncated = True
                index.truncated_reason = f"파일 행이 {FS_TREE_MAX_ROWS:,}개를 넘어 앞부분만 폴더 색인에 넣었습니다"
                outside += len(rows) - position
                break
            parts = row_parts(row, roots) if isinstance(row, Mapping) else None
            if not parts:
                outside += 1
                continue
            node = 0
            for part in parts[:-1]:
                next_node = index.ensure_dir(node, part)
                if next_node is None:
                    index.truncated = True
                    index.truncated_reason = f"폴더가 {FS_TREE_MAX_DIRS:,}개를 넘어 일부 폴더를 색인하지 못했습니다"
                    node = -1
                    break
                node = next_node
            if node < 0:
                outside += 1
                continue
            dirs[position] = node
            placed.append((node, _row_size(row)))
        index.row_dirs[scope] = dirs
        index.outside[scope] = outside
        index.row_counts[scope] = len(rows)
        folder_rows[scope] = placed
    count = len(index.names)
    for scope in SCOPES:
        direct_n = array("q", [0]) * count
        direct_size = array("q", [0]) * count
        for node, size in folder_rows[scope]:
            direct_n[node] += 1
            direct_size[node] += size
        total_n = array("q", direct_n)
        total_size = array("q", direct_size)
        # Children always have larger ids than their parent: fold sums bottom-up.
        for node in range(count - 1, 0, -1):
            parent = index.parents[node]
            total_n[parent] += total_n[node]
            total_size[parent] += total_size[node]
        index.direct_n[scope] = direct_n
        index.direct_size[scope] = direct_size
        index.total_n[scope] = total_n
        index.total_size[scope] = total_size
    for siblings in index.children.values():
        siblings.sort(key=lambda node: (_fold(index.names[node]), index.names[node]))
    pre = array("i", [0]) * count
    post = array("i", [0]) * count
    clock = 0
    stack: list[tuple[int, bool]] = [(0, False)]
    while stack:
        node, done = stack.pop()
        if done:
            post[node] = clock
            continue
        pre[node] = clock
        clock += 1
        stack.append((node, True))
        for child in reversed(index.children.get(node, ())):
            stack.append((child, False))
    index.pre = pre
    index.post = post
    return index


class FsIndexCache(SingleFlightIndexCache[FsIndex]):
    """Per-run LRU of :class:`FsIndex`, single-flight per key (a rewritten files output replaces the old one)."""

    def __init__(self, max_runs: int = FS_TREE_CACHE_RUNS) -> None:
        super().__init__(max_runs)

    def get(self, key: tuple[object, ...], payload: Mapping[str, object]) -> FsIndex:
        return self.get_or_build(key, lambda: build_fs_index(key, payload))


FS_INDEX_CACHE = FsIndexCache()


def clear_fs_index_cache() -> None:
    FS_INDEX_CACHE.clear()


def files_output_key(run_id: str, files_path: Path, expected: Revision | None = None) -> tuple[object, ...]:
    """Tie folder positions to the exact revision used to read the rows."""
    try:
        revision = open_file_revision(files_path)
    except OSError:
        revision = None
    if expected is not None and revision != expected:
        raise StaleIndexError("files changed after the row index was built")
    return (run_id, str(files_path), revision)


def stable_files_payload(store: RunJobStore, run_id: str) -> tuple[tuple[object, ...], dict[str, object]]:
    """Never cache old folder positions under the identifier of a replacement."""
    for _ in range(2):
        path = get_output_path(store, run_id, "files")
        key = files_output_key(run_id, path)
        payload = get_named_output(store, run_id, "files")
        if key[-1] is not None and key == files_output_key(run_id, path):
            return key, payload
    raise HTTPException(status_code=409, detail="파일 분석 결과가 계속 변경되고 있습니다. 다시 요청해 주세요.")


# --- request parsing -------------------------------------------------------------------


def parse_scope(value: str | None) -> str:
    text = (value or "candidates").strip() or "candidates"
    if text not in SCOPES:
        raise HTTPException(status_code=422, detail="scope는 candidates(후보) 또는 inventory(후보 외 파일)여야 합니다")
    return text


def parse_limit(value: str | None, *, default: int = FS_TREE_DEFAULT_LIMIT, maximum: int = FS_TREE_MAX_LIMIT) -> int:
    if value is None or not value.strip():
        return default
    try:
        number = int(value.strip())
    except ValueError:
        raise HTTPException(status_code=422, detail=f"limit은 1~{maximum} 사이의 정수여야 합니다") from None
    if not 1 <= number <= maximum:
        raise HTTPException(status_code=422, detail=f"limit은 1~{maximum} 사이의 정수여야 합니다")
    return number


def parse_bool(value: str | None, name: str) -> bool:
    if value is None or not value.strip():
        return False
    text = value.strip().lower()
    if text in ("1", "true", "yes"):
        return True
    if text in ("0", "false", "no"):
        return False
    raise HTTPException(status_code=422, detail=f"{name} 값은 true 또는 false여야 합니다")


def encode_cursor(name: str) -> str:
    return base64.urlsafe_b64encode(name.encode("utf-8", "surrogatepass")).decode("ascii").rstrip("=")


def decode_cursor(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    text = value.strip()
    if len(text) > FS_PATH_MAX_CHARS * 2:
        raise HTTPException(status_code=422, detail="after(이어보기 커서)가 올바르지 않습니다")
    try:
        name = base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True).decode("utf-8", "surrogatepass")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        name = ""
    if not name:
        raise HTTPException(status_code=422, detail="after(이어보기 커서)가 올바르지 않습니다")
    return name


def _is_absolute(text: str) -> bool:
    return bool(_DRIVE.match(text)) or text.startswith(("\\\\", "//")) or (os.name != "nt" and text.startswith("/"))


def parse_folder_path(value: str | None, roots: Sequence[str]) -> tuple[str, ...]:
    """Folder segments relative to the volume root (see module doc for the rules)."""
    # WHY: an evidence folder name can end with a space, "Lab " beside "Lab"; only a path typed as absolute loses the space before it.
    text = value or ""
    absolute = text.lstrip()
    if _is_absolute(absolute):
        text = absolute
    if len(text) > FS_PATH_MAX_CHARS:
        raise HTTPException(status_code=422, detail=f"경로는 {FS_PATH_MAX_CHARS:,}자 이하여야 합니다")
    if _CONTROL.search(text):
        raise HTTPException(status_code=422, detail="경로에 제어 문자를 쓸 수 없습니다")
    if _is_absolute(text):
        folded_roots = {_fold(root) for root in roots}
        for variant in _absolute_variants(text):
            parts = _relative_to_roots(variant, roots)
            if parts is not None:
                return parts
            if _fold(variant.replace("\\", "/").rstrip("/")) in folded_roots:
                return ()
        raise HTTPException(status_code=403, detail=OUTSIDE_ROOT_MESSAGE)
    parts = _clean_parts(text)
    if parts is None:
        raise HTTPException(status_code=422, detail="경로에 '..'(상위 폴더)를 쓸 수 없습니다")
    return parts


def require_folder(index: FsIndex, parts: Sequence[str]) -> int:
    node = index.find(parts)
    if node is None:
        raise HTTPException(status_code=404, detail="폴더를 찾을 수 없습니다: " + "/".join(parts)[:200])
    return node


# --- responses --------------------------------------------------------------------------


def scope_children(index: FsIndex, node: int, scope: str) -> list[int]:
    """Child folders holding at least one file of ``scope`` (a folder only another scope fills is hidden)."""
    totals = index.total_n[scope]
    return [child for child in index.children.get(node, ()) if totals[child] > 0]


def folder_summary(index: FsIndex, node: int, scope: str) -> dict[str, object]:
    children = scope_children(index, node, scope)
    return {
        "name": index.names[node] if node else "",
        "path": index.path_of(node),
        "direct_file_count": int(index.direct_n[scope][node]),
        "direct_size": int(index.direct_size[scope][node]),
        "file_count": int(index.total_n[scope][node]),
        "size": int(index.total_size[scope][node]),
        "folder_count": len(children),
        "has_children": bool(children),
    }


def folder_children(
    index: FsIndex, node: int, scope: str, *, limit: int, after: str | None
) -> tuple[list[dict[str, object]], str | None, int]:
    siblings = scope_children(index, node, scope)
    start = 0
    if after is not None:
        # Children are sorted by (casefold, name): resume behind the cursor name.
        start = bisect_right(
            siblings, (_fold(after), after), key=lambda child: (_fold(index.names[child]), index.names[child])
        )
    window = siblings[start : start + limit]
    rows = [folder_summary(index, child, scope) for child in window]
    next_after = encode_cursor(index.names[window[-1]]) if window and start + limit < len(siblings) else None
    return rows, next_after, len(siblings)


def index_info(index: FsIndex, scope: str) -> dict[str, object]:
    info: dict[str, object] = {
        "rows": index.row_counts.get(scope, 0),
        "indexed": index.row_counts.get(scope, 0) - index.outside.get(scope, 0),
        "outside_root": index.outside.get(scope, 0),
        "folders": len(index.names),
        "truncated": index.truncated,
    }
    if index.truncated_reason:
        info["reason"] = index.truncated_reason
    if index.outside.get(scope):
        info["outside_root_reason"] = "증거 루트 밖이거나 상대 경로를 알 수 없는 행은 폴더 트리에 넣지 않습니다"
    return info


def files_restriction(index: FsIndex, scope: str, parts: Sequence[str], *, recursive: bool) -> Sequence[int]:
    """Row positions of ``scope`` in the folder (direct files, or the whole subtree), ascending.

    Computed once per (scope, folder, recursive) and kept on the index (LRU of
    ``FS_RESTRICTION_CACHE_ENTRIES`` lists, at most
    ``FS_RESTRICTION_CACHE_MAX_POSITIONS`` positions), so paging a folder does
    not rescan every row. Callers must not mutate the result.
    """
    folder = require_folder(index, parts)
    cache_key = (scope, folder, bool(recursive))
    with index.restrictions_lock:
        cached = index.restrictions.get(cache_key)
        if cached is not None:
            index.restrictions.move_to_end(cache_key)
            return cached
    dirs = index.row_dirs.get(scope, array("i"))
    if not recursive:
        positions = array("i", (position for position, node in enumerate(dirs) if node == folder))
    else:
        low, high = index.pre[folder], index.post[folder]
        pre = index.pre
        positions = array("i", (position for position, node in enumerate(dirs) if node >= 0 and low <= pre[node] < high))
    with index.restrictions_lock:
        index.restrictions[cache_key] = positions
        total = sum(len(item) for item in index.restrictions.values())
        while len(index.restrictions) > 1 and (
            len(index.restrictions) > FS_RESTRICTION_CACHE_ENTRIES or total > FS_RESTRICTION_CACHE_MAX_POSITIONS
        ):
            _evicted_key, evicted = index.restrictions.popitem(last=False)
            total -= len(evicted)
    return positions


# --- special nodes ----------------------------------------------------------------------


def _recovery(row: Mapping[str, object]) -> Mapping[str, object]:
    value = row.get("recovery")
    return value if isinstance(value, Mapping) else {}


def special_kind(row: Mapping[str, object]) -> str | None:
    """``orphan`` | ``unallocated`` | ``slack`` for a files row, else ``None``."""
    recovery = _recovery(row)
    kind = str(recovery.get("candidate_kind") or "").lower()
    state = str(recovery.get("deletion_state") or row.get("deletion_state") or "").lower()
    markers = " ".join(
        str(value).lower()
        for value in (recovery.get("subtype"), recovery.get("source_id"), row.get("inventory_reason"))
        if value
    )
    if "slack" in markers:
        return "slack"
    if kind == "orphan-record" or "orphan" in markers:
        return "orphan"
    # WHY: a carved evidence row can state that its bytes lie in an allocated or deleted file; one without a state is from free space.
    if state == UNALLOCATED_CANDIDATE or "unallocated" in markers or (kind == "carved" and not state):
        return "unallocated"
    return None


def parse_special(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    text = value.strip()
    if text not in SPECIAL_IDS:
        raise HTTPException(status_code=422, detail="special은 orphan(고아 파일)·unallocated(미할당 공간)·slack(슬랙) 중 하나여야 합니다")
    return text


def special_restriction(index: FsIndex, scope: str, special: str) -> list[int]:
    """Row positions of ``scope`` that belong to the special node (the whole list, folders aside)."""
    return list(index.special_rows.get(scope, {}).get(special, ()))


def special_counts(index: FsIndex) -> dict[str, dict[str, int]]:
    return {
        special: {scope: len(index.special_rows.get(scope, {}).get(special, ())) for scope in SCOPES}
        for special in SPECIAL_IDS
    }


ORPHAN_STATUSES = ("partial-parent-reference-missing", "partial-parent-sequence-mismatch", "partial-parent-outside-bounded-scan")


def special_nodes(
    counts: Mapping[str, Mapping[str, int]],
    ntfs_state: Mapping[str, object] | None,
    carve_state: Mapping[str, object] | None,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """``(shown, hidden)`` special nodes: files rows first, else an analysis that has them."""
    shown: list[dict[str, object]] = []
    hidden: list[dict[str, object]] = []
    for special in SPECIAL_IDS:
        per_scope = counts.get(special, {})
        total = sum(int(per_scope.get(scope, 0)) for scope in SCOPES)
        label = SPECIAL_LABELS[special]
        if total:
            shown.append(
                {
                    "id": special,
                    "label": label,
                    "count": total,
                    "counts": {scope: int(per_scope.get(scope, 0)) for scope in SCOPES},
                    "source": "files",
                    "files_query": {"special": special},
                }
            )
            continue
        if special == "orphan" and ntfs_state is not None:
            summary = ntfs_state.get("summary") if isinstance(ntfs_state.get("summary"), Mapping) else {}
            statuses = summary.get("path_status_counts") if isinstance(summary.get("path_status_counts"), Mapping) else {}
            orphans = sum(int(statuses.get(status) or 0) for status in ORPHAN_STATUSES)
            if orphans:
                shown.append(
                    {
                        "id": special,
                        "label": label,
                        "count": orphans,
                        "source": "ntfs-meta",
                        "analysis": {"analysis_id": ntfs_state.get("analysis_id"), "kind": "ntfs-meta"},
                        "note": "부모 폴더를 재구성하지 못한 MFT 레코드 수(NTFS 메타 분석 경로 상태)",
                    }
                )
                continue
        carved = _carved_in_free_space(carve_state) if special == "unallocated" else None
        if carved:
            shown.append(
                {
                    "id": special,
                    "label": label,
                    "count": carved,
                    "source": "carve",
                    "analysis": {"analysis_id": carve_state.get("analysis_id"), "kind": "carve"},
                    "rows_query": {"deletion_state": UNALLOCATED_CANDIDATE, "recovery_method": "carved"},
                    "note": "카빙 분석이 미할당 영역 덤프에서 시그니처로 찾은 후보 수",
                }
            )
            continue
        hidden.append({"id": special, "label": label, "reason": _hidden_reason(special, ntfs_state, carve_state)})
    return shown, hidden


def _carved_in_free_space(carve_state: Mapping[str, object] | None) -> int | None:
    """Candidates of a carve that lie in a dump of free space; ``None`` for a result that did not record it."""
    summary = carve_state.get("summary") if carve_state is not None else None
    states = summary.get("deletion_state_counts") if isinstance(summary, Mapping) else None
    return int(states.get(UNALLOCATED_CANDIDATE) or 0) if isinstance(states, Mapping) else None


def _hidden_reason(special: str, ntfs_state: Mapping[str, object] | None, carve_state: Mapping[str, object] | None) -> str:
    if special == "orphan":
        if ntfs_state is None:
            return "파일 목록에 고아 레코드 행이 없고 NTFS 메타 분석도 없습니다"
        return "파일 목록과 NTFS 메타 분석에 부모를 잃은(고아) 레코드가 없습니다"
    if special == "unallocated":
        if carve_state is None:
            return "파일 목록에 미할당 영역 후보가 없고 완료된 카빙 분석도 없습니다"
        if _carved_in_free_space(carve_state) is None:
            return "이 카빙 결과에는 후보가 미할당 영역에서 나왔는지 기록이 없습니다. 카빙 분석을 다시 실행하면 구분합니다"
        return "카빙 분석이 미할당 영역에서 찾은 후보가 없습니다. 파일 안에서 찾은 후보는 카빙 분석 결과에 있습니다"
    return "파일 목록·NTFS 메타 분석에 파일 슬랙 데이터가 없습니다(처리 단계가 슬랙 영역을 행으로 만들지 않음)"
