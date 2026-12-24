"""Deleted files in a tree written by ``tsk_recover -e``.

It writes deleted files to their old paths among the existing ones. Where a path has several versions,
the win32 build opens the same output file again without truncating it, so the file ends up with the
bytes of the last version and the tail of a longer earlier one: evidence content that no file ever had.
The ``fls`` listing names every version with its record, so each is read again with ``icat``.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from ..filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from .deleted_listing import (
    CONTENT_REUSED,
    CONTENT_UNKNOWN,
    PATH_COMPLETE,
    PATH_PARENT_GONE,
)
from .fat_listing import has_wall_clock
from .fls_listing import FlsEntry
from .listing_match import ExtractedFile, is_deleted_file, lossy_name_pattern
from .stage_files import (
    DELETED_SWEEP_DIR,
    _json_text,
    extended_length_path,
    normalize_relative_key,
)

MAX_SEPARATED_PATHS = 20_000


@dataclass
class SeparatedVersions:
    deleted: dict[str, FlsEntry] = field(default_factory=dict)
    """The deleted file each path below ``DELETED_SWEEP_DIR`` was written from."""
    mixed: set[str] = field(default_factory=set)
    """Keys of tree files that still hold the bytes of several versions."""
    rewritten: int = 0
    read_whole: set[tuple[str, int]] = field(default_factory=set)
    """Path key and record of each version whose whole content was read again."""
    warnings: list[str] = field(default_factory=list)


def _versions_by_path(entries: Iterable[FlsEntry]) -> Iterator[tuple[str, list[FlsEntry]]]:
    """Paths that more than one record was written to, a file that exists now first."""
    paths: dict[str, dict[int, FlsEntry]] = {}
    for entry in entries:
        existing = entry.is_allocated_file and not entry.is_ads and entry.size is not None
        if entry.name_lossy or not (existing or (is_deleted_file(entry) and entry.size)):
            continue
        versions = paths.setdefault(normalize_relative_key(entry.name_hint), {})
        if existing or entry.inode not in versions:
            versions[entry.inode] = entry
    for key, versions in paths.items():
        if len(versions) > 1:
            yield key, sorted(versions.values(), key=lambda entry: (entry.deleted or entry.is_orphan, entry.realloc))


def separate_deleted_versions(
    entries: Sequence[FlsEntry],
    *,
    extract_dir: Path,
    read_file: Callable[[FlsEntry, Path], str],
    workers: int = 1,
) -> SeparatedVersions:
    """Give each path to one version and write the other deleted ones to ``DELETED_SWEEP_DIR``.

    ``read_file`` writes a record's content to a path and returns what went wrong. A version whose
    record another file uses now is not written: its content is that file's."""
    result = SeparatedVersions()
    groups = [
        (key, versions)
        for key, versions in _versions_by_path(entries)
        if os.path.lexists(extended_length_path(extract_dir / versions[0].name_hint))
    ]
    if len(groups) > MAX_SEPARATED_PATHS:
        result.warnings.append(
            f"같은 경로에 여러 파일이 기록된 곳이 {len(groups):,}곳이어서 {MAX_SEPARATED_PATHS:,}곳만 다시 읽어 나눴습니다. "
            "나머지는 삭제 여부를 알 수 없음으로 표시합니다."
        )
        result.mixed.update(key for key, _versions in groups[MAX_SEPARATED_PATHS:])
        del groups[MAX_SEPARATED_PATHS:]
    folder = extract_dir / DELETED_SWEEP_DIR

    def write(entry: FlsEntry, target: Path) -> str:
        """Replace ``target`` only with the whole content."""
        partial = Path(extended_length_path(folder / f"{entry.inode}.partial"))
        try:
            problem = ""
            if entry.size:
                problem = read_file(entry, partial)
            else:
                partial.touch()
            if not problem and partial.stat().st_size != entry.size:
                problem = "size-mismatch"
            if not problem:
                os.replace(partial, extended_length_path(target))
        except OSError as exc:
            problem = str(exc)
        partial.unlink(missing_ok=True)
        return problem

    def separate(group: tuple[str, list[FlsEntry]]) -> tuple[str, list[tuple[str, FlsEntry]]]:
        owner, *others = group[1]
        written = []
        for entry in others:
            relative = f"{DELETED_SWEEP_DIR}/{entry.inode}-{entry.name_hint.rpartition('/')[2]}"
            if not entry.realloc and not write(entry, extract_dir / relative):
                written.append((relative, entry))
        # WHY: a record in use by another file holds that file's bytes; the evidence listing still says the name is deleted.
        problem = "" if owner.realloc else write(owner, extract_dir / owner.name_hint)
        return problem, written

    if groups:
        os.makedirs(extended_length_path(folder), exist_ok=True)
        with ThreadPoolExecutor(max_workers=max(workers, 1)) as pool:
            for (key, (owner, *_others)), (problem, written) in zip(groups, pool.map(separate, groups)):
                result.deleted.update(written)
                result.read_whole.update((key, entry.inode) for _relative, entry in written)
                result.rewritten += not problem
                if problem:
                    result.mixed.add(key)
                elif not owner.realloc:
                    result.read_whole.add((key, owner.inode))
        if not result.deleted:
            os.rmdir(extended_length_path(folder))
    if result.mixed:
        result.warnings.append(
            f"같은 경로에 기록된 여러 파일을 나누지 못한 곳이 {len(result.mixed):,}곳 있습니다. "
            "그 파일은 내용이 섞였을 수 있어 삭제 여부를 알 수 없음으로 표시합니다."
        )
    return result


def deleted_log_rows(
    entries: Sequence[FlsEntry], unmatched: Iterable[ExtractedFile], separated: SeparatedVersions
) -> Iterator[dict[str, object]]:
    """Log rows of the extracted files that only a deleted name of the listing explains."""
    by_key: dict[str, FlsEntry] = {}
    lossy: list[FlsEntry] = []
    for entry in entries:
        if is_deleted_file(entry) and entry.size:
            known = by_key.setdefault(normalize_relative_key(entry.name_hint), entry)
            if known.realloc and not entry.realloc:
                by_key[normalize_relative_key(entry.name_hint)] = entry
        if entry.name_lossy and entry.is_regular and not entry.is_ads and entry.size:
            lossy.append(entry)
    patterns = [(lossy_name_pattern(normalize_relative_key(entry.name_hint)), entry) for entry in lossy]
    for item in unmatched:
        key = normalize_relative_key(item.relative_path)
        if key in separated.mixed:
            continue
        found = separated.deleted.get(item.relative_path) or by_key.get(key)
        if found is None:
            hits = [entry for pattern, entry in patterns if pattern.match(key)]
            # WHY: a lossy name an existing evidence file could also have printed proves no deletion; the row stays unknown.
            if len(hits) != 1 or not is_deleted_file(hits[0]):
                continue
            found = hits[0]
        yield _log_row(item.relative_path, found)


def _log_row(relative_path: str, entry: FlsEntry) -> dict[str, object]:
    path = _json_text(entry.name_hint)
    if entry.is_orphan:
        path = f"(상위 폴더 기록 없음)/{path.partition('/')[2]}"
    # WHY: fls reads timestamps and size from the record, which another file uses now; they are not the deleted file's.
    own = not entry.realloc
    # WHY: FAT, exFAT and ISO 9660 rows carry the wall clock the evidence volume stores, without its zone.
    wall_clock = own and has_wall_clock({key: text for key, text in entry.timestamps().items() if text})
    return {
        "output_path": relative_path,
        "source_path": path,
        "path_state": PATH_PARENT_GONE if entry.is_orphan else PATH_COMPLETE,
        "record": entry.inode,
        "size": entry.size if own else None,
        "content": CONTENT_UNKNOWN if own else CONTENT_REUSED,
        "created": entry.crtime if own else None,
        "modified": entry.mtime if own else None,
        "changed": entry.ctime if own else None,
        "accessed": entry.atime if own else None,
        **({"timezone": UNDECLARED_WALL_CLOCK_TIMEZONE} if wall_clock else {}),
        "time_source": "fls",
    }
