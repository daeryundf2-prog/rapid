"""Directory walk that never leaves its root through a link.

API analysis jobs walk evidence trees that the examiner did not build. A
symlink or an NTFS junction (or any other directory reparse point) inside such
a tree can point outside the run's allowed roots, or back at an ancestor so
that a naive ``rglob`` never terminates. ``iter_files_no_links``:

* lists directories with ``os.scandir`` and never descends into a symlinked
  directory, a junction, or any directory carrying
  ``FILE_ATTRIBUTE_REPARSE_POINT`` (Python 3.11 has no
  ``DirEntry.is_junction``; the attribute is read from
  ``entry.stat(follow_symlinks=False)``);
* never yields a symlinked file, nor a file whose reparse tag is a *name
  surrogate* (a link); data-carrying reparse files (WOF-compressed, dedup,
  cloud placeholders) are still yielded because they are real file content;
* notes a folder that cannot be listed with :func:`note_unopened_folder`;
* counts what it skipped in ``WalkStats`` (``skipped_links``, ``pruned_dirs``,
  ``unreadable_dirs``) so callers can report it;
* calls ``check_cancel`` every ``every`` walked directory entries, files or
  not, so even a huge or adversarial tree stays cancellable.

CLI paths keep their historical walkers (``rglob``/``os.walk``, which follow
file links); the run's evidence walks (``files.iter_evidence_paths``,
``docs.scan_document_candidates``) filter them with ``RootLinkGuard`` so a link
never takes them outside the run root. ``iter_files_no_links`` is opt-in.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from .collection_scope import current_scope
from .local_paths import lexically_within

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
# Reparse tags with this bit set are name surrogates (junctions, symlinks).
REPARSE_TAG_NAME_SURROGATE = 0x20000000
CANCEL_CHECK_EVERY = 500


@dataclass
class WalkStats:
    skipped_links: int = 0
    pruned_dirs: int = 0
    unreadable_dirs: int = 0


def _reparse_info(entry: os.DirEntry[str]) -> tuple[bool, int]:
    """``(has_reparse_attribute, reparse_tag)``; always ``(False, 0)`` off Windows."""
    if os.name != "nt":
        return False, 0
    info = entry.stat(follow_symlinks=False)
    attributes = int(getattr(info, "st_file_attributes", 0) or 0)
    return bool(attributes & FILE_ATTRIBUTE_REPARSE_POINT), int(getattr(info, "st_reparse_tag", 0) or 0)


def entry_is_directory_link(entry: os.DirEntry[str]) -> bool:
    """A directory entry the walk must not descend into (symlink, junction, any reparse point)."""
    if entry.is_symlink():
        return True
    is_junction = getattr(entry, "is_junction", None)  # Python 3.12+
    if is_junction is not None and is_junction():
        return True
    has_reparse, _tag = _reparse_info(entry)
    return has_reparse


def entry_is_file_link(entry: os.DirEntry[str]) -> bool:
    """A file entry that is a link (symlink or name-surrogate reparse point)."""
    if entry.is_symlink():
        return True
    has_reparse, tag = _reparse_info(entry)
    # An unknown tag (0) with the reparse attribute is treated as a link.
    return has_reparse and (tag == 0 or bool(tag & REPARSE_TAG_NAME_SURROGATE))


def lstat_is_link(path: str | os.PathLike[str]) -> bool:
    """``os.lstat``-based link test for one path (symlink, junction, name-surrogate reparse point)."""
    return info_is_link(os.lstat(path))


def info_is_link(info: os.stat_result) -> bool:
    """Whether an ``lstat`` result is a link (symlink, junction, name-surrogate reparse point)."""
    if stat.S_ISLNK(info.st_mode):
        return True
    attributes = int(getattr(info, "st_file_attributes", 0) or 0)
    if not attributes & FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    tag = int(getattr(info, "st_reparse_tag", 0) or 0)
    return tag == 0 or bool(tag & REPARSE_TAG_NAME_SURROGATE) or stat.S_ISDIR(info.st_mode)


def report_path_conflicts(report: Path, *sources: Path) -> bool:
    """Check both report names before writing either file or clearing an earlier export."""
    try:
        if lstat_is_link(report):
            return True
    except FileNotFoundError:
        return False
    # A hard link has no link flag. Compare the existing files, including optional sidecars.
    return any(source.exists() and report.samefile(source) for source in sources)


_SYSTEM_ONLY_FOLDERS = ("system volume information", "windows/system32/logfiles/wmi/rtbackup", "windows/csc", "windows/csc/v2.0.6")
"""WHY: evidence: Windows gives these folders of a volume to its SYSTEM account alone (restore points, event trace backups,
offline files), so an administrator is refused on every sound volume: 754 folders refused a standard user of one Windows 11
PC, these among them. https://helgeklein.com/blog/windows-offline-files-problems-and-solutions"""


def is_system_only_folder(folder: str | os.PathLike[str]) -> bool:
    """Whether Windows refuses ``folder``, seen from the root of a mounted volume, to every user."""
    path = os.path.abspath(folder)
    folded = path.replace("\\", "/").casefold()
    return any(folded.endswith(f"/{name}") and os.path.ismount(path[: -len(name)]) for name in _SYSTEM_ONLY_FOLDERS)


def unopened_reason(folder: str | os.PathLike[str], exc: OSError) -> str | None:
    """Why the files below ``folder`` were not seen; ``None`` when nothing was: it is a link, no folder, or gone."""
    if isinstance(exc, NotADirectoryError):
        return None
    try:
        if lstat_is_link(folder):
            return None
    except OSError:
        pass
    if isinstance(exc, FileNotFoundError):
        from .extraction_failures.stage_files import extended_length_path

        return "경로가 너무 길어 열지 못함" if os.path.isdir(extended_length_path(os.fspath(folder))) else None
    return "열 권한이 없음" if isinstance(exc, PermissionError) else "폴더를 읽는 중 오류가 남"


def note_unopened_folder(folder: str | os.PathLike[str], exc: OSError) -> str | None:
    """Keep ``folder`` for the run whose evidence is being walked; the reason as :func:`unopened_reason` gives it."""
    reason, scope = unopened_reason(folder, exc), current_scope()
    if reason and scope is not None:
        with scope.lock:
            scope.unopened_folders.setdefault(os.path.abspath(folder), reason)
    return reason


def unopened_below(root: str | os.PathLike[str]) -> int:
    """How many folders below ``root`` this run could not list, without those that Windows refuses to everyone."""
    scope, base = current_scope(), os.path.abspath(root)
    if scope is None:
        return 0
    with scope.lock:
        folders = list(scope.unopened_folders)
    return sum(1 for folder in folders if lexically_within(folder, base) and not is_system_only_folder(folder))


class RootLinkGuard:
    """Keeps an evidence walk inside its root when the walk itself follows links.

    ``allows(path)`` is false when ``path``, or a directory between it and
    ``root``, is a symlink/junction whose target resolves outside ``root``: an
    absolute link in evidence collected elsewhere would otherwise feed the
    analysis server's own files into the run outputs. Links that stay inside
    ``root`` are kept. Directory answers are memoized, so a walk pays one
    ``lstat`` per checked path plus one per directory; ``on_lstat(path, info)``
    receives each ``lstat`` result (stat caches can reuse it).
    """

    def __init__(
        self,
        root: str | os.PathLike[str],
        *,
        on_lstat: Callable[[str, os.stat_result], None] | None = None,
    ) -> None:
        self._root = os.path.abspath(root)
        self._root_prefix = self._root.rstrip(os.sep) + os.sep
        real = os.path.normcase(os.path.realpath(root))
        self._real_root = real
        self._real_prefix = real.rstrip(os.sep) + os.sep
        self._on_lstat = on_lstat
        self._directories: dict[str, bool] = {}

    def allows(self, path: str | os.PathLike[str]) -> bool:
        text = os.path.abspath(path)
        return self._directory_allowed(os.path.dirname(text)) and self._entry_allowed(text, os.fspath(path))

    def _directory_allowed(self, directory: str) -> bool:
        if directory == self._root or not directory.startswith(self._root_prefix):
            return True
        allowed = self._directories.get(directory)
        if allowed is None:
            allowed = self._directory_allowed(os.path.dirname(directory)) and self._entry_allowed(directory, None)
            self._directories[directory] = allowed
        return allowed

    def _entry_allowed(self, text: str, reported_as: str | None) -> bool:
        try:
            info = os.lstat(text)
        except (OSError, ValueError):
            return True  # gone or unreadable: the caller's own stat/open fails as before
        if self._on_lstat is not None and reported_as is not None:
            self._on_lstat(reported_as, info)
        if not info_is_link(info):
            return True
        try:
            real = os.path.normcase(os.path.realpath(text))
        except (OSError, ValueError):
            return False
        return real == self._real_root or real.startswith(self._real_prefix)


def count_entries(root: Path) -> int:
    """Files and folders below ``root``, by listing alone; a folder that cannot be listed counts as one entry."""
    count = 0
    pending = [os.fspath(root)]
    while pending:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    count += 1
                    if entry.is_dir(follow_symlinks=False) and not entry_is_directory_link(entry):
                        pending.append(entry.path)
        except OSError:
            continue
    return count


def iter_files_no_links(
    root: Path,
    *,
    check_cancel: Callable[[], None] | None = None,
    every: int = CANCEL_CHECK_EVERY,
    prune_dir: Callable[[Path], bool] | None = None,
    stats: WalkStats | None = None,
    scandir: Callable | None = None,
    keep_file_link: Callable[[Path], bool] | None = None,
) -> Iterator[Path]:
    """Regular files below ``root`` (depth first, names sorted per directory), links skipped.

    ``prune_dir(path)`` returning true skips that directory's subtree (e.g.
    run-output folders). ``keep_file_link(path)`` returning true yields that
    file link (its own path) instead of skipping it; the caller decides where
    the link may lead. ``root`` itself is walked as given; callers resolve and
    confine it first.
    """
    stats = stats if stats is not None else WalkStats()
    every = max(1, int(every))
    list_directory = os.scandir if scandir is None else scandir
    pending: list[Path] = [Path(root)]
    walked = 0
    while pending:
        current = pending.pop()
        try:
            with list_directory(current) as iterator:
                by_name = getattr(iterator, "by_name", None)
                entries = by_name() if by_name is not None else sorted(iterator, key=lambda item: item.name)
        except OSError as exc:
            note_unopened_folder(current, exc)
            stats.unreadable_dirs += 1
            continue
        for entry in entries:
            walked += 1
            if check_cancel is not None and walked % every == 0:
                check_cancel()
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry_is_directory_link(entry):
                        stats.skipped_links += 1
                        continue
                    path = Path(entry.path)
                    if prune_dir is not None and prune_dir(path):
                        stats.pruned_dirs += 1
                        continue
                    pending.append(path)
                elif entry_is_file_link(entry):
                    path = Path(entry.path)
                    if keep_file_link is not None and keep_file_link(path):
                        yield path
                    else:
                        stats.skipped_links += 1
                elif entry.is_file(follow_symlinks=False):
                    yield Path(entry.path)
            except OSError:
                continue
