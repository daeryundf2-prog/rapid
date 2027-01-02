"""Local-path rules and the operator's server root lists.

Shared by the API path gates (``api/app/analyses.py``) and ``rapidtriage web``
(which must check the root lists before the app module is imported: importing
it creates the app and reads the auth token from the environment). Everything
here is lexical except ``path_within``/``overlapping_roots``, which also compare
resolved forms and the file identity of the existing folders.
"""

from __future__ import annotations

import logging
import ntpath
import os
import unicodedata
from collections.abc import Iterable
from pathlib import Path

LOGGER = logging.getLogger(__name__)

# Roots an operator allows for analysis/run *inputs* (os.pathsep list). They are
# evidence: never an output target.
ANALYSIS_ROOTS_ENV = "RAPIDTRIAGE_ANALYSIS_ROOTS"
# Roots an operator allows for analysis/run *outputs* (same parsing rules).
ANALYSIS_OUTPUT_ROOTS_ENV = "RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS"
# WHY: evidence: extra roots for case databases (same parsing rules); an evidence folder is never one.
CASE_DB_ROOTS_ENV = "RAPIDTRIAGE_CASE_DB_ROOTS"
_BACKSLASH = "\\"
# Windows extended-length / device prefixes of a case-normalized key (``realpath`` may keep one):
# ``\\?\UNC\srv\share`` is ``\\srv\share``; ``\\?\c:\x``, ``\??\c:\x`` and ``\\.\c:\x`` are ``c:\x``.
_EXTENDED_KEY_PREFIXES = (
    ("\\\\?\\unc\\", "\\\\"),
    ("\\??\\unc\\", "\\\\"),
    ("\\\\?\\", ""),
    ("\\??\\", ""),
    ("\\\\.\\", ""),
)


def local_path_problem(text: str) -> str | None:
    """Why ``text`` is not an absolute local path (UNC/device/relative/``~``), else ``None``.

    Lexical only: the filesystem is never touched.
    """
    if text.startswith("~"):
        return "홈 디렉터리(~) 표기는 쓸 수 없습니다"
    if os.name == "nt":
        normalized = text.replace("/", _BACKSLASH)
        if normalized.startswith(_BACKSLASH * 2):
            return r"UNC·장치 경로(\\server, \\?\, \\.\)는 쓸 수 없습니다"
        drive, rest = ntpath.splitdrive(normalized)
        if not drive:
            return "드라이브 문자를 포함한 절대 경로여야 합니다"
        if not rest.startswith(_BACKSLASH):
            return "드라이브 상대 경로(C:foo)는 쓸 수 없습니다"
        return None
    if text.startswith("//"):
        return "네트워크 경로는 쓸 수 없습니다"
    if not text.startswith("/"):
        return "절대 경로여야 합니다"
    return None


def names_remote_or_device(text: str) -> bool:
    """Whether ``text`` names a share or a device instead of a local file (``\\\\server\\share``, ``\\\\?\\``, ``\\\\.\\``).

    Lexical only: the file system is not asked.
    """
    return os.name == "nt" and text.lstrip().replace("/", _BACKSLASH).startswith((_BACKSLASH * 2, "\\??\\"))


def lexically_within(path: str, root: str) -> bool:
    """Whether ``path`` is ``root`` or lies under it by its spelling alone; the file system is not asked."""
    keys = [_without_extended_prefix(os.path.normcase(os.path.abspath(text))) for text in (root, path)]
    return _contains(*keys)


def configured_root_entries(env: str) -> list[str]:
    """Entries of ``env`` (an os.pathsep list): quotes stripped; relative/UNC/``~`` entries ignored with a warning."""
    entries: list[str] = []
    for item in os.environ.get(env, "").split(os.pathsep):
        item = item.strip().strip("\"'").strip()
        if not item:
            continue
        problem = local_path_problem(item)
        if problem is not None:
            LOGGER.warning("ignoring %s entry %r: %s", env, item, problem)
            continue
        entries.append(item)
    return entries


def _without_extended_prefix(path: str) -> str:
    if os.name != "nt":
        return path
    for prefix, replacement in _EXTENDED_KEY_PREFIXES:
        if path[:len(prefix)].lower() == prefix:
            return replacement + path[len(prefix):]
    return path


def one_spelling(path: Path) -> Path:
    """``path`` as the file system names it: links, 8.3 short names, relative parts, letter case and a ``\\\\?\\`` prefix resolved.

    WHY: evidence: ``Path.resolve()`` keeps that prefix when a parent folder is made while it looks, and the run then records a
    folder no SQLite address can name: its case DB is not read and the search index lacks the text of mailbox items."""
    return Path(_without_extended_prefix(os.path.realpath(path)))


def _root_keys(entry: str) -> set[str]:
    keys = {_without_extended_prefix(os.path.normcase(os.path.abspath(entry)))}
    try:
        keys.add(_without_extended_prefix(os.path.normcase(os.path.realpath(entry))))
    except (OSError, ValueError):
        pass
    return keys


def _contains(parent: str, child: str) -> bool:
    """Whether ``child`` is ``parent`` or lies under it (both case-normalized absolute keys).

    Compared by drive (or UNC share) and path components: ``commonpath`` raises
    for a bare share root (``\\\\srv\\share`` has no root separator) next to a
    folder inside it, which would hide the overlap.
    """
    parent_drive, parent_rest = os.path.splitdrive(parent)
    child_drive, child_rest = os.path.splitdrive(child)
    if parent_drive != child_drive:
        return False
    parent_parts = [part for part in parent_rest.split(os.path.sep) if part]
    child_parts = [part for part in child_rest.split(os.path.sep) if part]
    return child_parts[: len(parent_parts)] == parent_parts


def _folded(names: list[str]) -> list[str]:
    return [unicodedata.normalize("NFC", name).casefold() for name in names]


def _existing_anchor(path: str) -> tuple[str | None, list[str]]:
    """The nearest existing folder of ``path`` (or ``None``) and the names below it."""
    current = os.path.abspath(path)
    tail: list[str] = []
    while not os.path.exists(current):
        head, name = os.path.split(current)
        if head == current or not name:
            return None, tail
        tail.insert(0, name)
        current = head
    return current, tail


def _same_file_within(path: str, root: str) -> bool:
    """Whether an existing ancestor of ``path`` is the same folder as ``root``'s existing part.

    Catches what string keys miss: a case-insensitive or Unicode-normalizing file
    system (APFS, NTFS) treats ``EVIDENCE``/``evidence`` and NFC/NFD Hangul names as
    one folder. The names below the existing parts are compared NFC-casefolded.
    """
    root_anchor, root_tail = _existing_anchor(root)
    if root_anchor is None:
        return False
    wanted = _folded(root_tail)
    current = os.path.abspath(path)
    tail: list[str] = []
    while True:
        try:
            if os.path.samefile(current, root_anchor) and _folded(tail[: len(wanted)]) == wanted:
                return True
        except (OSError, ValueError):
            pass
        head, name = os.path.split(current)
        if head == current or not name:
            return False
        tail.insert(0, name)
        current = head


def path_within(path: str, root: str) -> bool:
    """Whether ``path`` is ``root`` or lies under it.

    Case-normalized lexical and resolved keys (Windows ``\\\\?\\`` prefixes dropped),
    then the file identity (``samefile``) of their existing folders.
    """
    if any(_contains(parent, child) for parent in _root_keys(root) for child in _root_keys(path)):
        return True
    return _same_file_within(path, root)


def output_conflicts(output: Path, inputs: Iterable[Path]) -> bool:
    """A destination inside an input, or a hard link that could change a file inside one."""
    return (output.exists() and output.stat().st_nlink > 1) or any(
        path_within(str(output), str(path.expanduser())) for path in inputs
    )


def overlapping_roots(inputs: list[str], outputs: list[str]) -> list[tuple[str, str]]:
    """``(input root, output root)`` pairs where one folder is, or contains, the other.

    Compared by :func:`path_within`, so an output root that is a parent of (or a
    link into, or a case/Unicode alias of) an evidence root counts: run output
    would land inside the evidence.
    """
    pairs: list[tuple[str, str]] = []
    for evidence in inputs:
        for output in outputs:
            if path_within(output, evidence) or path_within(evidence, output):
                pairs.append((evidence, output))
    return pairs
