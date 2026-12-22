"""The tool's own output folders, which no evidence walk may read back."""

from __future__ import annotations

import os
import threading
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

RUN_OUTPUT_DIR_PREFIX = "rapidtriage-run"
# R6 S2: adb backup inner databases are unpacked into ``<run output>/mobile-inner/`` (copies,
# not evidence). The folder carries this marker file for humans, but the marker alone never
# prunes anything (a planted marker must not hide evidence): a ``mobile-inner`` folder is pruned
# only when it is a registered copy folder of a run in this process (``register_tool_output_dir``,
# compared by ``normcase(realpath)``) or the caller passes it as its own copy folder.
MOBILE_INNER_DIR_NAME = "mobile-inner"
MOBILE_INNER_MARKER_NAME = "RAPIDTRIAGE-INNER-COPIES.txt"
MOBILE_INNER_INDEX_NAME = "rapidtriage-mobile-inner.json"
# Exclusion reason (directory count, like ``directory-unreadable``) of a pruned tool output folder.
EXCLUSION_TOOL_OUTPUT_DIR = "tool-output-dir"
_REGISTERED_OUTPUT_DIRS: dict[str, int] = {}
_REGISTERED_OUTPUT_DIRS_LOCK = threading.Lock()


def tool_output_dir_identity(path: Path | str) -> str:
    """``normcase(realpath)`` identity used to compare copy folders."""
    return os.path.normcase(os.path.realpath(str(path)))


def register_tool_output_dir(path: Path | str) -> str:
    """Register a run's own copy folder (e.g. ``<output>/mobile-inner``); ref-counted."""
    identity = tool_output_dir_identity(path)
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        _REGISTERED_OUTPUT_DIRS[identity] = _REGISTERED_OUTPUT_DIRS.get(identity, 0) + 1
    return identity


def unregister_tool_output_dir(path: Path | str) -> None:
    """Release one :func:`register_tool_output_dir` for ``path``."""
    identity = tool_output_dir_identity(path)
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        remaining = _REGISTERED_OUTPUT_DIRS.get(identity, 0) - 1
        if remaining > 0:
            _REGISTERED_OUTPUT_DIRS[identity] = remaining
        else:
            _REGISTERED_OUTPUT_DIRS.pop(identity, None)


# Output folders of the runs active in this process (``run_triage_mode``): consumers that read
# a run's own derived outputs (e.g. ``ntfs-meta`` analyses) accept only these, never a
# ``rapidtriage-run*`` folder found in the evidence by name alone.
_ACTIVE_RUN_OUTPUT_DIRS: dict[str, int] = {}


def register_run_output_dir(path: Path | str) -> None:
    """Mark ``path`` as the output folder of a run active in this process (ref-counted)."""
    identity = tool_output_dir_identity(path)
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        _ACTIVE_RUN_OUTPUT_DIRS[identity] = _ACTIVE_RUN_OUTPUT_DIRS.get(identity, 0) + 1


def unregister_run_output_dir(path: Path | str) -> None:
    identity = tool_output_dir_identity(path)
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        remaining = _ACTIVE_RUN_OUTPUT_DIRS.get(identity, 0) - 1
        if remaining > 0:
            _ACTIVE_RUN_OUTPUT_DIRS[identity] = remaining
        else:
            _ACTIVE_RUN_OUTPUT_DIRS.pop(identity, None)


def output_dir_registrations() -> tuple[dict[str, int], dict[str, int]]:
    """This process's registered tool and run output folders, for a collection worker process."""
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        return dict(_REGISTERED_OUTPUT_DIRS), dict(_ACTIVE_RUN_OUTPUT_DIRS)


def restore_output_dir_registrations(tool_dirs: Mapping[str, int], run_dirs: Mapping[str, int]) -> None:
    with _REGISTERED_OUTPUT_DIRS_LOCK:
        _REGISTERED_OUTPUT_DIRS.update(tool_dirs)
        _ACTIVE_RUN_OUTPUT_DIRS.update(run_dirs)


def is_active_run_output_dir(path: Path | str) -> bool:
    try:
        return tool_output_dir_identity(path) in _ACTIVE_RUN_OUTPUT_DIRS
    except (OSError, ValueError):
        return False


def is_tool_output_dir(path: Path, *, own_dirs: Iterable[Path | str] = ()) -> bool:
    """True for a run-output folder (``rapidtriage-run*``) or a run's own ``mobile-inner`` copy folder.

    A ``mobile-inner`` folder counts only when it is registered (:func:`register_tool_output_dir`)
    or listed in ``own_dirs`` -- never because of its marker file.
    """
    name = path.name
    if name.startswith(RUN_OUTPUT_DIR_PREFIX):
        return True
    if os.path.normcase(name) != os.path.normcase(MOBILE_INNER_DIR_NAME):
        return False
    try:
        identity = tool_output_dir_identity(path)
    except (OSError, ValueError):
        return False
    if identity in _REGISTERED_OUTPUT_DIRS:
        return True
    return any(identity == tool_output_dir_identity(own) for own in own_dirs)


def path_is_within(candidate: Path | str, root: Path | str) -> bool:
    """Whether ``candidate`` is ``root`` or below it (``normcase(realpath)``; links resolved)."""
    try:
        base = tool_output_dir_identity(root)
        target = tool_output_dir_identity(candidate)
        return os.path.commonpath([base, target]) == base
    except (OSError, ValueError):
        return False


def inner_dir_pruned_below(root: Path, inner_dir: Path) -> bool:
    """Whether ``inner_dir`` (below ``root``) sits inside a folder evidence walks of ``root`` prune."""
    try:
        relative = Path(os.path.realpath(inner_dir)).relative_to(os.path.realpath(root))
    except (OSError, ValueError):
        return False
    return _relative_has_tool_output_dir(Path(os.path.realpath(root)), relative.parts)


def _relative_has_tool_output_dir(base: Path, parts: Sequence[str]) -> bool:
    """Whether a directory component of ``base / *parts`` is a tool output folder."""
    for index, part in enumerate(parts):
        if part.startswith(RUN_OUTPUT_DIR_PREFIX):
            return True
        if os.path.normcase(part) == os.path.normcase(MOBILE_INNER_DIR_NAME) and is_tool_output_dir(
            base.joinpath(*parts[: index + 1])
        ):
            return True
    return False
