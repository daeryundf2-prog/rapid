"""Whether the bytes of a carving source are allocated, as far as the extraction says so."""

from __future__ import annotations

import json
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from ..e01_native.output_names import DELETED_SWEEP_DIR
from ..extraction_failures import load_extraction_inode_index
from ..extraction_failures.sidecars import extraction_stage_for_root
from ..extraction_failures.stage_files import (
    E01_STAGE_STATUS_NAME,
    EXTRACTION_INODE_MAP_NAME,
    normalize_relative_key,
)
from ..url_carving import source_kind

ALLOCATED, DELETED, UNKNOWN = "allocated", "deleted", "unknown"
UNALLOCATED_CANDIDATE = "unallocated-candidate"
_NATIVE_MOUNT_STRATEGY = "python-native-ewf"


def source_deletion_state(path: Path, root: Path) -> str:
    """State of a match in ``path`` below ``root``: that of the file it lies in, or of a dump of free space."""
    if source_kind(path) == "unallocated":
        return UNALLOCATED_CANDIDATE
    try:
        relative = path.relative_to(root)
    except ValueError:
        return UNKNOWN
    if relative.parts[:1] == (DELETED_SWEEP_DIR,):
        return DELETED
    stage = extraction_stage_for_root(root)
    if stage is None:
        return UNKNOWN
    status = stage / E01_STAGE_STATUS_NAME
    if _native_tree(status, _modified(status)):
        return ALLOCATED
    allocated = _allocated_files(root, _modified(stage / EXTRACTION_INODE_MAP_NAME))
    return ALLOCATED if normalize_relative_key(relative.as_posix()) in allocated else UNKNOWN


def _modified(path: Path) -> int:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return 0


@lru_cache(maxsize=1)
def _native_tree(status: Path, _version: int) -> bool:
    """The native walk writes allocated files only, deleted records go to their own folder."""
    try:
        payload = json.loads(status.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return isinstance(payload, Mapping) and payload.get("mount_strategy") == _NATIVE_MOUNT_STRATEGY


@lru_cache(maxsize=1)
def _allocated_files(root: Path, _version: int) -> frozenset[str]:
    """Files the extraction matched with an allocated name of ``fls``; tsk_recover -e writes deleted ones beside them."""
    return frozenset(load_extraction_inode_index(root))
