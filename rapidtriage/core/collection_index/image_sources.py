"""The E01 images that back files listed only in an extraction catalog."""

from __future__ import annotations

import os
from pathlib import Path

# WHY: a catalog-only file's bytes are read from the E01 image, not a real path under root, so
# the run must record which image/partition offset to read: {realpath(CollectionIndex root):
# (segments, partition_offset, partition_size)}, registered once per run by e01.py.
_E01_IMAGE_SOURCES: dict[str, tuple[list[str], int, int]] = {}


def e01_image_sources() -> dict[str, tuple[list[str], int, int]]:
    """Every registered E01 image source, for a collection worker process."""
    return dict(_E01_IMAGE_SOURCES)


def restore_e01_image_sources(sources: dict[str, tuple[list[str], int, int]]) -> None:
    _E01_IMAGE_SOURCES.update(sources)


def register_e01_image_source(root: Path, *, segments: list, partition_offset: int, partition_size: int) -> None:
    """Record where a catalog-only file under ``root`` (a run's stage directory, the parent of
    ``fs/``) reads its full bytes from on demand. A no-op to call when selective extraction never
    ran: nothing looks this registry up unless a catalog row has no real backing file."""
    _E01_IMAGE_SOURCES[os.path.realpath(root)] = (
        [str(path) for path in segments], int(partition_offset), int(partition_size),
    )


def _load_extract_module():
    from ..e01_extract_engine import load_extract_extension

    return load_extract_extension()
