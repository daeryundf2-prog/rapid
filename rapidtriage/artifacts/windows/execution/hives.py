"""Opening native registry hives for the execution decoders."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from pathlib import Path

from ....core.models import ArtifactRecord
from ..registry_engine import with_registry_engine_fields

# ---------------------------------------------------------------------------
# Structural decoders over the native hive walk (no scan/cell/row caps; only
# live keys are read, so deleted cells no longer inflate or duplicate rows).
# ---------------------------------------------------------------------------


def native_hive_from(blob_or_path: object) -> object:
    from ..registry import NativeRegistryHive

    if isinstance(blob_or_path, Path):
        return NativeRegistryHive.open(blob_or_path)
    if isinstance(blob_or_path, (bytes, bytearray)):
        return NativeRegistryHive.from_bytes(bytes(blob_or_path))
    return blob_or_path


def with_hive_engine(path: Path, build: Callable[..., Iterable[ArtifactRecord]]) -> Iterator[ArtifactRecord]:
    """``build(path, hive=...)`` over the hive file ``path`` opened once; each row carries the registry
    engine that read the hive (``native_registry_engine*``, none when Python runs as requested). A file
    that is not a regf hive is built as before (``build(path)``: no engine read it)."""
    hive = native_hive_from(path)
    if hive is None:
        yield from build(path)
        return
    try:
        yield from with_registry_engine_fields(build(path, hive=hive), hive.engine_status)  # type: ignore[attr-defined]
    finally:
        hive.close()  # type: ignore[attr-defined]


def native_control_sets(hive: object) -> list[object]:
    root = hive.root  # type: ignore[attr-defined]
    if root is None:
        return []
    return [key for key in hive.subkeys(root) if str(key.name).lower().startswith("controlset")]  # type: ignore[attr-defined]
