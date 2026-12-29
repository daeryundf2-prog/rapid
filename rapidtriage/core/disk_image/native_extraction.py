"""Recovery of RAW/split images with the built-in readers, for PCs without Sleuth Kit."""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .. import e01_native
from ..e01.native_extraction import (
    native_extraction_warnings,
    native_recovered_manifest,
    native_recovery_counts,
    native_recovery_scope,
)
from ..e01.partitions import _enrich_native_partitions, mark_selected_partition
from ..e01_extract_engine import (
    E01_PYTHON_EXTRACT_ENGINE_LABEL,
    E01_RUST_EXTRACT_ENGINE_LABEL,
)
from ..e01_native import (
    DISC_FILESYSTEMS,
    WALKED_FILESYSTEMS,
    ExtractProgress,
    default_native_partition,
    identify_partition_filesystems,
    native_partition_table,
    ntfs_engine_choice,
)
from ..e01_native.extraction import check_start
from ..e01_native.media import failure_cause, with_parts_problem
from ..e01_native.partitions import (
    ENCRYPTED_GUESSES,
    cut_media_note,
    encryption_note,
    partition_at,
    select_native_partition,
)
from ..failures import incomplete_image_error
from ..image_parts import ImageParts, raw_image_parts
from .contract import DiskImageExtractionError

LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class NativeRawRecovery:
    start_sector: int
    whole_image: bool
    partition_table: list[dict[str, object]]
    recovered_manifest: dict[str, object]
    history: dict[str, object]
    recovery_scope: dict[str, object]
    warnings: tuple[str, ...]


def native_raw_filesystems(image_paths: Sequence[Path]) -> list[str]:
    """Filesystems of the image's partitions that the built-in readers can recover, by boot sector.

    ``image_paths`` are the files whose place in the image is certain (:func:`raw_image_parts`).

    Reads the partition table and one sector per partition; empty for an image they cannot open."""
    try:
        with contextlib.closing(e01_native.RawMediaHandle(*image_paths)) as handle:
            partitions, _sector_size = native_partition_table(handle)
            identify_partition_filesystems(handle, partitions)
    except OSError:
        return []
    found = [str(row["filesystem_guess"]) for row in partitions if row.get("filesystem_verified")]
    return [name for name in found if name in WALKED_FILESYSTEMS or ntfs_engine_choice()[0] is not None]


def encrypted_start(image_paths: Sequence[Path], requested_sector: int | None) -> str:
    """Why no file system of the image can be read, in Korean, when the volume to read is encrypted; ``""`` otherwise."""
    try:
        with contextlib.closing(e01_native.RawMediaHandle(*raw_image_parts(image_paths).readable)) as handle:
            partitions, _sector_size = native_partition_table(handle)
            identify_partition_filesystems(handle, partitions)
            start = select_native_partition(partitions, preferred_start_sector=requested_sector)
    except (OSError, ValueError):
        return ""
    row = partition_at(partitions, start or 0) or {}
    name = ENCRYPTED_GUESSES.get(str(row.get("filesystem_guess")))
    return encryption_note(start, name) if name else ""


def name_encrypted_volumes(image_paths: Sequence[Path], partitions: Sequence[dict[str, object]]) -> None:
    """WHY: evidence: the type in an ``mmls`` table calls an encrypted partition NTFS; its first sector says what it is."""
    found = [dict(row) for row in partitions]
    try:
        with contextlib.closing(e01_native.RawMediaHandle(*image_paths)) as handle:
            identify_partition_filesystems(handle, found)
    except (OSError, ValueError):
        return
    for row, looked_at in zip(partitions, found, strict=True):
        if looked_at.get("filesystem_guess") in ENCRYPTED_GUESSES:
            row["filesystem_guess"] = looked_at["filesystem_guess"]


def damaged_start(image_paths: Sequence[Path], requested_sector: int | None) -> e01_native.DamagedImageError | None:
    """Why no file system of the image can be read, when the first sector of the image or of the partition is empty."""
    try:
        with contextlib.closing(e01_native.RawMediaHandle(*raw_image_parts(image_paths).readable)) as handle:
            partitions, sector_size = native_partition_table(handle)
            identify_partition_filesystems(handle, partitions)
            start = select_native_partition(partitions, preferred_start_sector=requested_sector)
            check_start(handle, sector_size, start, (start or 0) * sector_size)
    except e01_native.DamagedImageError as exc:
        return exc
    except (OSError, ValueError):
        return None
    return None


def is_readable_disc(image_paths: Sequence[Path]) -> bool:
    """Whether the image is a UDF or ISO 9660 disc. Only the built-in reader sees its older states."""
    return not DISC_FILESYSTEMS.isdisjoint(native_raw_filesystems(image_paths))


def raw_image_problem(parts: ImageParts) -> str:
    """What is missing of a RAW image: files of the set, or else the end that its own partition table names."""
    if parts.problem or not parts.readable or is_readable_disc(parts.readable):
        return parts.problem
    try:
        with contextlib.closing(e01_native.RawMediaHandle(*parts.readable)) as handle:
            return cut_media_note(handle)
    except Exception:
        # WHY: evidence: the note is no condition for reading the image.
        LOGGER.warning("the stated size of %s could not be compared", parts.readable[0], exc_info=True)
        return ""


def raw_image_refusal(parts: ImageParts) -> str:
    """Why nothing can read a RAW image with these files, in Korean: its first one is missing. ``""`` for any other."""
    return "" if parts.readable else parts.problem


def is_disc_image_path(path: Path) -> bool:
    """An ``.iso`` file the built-in disc reader takes, so no archive tool is needed for it."""
    return path.suffix.lower() == ".iso" and path.is_file() and is_readable_disc([path])


def _reader_label(result: Mapping[str, Any]) -> str:
    """What read the files of an ``extract_e01_native`` result, named as for E01 images."""
    if result.get("fat_extraction"):
        return f"raw+{result['reader_tool']}"
    active = dict(result.get("extract_engine") or {}).get("active")
    label = E01_RUST_EXTRACT_ENGINE_LABEL if active == "rust" else E01_PYTHON_EXTRACT_ENGINE_LABEL
    return label.replace("pyewf+", "raw+", 1)


def recover_raw_image(
    source_path: Path,
    image_paths: Sequence[Path],
    stage: Path,
    extract_dir: Path,
    *,
    parts_problem: str,
    parts_doubt: str,
    partition_start_sector: int | None,
    on_progress: ExtractProgress | None,
) -> NativeRawRecovery:
    try:
        result = e01_native.extract_e01_native(
            source_path,
            list(image_paths),
            extract_dir,
            partition_start_sector=partition_start_sector,
            system_dir=stage / "_system",
            on_progress=on_progress,
            raw=True,
        )
    except Exception as exc:
        reason = with_parts_problem(exc, parts_problem or parts_doubt)
        error = DiskImageExtractionError(f"내장 판독기로 RAW 이미지를 추출하지 못했습니다: {reason}")
        raise incomplete_image_error(error, parts_problem) from failure_cause(exc, parts_problem)
    rows = _enrich_native_partitions(list(result["partition_table"]))
    start_sector = int(result["selected_start_sector"])
    partitions = mark_selected_partition(
        rows, start_sector, recommended_start_sector=default_native_partition(rows)
    )
    engine = _reader_label(result)
    manifest = {**native_recovered_manifest(extract_dir, result, partitions, parts_problem=parts_problem, parts_doubt=parts_doubt), "engine": engine}
    return NativeRawRecovery(
        start_sector=start_sector,
        whole_image=bool(result["selected_partition"].get("whole_media")),
        partition_table=partitions,
        recovered_manifest=manifest,
        history={
            "stage": "native-filesystem-recovery",
            "engine": engine,
            **native_recovery_counts(result["stats"]),
            "purpose": "read-only-filesystem-recovery",
            "command": [engine, *map(str, image_paths)],
            "returncode": 0,
        },
        recovery_scope=native_recovery_scope(engine),
        warnings=tuple(native_extraction_warnings(result, engine, manifest, engine_note="preferred")),
    )
