"""Resolve the run input: a folder, or an evidence image extracted first."""

from __future__ import annotations

import stat
import time
from collections.abc import Callable, Mapping
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from typing import NamedTuple

from .. import telemetry
from ..acquisition_check import CheckCancelled, check_acquisition_hash
from ..approved_inputs import FileIdentity
from ..archive_image import (
    ArchiveImageExtractionError,
    ArchiveImageExtractionResult,
    extract_archive_image_to_directory,
    is_archive_image_path,
)
from ..disk_image import (
    DiskImageExtractionError,
    DiskImageExtractionResult,
    extract_raw_image_to_directory,
    is_disc_image_path,
    is_raw_image_path,
)
from ..e01 import (
    E01ExtractionError,
    E01ExtractionResult,
    discover_e01_segments,
    e01_failure_guidance,
    extract_e01_to_directory,
    is_e01_path,
)
from ..e01_extract_engine import e01_extract_finished_props
from ..e01_native.media import contiguous_raw_parts
from ..input_root import (
    InputRoot,
    PackedInputError,
    SingleFileInputError,
    resolve_input_root,
)
from ..virtual_disk import (
    VirtualDiskExtractionError,
    VirtualDiskExtractionResult,
    extract_virtual_disk_to_directory,
    is_virtual_disk_path,
)
from .approved_image import approved_image, check_approved_root
from .profiles import RunModeError
from .progress import RunProgress

ImageExtraction = (
    E01ExtractionResult | DiskImageExtractionResult | ArchiveImageExtractionResult | VirtualDiskExtractionResult
)


class ImageMetadataOutput(NamedTuple):
    """The extraction record of an image input: its output name, audit label and file."""

    name: str
    label: str
    path: Path


_IMAGE_METADATA = {
    E01ExtractionResult: ("e01", "e01-metadata", "rapidtriage-e01.json"),
    DiskImageExtractionResult: ("disk_image", "disk-image-metadata", "rapidtriage-disk-image.json"),
    ArchiveImageExtractionResult: ("archive_image", "archive-image-metadata", "rapidtriage-archive-image.json"),
    VirtualDiskExtractionResult: ("virtual_disk", "virtual-disk-metadata", "rapidtriage-virtual-disk.json"),
}


def image_metadata_output(image_result: ImageExtraction, output_dir: Path) -> ImageMetadataOutput:
    name, label, file_name = _IMAGE_METADATA[type(image_result)]
    return ImageMetadataOutput(name, label, output_dir / file_name)


class _ImageExtractReporter:
    """Native E01 recovery progress -> the plan's image-extract task (files so far + a GB message).

    The prepare stage can run for an hour on a large image; without this the progress file (and the
    console) showed 0/0 until extraction ended. One progress write per `interval` seconds at most;
    :meth:`flush` writes the last throttled-away stats once extraction returns or fails.
    """

    def __init__(self, progress: RunProgress, *, interval: float = 1.0) -> None:
        self._progress = progress
        self._interval = interval
        self._last_write = float("-inf")
        self._pending: tuple[int, ...] | None = None

    def __call__(self, stats: Mapping[str, int]) -> None:
        self._pending = tuple(
            int(stats.get(key) or 0) for key in ("files", "bytes", "deleted_files", "truncated", "disk_space_skips")
        )
        now = time.monotonic()
        if now - self._last_write >= self._interval:
            self._last_write = now
            self.flush()

    def flush(self) -> None:
        if self._pending is None:
            return
        files, size, deleted, skipped, no_space = self._pending
        self._pending = None
        message = f"파일 {files:,}개 · {size / (1 << 30):.1f} GB 추출"
        if deleted:
            message += f" · 삭제 파일 {deleted:,}개"
        if skipped:
            message += f" · 상한 초과 {skipped:,}개 건너뜀"
        if no_space:
            message += f" · 디스크 여유 공간 부족으로 {no_space:,}개 중단"
        self._progress.task_set_message("image-extract", message, rows=files)


def image_extract_reporter(progress: RunProgress, *, interval: float = 1.0) -> _ImageExtractReporter:
    """``on_progress`` callable for native E01 extraction; call ``flush()`` when extraction ends."""
    return _ImageExtractReporter(progress, interval=interval)


def check_image_hash(
    image_result: ImageExtraction | None,
    progress: RunProgress,
    *,
    requested: bool,
    earlier: Mapping[str, object] | None,
    approved_inputs: Mapping[str, FileIdentity] | None = None,
) -> dict[str, object] | None:
    """Compare an E01 or raw image with the digests stored for it; ``None`` for other input."""
    if not isinstance(image_result, (E01ExtractionResult, DiskImageExtractionResult)):
        return None
    message = str((progress.task_record("image-extract") or {}).get("message") or "")

    def show(part: float) -> None:
        if progress.task_cancel_requested("image-extract"):
            raise CheckCancelled
        progress.task_progress("image-extract", message=f"저장된 취득 해시와 비교하려고 이미지를 읽는 중 · {part:.0%}")

    source = image_result.source_path
    is_ewf = isinstance(image_result, E01ExtractionResult)
    with approved_image(source, approved_inputs) if approved_inputs else nullcontext(source) as image:
        record = check_acquisition_hash(
            discover_e01_segments(image) if is_ewf else contiguous_raw_parts(image_result.image_paths),
            embedded=image_result.source_integrity.get("stored_acquisition_hashes") if is_ewf else None,
            is_ewf=is_ewf,
            requested=requested,
            on_progress=show,
            earlier=earlier,
        )
    progress.task_set_message("image-extract", message)
    return record


def prepare_run_input_root(
    root: InputRoot | Path,
    *,
    input_kind: str | None,
    output_dir: Path,
    e01_partition_start_sector: int | None = None,
    approved_inputs: Mapping[str, FileIdentity] | None = None,
    on_extract_progress: Callable[[Mapping[str, int]], None] | None = None,
    run_id: str | None = None,
) -> tuple[
    InputRoot,
    ImageExtraction | None,
]:
    if isinstance(root, InputRoot):
        return resolve_input_root(root, kind=input_kind), None

    root_path = Path(root).expanduser()
    if approved_inputs:
        expected = approved_inputs.get(str(root_path))
        if expected is None:
            raise OSError(f"Missing approval for run input: {root_path}")
        check_approved_root(root_path, expected)
        if stat.S_ISDIR(expected[4]):
            return resolve_input_root(root_path, kind=input_kind), None
        # The readers open the original segments by name (no private copy); every segment's
        # identity is checked against the approval before and after they run.
        with approved_image(root_path, approved_inputs) as image_path:
            prepared, result = prepare_run_input_root(
                image_path, input_kind=input_kind, output_dir=output_dir,
                e01_partition_start_sector=e01_partition_start_sector, on_extract_progress=on_extract_progress,
                run_id=run_id,
            )
            if result is None:
                raise RunModeError(f"Approved file has no image reader: {root_path}")
            # Display the examiner's approved spelling of the source.
            result = replace(result, source_path=root_path)
            return replace(prepared, source_path=str(root_path)), result

    root_path = root_path.resolve()
    if is_e01_path(root_path):
        extraction_started = time.monotonic()
        try:
            result = extract_e01_to_directory(
                root_path,
                output_dir / "_e01",
                partition_start_sector=e01_partition_start_sector,
                on_progress=on_extract_progress,
            )
        except E01ExtractionError as exc:
            guidance = e01_failure_guidance(str(exc))
            next_actions = "; ".join(str(item) for item in guidance.get("next_actions") or [])
            raise RunModeError(
                f"{guidance['title']}: {guidance['analyst_message']} "
                f"Category={guidance['category']}. Next actions: {next_actions}. Raw error: {exc}"
            ) from exc
        # WHY: event:e01.extract_finished's schema (approved-p0.json, H-B1) records engine/
        # fallback/duration of one extraction, tied to the run through ``run_id`` so TTR can split
        # by source_disk x engine.
        telemetry.record(
            "e01_extract_finished",
            e01_extract_finished_props(
                result.recovered_root_manifest, duration_ms=(time.monotonic() - extraction_started) * 1000
            ),
            run_id=run_id,
        )
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="e01-derived"), result
    if is_raw_image_path(root_path) or is_disc_image_path(root_path):
        try:
            result = extract_raw_image_to_directory(
                root_path,
                output_dir / "_disk_image",
                partition_start_sector=e01_partition_start_sector,
                on_progress=on_extract_progress,
            )
        except DiskImageExtractionError as exc:
            raise RunModeError(str(exc)) from exc
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="disk-image-derived"), result
    if is_archive_image_path(root_path):
        try:
            result = extract_archive_image_to_directory(root_path, output_dir / "_archive_image")
        except ArchiveImageExtractionError as exc:
            raise RunModeError(str(exc)) from exc
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="archive-image-derived"), result
    if is_virtual_disk_path(root_path):
        try:
            result = extract_virtual_disk_to_directory(root_path, output_dir / "_virtual_disk")
        except VirtualDiskExtractionError as exc:
            raise RunModeError(str(exc)) from exc
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="disk-image-derived"), result
    try:
        prepared = resolve_input_root(root_path, kind=input_kind)
        # WHY: evidence completeness: the stages walk folders; a report table or a database given by itself was read as an empty folder.
        if root_path.is_file():
            raise SingleFileInputError(f"증거 경로가 파일 하나입니다: {root_path.name}. 이 파일이 든 폴더를 지정하세요.")
        return prepared, None
    except (PackedInputError, SingleFileInputError) as exc:
        raise RunModeError(str(exc)) from exc
