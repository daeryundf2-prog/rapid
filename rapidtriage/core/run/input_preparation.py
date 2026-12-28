"""Resolve the run input: a folder, or an evidence image extracted first."""

from __future__ import annotations

import itertools
import stat
import time
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import NamedTuple

from .. import telemetry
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
    e01_failure_guidance,
    extract_e01_to_directory,
    is_e01_path,
)
from ..e01.checkpoint import SLEUTH_KIT, load_e01_stage_checkpoint, recorded_tool
from ..e01.contract import E01_STAGE_CHECKPOINT_NAME
from ..e01_extract_engine import e01_extract_finished_props
from ..e01_native import DamagedImageError
from ..e01_native.media import later_part_refusal
from ..extraction_failures.stage_files import RAW_IMAGE_STAGE_STATUS_NAME
from ..failures import (
    DISK_FULL,
    IMAGE_SPACE_SHORT,
    explain_failure,
    failure_text,
)
from ..input_root import InputRoot, resolve_input_root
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
            message += f" · {IMAGE_SPACE_SHORT} {no_space:,}개 중단"
        self._progress.task_set_message("image-extract", message, rows=files)


def image_extract_reporter(progress: RunProgress, *, interval: float = 1.0) -> _ImageExtractReporter:
    """``on_progress`` callable for native E01 extraction; call ``flush()`` when extraction ends."""
    return _ImageExtractReporter(progress, interval=interval)


_FILE_READERS = (is_e01_path, is_raw_image_path, is_disc_image_path, is_archive_image_path, is_virtual_disk_path)


_FIRST_PARTS = (".E01", ".Ex01", ".001")


def refuse_unreadable_file(path: Path) -> None:
    """Refuse a single file that no reader opens: its run would end with 0 files, which reads as evidence without data."""
    if path.is_file() and not any(reads(path) for reads in _FILE_READERS):
        first = next((beside for end in _FIRST_PARTS if (beside := path.with_suffix(end)).is_file()), None)
        if first is not None:
            raise RunModeError(f"바로 처리할 수 없는 파일입니다: {path}. 나뉜 이미지의 뒷부분이면 첫 파일 {first.name}을 지정하세요.")
        raise RunModeError(
            f"바로 처리할 수 없는 형식의 파일입니다: {path}. "
            "디스크 이미지인데 확장자가 다르면 사본의 확장자를 .dd나 .E01로 바꾸고, 압축 파일이면 새 폴더에 풀고, "
            "그 밖의 파일이면 그 파일이 든 폴더를 지정하세요."
        )


def _damaged_image_error(exc: BaseException) -> RunModeError | None:
    """Why the files of an image cannot be listed when its own first places are damaged: no tool is missing then."""
    cause: BaseException | None = exc
    while cause is not None:
        if isinstance(cause, DamagedImageError):
            return RunModeError(
                f"{cause} 이 이미지는 처리하지 못했습니다. 증거에 파일이 없다는 뜻이 아닙니다. "
                "이미지의 해시를 확인하고, 온전한 이미지를 다시 구할 수 있으면 그것으로 처리하세요."
            )
        cause = cause.__cause__
    return None


def set_unproven_copy_aside(output_dir: Path) -> None:
    """Before a run that reads an image whose state cannot be told from the start: move away what the Sleuth Kit took out before.

    WHY: evidence: the extraction would use those files again when only the size and time of the image are the same."""
    for name, record in (("_e01", E01_STAGE_CHECKPOINT_NAME), ("_disk_image", RAW_IMAGE_STAGE_STATUS_NAME), ("_virtual_disk/raw-extract", RAW_IMAGE_STAGE_STATUS_NAME)):
        stage = output_dir / name
        if recorded_tool(load_e01_stage_checkpoint(stage / record)) != SLEUTH_KIT:
            continue
        aside = next(path for number in itertools.count(1) if not (path := stage.with_name(f"{stage.name}-previous-{number}")).exists())
        try:
            stage.rename(aside)
        except OSError as exc:
            raise RunModeError(
                f"앞에서 이미지에서 꺼낸 폴더를 옮기지 못해 처리하지 않았습니다({exc}). 폴더를 사용 중인 프로그램을 닫거나 다른 출력 폴더를 지정하세요: {stage}"
            ) from exc


def prepare_run_input_root(
    root: InputRoot | Path,
    *,
    input_kind: str | None,
    output_dir: Path,
    e01_partition_start_sector: int | None = None,
    approved_inputs: Mapping[str, FileIdentity] | None = None,
    on_extract_progress: Callable[[Mapping[str, int]], None] | None = None,
    run_id: str | None = None,
    source_state: str = "",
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
                run_id=run_id, source_state=source_state,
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
                source_state=source_state,
            )
        except E01ExtractionError as exc:
            failure = explain_failure(exc)
            if failure["code"] == DISK_FULL:
                raise RunModeError(failure_text(failure)) from exc
            if damaged := _damaged_image_error(exc):
                raise damaged from exc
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
                source_state=source_state,
            )
        except DiskImageExtractionError as exc:
            raise _damaged_image_error(exc) or RunModeError(str(exc)) from exc
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="disk-image-derived"), result
    if is_archive_image_path(root_path):
        try:
            result = extract_archive_image_to_directory(root_path, output_dir / "_archive_image")
        except ArchiveImageExtractionError as exc:
            raise RunModeError(str(exc)) from exc
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="archive-image-derived"), result
    if is_virtual_disk_path(root_path):
        try:
            result = extract_virtual_disk_to_directory(
                root_path,
                output_dir / "_virtual_disk",
                partition_start_sector=e01_partition_start_sector,
                on_progress=on_extract_progress,
                source_state=source_state,
            )
        except VirtualDiskExtractionError as exc:
            raise _damaged_image_error(exc) or RunModeError(str(exc)) from exc
        return InputRoot(source_path=str(root_path), root_path=result.extract_dir, kind="disk-image-derived"), result
    if root_path.is_file() and (refusal := later_part_refusal(root_path)):
        raise RunModeError(refusal)
    return resolve_input_root(root_path, kind=input_kind), None
