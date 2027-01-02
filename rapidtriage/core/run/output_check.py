"""Whether a run can write its results into an output folder: placement, earlier results, write access, free space."""

from __future__ import annotations

import errno
import os
import shutil
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TypeVar

from ..disk_image import is_raw_image_path
from ..e01 import discover_e01_segments, is_e01_path
from ..e01_lazy import (
    lazy_materialization_choice,
    on_demand_asked,
    reading_images_on_demand,
)
from ..e01_native.limits import native_min_free_bytes
from ..e01_native.media import NativeImageError, open_image_media
from ..evidence import discover_raw_parts_for_guidance
from ..local_paths import path_within
from ..run_summary_file import received_case_sha256
from ..write_probe import probe_write
from .output_claim import other_evidence_problem

OK = "ok"
WARN = "warn"
BLOCK = "block"

CHECK_TIMEOUT_SECONDS = 20.0
"""A disconnected network drive answers after minutes, not with an error; a sleeping USB disk needs some seconds."""
SIZE_WALK_SECONDS = 2.0
MIN_FREE_BYTES = 2 * 1024**3
FOLDER_FREE_RATIO = 0.02
"""A folder run writes result files only: 1.34 GB of rows for 242 GB of source in
docs/field-report-windows-c-drive-2026-11-28.md (0.6 %), plus the case DB and search index."""
# WHY: an image run also copies the files of the evidence into the output folder. Public images measured 2026-12-26: LoneWolf
# (12.6 GiB of E01, 46.8 GiB of results, 38.0 of them copies) and the NIST data leakage PC (7.3 GiB, 27.4 GiB, 21.4 of
# them copies, from a disk of 20 GiB). E01 is compressed, so the file is the smaller measure; the disk inside is the limit.
E01_OUTPUT_RATIO = 4.0
MEDIA_OUTPUT_RATIO = 1.5
# WHY: an on-demand run fills files of the evidence for a while and gives them back. Its results with the most it had filled
# at once, measured 2026-12-27: 8.0 GB for the NIST data leakage PC (7.8 GB of E01, a disk of 21 GB).
ON_DEMAND_E01_RATIO = 1.5
ON_DEMAND_MEDIA_RATIO = 0.6
_WINDOWS_NAME_CHARACTERS = frozenset('<>:"|?*')

T = TypeVar("T")


class OutputCheckTimeout(OSError):
    """The drive did not answer in time."""


@dataclass(frozen=True)
class OutputCheck:
    output_dir: str
    free_bytes: int | None
    total_bytes: int | None
    writable: bool
    level: str
    message: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def blocked(output_dir: Path | str, message: str) -> OutputCheck:
    return OutputCheck(str(output_dir), None, None, False, BLOCK, message)


def with_deadline(work: Callable[[], T], seconds: float = CHECK_TIMEOUT_SECONDS) -> T:
    """``work()``, or :class:`OutputCheckTimeout` when a drive keeps it waiting."""
    results: list[T] = []
    errors: list[BaseException] = []

    def target() -> None:
        try:
            results.append(work())
        except BaseException as exc:
            errors.append(exc)

    worker = threading.Thread(target=target, name="rapidtriage-output-check", daemon=True)
    worker.start()
    worker.join(seconds)
    if errors:
        raise errors[0]
    if not results:
        raise OutputCheckTimeout("드라이브가 응답하지 않습니다")
    return results[0]


def evidence_size_bytes(path: Path) -> int:
    """Bytes of the file evidence ``path``: a split EWF or raw image counts every segment, as its hash does."""
    if is_e01_path(path):
        parts = discover_e01_segments(path)
    elif is_raw_image_path(path):
        parts = discover_raw_parts_for_guidance(path)
    else:
        parts = [path]
    return sum(part.stat().st_size for part in parts)


def _folder_size_bytes(root: Path) -> int:
    """Bytes below ``root``; a lower bound when the tree takes longer than ``SIZE_WALK_SECONDS``."""
    if os.path.ismount(root):
        return shutil.disk_usage(root).used
    deadline = time.monotonic() + SIZE_WALK_SECONDS
    total = 0
    pending = [str(root)]
    while pending and time.monotonic() < deadline:
        try:
            with os.scandir(pending.pop()) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(entry.path)
                    else:
                        total += entry.stat(follow_symlinks=False).st_size
        except OSError:
            continue
    return total


def _wanted_free_bytes(source: Path, *, copies: bool) -> int:
    try:
        if source.is_dir():
            return max(MIN_FREE_BYTES, int(_folder_size_bytes(source) * FOLDER_FREE_RATIO))
        return max(MIN_FREE_BYTES, _reserved_free_bytes(source) + _image_output_bytes(source, copies=copies))
    except OSError:
        return MIN_FREE_BYTES


def _copy_reason(source: Path, folder: Path) -> str:
    """Why a run into ``folder`` copies the files out of the image ``source``; empty when it reads them where they are."""
    if not is_e01_path(source) and not is_raw_image_path(source):
        return ""
    on_demand, reason = lazy_materialization_choice(folder / "rapidtriage-output-check")
    return "" if on_demand else reason


def _image_output_bytes(source: Path, *, copies: bool) -> int:
    """What the results of the image ``source`` take at most, as far as its size says."""
    size = evidence_size_bytes(source)
    if not copies and (is_e01_path(source) or is_raw_image_path(source)):
        return int(size * (ON_DEMAND_E01_RATIO if is_e01_path(source) else ON_DEMAND_MEDIA_RATIO))
    if not is_e01_path(source):
        return int(size * MEDIA_OUTPUT_RATIO)
    try:
        with open_image_media(source) as (handle, _kind):
            media = int(handle.get_media_size())
    except NativeImageError:
        return int(size * E01_OUTPUT_RATIO)
    return int(min(size * E01_OUTPUT_RATIO, media * MEDIA_OUTPUT_RATIO))


def _reserved_free_bytes(source: Path) -> int:
    """What the reader of an image leaves free on the output drive: it takes nothing out of the image below that."""
    return native_min_free_bytes() if is_e01_path(source) or is_raw_image_path(source) else 0


def size_text(size: int) -> str:
    return f"{size / 1024**3:,.1f} GB" if size >= 1024**3 else f"{size / 1024**2:,.0f} MB"


def _placement_problem(source: Path, output_dir: Path, *, allow_in_evidence: bool, read_only: bool) -> str | None:
    if not source.is_dir() or not path_within(str(output_dir), str(source)):
        return None
    if read_only:
        return (
            f"읽기 전용 실행의 출력 폴더가 증거 폴더 안에 있습니다: {output_dir} (증거: {source}). "
            "증거 밖의 폴더나 다른 드라이브를 출력 폴더로 지정하세요."
        )
    if allow_in_evidence:
        return None
    return (
        f"출력 폴더가 증거 폴더 안에 있습니다: {output_dir} (증거: {source}). 결과를 쓰면 증거가 바뀌므로 실행하지 않습니다. "
        "증거 밖의 폴더나 다른 드라이브를 출력 폴더로 지정하세요."
    )


def _existing_folder(output_dir: Path) -> tuple[Path | None, str | None]:
    """The nearest existing folder at or above ``output_dir``, or why the folder cannot be made."""
    current = output_dir
    while not os.path.lexists(current):
        if os.name == "nt" and _WINDOWS_NAME_CHARACTERS.intersection(current.name):
            return None, f"출력 폴더 이름에 쓸 수 없는 문자가 있습니다: {current.name}. 다른 이름을 지정하세요."
        if current.parent == current:
            return None, f"출력 드라이브를 찾을 수 없습니다: {current}. 드라이브 연결을 확인하거나 다른 폴더를 지정하세요."
        current = current.parent
    if not current.is_dir():
        return None, f"출력 경로에 폴더가 아닌 파일이 있습니다: {current}. 다른 폴더를 지정하세요."
    return current, None


def _write_problem(folder: Path) -> str | None:
    """Create and remove a folder with one small file in ``folder``."""
    try:
        probe_write(folder)
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            return f"출력 드라이브에 남은 공간이 없습니다: {folder}. 공간을 비우거나 다른 드라이브를 지정하세요."
        if getattr(exc, "winerror", None) == 206:
            return f"출력 폴더의 경로가 너무 길어 결과를 저장할 수 없습니다: {folder}. 경로가 짧은 폴더를 지정하세요."
        return (
            f"출력 폴더에 쓸 수 없습니다: {folder} (원인: {exc.strerror or exc}). "
            "쓰기 권한과 쓰기 방지 설정을 확인하거나 다른 폴더를 지정하세요."
        )
    return None


def check_run_output(
    source: Path,
    output_dir: Path,
    *,
    allow_in_evidence: bool = False,
    read_only: bool = False,
    read_image_on_demand: bool = False,
    measure_space: bool = True,
    place: str | None = None,
    fingerprint_root: Path | None = None,
) -> OutputCheck:
    """Check the folder a run of ``source`` would write to; nothing is left behind and nothing is written in evidence.

    At run start (``measure_space=False``), require the evidence comparison to finish and skip
    the free-space estimate. ``place`` names the folder when its own name is not known yet.
    """

    def check() -> OutputCheck:
        if received_case_sha256(output_dir):
            # WHY: evidence: a run into it would read records that someone else wrote as its own, and its results would be taken for theirs.
            return blocked(output_dir, f"다른 PC에서 받은 처리 결과가 있는 폴더입니다: {output_dir}. 이 폴더에서는 처리하거나 이어서 실행할 수 없습니다. 다른 폴더를 지정하세요.")
        problem = _placement_problem(source, output_dir, allow_in_evidence=allow_in_evidence, read_only=read_only)
        if problem is not None:
            return blocked(output_dir, problem)
        notes: list[str] = []
        problem = other_evidence_problem(source, output_dir, notes, fingerprint_root=fingerprint_root)
        if problem is not None:
            return blocked(output_dir, problem)
        if notes:
            return OutputCheck(str(output_dir), None, None, False, WARN if measure_space else BLOCK, " ".join(notes))
        if source.is_file() and path_within(str(output_dir), str(source.parent)):
            notes.append("증거 이미지가 있는 폴더 안입니다. 증거 디스크에 쓰지 않도록 다른 폴더를 권합니다.")
        folder, problem = _existing_folder(output_dir)
        if folder is None:
            return blocked(output_dir, str(problem))
        usage = shutil.disk_usage(folder)
        problem = _write_problem(folder)
        if problem is not None:
            return OutputCheck(str(output_dir), usage.free, usage.total, False, BLOCK, problem)
        saved_to = f"{place or output_dir}에 저장합니다."
        with reading_images_on_demand(read_image_on_demand):
            copy_reason = _copy_reason(source, folder) if measure_space else ""
            refused = copy_reason if on_demand_asked() else ""
        if refused:
            notes.append(
                "이 폴더에서는 이미지 안의 파일을 모두 결과 폴더로 꺼내 처리하므로 공간이 더 필요합니다 "
                f"(까닭: {refused}). NTFS로 포맷한 드라이브의 폴더를 고르면 꺼내지 않고 처리합니다."
            )
        wanted = _wanted_free_bytes(source, copies=bool(copy_reason)) if measure_space else 0
        reserved = _reserved_free_bytes(source) if measure_space else 0
        if reserved and usage.free <= reserved:
            return OutputCheck(
                str(output_dir), usage.free, usage.total, True, BLOCK,
                f"출력 드라이브의 남은 공간이 부족해 이미지 안의 파일을 꺼낼 수 없습니다: {size_text(usage.free)} 남음, "
                f"{size_text(wanted)} 이상 필요. 공간을 비우거나 다른 드라이브의 폴더를 지정하세요.",
            )
        if usage.free < wanted:
            return OutputCheck(
                str(output_dir), usage.free, usage.total, True, WARN,
                f"{saved_to} 출력 드라이브의 남은 공간이 부족할 수 있습니다: {size_text(usage.free)} 남음, {size_text(wanted)} 이상 권장. "
                + " ".join(["공간을 비우거나 다른 드라이브를 지정하세요.", *notes]),
            )
        return OutputCheck(
            str(output_dir), usage.free, usage.total, True, WARN if notes else OK,
            " ".join([*notes, f"{saved_to} 남은 공간 {size_text(usage.free)}{f', 권장 {size_text(wanted)} 이상' if wanted else ''}."]),
        )

    try:
        return with_deadline(check)
    except OutputCheckTimeout:
        return blocked(
            output_dir,
            f"출력 드라이브가 응답하지 않습니다: {output_dir}. 네트워크 드라이브 연결을 확인하거나 이 PC의 다른 폴더를 지정하세요.",
        )
    except (OSError, ValueError) as exc:
        return blocked(output_dir, f"출력 폴더를 확인할 수 없습니다: {output_dir} (원인: {exc}). 다른 폴더를 지정하세요.")
