"""One extraction folder holds the files of one image and partition."""

from __future__ import annotations

import itertools
import os
from collections.abc import Mapping
from pathlib import Path

from ..e01_extract_engine import E01_CATALOG_FILE_NAME
from ..e01_lazy import PLAN_FILE_NAME, SERVER_LOG_NAME, STATS_FILE_NAME, stop_lazy_tree
from ..e01_native.output_names import DELETED_SWEEP_DIR
from ..extraction_failures import (
    ADS_MAP_NAME,
    LONG_PATH_MAP_NAME,
    NATIVE_ADS_SOURCE_ID,
    ZERO_BYTE_LISTING_NAME,
)
from ..extraction_failures.fat_listing import FAT_ENTRY_LOG_NAME, SYSTEM_DIR_NAME
from ..extraction_failures.stage_files import ADS_DIR_NAME
from ..json_stream import read_member
from .contract import E01ExtractionError
from .partitions import default_mmls_partition

_NATIVE_ONLY_STAGE_RECORDS = (E01_CATALOG_FILE_NAME, PLAN_FILE_NAME, STATS_FILE_NAME, SERVER_LOG_NAME)
# WHY: Sleuth Kit's gap stage writes the ADS map and stream copies too, so only the map's source_id marks them as
# built-in evidence copies; they still go with the built-in records whenever those are moved.
_NATIVE_STAGE_RECORDS = (SYSTEM_DIR_NAME, ADS_MAP_NAME, ADS_DIR_NAME, *_NATIVE_ONLY_STAGE_RECORDS)
_NATIVE_SYSTEM_RECORDS = (FAT_ENTRY_LOG_NAME, "MFT.bin")
_SET_ASIDE_PENDING = ".rapidtriage-set-aside-pending"


def _image_files(signature: object) -> list[Mapping[str, object]]:
    """``path``, ``size`` and ``mtime_ns`` of the image's files, from an E01 or a RAW source signature."""
    if not isinstance(signature, Mapping):
        return []
    rows = signature.get("segments") or signature.get("parts")
    return [row for row in rows if isinstance(row, Mapping)] if isinstance(rows, list) else []


class OtherPartitionError(E01ExtractionError):
    """The folder holds the files of another partition of the image."""


def _refusal(found: str, extract_dir: Path) -> str:
    return (
        f"출력 폴더에 {found} 이미 있어 추출하지 않았습니다. 두 증거의 파일이 한 결과에 섞이기 때문입니다. "
        f"기존 결과는 그대로 있습니다. 비어 있는 다른 출력 폴더를 지정하세요: {extract_dir}"
    )


def holds_extracted_files(stage: Path, extract_dir: Path) -> bool:
    """Whether an earlier extraction left files, or files known from a listing only, in ``stage``."""
    if extract_dir.is_dir() and next(extract_dir.iterdir(), None) is not None:
        return True
    return any((stage / name).is_file() for name in (ADS_MAP_NAME, LONG_PATH_MAP_NAME, ZERO_BYTE_LISTING_NAME))


def refuse_other_partition(extract_dir: Path, earlier_sector: int | None, start_sector: int | None) -> None:
    """Refuse to extract ``start_sector`` over the files of ``earlier_sector`` (``None``: the folder holds none).

    Called when the partition is known: without an examiner's choice the engines can pick different ones.
    """
    if earlier_sector is not None and earlier_sector != (start_sector or 0):
        found = f"이 이미지의 다른 파티션(시작 섹터 {earlier_sector})에서 추출한 파일이"
        raise OtherPartitionError(_refusal(found, extract_dir))


def refuse_former_default(
    extract_dir: Path, checkpoint: Mapping[str, object], requested_sector: int | None, selected: object
) -> None:
    """Refuse to go on with a partition only an earlier version took for a request that named none (an EFI partition)."""
    table = checkpoint.get("partition_table")
    if requested_sector is None and isinstance(table, list) and table:
        refuse_other_partition(extract_dir, int(str(selected or 0)), default_mmls_partition(table))


def claim_extraction_folder(
    stage: Path,
    extract_dir: Path,
    checkpoint: Mapping[str, object],
    source_signature: Mapping[str, object],
    *,
    other_partition: bool = False,
    former_path: Path | None = None,
    stale_reason: str = "",
) -> list[str]:
    """Refuse a folder that holds another image's files, before anything is written into it.

    The same image goes on as before. When the files of the image differ from the record, or an older
    record cannot tell, the earlier result is moved aside whole; the returned warning names where to. ``former_path`` is what earlier
    versions recorded as the path of this image. ``stale_reason`` (Korean, ending "...어") moves the earlier result
    of the same image aside too: the caller knows it was made wrongly.
    """
    if not holds_extracted_files(stage, extract_dir):
        return []
    earlier, current = _image_files(checkpoint.get("source_signature")), _image_files(source_signature)
    if not earlier:
        found = "어느 이미지의 것인지 기록이 없는 파일이"
    elif earlier[0].get("path") not in (current[0].get("path"), str(former_path)):
        found = f"다른 이미지({earlier[0].get('path')})에서 추출한 파일이"
    elif other_partition:
        found = "이 이미지의 다른 파티션에서 추출한 파일이"
    else:
        found = ""
    if found:
        raise E01ExtractionError(_refusal(found, extract_dir))
    if earlier == current and not stale_reason:
        return []
    reason = stale_reason or (
        "이전 버전의 기록으로는 지난 추출 뒤에 이미지가 그대로인지 확인할 수 없어"
        if earlier[0].get("path") != current[0].get("path")
        else "이미지 파일의 구성, 크기나 수정 시각이 지난 추출 때와 달라"
    )
    aside = next(
        path for number in itertools.count(1) if not (path := stage.with_name(f"{stage.name}-previous-{number}")).exists()
    )
    try:
        stage.rename(aside)
    except OSError as exc:
        raise E01ExtractionError(
            f"{reason} 이전 결과를 옮기려 했지만 옮기지 못해 추출하지 않았습니다({exc}). 다른 출력 폴더를 지정하세요: {extract_dir}"
        ) from exc
    return [f"{reason} 처음부터 다시 추출했습니다. 이전 결과는 {aside}에 있습니다."]


def stage_listing(stage: Path, extract_dir: Path, *, checkpoint_name: str) -> frozenset[tuple[str, int, int]]:
    """Files ``(path, mtime, size)`` and non-empty folders ``(path, mtime, -1)`` at the top of ``extract_dir``,
    ``stage`` and its ``_system``, without the stage checkpoint: a built-in attempt that wrote anything changes it."""
    rows: set[tuple[str, int, int]] = set()
    for folder in (extract_dir, stage, stage / SYSTEM_DIR_NAME):
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    if entry.name.startswith(checkpoint_name):
                        continue
                    status = entry.stat(follow_symlinks=False)
                    if not entry.is_dir(follow_symlinks=False):
                        rows.add((entry.path, status.st_mtime_ns, status.st_size))
                    elif next(Path(entry.path).iterdir(), None) is not None:
                        rows.add((entry.path, status.st_mtime_ns, -1))
        except OSError:
            continue
    return frozenset(rows)


def _unfinished_set_aside(stage: Path) -> Path | None:
    """A ``native-partial-<n>`` folder whose move an earlier run did not finish."""
    return next((path for path in sorted(stage.glob("native-partial-*")) if (path / _SET_ASIDE_PENDING).exists()), None)


def native_output_on_disk(stage: Path, extract_dir: Path) -> bool:
    """Whether ``stage`` holds files only the built-in readers write, or a move of them that did not finish.

    Sleuth Kit writes none of these: the deleted-record sweep folder (``_deleted_mft/``) or tagged names
    (``~mft<n>``) at the top of ``extract_dir``, the FAT entry log or the MFT copy in ``_system``, the E01 catalog,
    the list of reused deleted files, the on-demand tree records and an ADS map whose ``source_id`` is the built-in one.
    """
    if _unfinished_set_aside(stage) is not None:
        return True
    if any((stage / name).exists() for name in _NATIVE_ONLY_STAGE_RECORDS):
        return True
    if any((stage / SYSTEM_DIR_NAME / name).exists() for name in _NATIVE_SYSTEM_RECORDS):
        return True
    if _native_ads_map(stage / ADS_MAP_NAME):
        return True
    if not extract_dir.is_dir():
        return False
    with os.scandir(extract_dir) as entries:
        return any(entry.name == DELETED_SWEEP_DIR or "~mft" in entry.name for entry in entries)


def _native_ads_map(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        return read_member(path, "source_id") == NATIVE_ADS_SOURCE_ID
    except (OSError, ValueError):
        return False


def set_aside_native_output(stage: Path, extract_dir: Path) -> list[str]:
    """Move what the built-in readers left for ``extract_dir`` to ``native-partial-<n>`` in ``stage``.

    Called before Sleuth Kit writes into ``extract_dir``. The built-in readers name deleted files differently
    (``_deleted_mft/``, ``~mft<n>``) and keep the entry log of lost FAT files, a catalog and on-demand tree records
    beside the folder; left in place, all would be read as part of the Sleuth Kit tree. A move an earlier run did not
    finish is completed in the same folder. The returned warning names where they went.
    """
    aside = _unfinished_set_aside(stage)
    moving = [stage / name for name in _NATIVE_STAGE_RECORDS if (stage / name).exists()]
    if extract_dir.is_dir() and next(extract_dir.iterdir(), None) is not None:
        moving.insert(0, extract_dir)
    if not moving and aside is None:
        return []
    stop_lazy_tree(extract_dir)
    try:
        if aside is None:
            aside = next(path for number in itertools.count(1) if not (path := stage / f"native-partial-{number}").exists())
            aside.mkdir()
            (aside / _SET_ASIDE_PENDING).write_bytes(b"")
        for path in moving:
            path.rename(next(
                target for number in itertools.count(1)
                if not (target := aside / (path.name if number == 1 else f"{path.name}-{number}")).exists()
            ))
        (aside / _SET_ASIDE_PENDING).unlink()
    except OSError as exc:
        raise E01ExtractionError(
            f"내장 판독기가 추출한 파일을 옮기지 못해 외부 도구로 추출하지 않았습니다({exc}). "
            f"다른 출력 폴더를 지정하세요: {extract_dir}"
        ) from exc
    extract_dir.mkdir(exist_ok=True)
    return [f"내장 판독기가 추출한 파일은 외부 도구의 결과와 섞이지 않도록 {aside}에 옮기고 외부 도구로 처음부터 다시 추출했습니다."]
