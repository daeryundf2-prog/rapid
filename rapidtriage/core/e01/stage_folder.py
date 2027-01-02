"""One extraction folder holds the files of one image and partition."""

from __future__ import annotations

import itertools
import os
import shutil
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import TypeVar

from ..e01_extract_engine import E01_CATALOG_FILE_NAME
from ..e01_lazy import (
    FILLED_FILE_NAME,
    PLAN_FILE_NAME,
    SERVER_LOG_NAME,
    STATS_FILE_NAME,
    prepared_the_other_way,
    stop_lazy_tree,
)
from ..extraction_failures import (
    ADS_MAP_NAME,
    LONG_PATH_MAP_NAME,
    NATIVE_ADS_SOURCE_ID,
    ZERO_BYTE_LISTING_NAME,
)
from ..extraction_failures.fat_listing import FAT_ENTRY_LOG_NAME, SYSTEM_DIR_NAME
from ..extraction_failures.stage_files import (
    ADS_DIR_NAME,
    EXTRACTION_FAILURES_NAME,
    EXTRACTION_INODE_MAP_NAME,
    FLS_LISTING_NAME,
    GAP_RECOVERY_SUMMARY_NAME,
    LONG_PATH_DIR_NAME,
    extended_length_path,
)
from ..extraction_failures.stored_times import FAT_TIMES_NAME
from ..json_stream import read_member
from .checkpoint import BUILT_IN_READER, SLEUTH_KIT, TOOL_UNKNOWN, recorded_tool
from .contract import E01ExtractionError, mapping_or_empty
from .partitions import default_mmls_partition

_BUILT_IN_RECORDS = (E01_CATALOG_FILE_NAME, PLAN_FILE_NAME, STATS_FILE_NAME, SERVER_LOG_NAME, FILLED_FILE_NAME)
# WHY: they describe the evidence copies of the folder, whichever tool wrote both, so they go where the copies go.
_STAGE_RECORDS = (
    SYSTEM_DIR_NAME, ADS_MAP_NAME, ADS_DIR_NAME, LONG_PATH_MAP_NAME, LONG_PATH_DIR_NAME, ZERO_BYTE_LISTING_NAME,
    EXTRACTION_FAILURES_NAME, EXTRACTION_INODE_MAP_NAME, FLS_LISTING_NAME, GAP_RECOVERY_SUMMARY_NAME, FAT_TIMES_NAME,
    *_BUILT_IN_RECORDS,
)
_SET_ASIDE_NAMES = {BUILT_IN_READER: "native-partial", TOOL_UNKNOWN: "earlier-partial"}
_Prepared = TypeVar("_Prepared")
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
) -> list[str]:
    """Refuse a folder that holds another image's files, before anything is written into it.

    The same image goes on as before. When the files of the image differ from the record, or an older
    record cannot tell, the earlier result is moved aside whole; the returned warning names where to. ``former_path`` is what earlier
    versions recorded as the path of this image.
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
    if earlier == current:
        return []
    reason = (
        "이전 버전의 기록으로는 지난 추출 뒤에 이미지가 그대로인지 확인할 수 없어"
        if earlier[0].get("path") != current[0].get("path") or "evidence_state" not in earlier[0]
        else "이미지 파일의 구성, 크기, 수정 시각이나 변경 기록이 지난 추출 때와 달라"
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


def prepared_the_chosen_way(
    stage: Path, extract_dir: Path, checkpoint: Mapping[str, object], source_signature: Mapping[str, object], sector: int | None,
    prepare: Callable[[], _Prepared],
) -> _Prepared | None:
    """What ``prepare`` makes in an empty ``stage`` when a run that replaces another was asked to read the same partition the other way;
    ``None`` when nothing has to change. What the earlier run prepared goes only when the new one is there, and comes back otherwise."""
    if (
        not checkpoint.get("completed") or checkpoint.get("source_signature") != dict(source_signature)
        or checkpoint.get("requested_start_sector") != sector
        or not prepared_the_other_way(extract_dir, mapping_or_empty(mapping_or_empty(checkpoint, "recovered_root_manifest"), "e01_materialization"))
    ):
        return None
    stop_lazy_tree(extract_dir)
    former = next(path for number in itertools.count(1) if not (path := stage.with_name(f"{stage.name}-replaced-{number}")).exists())
    try:
        stage.rename(former)
    except OSError as exc:
        raise E01ExtractionError(
            f"이미지의 파일을 읽는 방식이 앞 처리와 달라 앞 처리의 준비 자료를 옮기려 했지만 옮기지 못했습니다({exc.strerror or exc}): {stage}. "
            "이 결과를 보고 있는 다른 Rapid이나 프로그램을 닫고 다시 하세요."
        ) from exc
    try:
        prepared = prepare()
    except BaseException:
        stop_lazy_tree(extract_dir)
        if stage.exists():
            shutil.rmtree(extended_length_path(stage))
        former.rename(stage)
        raise
    try:
        shutil.rmtree(extended_length_path(former))
    except OSError as exc:
        kept = f"앞 처리가 이미지에서 준비한 자료를 다 지우지 못했습니다({exc.strerror or exc}). 직접 지워도 됩니다: {former}"
        return replace(prepared, warnings=(*prepared.warnings, kept))
    return prepared


def stage_listing(stage: Path, extract_dir: Path, *, checkpoint_name: str) -> frozenset[tuple[str, int, int]]:
    """Path, time and size of every file below ``extract_dir``, in ``stage`` and in its ``_system``, without the stage
    checkpoint: a built-in attempt that wrote anything, in whatever folder of the evidence, changes it."""
    rows: set[tuple[str, int, int]] = set()

    def add(folder: str | Path, *, deep: bool) -> None:
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        if deep:
                            add(entry.path, deep=True)
                    elif not entry.name.startswith(checkpoint_name):
                        status = entry.stat(follow_symlinks=False)
                        rows.add((entry.path, status.st_mtime_ns, status.st_size))
        except OSError:
            # WHY: a folder that cannot be listed before and after the attempt says nothing about new evidence copies.
            return

    add(extended_length_path(extract_dir), deep=True)
    add(stage, deep=False)
    add(stage / SYSTEM_DIR_NAME, deep=False)
    return frozenset(rows)


def _unfinished_set_aside(stage: Path) -> tuple[Path, str] | None:
    """A set-aside folder whose move an earlier run did not finish, and the tool its files are of."""
    for tool, name in _SET_ASIDE_NAMES.items():
        for path in sorted(stage.glob(f"{name}-*")):
            if (path / _SET_ASIDE_PENDING).exists():
                return path, tool
    return None


def earlier_output(stage: Path, extract_dir: Path, checkpoint: Mapping[str, object]) -> str:
    """The tool whose files must leave ``extract_dir`` before Sleuth Kit writes there; ``""`` for its own, or for none.

    The stage record decides. ``TOOL_UNKNOWN``: it names no tool, or it names Sleuth Kit although records only the
    built-in readers write lie beside it (an earlier version let both write into one folder). The names in the tree
    say nothing: both write deleted files to ``_deleted_mft``.
    """
    unfinished = _unfinished_set_aside(stage)
    if unfinished is not None:
        return unfinished[1]
    built_in_records = _has_built_in_records(stage)
    if not built_in_records and not holds_extracted_files(stage, extract_dir):
        return ""
    tool = recorded_tool(checkpoint)
    if tool == SLEUTH_KIT:
        return TOOL_UNKNOWN if built_in_records else ""
    return tool


def _has_built_in_records(stage: Path) -> bool:
    return (
        any((stage / name).exists() for name in _BUILT_IN_RECORDS)
        or any((stage / SYSTEM_DIR_NAME / name).exists() for name in (FAT_ENTRY_LOG_NAME, "MFT.bin"))
        or _built_in_ads_map(stage / ADS_MAP_NAME)
    )


def _built_in_ads_map(path: Path) -> bool:
    if not path.is_file():
        return False
    try:
        return read_member(path, "source_id") == NATIVE_ADS_SOURCE_ID
    except (OSError, ValueError, KeyError):
        return False


def set_aside_earlier_output(stage: Path, extract_dir: Path, tool: str) -> list[str]:
    """Move the files of ``tool`` in ``extract_dir``, and the stage records about them, to a new folder in ``stage``.

    Called before Sleuth Kit writes into ``extract_dir``: files and records of two tools would be read as one tree.
    A move an earlier run did not finish is completed in the same folder. The returned warning names where they went.
    """
    unfinished = _unfinished_set_aside(stage)
    moving = [stage / name for name in _STAGE_RECORDS if (stage / name).exists()]
    if extract_dir.is_dir() and next(extract_dir.iterdir(), None) is not None:
        moving.insert(0, extract_dir)
    if not moving and unfinished is None:
        return []
    stop_lazy_tree(extract_dir)
    whose = "내장 판독기가 추출한" if tool == BUILT_IN_READER else "어느 도구가 추출했는지 기록으로 알 수 없는 이전"
    try:
        if unfinished is not None:
            aside = unfinished[0]
        else:
            name = _SET_ASIDE_NAMES[tool]
            aside = next(path for number in itertools.count(1) if not (path := stage / f"{name}-{number}").exists())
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
            f"{whose} 파일을 옮기지 못해 외부 도구로 추출하지 않았습니다({exc}). 다른 출력 폴더를 지정하세요: {extract_dir}"
        ) from exc
    extract_dir.mkdir(exist_ok=True)
    return [f"{whose} 파일은 외부 도구의 결과와 섞이지 않도록 {aside}에 옮기고 외부 도구로 처음부터 다시 추출했습니다."]
