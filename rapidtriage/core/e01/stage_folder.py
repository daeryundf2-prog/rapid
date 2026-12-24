"""One extraction folder holds the files of one image and partition."""

from __future__ import annotations

import itertools
from collections.abc import Mapping
from pathlib import Path

from ..extraction_failures import (
    ADS_MAP_NAME,
    LONG_PATH_MAP_NAME,
    ZERO_BYTE_LISTING_NAME,
)
from .contract import E01ExtractionError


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

    The same image goes on as before. When the image at the same path has changed, its earlier
    result is moved aside whole; the returned warning names where to. ``former_path`` is what earlier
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
    aside = next(
        path for number in itertools.count(1) if not (path := stage.with_name(f"{stage.name}-previous-{number}")).exists()
    )
    try:
        stage.rename(aside)
    except OSError as exc:
        raise E01ExtractionError(
            f"이미지가 지난 추출 뒤에 바뀌었는데 이전 결과를 옮기지 못해 추출하지 않았습니다({exc}). 다른 출력 폴더를 지정하세요: {extract_dir}"
        ) from exc
    return [f"이미지가 지난 추출 뒤에 바뀌어 처음부터 다시 추출했습니다. 이전 결과는 {aside}에 있습니다."]
