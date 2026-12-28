"""``ntfs-meta`` options and input checks: image, raw $MFT, raw $LogFile, sibling $LogFile / $Boot."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from pydantic import Field

from ....core.ntfs_logfile import is_logfile
from ..analyses import RunScope
from .base import _Options

# --- NTFS metadata ------------------------------------------------------------------

# Fallback FILE record size when the MFT header does not state one.
MFT_RECORD_SIZE = 1024
MFT_RECORD_SIZES = (1024, 2048, 4096)
MFT_RECORD_SIZE_PROBE_BYTES = 64 * 1024
# Names an extracted $LogFile may carry next to a raw $MFT input (auto-detected).
LOGFILE_SIBLING_NAMES = ("$LogFile", "LogFile.bin", "LogFile")
# R6 S2: names an extracted $Boot may carry next to a raw $MFT input (auto-detected).
BOOT_SIBLING_NAMES = ("$Boot", "Boot.bin", "$Boot.bin")


class NtfsMetaOptions(_Options):
    partition_start_sector: int | None = Field(None, ge=0)
    full_journal: bool = False
    parse: bool = True
    image_path: str | None = None
    # ``image``: extract $MFT/$UsnJrnl with Sleuth Kit; ``mft``: ``image_path``
    # is an already-extracted raw $MFT parsed directly (no Sleuth Kit). Omitted
    # (``None``): detected -- a file whose offset 0 holds a FILE record header
    # with a 1024/2048/4096 allocated size that divides the file size is a $MFT.
    # The stored options always carry the resolved value.
    source: Literal["image", "mft", "logfile"] | None = None
    """``logfile``: ``image_path`` is an already-extracted $LogFile without its $MFT."""
    # R3 §3.3: $SI/$FN timestamp-mismatch rows and $LogFile transaction rows.
    timestamp_mismatch: bool = True
    logfile: bool = True
    # Already-extracted $LogFile (``source="mft"``); a sibling of the $MFT named
    # ``$LogFile`` / ``LogFile.bin`` is picked up when omitted.
    logfile_path: str | None = None
    """The input itself (``source="logfile"``) when no ``image_path`` is given and the run's own source is a folder."""
    # R6 S2: already-extracted $Boot (``source="mft"``); a sibling of the $MFT named
    # ``$Boot`` / ``Boot.bin`` / ``$Boot.bin`` is picked up when omitted.
    boot_path: str | None = None


def raw_mft_record_size(path: Path) -> int | None:
    """Record size when ``path`` looks like a raw $MFT (FILE header at offset 0, size a multiple of it)."""
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            head = handle.read(0x20)
    except OSError:
        return None
    if len(head) < 0x20 or head[:4] != b"FILE":
        return None
    allocated = int.from_bytes(head[0x1C:0x20], "little")
    if allocated not in MFT_RECORD_SIZES or size <= 0 or size % allocated:
        return None
    return allocated


def raw_logfile(path: Path) -> bool:
    """Whether ``path`` is an extracted $LogFile: by its first pages, or by its name when they are damaged."""
    try:
        return is_logfile(path) or path.name.lower() == LOGFILE_SIBLING_NAMES[0].lower()
    except OSError:
        return False


def prepare_ntfs_meta(options: NtfsMetaOptions, scope: RunScope) -> dict[str, object]:
    payload = options.model_dump()
    if options.image_path:
        image = scope.resolve_input_path(options.image_path, label="디스크 이미지")
        if not image.is_file():
            raise HTTPException(
                status_code=400,
                detail=f"지정한 image_path가 파일이 아닙니다: {image}. 디스크 이미지(E01/raw) 또는 추출한 $MFT, $LogFile 파일을 지정하세요",
            )
    else:
        image = scope.source_path()
        if options.logfile_path and (image is None or not image.is_file()):
            image = scope.resolve_input_path(options.logfile_path, label="$LogFile")
            if not image.is_file():
                raise HTTPException(status_code=400, detail=f"지정한 logfile_path가 파일이 아닙니다: {image}")
            options = options.model_copy(update={"source": "logfile"})
        if image is None or not image.is_file():
            raise HTTPException(
                status_code=400,
                detail=(
                    "NTFS 메타 분석에는 디스크 이미지(E01/raw) 또는 추출한 $MFT, $LogFile 파일이 필요합니다. "
                    f"이 처리 작업의 소스는 파일이 아닙니다: {image}. image_path 옵션으로 파일을 지정하세요"
                ),
            )
    detected = raw_mft_record_size(image) is not None
    if options.source == "mft" and not detected:
        raise HTTPException(
            status_code=400,
            detail=(
                f"$MFT 파일로 읽을 수 없습니다: {image}. 오프셋 0에 FILE 레코드 서명이 없거나 "
                "파일 크기가 레코드 크기(1024/2048/4096바이트)의 배수가 아닙니다"
            ),
        )
    if options.source == "logfile" and not raw_logfile(image):
        raise HTTPException(status_code=400, detail=f"$LogFile로 읽을 수 없습니다: {image}. 재시작 페이지 서명(RSTR)이 없습니다")
    payload["image_path"] = str(image)
    payload["source"] = options.source or ("mft" if detected else "logfile" if raw_logfile(image) else "image")
    if payload["source"] == "logfile":
        payload["logfile_path"], payload["logfile"] = str(image), True
    elif options.logfile_path:
        logfile = scope.resolve_input_path(options.logfile_path, label="$LogFile")
        if not logfile.is_file():
            raise HTTPException(status_code=400, detail=f"지정한 logfile_path가 파일이 아닙니다: {logfile}")
        payload["logfile_path"] = str(logfile)
    elif options.logfile and payload["source"] == "mft":
        payload["logfile_path"] = _sibling_logfile(image, scope)
    if options.boot_path:
        boot = scope.resolve_input_path(options.boot_path, label="$Boot")
        if not boot.is_file():
            raise HTTPException(status_code=400, detail=f"지정한 boot_path가 파일이 아닙니다: {boot}")
        payload["boot_path"] = str(boot)
    elif payload["source"] in ("mft", "logfile"):
        payload["boot_path"] = _sibling_logfile(image, scope, names=BOOT_SIBLING_NAMES, label="$Boot")
    return payload


def _sibling_boot_check(boot_path: Path, mft_path: Path) -> tuple[str, str]:
    """``(verdict, reason)`` of ``boot_path`` against the raw ``$MFT`` ``mft_path``
    (``core.ntfs_unalloc.boot_mft_consistency``; ``"mismatch"`` = skip the $Boot)."""
    from ....core.ntfs_unalloc import boot_mft_consistency

    record_size = raw_mft_record_size(mft_path)
    if record_size is None:
        return "unverified", "$MFT 레코드 크기를 읽지 못해 $Boot와 같은 볼륨인지 확인하지 못했습니다"
    try:
        with boot_path.open("rb") as handle:
            boot = handle.read(512)
        with mft_path.open("rb") as handle:
            head = handle.read(record_size)
    except OSError as exc:
        return "mismatch", f"$Boot·$MFT를 읽지 못했습니다: {exc}"
    return boot_mft_consistency(boot, head, record_size)


def _sibling_logfile(
    mft: Path, scope: RunScope, *, names: tuple[str, ...] = LOGFILE_SIBLING_NAMES, label: str = "$LogFile"
) -> str | None:
    """An extracted $LogFile (or ``names``: $Boot) next to a raw $MFT input (same allowed roots), else ``None``."""
    for name in names:
        candidate = mft.parent / name
        if not candidate.is_file():
            continue
        try:
            return str(scope.resolve_input_path(str(candidate), label=label))
        except HTTPException:
            return None
    return None


def mft_record_size(mft_path: Path) -> int:
    """FILE record size from the first aligned record header (allocated size at 0x1C), else 1024."""
    with mft_path.open("rb") as handle:
        head = handle.read(MFT_RECORD_SIZE_PROBE_BYTES)
    offset = head.find(b"FILE")
    while 0 <= offset and offset + 0x20 <= len(head):
        if offset % 512 == 0:
            allocated = int.from_bytes(head[offset + 0x1C : offset + 0x20], "little")
            if allocated in MFT_RECORD_SIZES and offset % allocated == 0:
                return allocated
        offset = head.find(b"FILE", offset + 1)
    return MFT_RECORD_SIZE
