"""Why an operation failed and what to do next, in Korean: ``{code, cause, action}``.

The code comes from the exception type and the number of the layer that raised it
(Win32 ``winerror``, SQLite result code, POSIX ``errno``), never from message text,
which Windows localizes.
"""

from __future__ import annotations

import errno
import os
import sqlite3
from collections.abc import Iterable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import TypedDict, TypeVar

from .app_log import configured_log_file, log_file_path
from .collector_errors import (
    REASON_BUSY,
    REASON_LOCKED,
    REASON_PERMISSION,
    classify_collector_error,
)


class Failure(TypedDict):
    code: str
    cause: str
    action: str


DISK_FULL = "disk_full"
ACCESS_DENIED = "access_denied"
WRITE_PROTECTED = "write_protected"
DRIVE_MISSING = "drive_missing"
PATH_MISSING = "path_missing"
PATH_TOO_LONG = "path_too_long"
FILE_LOCKED = "file_locked"
MEMORY_CAP = "memory_cap"
OUT_OF_MEMORY = "out_of_memory"
DATABASE_DAMAGED = "database_damaged"
DEVICE_ERROR = "device_error"
MISSING_TOOL = "missing_tool"
INCOMPLETE_IMAGE = "incomplete_image"
NOT_AN_IMAGE = "not_an_image"
ENCRYPTED_VOLUME = "encrypted_volume"
UNSUPPORTED_FILESYSTEM = "unsupported_filesystem"
UNKNOWN = "unknown"
INTERRUPTED = "interrupted"
NOT_RECORDED = "not_recorded"
PARTIAL_RESULT = "partial_result"

_TEXT: dict[str, tuple[str, str]] = {
    DISK_FULL: (
        "저장할 드라이브의 남은 공간이 부족합니다.",
        "불필요한 파일을 지우거나 여유 공간이 있는 드라이브로 출력 폴더를 바꾼 뒤 다시 실행하세요. "
        "멈춘 처리 작업은 공간을 비운 뒤 ‘이어서 실행’을 누르면 끝난 단계는 다시 하지 않습니다.",
    ),
    ACCESS_DENIED: (
        "파일이나 폴더에 접근할 권한이 없습니다.",
        "출력 폴더를 쓰기 권한이 있는 위치로 바꾸거나, 원본을 읽는 중이었다면 관리자 권한으로 다시 실행하세요.",
    ),
    WRITE_PROTECTED: (
        "쓰기가 금지된 저장 매체에 저장하려고 했습니다.",
        "쓰기 방지 장치에 연결된 매체에는 저장할 수 없습니다. 출력 폴더를 다른 드라이브로 지정하세요.",
    ),
    DRIVE_MISSING: (
        "드라이브나 네트워크 폴더를 찾을 수 없습니다. 연결이 끊겼을 수 있습니다.",
        "외장 드라이브의 케이블과 드라이브 문자, 네트워크 연결을 확인한 뒤 다시 실행하세요.",
    ),
    PATH_MISSING: (
        "필요한 파일이나 폴더를 찾지 못했습니다.",
        "입력 경로와 출력 폴더가 옮겨지거나 지워지지 않았는지 확인한 뒤 다시 실행하세요.",
    ),
    PATH_TOO_LONG: (
        "파일 경로가 너무 길어 운영체제가 처리하지 못했습니다.",
        "출력 폴더를 C:\\Rapid처럼 짧은 경로로 바꾸거나, 원본 폴더가 깊다면 더 짧은 경로로 옮기세요. "
        "Windows라면 긴 경로 지원을 켠 뒤 다시 실행하세요.",
    ),
    FILE_LOCKED: (
        "다른 프로그램이 파일을 사용하고 있습니다.",
        "파일을 연 프로그램(엑셀, 백신, 동기화 프로그램, 다른 RapidTriage 창 등)을 닫은 뒤 다시 실행하세요.",
    ),
    MEMORY_CAP: (
        "처리 작업이 설정된 메모리 상한에 도달해 중단되었습니다.",
        "다른 프로그램을 닫고, 처리 범위를 줄이거나 메모리 상한(--memory-cap-bytes)을 늘린 뒤 다시 실행하세요.",
    ),
    OUT_OF_MEMORY: (
        "PC의 메모리가 부족합니다.",
        "다른 프로그램을 닫거나 처리 범위를 줄인 뒤 다시 실행하세요.",
    ),
    DATABASE_DAMAGED: (
        "데이터베이스 파일이 손상되었거나 데이터베이스 형식이 아닙니다.",
        "RapidTriage가 만든 케이스 DB라면 백업본으로 되돌리거나 처리 작업을 새 출력 폴더에서 다시 실행하세요. "
        "손상된 파일은 지우지 말고 보관하세요.",
    ),
    DEVICE_ERROR: (
        "저장 장치에서 읽거나 쓰는 중 오류가 났습니다.",
        "케이블과 연결 상태를 확인하세요. 같은 오류가 되풀이되면 매체가 손상되었을 수 있으니 먼저 이미지를 뜬 뒤 분석하세요.",
    ),
    INCOMPLETE_IMAGE: (
        "증거 이미지의 조각이 빠졌거나 잘려 있어 이미지 안의 파일을 읽지 못했습니다.",
        "이미지의 조각(E01, E02 … 또는 001, 002 …)이 모두 같은 폴더에 있는지, 조각마다 크기나 해시가 취득 기록과 같은지 확인하세요. "
        "온전한 조각을 모두 둔 뒤 새로 처리하세요. 어느 조각인지는 ‘오류 코드’에 있습니다.",
    ),
    NOT_AN_IMAGE: (
        "고른 파일의 내용이 E01 이미지가 아닙니다. 비어 있거나, 다른 파일의 확장자가 E01로 바뀐 것일 수 있습니다.",
        "취득 기록에 있는 이미지 이름과 크기를 확인하고, 이미지의 첫 조각(.E01)을 다시 고르세요.",
    ),
    ENCRYPTED_VOLUME: (
        "증거 이미지의 파티션이 암호화되어 있어 파일을 읽지 못했습니다.",
        "복구 키나 암호로 잠금을 푼 상태에서 다른 도구로 읽기 전용으로 마운트하거나 파일을 내보낸 뒤, 그 폴더를 처리하세요. "
        "잠금을 푼 도구와 키를 얻은 경위를 기록해 두세요. 어느 파티션인지는 ‘오류 코드’에 있습니다.",
    ),
    UNSUPPORTED_FILESYSTEM: (
        "증거 이미지의 파티션이 이 프로그램이 읽지 못하는 형식입니다. 읽을 수 있는 형식은 NTFS, FAT, exFAT, UDF, ISO 9660입니다.",
        "다른 포렌식 도구로 읽기 전용으로 마운트하거나 파일을 내보낸 뒤, 그 폴더를 처리하세요. "
        "이미지에 읽을 수 있는 다른 파티션이 있으면 ‘오류 코드’에 시작 섹터가 있습니다.",
    ),
    INTERRUPTED: (
        "처리하는 동안 RapidTriage가 꺼지거나 다시 시작되어 중단되었습니다.",
        "‘이어서 실행’을 누르면 끝난 단계는 다시 하지 않고 남은 단계부터 처리합니다.",
    ),
    NOT_RECORDED: (
        "실패한 원인이 이 처리 작업에 기록되어 있지 않습니다.",
        "‘처음부터 다시’로 다시 실행하세요. 또 실패하면 그때는 원인이 기록됩니다.",
    ),
}

_WINERROR_CODES = {
    **dict.fromkeys((39, 112, 1295), DISK_FULL),
    19: WRITE_PROTECTED,
    **dict.fromkeys((15, 20, 21, 53, 55, 59, 64, 67, 433, 1006, 1167, 1231, 1232), DRIVE_MISSING),
    **dict.fromkeys((111, 206), PATH_TOO_LONG),
    **dict.fromkeys((8, 14, 1455), OUT_OF_MEMORY),
    **dict.fromkeys((23, 483, 1117), DEVICE_ERROR),
}
_ERRNO_CODES = {
    errno.ENOSPC: DISK_FULL,
    getattr(errno, "EDQUOT", errno.ENOSPC): DISK_FULL,
    errno.EROFS: WRITE_PROTECTED,
    errno.ENODEV: DRIVE_MISSING,
    errno.ENXIO: DRIVE_MISSING,
    errno.ENAMETOOLONG: PATH_TOO_LONG,
    errno.ENOMEM: OUT_OF_MEMORY,
    errno.EIO: DEVICE_ERROR,
}
_SQLITE_CODES = {7: OUT_OF_MEMORY, 8: ACCESS_DENIED, 10: DEVICE_ERROR, 11: DATABASE_DAMAGED, 13: DISK_FULL, 26: DATABASE_DAMAGED}
_REASON_CODES = {REASON_LOCKED: FILE_LOCKED, REASON_BUSY: FILE_LOCKED, REASON_PERMISSION: ACCESS_DENIED}
_WINDOWS_MAX_PATH = 260
_PARTIAL_NAMES_MAX = 3
IMAGE_SPACE_SHORT = "디스크 여유 공간 부족으로"
"""In the message of the image extraction task when the output drive could not take every file."""
UNREAD_PARTITION = "처리하지 않은 파티션이 있음"
"""Reason of the image extraction task when another large partition of the evidence image was left out."""
IMAGE_DAMAGED = "이미지에 손상되었거나 만들 때 읽지 못한 부분이 있음"
"""Reason of the image extraction task when the evidence image holds zeros that the disk did not."""
_LOST_RESULTS = {
    "image-extract": "이미지의 파일 일부가 분석되지 않았거나 내용이 틀릴 수 있습니다",
    "persist": "검색이 색인 없이 제한된 범위만 찾습니다",
    "timeline": "타임라인에 빠진 사건이 있습니다",
    "indicators": "지표 목록이 없거나 일부만 있습니다",
    "docs": "문서 본문 검색 결과가 없거나 일부만 있습니다",
    "files": "파일 목록이 없거나 일부만 있습니다",
    "carve": "복구 후보가 없거나 일부만 있습니다",
    "triage-flags": "특이사항 표시가 없거나 일부만 있습니다",
    "derived": "통합 보기가 비어 있거나 일부만 있습니다",
}
_CONTEXT_CODES = frozenset({DISK_FULL, WRITE_PROTECTED, DRIVE_MISSING, DEVICE_ERROR, OUT_OF_MEMORY, MEMORY_CAP})

ErrorT = TypeVar("ErrorT", bound=BaseException)


def missing_tools_error(exc: ErrorT, tools: Iterable[str]) -> ErrorT:
    """``exc`` marked as raised because the external programs ``tools`` are not installed."""
    exc.missing_tools = tuple(tools)
    return exc


def image_error(exc: ErrorT, code: str) -> ErrorT:
    """``exc`` marked as raised because of what the evidence image is: a code of this module, ``""`` for no such reason."""
    exc.image_condition = code
    return exc


def incomplete_image_error(exc: ErrorT, problem: str) -> ErrorT:
    """``exc`` for an evidence image of which ``problem`` says that a part is missing or cut."""
    return image_error(exc, INCOMPLETE_IMAGE if problem else "")


def _raised_by_subprocess(exc: BaseException) -> bool:
    trace = exc.__traceback__
    while trace is not None and trace.tb_next is not None:
        trace = trace.tb_next
    return trace is not None and trace.tb_frame.f_globals.get("__name__") == "subprocess"


def _missing_path_code(exc: OSError) -> str:
    if _raised_by_subprocess(exc):
        return MISSING_TOOL
    name = exc.filename
    if not isinstance(name, (str, bytes, os.PathLike)):
        return PATH_MISSING
    path = os.path.abspath(os.fsdecode(name))
    if os.name == "nt" and len(path) >= _WINDOWS_MAX_PATH and not path.startswith("\\\\?\\"):
        return PATH_TOO_LONG
    anchor = Path(path).anchor
    return DRIVE_MISSING if anchor and not os.path.exists(anchor) else PATH_MISSING


def is_path_too_long(exc: OSError) -> bool:
    """Whether the system refused ``exc``'s path for its length (ENAMETOOLONG, Windows MAX_PATH)."""
    return _os_error_code(exc) == PATH_TOO_LONG


def _os_error_code(exc: OSError) -> str | None:
    code = _WINERROR_CODES.get(getattr(exc, "winerror", None)) or _ERRNO_CODES.get(exc.errno)
    if code is not None:
        return code
    if isinstance(exc, FileNotFoundError):
        return _missing_path_code(exc)
    return _REASON_CODES.get(classify_collector_error(exc))


def _failure_code(exc: BaseException) -> str | None:
    if getattr(exc, "code", None) == "memory-cap":
        return MEMORY_CAP
    if isinstance(exc, MemoryError):
        return OUT_OF_MEMORY
    if getattr(exc, "space_reserve_reached", False):
        return DISK_FULL
    if getattr(exc, "missing_tools", None) or isinstance(exc, ImportError):
        return MISSING_TOOL
    if isinstance(exc, sqlite3.Error):
        number = getattr(exc, "sqlite_errorcode", None)
        if number is None:
            return DATABASE_DAMAGED if type(exc) is sqlite3.DatabaseError else None
        return _SQLITE_CODES.get(number & 0xFF) or _REASON_CODES.get(classify_collector_error(exc))
    return _os_error_code(exc) if isinstance(exc, OSError) else None


def _chain(exc: BaseException) -> Iterator[tuple[BaseException, bool]]:
    """``exc`` and what caused it; ``True`` for one that was only being handled when the next was raised."""
    seen: set[int] = set()
    current: BaseException | None = exc
    implicit = False
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        yield current, implicit
        if current.__cause__ is not None:
            current = current.__cause__
        else:
            current = None if current.__suppress_context__ else current.__context__
            implicit = True


def failure_text(failure: Failure) -> str:
    """The two lines a console shows for ``failure``."""
    return f"원인: {failure['cause']}\n조치: {failure['action']}"


def known_failure(code: str) -> Failure:
    """The cause and action of a condition known without an exception."""
    cause, action = _TEXT[code]
    return Failure(code=code, cause=cause, action=action)


def _lost_result(task: Mapping[str, object]) -> str:
    """What the results lack because ``task`` did not run to its end."""
    known = _LOST_RESULTS.get(str(task.get("id")))
    if known is not None:
        return known
    return "이 단계의 흔적이 일부만 있습니다" if task.get("status") == "partial" else "이 단계의 흔적이 결과에 없습니다"


def partial_result_failure(tasks: Sequence[Mapping[str, object]]) -> Failure:
    """Which ``tasks`` of a finished run did not run to their end, what the results lack, and what to do."""
    message = next((str(task.get("message") or "") for task in tasks if task.get("id") == "image-extract"), "")
    if IMAGE_SPACE_SHORT in message:
        return Failure(
            code=PARTIAL_RESULT,
            cause=f"저장할 드라이브의 남은 공간이 모자라 증거 이미지의 파일을 일부만 꺼내 분석했습니다({message}).",
            action="공간을 비우거나 다른 드라이브를 출력 폴더로 정해 같은 증거를 새로 처리하세요. "
            "그 전에는 찾는 자료가 증거에 없다고 판단하지 마세요.",
        )
    damaged_image = "증거 이미지에 손상되었거나 만들 때 읽지 못한 부분이 있어, 그 자리에 있던 내용이 결과에 빠졌을 수 있습니다."
    image_tasks = [task for task in tasks if task.get("reason") == IMAGE_DAMAGED]
    if tasks and len(image_tasks) == len(tasks):
        return Failure(
            code=PARTIAL_RESULT,
            cause=damaged_image,
            action="처리 화면의 ‘처리 문제’에서 해당 섹터 수와 파일을 확인하세요. 온전한 이미지를 다시 구할 수 있으면 그 이미지로 새로 처리하세요. "
            "그 전에는 찾는 자료가 증거에 없다고 판단하지 마세요.",
        )
    partition_action = (
        "처리 화면의 ‘처리 문제’에서 어느 파티션인지 확인하고, 접수 화면의 ‘증거 소스’에서 그 파티션에 [이 파티션 처리]가 있으면 누르세요. 없으면 다른 도구로 내보낸 폴더를 처리하세요. "
        "그 전에는 찾는 자료가 증거에 없다고 판단하지 마세요."
    )
    other_partition = "증거 이미지에 처리하지 않은 파티션이 있어, 그 안의 파일과 기록이 이 결과에 없습니다."
    partition_tasks = [task for task in tasks if task.get("reason") == UNREAD_PARTITION]
    if tasks and len(partition_tasks) == len(tasks):
        return Failure(code=PARTIAL_RESULT, cause=other_partition, action=partition_action)
    # WHY: provenance: such an image was read to its end; what it lacks is damaged in the evidence.
    tasks = [task for task in tasks if task not in image_tasks and task not in partition_tasks]
    names = ", ".join(f"‘{task.get('label') or task.get('id')}’" for task in tasks[:_PARTIAL_NAMES_MAX])
    if len(tasks) > _PARTIAL_NAMES_MAX:
        names += f" 외 {len(tasks) - _PARTIAL_NAMES_MAX}개"
    lost = {_lost_result(task) for task in tasks}
    ended = "가 실패해" if tasks and all(task.get("status") == "failed" for task in tasks) else "를 끝까지 처리하지 못해"
    cause = (
        f"{names} 단계{ended} {lost.pop() if len(lost) == 1 else '이 단계들의 결과가 없거나 일부만 있습니다'}."
        if tasks
        else "일부 단계를 끝까지 처리하지 못해 결과가 일부만 있습니다."
    )
    if image_tasks:
        cause += f" {damaged_image}"
    if partition_tasks:
        cause += f" {other_partition}"
    if tasks and all(task.get("requested_by") for task in tasks):
        action = "사용자가 멈춘 단계입니다. 그 결과가 필요하면 같은 증거로 처리 작업을 추가하세요."
    else:
        action = (
            "처리 화면의 ‘처리 문제’에서 파일과 이유를 확인하세요. 권한이나 다른 프로그램 때문에 열지 못한 파일은 그 이유를 없앤 뒤 같은 증거로 처리 작업을 추가하세요. "
            "손상된 파일은 다시 처리해도 결과가 같으니, 온전한 원본을 구할 수 있을 때 그것으로 처리하세요. "
            "그 전에는 이 단계의 흔적이 없다고 판단하지 마세요."
        )
    return Failure(code=PARTIAL_RESULT, cause=cause, action=action)


READ_IN_PART = Failure(
    code=PARTIAL_RESULT,
    cause="모든 단계를 실행했지만 읽지 못한 폴더나 파일이 있어 결과가 일부만 있습니다.",
    action="처리 화면의 ‘처리 문제’에서 어느 파일인지와 이유를 확인하세요. 그 전에는 거기에 있던 기록이 없다고 판단하지 마세요.",
)


def explain_failure(exc: BaseException) -> Failure:
    """The Korean cause and next action for ``exc``.

    An error that was only being handled when ``exc`` was raised (a missing file with a fallback, say)
    explains it only for conditions no code treats as normal: a full disk, a lost drive, no memory.
    """
    for error, implicit in _chain(exc):
        code = _failure_code(error)
        if code is None or (implicit and code not in _CONTEXT_CODES):
            continue
        if code == MISSING_TOOL:
            tools = getattr(error, "missing_tools", None) or [getattr(error, "name", None)]
            names = ", ".join(str(tool) for tool in tools if tool)
            return Failure(
                code=code,
                cause=f"필요한 외부 프로그램이나 구성 요소가 설치되어 있지 않습니다{f': {names}' if names else ''}.",
                action="rapidtriage doctor로 빠진 항목과 설치 방법을 확인하세요. "
                "디스크 이미지라면 다른 도구로 읽기 전용 마운트하거나 추출한 폴더를 입력으로 지정할 수도 있습니다.",
            )
        return known_failure(code)
    if condition := next((code for error, _implicit in _chain(exc) if (code := getattr(error, "image_condition", ""))), ""):
        return known_failure(condition)
    log_path = configured_log_file() or log_file_path()
    return Failure(
        code=UNKNOWN,
        cause="원인을 자동으로 구분하지 못한 오류입니다.",
        action=f"로그 파일({log_path})에서 자세한 내용을 확인하세요. "
        "해결되지 않으면 콘솔의 ‘지원 파일 받기’나 'rapidtriage support-bundle --output 파일.zip'으로 지원 묶음을 만들어 문의하세요.",
    )
