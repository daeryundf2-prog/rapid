"""What a case package holds and which names may stand in it.

``rapidcase.json`` is the first entry: the format, the version that wrote it, the case, and the path, size and SHA-256 of every other
entry. ``case.json`` has the rows of the case, ``runs/N/`` the result folder of a run and ``images/N/`` an evidence image."""

from __future__ import annotations

import os
import shutil
import threading
from collections.abc import Callable
from pathlib import Path, PurePosixPath

SUFFIX = ".rapidcase"
KIND, FORMAT = "rapidtriage-case-package", 1
MANIFEST_NAME, CASE_NAME = "rapidcase.json", "case.json"
MAX_MANIFEST_BYTES, MAX_CASE_BYTES = 1024**3, 256 * 1024**2
MAX_NAME_CHARS, MAX_PATH_CHARS = 255, 1_024
CHUNK = 1024 * 1024

Progress = Callable[[str, int, int], None]
"""``(what is done now, bytes done, bytes in all)``."""

# WHY: format: names that Windows opens as a device whatever stands behind the dot.
_DEVICES = frozenset({"con", "prn", "aux", "nul", "conin$", "conout$", "clock$", *(f"{port}{number}" for port in ("com", "lpt") for number in "0123456789¹²³")})
_FORBIDDEN = frozenset('<>:"|?*\\') | {chr(code) for code in range(32)}


class PackageError(ValueError):
    """The case file cannot be written or taken in; the text is shown to the examiner."""


class PackageStopped(Exception):
    """The examiner cancelled."""


def name_problem(name: str) -> str:
    """Why an entry with this name is not unpacked, or an empty text.

    WHY: evidence: the file comes from someone else, so a name must not reach another folder, another stream or a device."""
    if not name or len(name) > MAX_PATH_CHARS or name != str(PurePosixPath(name)):
        return "경로가 올바르지 않음"
    for part in name.split("/"):
        if part in ("", ".", "..") or len(part) > MAX_NAME_CHARS:
            return "다른 폴더를 가리키거나 너무 긴 이름"
        if _FORBIDDEN & set(part):
            return "파일 이름에 쓸 수 없는 글자"
        if part[-1] in " .":
            return "빈칸이나 점으로 끝나는 이름"
        if part.split(".")[0].rstrip().lower() in _DEVICES:
            return "Windows 장치 이름"
        try:
            part.encode("utf-8")
        except UnicodeEncodeError:
            return "글자가 깨진 이름"
    return ""


def stop_if(cancelled: threading.Event | None) -> None:
    if cancelled is not None and cancelled.is_set():
        raise PackageStopped


def long_path(path: Path) -> str:
    """``path`` for the file system. WHY: format: Windows takes paths over 260 characters only in this spelling, and evidence folders are deep."""
    return f"\\\\?\\{os.path.abspath(path)}" if os.name == "nt" else str(path)


def remove_folder(folder: Path) -> None:
    """Remove a folder that was made just now.

    WHY: evidence: files of the evidence may lie in it, so the examiner is told when something stays."""
    if not os.path.lexists(long_path(folder)):
        return
    shutil.rmtree(long_path(folder), ignore_errors=True)
    if os.path.lexists(long_path(folder)):
        raise PackageError(f"만들던 폴더를 다 지우지 못했습니다. 증거에서 나온 파일이 남아 있을 수 있으니 직접 지우세요: {folder}")


def program_database(inside: str) -> bool:
    """Whether the program itself keeps a database under this path below the folder of a run; any other one is a copy of evidence."""
    name = inside.replace("\\", "/").lower()
    return name == "search/history.sqlite" or name.rpartition("/")[2].startswith("rapidtriage-")
