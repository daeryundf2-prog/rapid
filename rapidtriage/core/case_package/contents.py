"""What a case package holds and which names may stand in it.

``rapidcase.json`` is the first entry: the format, the version that wrote it, the case, and the path, size, SHA-256 and time of every
other entry. ``case.json`` has the rows of the case, ``runs/N/`` the result folder of a run and ``images/N/`` the files of an evidence
image. Nothing else stands in it."""

from __future__ import annotations

import errno
import os
import re
import shutil
import threading
from collections.abc import Callable, Iterable
from pathlib import Path, PurePosixPath

from ..e01_lazy import (
    FILLED_FILE_NAME,
    PLAN_FILE_NAME,
    SERVER_LOG_NAME,
    STAGE_FOLDERS,
    STATS_FILE_NAME,
)
from ..evidence_text import plain_text
from ..run.output_claim import RUN_LOCK_NAME
from ..run_summary_file import RECEIVED_FILES_NAME, RECEIVED_NAME
from ..sqlite_files import SIDECAR_SUFFIXES

SUFFIX = ".rapidcase"
# WHY: format: 2 holds a search index that 0.2.3 refuses; the number makes that version ask for an update. Format 1 is still read.
KIND, FORMAT = "rapidtriage-case-package", 2
MANIFEST_NAME, CASE_NAME = "rapidcase.json", "case.json"
MAX_CASE_BYTES = 64 * 1024**2
# WHY: format: the list of files grows with the files of the ZIP, and everything else in the manifest stays below this size.
_MAX_HEAD_BYTES, _LISTED_BYTES = 8 * 1024**2, 200
MAX_LEFT_OUT = 1_000
MAX_NAME_CHARS, MAX_PATH_CHARS = 255, 1_024
CHUNK = 1024 * 1024

Progress = Callable[[str, int, int], None]
"""``(what is done now, bytes done, bytes in all)``."""

# WHY: format: names that Windows opens as a device whatever stands behind the dot.
_DEVICES = frozenset({"con", "prn", "aux", "nul", "conin$", "conout$", "clock$", *(f"{port}{number}" for port in ("com", "lpt") for number in "0123456789¹²³")})
_PLACE = re.compile(r"case\.json|runs/[1-9][0-9]{0,8}/.+|images/[1-9][0-9]{0,8}/[^/]+", re.DOTALL)
_FORBIDDEN = frozenset('<>:"|?*\\') | {chr(code) for code in range(32)}


class PackageError(ValueError):
    """The case file cannot be written or taken in; the text is shown to the examiner."""


class PackageStopped(Exception):
    """The examiner cancelled."""


def os_problem(exc: BaseException) -> str:
    """Why a file could not be read or written, in words of the examiner."""
    code = getattr(exc, "errno", None)
    if code in (errno.ENOSPC, errno.EDQUOT if hasattr(errno, "EDQUOT") else errno.ENOSPC):
        return "드라이브가 가득 찼습니다"
    if code in (errno.EACCES, errno.EPERM, errno.EROFS):
        return "파일을 읽거나 쓸 권한이 없습니다"
    return str(getattr(exc, "strerror", None) or type(exc).__name__)


def most_manifest_bytes(names: Iterable[str]) -> int:
    """The largest manifest that is read for a ZIP with these entries: a small file must not fill the memory."""
    return _MAX_HEAD_BYTES + sum(_LISTED_BYTES + len(name.encode("utf-8", "surrogatepass")) for name in names)


def left_out(name: str, reason: str) -> dict[str, str]:
    """What stays behind, by a name that can be written and shown also where the evidence has no valid text."""
    shown = plain_text(name)
    return {"name": shown if len(shown) <= MAX_PATH_CHARS else f"{shown[:MAX_PATH_CHARS]}…", "reason": reason}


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
    return "" if _PLACE.fullmatch(name) else "사건 파일에 없는 자리"


def one_spelling(name: str) -> str:
    """The same text for every spelling that Windows takes for one name (upper and lower case)."""
    if name.isascii():
        return name.lower()
    return "".join(upper if len(upper := char.upper()) == 1 else char for char in name).lower()


class NamesInUse:
    """The names of a package so far. WHY: evidence: two names that differ in case alone are one file or folder on Windows, so one of
    them would take the place of the other without a word."""

    def __init__(self) -> None:
        self._files: set[str] = set()
        self._folders: dict[str, str] = {}

    def take(self, name: str) -> str:
        """Why ``name`` cannot stand beside the names before it, or an empty text after it was added."""
        key, folder = one_spelling(name), name.rpartition("/")[0]
        if key in self._files or key in self._folders:
            return "대소문자만 다른 같은 이름"
        above: dict[str, str] = {}
        while folder and self._folders.get(folder_key := one_spelling(folder)) != folder:
            if folder_key in self._files or folder_key in self._folders:
                return "대소문자만 다른 같은 이름의 폴더"
            above[folder_key], folder = folder, folder.rpartition("/")[0]
        self._files.add(key)
        self._folders.update(above)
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


def only_for_one_pc(inside: str) -> bool:
    """Whether the program itself reads this file below the folder of a run as its own, and it is of use on the PC that made it alone.

    WHY: format: the plan of an image that is read on demand names files of that PC, and a program is started for it.
    WHY: evidence: the program looks for them at these places only; a file with such a name anywhere else is evidence."""
    *folders, name = one_spelling(inside).split("/")
    return not folders and name in (RUN_LOCK_NAME, RECEIVED_NAME, RECEIVED_FILES_NAME) or folders in ([stage] for stage in STAGE_FOLDERS) and name in (
        PLAN_FILE_NAME, STATS_FILE_NAME, SERVER_LOG_NAME, FILLED_FILE_NAME,
    )


def program_database(inside: str) -> bool:
    """Whether the program itself keeps a database under this path below the folder of a run.

    WHY: evidence: any other one is a copy of evidence, also one that Rapid wrote on the PC that is examined: it goes along byte for byte
    and is only ever read as evidence (``confine_received_run`` takes no database of the program from a deeper folder)."""
    name = one_spelling(inside)
    return name == "search/history.sqlite" or "/" not in name and name.startswith("rapidtriage-")


def named_as_database(inside: str) -> bool:
    return program_database(inside) and one_spelling(inside).endswith((".db", ".sqlite", ".sqlite3"))


def beside_database(inside: str) -> str:
    """The database of the program that SQLite would open this file with, or an empty text."""
    name = one_spelling(inside)
    own = next((name.removesuffix(suffix) for suffix in SIDECAR_SUFFIXES if name.endswith(suffix)), "")
    return inside[: len(own)] if own and program_database(own) else ""
