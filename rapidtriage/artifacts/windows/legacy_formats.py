"""Stores of old Windows programs that no collector reads, named in the collection notes instead of left out in silence."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import NamedTuple

from .._walk import sorted_evidence_files
from .common import iter_windows_user_homes

BROWSER = "browser"
MAIL = "mail"
ACCOUNT = "account"
RECYCLE_BIN = "recycle-bin"
SHOWN_PATHS = 5


class LegacyFormat(NamedTuple):
    """Files of one unread format: a name pattern, and the signature that tells it from another format of that name."""

    family: str
    label: str
    missing: str
    names: tuple[str, ...]
    signature: bytes = b""


OUTLOOK_EXPRESS_STORE = LegacyFormat(
    MAIL, "Outlook Express 저장소(.dbx)", "메일·뉴스그룹 글의 본문과 첨부", (".dbx",), bytes.fromhex("cfad12fe")
)
LEGACY_FORMATS = (
    LegacyFormat(RECYCLE_BIN, "휴지통 색인(INFO2)", "지운 파일의 원래 경로와 삭제 시각", ("info2", "info")),
    LegacyFormat(BROWSER, "Internet Explorer 기록(index.dat)", "방문 기록·쿠키·캐시 목록", ("index.dat",), b"Client UrlCache MMF Ver "),
    LegacyFormat(BROWSER, "Internet Explorer 3 캐시 색인(mm256.dat·mm1024.dat)", "방문 기록과 캐시 목록", ("mm256.dat", "mm1024.dat")),
    OUTLOOK_EXPRESS_STORE,
    LegacyFormat(MAIL, "Windows 주소록(.wab)", "연락처", (".wab",), bytes.fromhex("9ccbcb8d1375d211")),
    LegacyFormat(MAIL, "Outlook Express 4 저장소(.mbx)", "메일 본문과 첨부", (".mbx",), b"JMF"),
    LegacyFormat(ACCOUNT, "Windows 95·98·Me 레지스트리(user.dat·system.dat)", "사용자·계정·설치 정보", ("user.dat", "system.dat"), b"CREG"),
    LegacyFormat(ACCOUNT, "Windows 95·98·Me 암호 목록(.pwl)", "저장된 접속 계정", (".pwl",)),
)
RECYCLER_FOLDERS = frozenset({"recycler", "recycled"})


def legacy_files(root: Path, legacy: LegacyFormat) -> list[Path]:
    return [path for path in sorted_evidence_files(root) if _is_legacy_file(path, legacy)]


def _is_legacy_file(path: Path, legacy: LegacyFormat) -> bool:
    name = path.name.lower()
    if not any(name.endswith(item) if item.startswith(".") else name == item for item in legacy.names):
        return False
    if legacy.family == RECYCLE_BIN:
        return not RECYCLER_FOLDERS.isdisjoint(part.lower() for part in path.parts[-3:-1])
    try:
        with path.open("rb") as handle:
            return handle.read(len(legacy.signature)) == legacy.signature
    except OSError:
        # WHY: evidence completeness: a file that cannot be opened was not read either.
        return True


def unread_legacy_notes(root: Path, family: str) -> list[str]:
    """One Korean note per old format of ``family`` that is in the evidence and that nothing reads."""
    return [
        unread_note(root, legacy.label, legacy.missing, found)
        for legacy in LEGACY_FORMATS
        if legacy.family == family and (found := legacy_files(root, legacy))
    ]


def unread_note(root: Path, label: str, missing: str, paths: Sequence[Path]) -> str:
    folder = paths[0].parent
    common = len(paths) > 1 and all(path.parent == folder for path in paths)
    shown = ", ".join(path.name if common else str(path.relative_to(root)) for path in paths[:SHOWN_PATHS])
    more = f" 외 {len(paths) - SHOWN_PATHS:,}개" if len(paths) > SHOWN_PATHS else ""
    place = f"{folder.relative_to(root)} 폴더의 " if common else ""
    return f"{label} {len(paths):,}개를 읽지 않았습니다(결과에 없는 것: {missing}). 다른 도구로 확인하세요: {place}{shown}{more}"


def xp_profile_parts(parts: Sequence[str]) -> tuple[str, ...]:
    """Where Windows XP keeps a folder that later versions keep below ``AppData``."""
    below = ("Application Data", *parts[2:])
    return below if parts[1] == "Roaming" else ("Local Settings", *below)


def unread_xp_folder_notes(root: Path, folders: Iterable[tuple[str, Sequence[str]]]) -> list[str]:
    """Notes for the programs whose data folder is only read at its ``AppData`` place, and is at the XP one here."""
    homes = list(iter_windows_user_homes(root))
    return [
        unread_note(root, f"윈도우 XP 위치의 {label} 폴더", "그 프로그램의 기록", found)
        for label, parts in folders
        if (found := [path for home in homes if (path := home.joinpath(*xp_profile_parts(parts))).is_dir()])
    ]
