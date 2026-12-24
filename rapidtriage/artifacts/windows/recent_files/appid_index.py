"""AppID index built from executable paths seen in the evidence."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from ....core.appid import appid_candidates, appid_folder_matches
from ....core.evidence_volumes import windows_volumes
from ..common import iter_windows_user_homes
from ..filesystem import extract_utf16_strings
from .constants import RECENT_ROOT, SHORTCUT_PATTERN
from .shortcuts import iter_profile_shortcuts, recent_file_metadata

#: AppID 색인에 쓸 바로가기 수 상한. 넘으면 색인이 부분적이고 이름이 덜 채워진다.
APPID_INDEX_SHORTCUT_LIMIT = 5000
#: 바로가기 대상 중 실행 파일로 볼 확장자(점프리스트 AppID 는 실행 파일 경로의 해시다).
APPID_EXECUTABLE_SUFFIXES = (".exe", ".com", ".scr", ".cpl")
#: 프리패치는 실행된 적 있는 파일의 전체 경로를 들고 있다. 바로가기가 없는 앱을 메운다.
APPID_PREFETCH_ROOT = ("Windows", "Prefetch")
APPID_INDEX_PREFETCH_LIMIT = 2000
#: ``\DEVICE\HARDDISKVOLUME1\WINDOWS\…`` 형태의 볼륨 경로.
PREFETCH_DEVICE_PATH_RE = re.compile(r"(?i)^\\DEVICE\\HARDDISKVOLUME\d+\\(?P<tail>.+)$")
#: Amcache 하이브. 문자열에서 경로만 꺼낸다(구조 파싱 없음).
APPID_AMCACHE_PATHS = (
    ("Windows", "appcompat", "Programs", "Amcache.hve"),
    ("Windows", "AppCompat", "Programs", "Amcache.hve"),
)
APPID_AMCACHE_SCAN_LIMIT = 64 * 1024 * 1024
#: 한 파일에서 꺼낼 문자열 수. 기본 250 은 프리패치 참조 경로(최대 수백)에 모자라다.
MAX_PREFETCH_STRINGS = 1000
MAX_AMCACHE_STRINGS = 200000


def build_appid_index(root: Path) -> dict[str, str]:
    """AppID -> 그 해시를 내는 실행 파일 경로(증거에서 실제로 본 것만).

    바로가기(.lnk)의 대상 경로가 "이 PC 에 설치돼 있고 메뉴에 올라와 있는 실행 파일" 목록
    이다. 그 경로마다 :func:`appid_candidates` 로 가능한 AppID 를 모두 계산해 색인을
    만든다. 점프리스트 AppID 가 그 안에 있으면 앱 이름이 **계산으로 확인된다.**

    없으면 비워 둔다. 윈도우 설치본마다 앱이 다르고, 증거에서 그 실행 파일을 보지 못했으면
    말할 수 있는 게 없다. 외운 해시 표를 쓰지 않는 이유다.

    32비트·64비트 폴더의 같은 이름 파일은 서로의 AppID 후보가 된다. 해싱한 폴더 GUID 가 그 경로의
    폴더를 가리키는 쪽이 먼저다.
    """
    index: dict[str, str] = {}
    confirmed: set[str] = set()
    for target in iter_appid_executable_paths(root):
        if not target.lower().endswith(APPID_EXECUTABLE_SUFFIXES):
            continue
        for appid, hashed in appid_candidates(target):
            if appid in confirmed:
                continue
            if appid_folder_matches(target, hashed):
                confirmed.add(appid)
                index[appid] = target
            else:
                index.setdefault(appid, target)
    return index


def iter_appid_executable_paths(root: Path) -> Iterable[str]:
    """색인에 넣을 실행 파일 경로들. 증거에서 실제로 본 것만.

    세 곳에서 모은다. 바로가기만 쓰면 시작 메뉴에 올라온 앱만 잡히는데, 실제 사건 수집에서
    점프리스트 111개 중 23개만 이름이 나왔다. 명령줄로만 실행한 앱은 바로가기가 없다.

    프리패치의 ``referenced_paths`` 와 Amcache 의 실행 파일 경로는 **실제로 실행된** 것의
    전체 경로다 — 바로가기가 없어도 남는다.

    읽지 못한 곳은 이름이 덜 채워질 뿐이라 건너뛴다. 그 폴더를 읽지 못했다는 행은 그 폴더를
    맡은 수집기가 낸다.
    """
    volumes = [volume.path for volume in windows_volumes(root)]
    sources = [
        (iter_appid_shortcut_targets, root),
        *((iter_appid_prefetch_paths, volume) for volume in volumes),
        *((iter_appid_amcache_paths, volume) for volume in volumes),
    ]
    for source, folder in sources:
        try:
            yield from source(folder)
        except OSError:
            continue


def iter_appid_shortcut_targets(root: Path) -> Iterable[str]:
    scanned = 0
    for candidate in iter_appid_source_shortcuts(root):
        if scanned >= APPID_INDEX_SHORTCUT_LIMIT:
            break
        scanned += 1
        try:
            metadata = recent_file_metadata(candidate, "shell-shortcut")
        except OSError:
            continue
        target = str(metadata.get("target_path") or "")
        if target:
            yield target


def iter_appid_prefetch_paths(root: Path) -> Iterable[str]:
    """프리패치가 기록한 참조 경로. 실행된 적 있는 파일의 전체 경로다.

    ``\\DEVICE\\HARDDISKVOLUME1\\WINDOWS\\...`` 형태라 볼륨 접두사를 드라이브 문자로
    바꿔야 AppID 계산에 쓸 수 있다. 어느 문자인지는 알 수 없으므로 ``C:`` 로 본다 —
    맞지 않으면 그 후보는 어떤 AppID 와도 일치하지 않아 조용히 버려질 뿐, 틀린 이름을
    만들지 않는다.
    """
    prefetch_root = root.joinpath(*APPID_PREFETCH_ROOT)
    if not prefetch_root.is_dir():
        return
    scanned = 0
    for path in sorted(prefetch_root.glob("*.pf"), key=lambda item: item.name.lower()):
        if scanned >= APPID_INDEX_PREFETCH_LIMIT:
            break
        scanned += 1
        try:
            blob = path.read_bytes()
        except OSError:
            continue
        for value in extract_utf16_strings(blob, min_chars=8, limit=MAX_PREFETCH_STRINGS):
            drive_path = prefetch_device_path_to_drive(value)
            if drive_path:
                yield drive_path


def prefetch_device_path_to_drive(value: str) -> str:
    """``\\DEVICE\\HARDDISKVOLUME<n>\\…`` → ``C:\\…``. 그 형태가 아니면 빈 문자열."""
    match = PREFETCH_DEVICE_PATH_RE.match(value.strip())
    return f"C:\\{match.group('tail')}" if match else ""


def iter_appid_amcache_paths(root: Path) -> Iterable[str]:
    """Amcache 하이브 문자열에서 실행 파일 전체 경로.

    하이브를 구조로 파싱하지 않는다 — AppID 색인에 필요한 것은 경로 문자열뿐이고,
    틀린 경로는 어떤 AppID 와도 맞지 않아 결과에 영향이 없다.
    """
    for parts in APPID_AMCACHE_PATHS:
        hive = root.joinpath(*parts)
        if not hive.is_file():
            continue
        try:
            blob = hive.read_bytes()[:APPID_AMCACHE_SCAN_LIMIT]
        except OSError:
            continue
        for value in extract_utf16_strings(blob, min_chars=8, limit=MAX_AMCACHE_STRINGS):
            text = value.strip()
            if len(text) > 3 and text[1:3] == ":\\":
                yield text


def iter_appid_source_shortcuts(root: Path) -> Iterable[Path]:
    """AppID 역매칭에 쓸 바로가기: 시작 메뉴·바탕화면 등 설치된 앱을 가리키는 것들."""
    for volume in windows_volumes(root):
        start_menu = volume.path / "ProgramData" / "Microsoft" / "Windows" / "Start Menu"
        if start_menu.is_dir():
            yield from sorted(
                (path for path in start_menu.rglob(SHORTCUT_PATTERN) if path.is_file()),
                key=lambda item: str(item).lower(),
            )
    for user_root in iter_windows_user_homes(root):
        try:
            yield from iter_profile_shortcuts(user_root, user_root.joinpath(*RECENT_ROOT))
        except OSError:
            continue
