"""점프리스트 AppID 계산 — 실행 파일 경로에서 역으로 앱 이름을 찾는다.

점프리스트 파일 이름 앞의 16자리 16진수(``5f7b5f1e01b83767.automaticDestinations-ms``)는
**실행 파일 경로의 CRC-64 해시**다. 해시라 역산은 안 되지만, 증거 안에서 이미 확인된 실행
파일 경로들(Amcache · 프리패치 · 바로가기 · 레지스트리)을 같은 식으로 해싱해 맞춰 보면
**계산으로 확인된** 앱 이름을 얻는다. 외운 표가 아니라 그때그때 계산한 값이다.

알고리즘 근거: Hexacorn ``appid_calc.pl`` v0.3 (https://hexacorn.com/tools/appid_calc.pl).
반사(reflected) CRC-64, 다항식 ``0x92C64265D32139A4``, 초기값 전부 1, 최종 XOR 없음,
입력은 **대문자로 바꾼 경로를 UTF-16LE 로 인코딩한 바이트**.

공개된 AppID 와 대조해 알고리즘을 확인했다(``tests/test_appid.py``):

===============================================================  ================
경로                                                              AppID
===============================================================  ================
``{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\notepad.exe``           9b9cdc69c1c24e2b
``{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}\\notepad.exe``           918e0ecb43d17e23
``MICROSOFT.INTERNETEXPLORER.DEFAULT``                            28c8b86deab549a1
===============================================================  ================

윈도우는 알려진 폴더 아래의 경로를 **폴더 GUID 로 바꾼 뒤** 해싱한다. 같은 실행 파일이
32비트·64비트 폴더에 따라 다른 AppID 를 갖는 이유다. :func:`appid_candidates` 가 한 경로에
대해 가능한 형태를 모두 낸다 — 어느 것이 맞는지는 실제 AppID 와 맞춰 보고 정한다.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

#: Hexacorn appid_calc.pl v0.3 의 ``$POLY64``.
APPID_CRC64_POLYNOMIAL = 0x92C64265D32139A4

#: 경로 접두사 → 윈도우가 해싱 전에 끼워 넣는 알려진 폴더 GUID.
#: 값은 Microsoft 의 KNOWNFOLDERID 상수이고 appid_calc.pl 의 ``%kg``/``%pg`` 와 같다.
#: 한 접두사에 여러 GUID 가 오는 것은 32비트/64비트 구분 때문이다 — 둘 다 후보로 낸다.
APPID_FOLDER_GUIDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (r"%windir%\system32", ("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}")),
    (r"%windir%\syswow64", ("{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}", "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}")),
    (r"%programfiles%\common files", (
        "{F7F1ED05-9F6D-47A2-AAAE-29D317C6F066}",
        "{6365D5A7-0F0D-45E5-87F6-0DA56B6A4F7D}",
        "{DE974D24-D9C6-4D3E-BF91-F4455120B917}",
    )),
    (r"%programfiles%", (
        "{905E63B6-C1BF-494E-B29C-65B732D3D21A}",
        "{6D809377-6AF0-444B-8957-A3773F02200E}",
        "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}",
    )),
    (r"%localappdata%\programs", ("{5CD7AEE2-2219-4A67-B85D-6C9CE15660CB}",)),
    (r"%localappdata%", ("{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}",)),
    (r"%appdata%", ("{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}",)),
    (r"%programdata%", ("{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}",)),
    (r"%userprofile%", ("{5E6C858F-0E22-4760-9AFE-EA3317B67173}",)),
    (r"%windir%", ("{F38BF404-1D43-42F2-9305-67DE0B28FC23}",)),
)

#: 실제 경로 → 환경 변수 형태. appid_calc.pl 의 ``envpath`` 와 같은 순서다
#: (긴 것부터: ``Program Files (x86)`` 가 ``Program Files`` 보다 먼저 걸려야 한다).
APPID_PATH_VARIABLES: tuple[tuple[str, str], ...] = (
    (r"c:\windows", "%windir%"),
    (r"c:\programdata", "%programdata%"),
    (r"c:\program files (x86)", "%programfiles%"),
    (r"c:\program files", "%programfiles%"),
)

# WHY: 증거 판정: 폴더 GUID 가 실제로 가리키는 폴더. 32비트 윈도우에서는 SystemX86 이 System32 이고 ProgramFilesX86 이
# Program Files 라, 어긋난다고 틀린 것은 아니지만 경로만 보고 그 폴더라고 말할 수는 없다.
# (https://learn.microsoft.com/en-us/windows/win32/shell/knownfolderid)
APPID_GUID_FOLDERS: Mapping[str, str] = {
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": r"c:\windows\system32",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": r"c:\windows\syswow64",
    "{F7F1ED05-9F6D-47A2-AAAE-29D317C6F066}": r"c:\program files\common files",
    "{6365D5A7-0F0D-45E5-87F6-0DA56B6A4F7D}": r"c:\program files\common files",
    "{DE974D24-D9C6-4D3E-BF91-F4455120B917}": r"c:\program files (x86)\common files",
    "{905E63B6-C1BF-494E-B29C-65B732D3D21A}": r"c:\program files",
    "{6D809377-6AF0-444B-8957-A3773F02200E}": r"c:\program files",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": r"c:\program files (x86)",
}

# WHY: 증거 판정: 바로 가기 대상은 환경 변수로 적히기도 한다. 폴더 GUID 와 비교하려면 그 변수의 기본 폴더로 푼다.
_VARIABLE_FOLDERS: tuple[tuple[str, str], ...] = (
    ("%windir%\\", "c:\\windows\\"),
    ("%systemroot%\\", "c:\\windows\\"),
    ("%programfiles(x86)%\\", "c:\\program files (x86)\\"),
    ("%programfiles%\\", "c:\\program files\\"),
)

_TABLE: list[int] | None = None


def _crc64_table() -> list[int]:
    global _TABLE
    if _TABLE is None:
        table: list[int] = []
        for index in range(256):
            value = index
            for _ in range(8):
                carry = value & 1
                value >>= 1
                if carry:
                    value ^= APPID_CRC64_POLYNOMIAL
            table.append(value)
        _TABLE = table
    return _TABLE


def appid_for_path(path: str) -> str:
    """경로 하나의 AppID(16자리 소문자 16진수).

    경로를 그대로 쓴다 — 알려진 폴더 치환은 :func:`appid_candidates` 가 한다.
    """
    table = _crc64_table()
    crc = 0xFFFFFFFFFFFFFFFF
    for byte in path.upper().encode("utf-16-le"):
        crc = (crc >> 8) ^ table[(crc ^ byte) & 0xFF]
    return f"{crc:016x}"


def appid_candidates(path: str) -> list[tuple[str, str]]:
    """``(AppID, 해싱한 경로)`` 후보들 — 같은 실행 파일이 여러 AppID 를 가질 수 있다.

    원래 경로 그대로 한 번, 그리고 알려진 폴더 GUID 로 바꾼 형태마다 한 번씩 낸다.
    32비트·64비트 폴더가 갈리는 자리는 후보가 둘 이상이다. 어느 것이 맞는지는 실제
    점프리스트 AppID 와 맞춰 봐야 알 수 있으므로 **여기서 고르지 않는다**.
    """
    # 따옴표를 떼면 다시 공백만 남는 경우가 있다("  " 같은 값): 그건 경로가 아니다.
    cleaned = path.strip().strip('"').strip().replace("/", "\\")
    if not cleaned:
        return []
    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        if not value or value in seen:
            return
        seen.add(value)
        candidates.append((appid_for_path(value), value))

    add(cleaned)
    lowered = cleaned.lower()
    variable_form = cleaned
    for prefix, variable in APPID_PATH_VARIABLES:
        if lowered.startswith(prefix):
            variable_form = variable + cleaned[len(prefix) :]
            break
    add(variable_form)
    variable_lowered = variable_form.lower()
    for prefix, guids in APPID_FOLDER_GUIDS:
        if not variable_lowered.startswith(prefix):
            continue
        tail = variable_form[len(prefix) :]
        for guid in guids:
            add(guid + tail)
        break
    return candidates


def appid_folder_matches(path: str, hashed_form: str) -> bool:
    """해싱한 형태의 폴더 GUID 가 이 경로의 폴더를 가리키는가. GUID 가 폴더를 가르지 않으면 참."""
    folder = APPID_GUID_FOLDERS.get(hashed_form.partition("\\")[0])
    cleaned = path.strip().strip('"').strip().replace("/", "\\").lower()
    for variable, default in _VARIABLE_FOLDERS:
        if cleaned.startswith(variable):
            cleaned = default + cleaned.removeprefix(variable)
    return folder is None or cleaned.startswith(f"{folder}\\")


def resolve_appid(
    application_id_hash: str,
    executable_paths: Iterable[str],
) -> Mapping[str, object] | None:
    """증거 안의 실행 파일 경로들 중 이 AppID 와 해시가 맞는 것.

    맞는 게 없으면 ``None`` — **이름을 지어내지 않는다.** 점프리스트는 윈도우 설치본마다
    다른 앱을 가질 수 있고, 증거에서 그 실행 파일을 보지 못했으면 말할 수 있는 게 없다.
    """
    wanted = application_id_hash.strip().lower()
    if len(wanted) != 16:
        return None
    for path in executable_paths:
        for candidate, hashed in appid_candidates(path):
            if candidate == wanted:
                return {
                    "application_path": path,
                    "application_name": path.replace("/", "\\").rsplit("\\", 1)[-1],
                    "appid_hashed_form": hashed,
                    "appid_match_basis": "crc64-of-evidence-path",
                }
    return None
