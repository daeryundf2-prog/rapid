"""``rapidtriage --help``: the commands in the order an examiner uses them.

``DEVELOPER_COMMANDS`` (release checks and engine measurements) work but are left out of the list.
"""

from __future__ import annotations

import argparse

COMMAND_GROUPS: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    (
        "시작",
        (
            ("web", "콘솔(웹 화면)을 엽니다. 접수부터 보고까지 화면에서 합니다"),
            ("sample", "연습용 가짜 증거 폴더를 만듭니다(--run이면 처리까지)"),
            ("doctor", "이 PC의 설치 상태, 선택 도구, 저장 공간을 점검합니다"),
            ("support-bundle", "문의할 때 보낼 진단 ZIP을 만듭니다(증거 내용 제외)"),
            ("telemetry", "이 PC에만 남는 사용 기록을 확인하고 켜고 끕니다"),
        ),
    ),
    (
        "접수: 증거 확인과 수집",
        (
            ("evidence", "증거 파일이나 폴더를 어떤 방식으로 읽는지 확인합니다"),
            ("e01-hash", "E01/Ex01·원시 이미지 파일의 해시를 계산합니다"),
            ("collect-plan", "수집할 대상을 복사 전에 미리 봅니다"),
            ("collect-export", "수집 대상을 해시, 복사 기록과 함께 내보냅니다"),
            ("cloud-collect", "허가받은 클라우드 API 응답을 저장합니다"),
            ("vsc-discover", "볼륨 섀도 복사본 폴더를 찾습니다"),
            ("vsc-compare", "현재 파일과 섀도 복사본을 비교합니다"),
            ("vsc-extract", "섀도 복사본에서 지워지거나 바뀐 파일을 꺼냅니다"),
        ),
    ),
    (
        "처리: 증거 전체 분석",
        (
            ("run", "증거를 처리해 요약, 아티팩트, 타임라인, 보고서를 만듭니다"),
            ("run-plan", "처리 단계와 단계별 상태, 행 수, 걸린 시간을 봅니다"),
            ("run-control", "진행 중인 처리의 단계를 건너뛰거나 멈춥니다"),
        ),
    ),
    (
        "처리: 필요한 것만 따로",
        (
            ("artifacts", "아티팩트 한 종류만 수집합니다"),
            ("files", "파일 목록과 의심 후보를 뽑습니다"),
            ("docs", "문서 본문에서 키워드를 찾습니다"),
            ("docs-index-search", "저장해 둔 문서 색인에서 다시 찾습니다"),
            ("extract", "files/docs 결과에 나온 파일을 복사해 냅니다"),
            ("carve", "시그니처로 지워진 파일을 복구합니다"),
            ("ntfs-meta", "이미지에서 $MFT와 $UsnJrnl을 꺼냅니다"),
            ("sqlite-wal-preview", "SQLite WAL에 남은 기록을 봅니다"),
            ("email-external-parse", "외부 도구로 PST/OST/MSG를 읽습니다"),
            ("ocr-queue", "글자를 읽을 이미지 목록을 만듭니다"),
            ("known-good-index", "알려진 정상 파일(NSRL 등) 해시 색인을 만듭니다"),
            ("manifest", "수집기별 결과를 목록 JSON으로 저장합니다"),
        ),
    ),
    (
        "카카오톡",
        (
            ("kakaotalk-collect-windows", "Windows PC 카카오톡 자료를 ZIP으로 수집합니다"),
            ("kakaotalk-collect-macos", "동의받은 macOS 카카오톡의 메모리를 수집합니다"),
            ("kakaotalk-decrypt", "Windows 대화 DB를 복호화합니다"),
            ("kakaotalk-userdir-bruteforce", "사용자 폴더 이름으로 userId를 찾습니다"),
            ("kakaotalk-key-store-inspect", "appstate.dat의 키 저장 상태를 봅니다"),
            ("kakaotalk-sqlcipher-probe", "메모리의 키 흔적으로 대화 DB를 확인합니다"),
            ("kakaotalk-v2-page-decrypt", "새 형식 대화 DB를 페이지 단위로 복호화합니다"),
            ("kakaotalk-memory-carve", "메모리 덤프에서 복호화된 DB 조각을 찾습니다"),
            ("kakaotalk-macos-report", "macOS 대화를 CSV와 HTML로 내보냅니다"),
        ),
    ),
    (
        "탐색: 결과에서 찾기",
        (
            ("search", "처리 결과 전체에서 키워드를 찾습니다"),
            ("search-index", "콘솔 검색용 색인을 만들거나 갱신합니다"),
            ("keyword-packs", "기본 제공 키워드 묶음을 봅니다"),
            ("indicators", "URL, 도메인, IP, 해시를 모읍니다"),
            ("timeline", "결과를 시간순으로 합칩니다"),
            ("timeline-export", "처리 결과의 타임라인을 내보냅니다"),
            ("source-read", "원본 파일의 내용과 해시를 봅니다"),
            ("source-search", "원본 파일 하나 안에서 찾습니다"),
            ("compare", "파일 두 개를 해시와 내용으로 비교합니다"),
            ("cross-case-correlate", "여러 사건에 함께 나온 해시, 경로, 전화번호, 메일·우편 주소를 찾습니다"),
        ),
    ),
    (
        "검토와 사건 DB",
        (
            ("case", "결과 행을 북마크로 저장하고 메모를 남깁니다"),
            ("case-db", "사건 DB를 만들고 처리 결과를 넣습니다"),
            ("case-search", "사건 DB에서 찾습니다"),
            ("case-review", "검색 결과에 판정과 확인 상태를 남깁니다"),
            ("case-acquisition", "취득 정보와 쓰기 방지 기록을 남깁니다"),
            ("case-catalog", "사건 목록을 관리합니다"),
            ("case-backup", "사건 DB를 해시와 함께 백업합니다"),
            ("case-restore", "백업한 사건 DB를 되돌립니다"),
        ),
    ),
    (
        "보고와 제출",
        (
            ("bundle", "보고서 초안, 선택한 증거 목록, 해시, 감사 기록을 묶습니다"),
            ("case-db-report", "사건 DB에서 보고 대상으로 고른 항목을 내보냅니다"),
            ("verify", "받은 번들이나 산출물의 해시가 기록과 맞는지 확인합니다"),
            ("report-numbers", "보고서의 숫자가 원래 기록과 맞는지 확인합니다"),
            ("case-export-uco", "사건을 CASE/UCO 형식으로 내보냅니다"),
        ),
    ),
    (
        "결과 확인",
        (
            ("cross-tool-validate", "다른 포렌식 도구의 결과와 비교합니다"),
            ("run-attach-validation-diff", "비교 결과를 처리 작업에 첨부합니다"),
            ("reproducibility-kit", "두 번 처리한 결과가 같은지 확인합니다"),
        ),
    ),
)

DEVELOPER_COMMANDS = frozenset(
    {"benchmark", "image-workflow-validate", "known-answer-qc", "validation", "worker-parse"}
)

EXAMPLES = (
    ("web", "콘솔 열기"),
    ("sample --run", "연습용 증거로 전체 흐름 보기"),
    (r"run D:\증거\PC01.E01 --mode hacking --output-dir E:\결과\PC01 --read-only", "E01 이미지 처리"),
    (r"search E:\결과\PC01 -k 견적서 -k password", "결과에서 키워드 찾기"),
    ("doctor", "설치 상태 점검"),
)


class CommandHelpParser(argparse.ArgumentParser):
    """The top-level parser; only its ``--help`` text differs from argparse."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.command_actions: argparse._SubParsersAction | None = None

    def format_help(self) -> str:
        commands = {action.dest: action.help or "" for action in self.command_actions._choices_actions}
        lines = [
            "사용법: rapidtriage <명령> [옵션]",
            "        rapidtriage <명령> --help    명령별 옵션과 예시",
            "",
            "PC, 모바일, 이미지 증거를 이 PC 안에서만 분석합니다. 증거를 외부로 보내지 않습니다.",
        ]
        for title, entries in COMMAND_GROUPS:
            rows = [(name, text) for name, text in entries if commands.pop(name, None) is not None]
            if rows:
                lines += ["", f"{title}", *(f"  {name:<30}{text}" for name, text in rows)]
        rest = [(name, text) for name, text in commands.items() if name not in DEVELOPER_COMMANDS]
        if rest:
            lines += ["", "그 밖의 명령", *(f"  {name:<30}{text}" for name, text in rest)]
        lines += ["", "예시"]
        for command, meaning in EXAMPLES:
            lines += [f"  # {meaning}", f"  rapidtriage {command}"]
        lines += ["", "공통 옵션", "  -h, --help                    이 도움말을 봅니다"]
        for action in self._get_optional_actions():
            if action.dest != "help" and action.help != argparse.SUPPRESS:
                flags = ", ".join(action.option_strings)
                if action.choices:
                    flags += f" {{{','.join(action.choices)}}}"
                lines += [f"  {flags}", f"      {self._expand_help(action)}"]
        return "\n".join(lines) + "\n"

    def _expand_help(self, action: argparse.Action) -> str:
        return self._get_formatter()._expand_help(action)
