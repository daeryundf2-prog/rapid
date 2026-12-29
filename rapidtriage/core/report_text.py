"""Korean wording of the codes the reports print, with the console's words where the console names the same thing.

The JSON and CSV outputs keep the codes. A code or message without an entry here is printed as it is,
never dropped. Runs made before the step messages became Korean recorded them in English;
``message_text`` prints those with today's sentences.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping

from .task_labels import TASK_LABELS

STEP_LABELS = {
    **TASK_LABELS,
    "docs-index": "문서 색인",
    "silent-failure-detector": "누락 위험 점검",
}
STATUS_LABELS = {
    "completed": "완료",
    "completed_with_warnings": "완료(경고 있음)",
    "reused": "이전 결과 재사용",
    "ok": "완료",
    "pass": "이상 없음",
    "failed": "실패",
    "failed_isolated": "일부 실패(파서 오류)",
    "error": "실패",
    "partial": "일부 완료",
    "skipped": "건너뜀",
    "cancelled": "취소",
    "warning": "경고 있음",
    "notice": "알림 있음",
    "unknown": "알 수 없음",
}
LEVEL_LABELS = {
    "none": "없음",
    "notice": "알림",
    "warning": "경고",
    "failed": "실패",
    "error": "실패",
}
MODE_LABELS = {"seizure": "전체 처리", "fraud": "문서·부정 조사", "hacking": "침해사고", "recovery": "복구"}
PROFILE_LABELS = {
    "Dry run - no extraction": "시험 실행(추출 없음)",
    "Fast first pass - read-only": "빠른 1차 처리(읽기 전용)",
    "Standard - bounded extraction": "표준(추출 크기·개수 상한 적용)",
    "Deep - extraction without size limits": "정밀(크기 상한 없이 추출)",
    "Deep - uncapped extraction": "정밀(크기 상한 없이 추출)",
    "Deep - parser/stage caps applied (disclosed)": "정밀(파서·단계 상한 적용, 처리 한계 참조)",
    "Deep - extraction without size limits (parser caps disclosed)": "정밀(파서·단계 상한 적용, 처리 한계 참조)",
    "unknown": "알 수 없음(기록 없음)",
}
REVIEW_LABELS = {
    "relevant": "관련 있음",
    "needs-review": "재검토",
    "not-relevant": "관련 없음",
    "excluded": "제외",
    "unreviewed": "미검토",
}
SOURCE_KIND_LABELS = {
    "folder": "폴더",
    "directory": "폴더",
    "e01": "E01 이미지",
    "raw-image": "RAW 이미지",
    "virtual-disk": "가상 디스크",
    "archive-image": "보관(압축) 이미지",
    "mounted-image": "마운트한 이미지",
    "live": "실행 중인 시스템",
    "e01-derived": "E01 이미지에서 추출한 폴더",
    "disk-image-derived": "디스크 이미지에서 추출한 폴더",
    "archive-image-derived": "보관(압축) 이미지에서 추출한 폴더",
}
CATEGORY_LABELS = {
    "documents": "문서",
    "images": "이미지",
    "archives": "압축",
    "databases": "데이터베이스",
    "emails": "이메일",
    "mobile-images": "모바일 이미지",
    "executables": "실행 파일",
    "memory-dumps": "메모리 덤프",
    "disk-images": "디스크 이미지",
    "vehicle-images": "차량 이미지",
    "videos": "영상",
    "other": "기타",
}
TEXT_STATUS_LABELS = {
    "cancelled": "작업 취소로 본문 추출 안 함",
    "ok": "본문 있음",
    "no-text": "본문 없음",
    "zero-byte": "크기가 0바이트(내용을 꺼내지 못한 사본 포함)",
    "encrypted": "암호화",
    "binary-rejected": "이진 본문 제외",
    "unsupported": "지원 안 함",
    "too-large": "크기 초과",
    "error": "추출 오류",
}
SKIP_REASON_LABELS = {
    "category-not-selected": "선택한 범주가 아님",
    "read-only": "읽기 전용 실행",
    "dry-run": "시험 실행",
    "max-file-count": "파일 수 상한",
    "max-extract-size": "추출 크기 상한",
    "missing": "원본 파일 없음",
    "destination-exists": "대상 파일이 이미 있음",
    "destination-outside-output-dir": "대상 경로가 산출물 폴더 밖",
    "destination-path-too-long": "복사본 경로가 너무 김",
    "secret-redacted": "비밀 값이라 추출하지 않음",
}
TIME_ORIGIN_LABELS = {
    "filesystem": "원본 파일시스템",
    "listing": "이미지 목록(fls/MFT/FAT)",
    "acquisition-copy": "취득 사본",
    "ntfs-si": "NTFS $SI",
    "unknown": "알 수 없음",
}
OUTPUT_LABELS = {
    "disk_image": "증거 이미지 추출 기록",
    "e01": "증거 이미지 추출 기록",
    "virtual_disk": "증거 이미지 추출 기록",
    "archive_image": "증거 이미지 추출 기록",
    "fingerprint": "입력 지문",
    "checkpoints": "단계별 진행 기록",
    "parser_scheduler": "수집기 실행 순서",
    "parser_crash_isolation": "파서 오류 격리 기록",
    "memory_cap_enforcement": "메모리 상한 점검 기록",
    "preview_sandbox_policy": "미리보기 제한 설정",
    "sqlite_fts_optimization": "전문 검색 설정 기록",
    "manifest": "수집기 목록",
    "docs": "문서 검색 결과",
    "docs_index": "문서 색인",
    "files": "파일 목록",
    "docs_extract_manifest": "문서 추출 목록",
    "files_extract_manifest": "파일 추출 목록",
    "timeline": "타임라인",
    "timeline_report": "타임라인 보고서",
    "indicators": "지표 후보",
    "summary": "실행 요약",
    "report": "이 보고서",
    "plan": "처리 계획과 결과",
    "case_db": "케이스 DB",
    "previous_case_db": "이전 케이스 DB",
    "evidence_delta": "증거 변경 목록",
    "carve": "카빙 결과",
    "mobile_inner_copies": "모바일 내부 DB 사본 목록",
}
NO_ROWS_NOTICE = "수집된 행 없음"

_MISSING_YIELD = {
    "Windows event logs": "이벤트 로그 파일이",
    "Prefetch files": "Prefetch 파일이",
    "NTFS filesystem artifacts": "NTFS 파일시스템 기록이",
    "Execution/registry source files": "실행 흔적이 남는 레지스트리 파일이",
    "Account/OS hive sources": "계정 정보가 있는 레지스트리 하이브가",
    "Windows Search/SRUM database files": "Windows 검색 색인이나 SRUM DB가",
    "Browser profile stores": "브라우저 저장소가",
    "Recent-file sources": "최근 파일 흔적이",
}
_COUNT_LABELS = {
    "target_count": "대상 파일",
    "artifact_count": "산출된 아티팩트",
    "scanned_file_count": "스캔 파일",
    "max_files": "점검 상한",
    "document_candidate_count": "문서 후보",
    "document_match_count": "키워드 일치 문서",
    "timeline_event_count": "타임라인 이벤트",
    "file_candidate_count": "파일 후보",
    "parser_error_count": "파서 오류",
    "selected_count": "선택",
    "extracted_count": "추출",
    "skipped_count": "건너뜀",
}


def label(table: Mapping[str, str], code: object) -> str:
    return table.get(str(code), str(code))


def labels(table: Mapping[str, str], codes: Iterable[object], *, empty: str = "없음") -> str:
    return ", ".join(label(table, code) for code in codes) or empty


def counts_text(counts: Mapping[str, object], table: Mapping[str, str]) -> str:
    """``문서 3건, 기타 1건`` of a ``{code: count}`` mapping."""
    return ", ".join(f"{label(table, code)} {count}건" for code, count in counts.items()) or "없음"


def yes_no(value: object) -> str:
    return "예" if value else "아니요"


def step_label(name: object) -> str:
    code = str(name or "")
    return STEP_LABELS.get(code.removeprefix("artifacts-"), code)


def output_label(name: object) -> str:
    """What a named output file of a run holds."""
    code = str(name or "")
    return OUTPUT_LABELS.get(code) or step_label(code.removeprefix("artifacts_"))


def detail_text(detail: object) -> str:
    """``대상 파일 14, 산출된 아티팩트 0`` of a check detail such as ``target_count=14, artifact_count=0``."""
    text = str(detail or "")
    return re.sub(r"\b([a-z_]+)=", lambda match: f"{_COUNT_LABELS[match[1]]} " if match[1] in _COUNT_LABELS else match[0], text)


_Render = str | Callable[[re.Match[str]], str]
_MESSAGES: tuple[tuple[re.Pattern[str], _Render], ...] = tuple(
    (re.compile(pattern), render)
    for pattern, render in (
        (r"[\w-]+ 수집 건너뜀: ", "수집 건너뜀: "),
        (r"import-failed: ", "확장 모듈을 불러오지 못했습니다: "),
        (
            r"extraction-disabled-by-default; rerun with --extract to copy and hash candidates",
            "추출은 기본으로 꺼져 있습니다. 후보를 복사하고 해시하려면 --extract로 다시 실행하세요.",
        ),
        (
            r"(?:무응답 실패 점검 [\w-]+ \[\w+\]|누락 위험 점검): (.*) \(([^()]*)\)",
            lambda m: f"누락 위험 점검: {message_text(m[1])} ({detail_text(m[2])})",
        ),
        (r"No [\w-]+ artifact rows were collected\.", NO_ROWS_NOTICE),
        (
            r"[\w-]+ parser reported (\d+) isolated error\(s\)\.",
            lambda m: f"파서 오류 {m[1]}건(나머지 처리는 계속함).",
        ),
        (
            r"[\w-]+ parser reported isolated errors; review parser_errors before reporting\.",
            "파서 오류가 있습니다. 보고하기 전에 오류 내용을 확인하세요.",
        ),
        (
            r"([\w/ -]+?) were present but no [\w -]+ artifacts were emitted\.",
            lambda m: f"{_MISSING_YIELD.get(m[1], m[1])} 있는데 읽은 기록이 없습니다.",
        ),
        (
            r"Silent-failure detector found (\d+) risk check\(s\) across (\d+) checks\.",
            lambda m: f"누락 위험 점검 {m[2]}건 중 확인이 필요한 항목이 {m[1]}건 있습니다.",
        ),
        (r"No manifest providers were collected\.", "실행한 수집기가 없습니다."),
        (
            r"No timeline events were produced\. Confirm the source has supported timestamps/artifacts\.",
            "타임라인 이벤트가 없습니다. 시각이 있는 기록이 증거에 있는지 확인하세요.",
        ),
        (
            r"No URL, domain, IP, or hash indicators were summarized from the run outputs\.",
            "URL, 도메인, IP, 해시 지표가 없습니다.",
        ),
        (r"No supported document candidates were found\.", "본문을 읽을 수 있는 문서가 없습니다."),
        (r"Documents were scanned, but no configured keywords matched\.", "문서에서 설정한 키워드가 나오지 않았습니다."),
        (r"No documents were added to the keyword index\.", "키워드 색인에 넣은 문서가 없습니다."),
        (
            r"No files were scanned\. Check the evidence root or mounted-image path\.",
            "스캔한 파일이 없습니다. 증거 경로나 마운트 위치를 확인하세요.",
        ),
        (
            r"Files were scanned, but no profile-matched candidates were found\.",
            "스캔한 파일 중 이 분석 모드에 맞는 후보가 없습니다.",
        ),
        (r"No items matched the extraction filters\.", "추출 조건에 맞는 항목이 없습니다."),
        (
            r"(?:Selected items were not extracted|[\w-]+ selected evidence but extracted nothing);"
            r" review skip reasons before reporting\.",
            "선택한 항목을 하나도 추출하지 못했습니다. 보고하기 전에 건너뛴 사유를 확인하세요.",
        ),
        (r"Some selected items were skipped during extraction\.", "선택한 항목 일부를 추출하지 않았습니다."),
        (r"Extraction skipped by read-only profile\.", "읽기 전용이라 추출하지 않았습니다."),
        (r"Extraction skipped because dry run was enabled\.", "시험 실행이라 추출하지 않았습니다."),
        (r"Extraction capped by max file count\.", "추출 파일 수 상한에 걸려 일부만 추출했습니다."),
        (r"Extraction capped by max extract size\.", "추출 크기 상한에 걸려 일부만 추출했습니다."),
        (r"Some selected source paths were missing\.", "선택한 원본 경로 일부를 찾을 수 없습니다."),
        (
            r"Existing destination files were preserved; enable overwrite only when intended\.",
            "이미 있는 파일은 덮어쓰지 않았습니다.",
        ),
        (
            r"No files were scanned; the evidence root, mount, or input adapter may be wrong\.",
            "스캔한 파일이 없습니다. 증거 경로나 마운트가 잘못됐을 수 있습니다.",
        ),
        (
            r"No supported documents were indexed; confirm document extensions and extraction dependencies\.",
            "색인한 문서가 없습니다. 문서 형식과 필요한 도구를 확인하세요.",
        ),
        (
            r"Documents were indexed but configured keywords produced no hits\.",
            "문서를 색인했지만 설정한 키워드가 나오지 않았습니다.",
        ),
        (
            r"Candidate evidence exists but no timeline events were produced\.",
            "후보 파일이나 문서가 있는데 타임라인 이벤트가 없습니다.",
        ),
        (r"disabled by --no-case-db$", "--no-case-db로 끈 단계입니다"),
        (r"Known-good feed changed during the run", "실행 중에 알려진 정상 파일 목록이 바뀌었습니다"),
        (r"changed during collection", "읽는 동안 파일이 바뀌었습니다"),
        (r"parser_error row$", "파서가 오류로 표시한 행입니다"),
        (r"Image dimensions could not be read from the header", "이미지 머리글에서 크기를 읽지 못했습니다"),
        (r"Image exceeds the header reader's pixel limit", "이미지가 머리글 판독기의 픽셀 상한을 넘습니다"),
        (r"Image header exceeds the ([\d,]+) pixel limit", lambda m: f"이미지 머리글의 크기가 {m[1]}픽셀 상한을 넘습니다"),
        (r"Source exceeds the ([\d,]+) byte limit", lambda m: f"원본이 {m[1]}바이트 상한을 넘습니다"),
        (r"file exceeds ([\d,]+) byte bounded inventory limit", lambda m: f"파일이 목록 상한 {m[1]}바이트를 넘습니다"),
        (r"invalid TIFF header in EXIF block", "EXIF 안의 TIFF 머리글이 잘못되었습니다"),
        (r"not a JSON object", "JSON 개체가 아닙니다"),
        (r"NTUSER\.DAT is not a regf hive \(signature missing or unreadable\)", "NTUSER.DAT가 레지스트리 하이브 형식이 아닙니다(서명이 없거나 읽을 수 없음)"),
        (r"not a regf hive", "레지스트리 하이브 형식이 아닙니다"),
        (r"not a compound file", "복합 문서(OLE) 형식이 아닙니다"),
        (r"record has no root element", "이벤트 레코드에 루트 요소가 없습니다"),
        (
            r"truncated Prefetch v(\d+): (\d+) of (\d+) bytes required for header and file information",
            lambda m: f"Prefetch v{m[1]} 파일이 잘렸습니다: 머리글과 파일 정보에 {m[3]}바이트가 필요한데 {m[2]}바이트만 있습니다",
        ),
        (r"table magic missing \(truncated or not a LevelDB table\)", "LevelDB 표식이 없습니다(잘렸거나 LevelDB 파일이 아님)"),
        (r"file shorter than a table footer", "파일이 LevelDB 표의 끝부분보다 짧습니다"),
        (r"database is locked", "다른 프로그램이 데이터베이스를 쓰고 있습니다"),
        (r"unable to open database file", "데이터베이스 파일을 열 수 없습니다"),
        (r"database disk image is malformed", "데이터베이스 파일이 손상되었습니다"),
        (r"file is not a database", "데이터베이스 형식의 파일이 아닙니다"),
        (r"database or disk is full", "저장할 드라이브의 공간이 부족합니다"),
        (r"disk I/O error", "디스크에서 읽거나 쓰는 중 오류가 났습니다"),
        (r"attempt to write a readonly database", "읽기 전용 데이터베이스라 쓸 수 없습니다"),
        (r"\[Errno 2\] No such file or directory", "파일이나 폴더를 찾을 수 없습니다"),
        (r"\[Errno 5\] Input/output error", "저장 장치에서 읽거나 쓰는 중 오류가 났습니다"),
        (r"\[Errno 13\] Permission denied", "파일이나 폴더에 접근할 권한이 없습니다"),
        (r"\[Errno 22\] Invalid argument", "파일을 읽을 수 없습니다(잘못된 요청)"),
        (r"\[Errno 28\] No space left on device", "저장할 드라이브의 공간이 부족합니다"),
        (r"(?s)(\w*(?:Error|Exception)): (.+)", lambda m: _class_named(m[1], m[2])),
    )
)


def _class_named(error_type: str, message: str) -> str:
    """``OperationalError: database is locked``: the sentence first, when it is a known one."""
    shown = message_text(message)
    return f"{error_type}: {message}" if shown == message else f"{shown} ({error_type})"


_EVENT_PREFIXES = (
    ("Artifact event: ", "아티팩트 이벤트: "),
    ("AI usage: ", "AI 사용: "),
    ("Document keyword hit: ", "문서 키워드 일치: "),
    ("EventLog detection: ", "이벤트 로그 탐지: "),
    ("EventLog event: ", "이벤트 로그: "),
    ("EventLog detection (live state unknown: damaged file header): ", "이벤트 로그 탐지(파일 헤더 손상, 활성 여부 미상): "),
    ("EventLog event (live state unknown: damaged file header): ", "이벤트 로그(파일 헤더 손상, 활성 여부 미상): "),
)
_RECOVERED_EVENT = re.compile(r"EventLog recovery candidate \((.*?), not a live record\): ")


def message_text(message: object, *, step: object = "") -> str:
    """One recorded message in Korean; the rest of it, evidence values included, is kept as it is.

    ``step`` is the step the message is printed under: its collector code is not repeated."""
    text = str(message or "").removeprefix(f"{str(step).removeprefix('artifacts-')}: ")
    code, separator, rest = text.partition(": ")
    if separator and code in STEP_LABELS:
        return f"{STEP_LABELS[code]}: {message_text(rest)}"
    for pattern, render in _MESSAGES:
        match = pattern.match(text)
        if match:
            return (render if isinstance(render, str) else render(match)) + text[match.end() :]
    return text


def parser_error_text(error: object) -> str:
    """One ``parser_errors`` entry as a sentence: the file, what went wrong and what to do; ``""`` without a message."""
    if not isinstance(error, Mapping) or not error.get("message"):
        return ""
    message = message_text(error["message"], step=error.get("kind"))
    where = f"{error['path']}: " if error.get("path") else ""
    action = f" {error['next_action']}" if error.get("next_action") else ""
    return f"{where}{message}{action}"


def shown_run_messages(summary: Mapping[str, object]) -> dict[str, object]:
    """``summary`` with the step messages a person reads in Korean; the recorded summary file keeps its own text."""

    def rows(value: object) -> list[object]:
        return [
            {**row, "message": message_text(row["message"], step=row.get("step"))} if isinstance(row, Mapping) and row.get("message") else row
            for row in value
        ] if isinstance(value, list) else []

    shown = dict(summary)
    if isinstance(shown.get("warnings"), list):
        shown["warnings"] = rows(shown["warnings"])
    processing = shown.get("processing")
    if isinstance(processing, Mapping) and isinstance(processing.get("warnings"), list):
        shown["processing"] = {**processing, "warnings": rows(processing["warnings"])}
    if isinstance(shown.get("steps"), list):
        shown["steps"] = [
            {**step, "warning_messages": [message_text(item, step=step.get("name")) for item in step["warning_messages"]]}
            if isinstance(step, Mapping) and isinstance(step.get("warning_messages"), list)
            else step
            for step in shown["steps"]
        ]
    return shown


def event_text(summary: object) -> str:
    """A timeline summary with its fixed English prefix in Korean; the evidence values stay verbatim."""
    text = str(summary or "")
    for prefix, korean in _EVENT_PREFIXES:
        if text.startswith(prefix):
            return korean + text[len(prefix) :]
    return _RECOVERED_EVENT.sub(lambda match: f"이벤트 로그 복원 후보({match[1]}, 활성 레코드 아님): ", text, count=1)


# WHY: a row's blockers mix limits of the parsed evidence with the checks Rapid's own release still needs;
# the second kind says nothing about the row and the report already asks for a comparison with another tool.
_RELEASE_BLOCKER = re.compile(r"trusted-.*diff|known-answer|commercial|corpus|sign-?off|release-gate")


def row_limits(blockers: object) -> list[str]:
    items = [str(item) for item in blockers if item] if isinstance(blockers, list) else []
    return [item for item in items if not _RELEASE_BLOCKER.search(item)]
