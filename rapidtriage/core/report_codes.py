"""The one place that turns a truncation, limit, skip or reason key of a run into a Korean sentence.

A step discloses what it cut with internal keys (``summary.fuzzy_text_duplicates_truncated``,
``docs:zip-nested``). :func:`limit_sentence` says them in words. ``None`` means the key has no text: a report
lists such a key as an internal code in its appendix and nowhere else, and ``tests/test_report_codes.py``
fails when a producer in this package adds a key without one.

``CUT_FIELDS`` names what a ``*_truncated`` or ``*_limit_reached`` flag cut, ``CUT_OBJECTS`` what a bare
``truncated`` cut, by the key of the object that carries it. A text that ends with a period is a whole
sentence. ``REASON_TEXT`` words a skip reason or text status inside a sentence.
"""

from __future__ import annotations

import re
from collections.abc import Mapping

from ..artifacts.windows.eventlog.constants import (
    EVENTLOG_TRIAGE_IDENTITY_KEYS,
    EVENTLOG_TRIAGE_PIVOT_KEYS,
)
from .report_text import (
    SKIP_REASON_LABELS,
    TEXT_STATUS_LABELS,
    detail_text,
    message_text,
)

CUT_FIELDS: Mapping[str, str] = {
    "actor_entries_truncated": "대화 상대 목록",
    "also_in_truncated": "같은 사건이 적힌 다른 기록의 목록",
    "archive_embedded_parse_truncated": "클라우드 내보내기 안에 든 파일의 해석",
    "archive_manifest_truncated": "클라우드 내보내기의 파일 목록",
    "attachments_truncated": "메일 첨부 목록",
    "banner_text_truncated": "로그온 안내문",
    "body_truncated": "메일 본문",
    "bounded_preview_truncated": "미리보기 글",
    "box_inventory_truncated": "영상 파일의 내부 구조 목록",
    "box_walk_limit_reached": "영상 파일의 내부 구조 해석",
    "cache_body_truncated": "캐시에 남은 본문",
    "candidates_truncated": "후보 목록",
    "capped": "로그인 기록 파일",
    "chat_databases_truncated": "대화 데이터베이스 목록",
    "command_line_truncated": "명령줄",
    "context_limit_reached": "대화 앞뒤 문맥",
    "count_truncated": "탐지 건수 집계",
    "decoded_strings_truncated": "해석한 문자열 목록",
    "deleted_cell_rows_truncated": "레지스트리에서 지워진 항목의 목록",
    "event_data_items_truncated": "이벤트의 세부 값 목록",
    "event_data_values_truncated": "이벤트의 세부 값 목록",
    "extracted_strings_truncated": "이벤트에서 뽑은 문자열 목록",
    "file_reference_candidates_truncated": "Prefetch의 참조 파일 후보",
    "fingerprint_truncated": "입력 확인값을 계산한 파일 목록",
    "referenced_files_truncated": "Prefetch의 참조 파일 목록",
    "referenced_paths_truncated": "Prefetch의 참조 경로 목록",
    "destinations_truncated": "점프 목록의 대상",
    "destlist_entry_candidates_truncated": "점프 목록의 항목 후보",
    "destlist_unlinked_entry_candidates_truncated": "점프 목록에서 끊긴 항목 후보",
    "devices_truncated": "USB 설치 기록의 장치 목록",
    "directory_strings_truncated": "프리페치에 적힌 폴더 목록",
    "enclosed_message_depth_limited": "메일 안에 여러 겹으로 든 메일",
    "duplicate_groups_truncated": "같은 내용의 파일 묶음 목록",
    "entries_truncated": "저장소 항목 목록",
    "entry_manifest_truncated": "압축 파일의 항목 목록",
    "event_data_truncated": "이벤트 로그의 데이터 값",
    "event_message_truncated": "이벤트 로그의 설명문",
    "event_truncated": "대화·활동 시간순 목록",
    "events_truncated": "사건 목록",
    "export_failed_locations_truncated": "이벤트 로그에서 내보내지 못한 위치 목록",
    "export_truncated": "메일함 내보내기",
    "external_references_truncated": "문서의 외부 연결 목록",
    "files_truncated": "살펴본 파일 목록",
    "folder_path_truncated": "북마크 폴더 경로",
    "fuzzy_text_duplicates_truncated": "내용이 비슷한 문서 묶음",
    "header_executable_name_may_be_truncated": "프리페치에 적힌 실행 파일 이름은 형식상 29자까지만 저장되어 뒷부분이 없을 수 있습니다.",
    "index_table_truncated": "브라우저 캐시 색인",
    "interesting_entries_truncated": "백신 로그의 주요 항목 목록",
    "inventory_truncated": "브라우저 저장소 목록",
    "ioc_scanner_truncated": "침해 지표 검사 결과",
    "key_rows_truncated": "키별 시각 목록",
    "key_samples_truncated": "웹 저장소 키 예시",
    "key_times_truncated": "키별 시각",
    "key_truncated": "브라우저 캐시 주소",
    "line_cap_reached": "프로그램 호환성 기록 파일",
    "linked_source_refs_truncated": "연결된 원본 목록",
    "local_file_truncated": "로컬 파일 경로",
    "log_read_truncated": "백신 로그 읽기",
    "may_be_truncated": "형식상 뒷부분이 없을 수 있는 값이 있습니다.",
    "media_message_links_truncated": "메시지와 미디어의 연결 목록",
    "message_limit_reached": "대화 메시지",
    "message_rows_truncated": "대화 메시지 목록",
    "message_text_truncated": "대화 본문",
    "message_truncated": "메시지 본문",
    "minidump_modules_truncated": "메모리 덤프의 모듈 목록",
    "mismatch_candidates_truncated": "확장자와 내용이 다른 파일 목록",
    "native_records_truncated": "끝까지 읽지 못한 이벤트 로그가 있어 그 안의 기록 일부가 빠졌습니다.",
    "native_srum_row_candidates_truncated": "SRUM 기록 후보 목록",
    "ole_streams_truncated": "문서 내부 스트림 목록",
    "origin_cap_reached": "웹 저장소를 쓴 사이트 목록",
    "output_truncated": "압축을 푼 내용",
    "parse_truncated": "파일 해석",
    "path_candidate_rows_truncated": "실행 파일 경로 후보",
    "persistence_candidate_truncated": "자동 실행 후보",
    "pivots_truncated": "메모리에서 찾은 단서 목록",
    "preview_limited": "숨은 데이터의 미리보기",
    "preview_truncated": "화면용 미리보기",
    "read_truncated": "검색 색인 파일 읽기",
    "recent_items_truncated": "최근 항목 목록",
    "recovery_candidate_events_truncated": "복원한 이벤트 로그 후보",
    "reference_rows_truncated": "프리페치 참조 파일 목록",
    "review_queue_truncated": "검토 대상 목록",
    "row_citations_truncated": "인용 목록",
    "sample_entries_truncated": "압축 파일의 항목 예시",
    "scan_capped": "파일 검사",
    "scan_truncated": "파일 검사",
    "schema_entries_truncated": "내보내기 형식 목록",
    "source_value_hex_truncated": "웹 저장소 원문 값",
    "sources_truncated": "지표가 나온 원본 목록",
    "storage_key_hex_truncated": "웹 저장소 키 원문",
    "storage_key_truncated": "웹 저장소 키",
    "stream0_truncated": "브라우저 캐시 머리글",
    "string_candidate_truncated": "문자열 후보 목록",
    "string_limit_reached": "레지스트리에서 찾은 문자열",
    "substring_expansion_truncated": "부분 일치 검색어 확장",
    "suppressed_candidates_truncated": "알려진 정상 파일이라 제외한 목록",
    "table_inventory_capped": "데이터베이스 표 목록",
    "table_names_truncated": "데이터베이스 표 이름 목록",
    "tables_truncated": "데이터베이스 표 목록",
    "text_truncated": "본문",
    "timeline_event_truncated": "대화·활동 시간순 목록",
    "timeline_rows_truncated": "데이터베이스에서 뽑은 시각 기록",
    "timeline_samples_truncated": "데이터베이스의 시각 예시",
    "truncated_by_cap": "ShimCache 항목",
    "truncated_by_row_cap": "휴대폰 추출물의 표",
    "truncated_by_row_limit": "아이폰 백업의 파일 목록",
    "truncated_entries": "압축 파일의 항목 목록",
    "truncated_export_count": "메일 내보내기",
    "truncated_inventory_count": "브라우저 저장소 목록",
    "truncated_tables": "데이터베이스 표 목록",
    "unified_contact_call_sms_view_truncated": "연락처·통화·메시지를 상대별로 모은 목록",
    "unified_timeline_truncated": "브라우저 활동 시간순 목록",
    "value_text_truncated": "웹 저장소 값",
    "value_truncated": "브라우저에 저장된 값",
    "walk_truncated": "백신 로그 읽기",
    "xmp_truncated": "사진 편집 정보",
}
LOST_RECORDS: Mapping[str, str] = {
    "attachments_incomplete": "메일 {:,}통은 끝이 없는 첨부가 있습니다. 그 첨부의 크기와 SHA-256은 남아 있는 부분의 값입니다.",
    "catalog_incomplete": "데이터베이스 {:,}개는 구조 정보가 손상되어 읽지 못한 값이 있습니다.",
    "hive_incomplete": "레지스트리 하이브 {:,}개는 잘렸거나 일부가 손상되어 읽지 못한 키와 값이 있습니다.",
    "jumplist_incomplete": "점프 목록 {:,}개는 잘렸거나 손상되어 읽지 못한 항목이 있습니다.",
    "lnk_incomplete": "바로가기 파일 {:,}개는 잘렸거나 손상되어 대상 경로나 시각이 일부 없을 수 있습니다.",
    "message_bytes_truncated": "메일 {:,}통은 크기 상한까지만 읽어 뒷부분의 본문과 첨부가 결과에 없습니다.",
    "message_incomplete": "메일 {:,}통은 중간에서 끝나 뒷부분의 본문과 첨부가 없을 수 있습니다.",
    "native_records_truncated": "이벤트 로그 파일 {:,}개는 잘렸거나 일부가 손상되어 읽지 못한 기록이 있습니다.",
    "prefetch_incomplete": "프리패치 파일 {:,}개는 잘려 있어 실행 횟수, 실행 시각, 참조 파일이 일부만 있거나 없습니다.",
    "record_limit_reached": "파일시스템 기록 파일 {:,}개는 앞부분의 기록만 읽어 나머지 기록이 목록과 타임라인에 없습니다.",
    "response_truncated": "브라우저가 끝까지 받지 못한 서버 응답 {:,}건은 받은 부분만 캐시에 있습니다.",
    "schema_rows_truncated": "SRUM 파일 {:,}개는 사용 기록을 상한까지만 읽어 나머지 기록이 결과에 없습니다.",
    "truncated_records": "로그인 기록 {:,}건은 파일이 그 기록의 중간에서 끝나 읽지 못했습니다.",
}
"""What a flag of a source or record that lacks a part says; a report never calls it a shortened value."""
# WHY: the rest of ``CUT_FIELDS`` are lists of which the evidence row keeps the first entries.
_SHORT_VALUES = frozenset(
    {
        "banner_text_truncated", "body_truncated", "bounded_preview_truncated", "cache_body_truncated", "command_line_truncated",
        "event_data_truncated", "event_message_truncated", "folder_path_truncated", "key_truncated", "local_file_truncated",
        "message_text_truncated", "message_truncated", "preview_limited", "preview_truncated", "source_value_hex_truncated", "storage_key_hex_truncated",
        "storage_key_truncated", "stream0_truncated", "text_truncated", "value_text_truncated", "value_truncated", "xmp_truncated",
    }
)
_READ_LIMITS = frozenset(
    {
        "archive_embedded_parse_truncated", "box_walk_limit_reached", "capped", "context_limit_reached", "enclosed_message_depth_limited",
        "export_truncated", "files_truncated", "index_table_truncated", "ioc_scanner_truncated", "line_cap_reached", "log_read_truncated",
        "message_limit_reached", "message_rows_truncated", "origin_cap_reached", "output_truncated", "parse_truncated", "read_truncated",
        "scan_capped", "scan_truncated", "timeline_rows_truncated", "truncated_by_cap", "truncated_by_row_cap",
        "truncated_by_row_limit", "truncated_export_count", "walk_truncated",
    }
)
# WHY: the event log collector cuts any of these fields and records ``<field>_truncated`` in the artifact row.
_EVENT_VALUES = frozenset(f"{key}_truncated" for key in (*EVENTLOG_TRIAGE_IDENTITY_KEYS, *EVENTLOG_TRIAGE_PIVOT_KEYS))


def _cut_field(flag: str) -> str | None:
    return CUT_FIELDS.get(flag) or ("이벤트의 긴 값" if flag in _EVENT_VALUES else None)


CUT_OBJECTS: Mapping[str, str] = {
    "archives": "압축 파일 안의 문서 읽기",
    "decode_summary": "브라우저 캐시 데이터베이스 해석",
    "document_translation": "번역문",
    "duplicate_content_manifest": "같은 내용의 파일 비교",
    "file_signature_profile": "파일 서명 검사",
    "fuzzy_text_comparison_coverage": "내용이 비슷한 문서 찾기",
    "fuzzy_text_duplicate_profile": "내용이 비슷한 문서 묶음",
    "hash_cache_manifest": "해시 재사용 기록",
    "indicator_scan": "지표 추출",
    "indicators": "지표 목록",
    "mailboxes": "Outlook 메일함 색인",
    "ocr_sidecar": "글자 인식 결과",
    "registry_depth": "레지스트리 세부 해석",
    "scan_coverage": "파일 검사",
    "size_caps": "문서 본문 추출",
    "summary": "결과 목록",
    "target_inventory": "누락 위험 점검의 파일 목록",
}
_STEP_CODES: Mapping[str, str] = {
    "docs:binary-rejected": "글자가 아닌 내용이 많은 문서는 본문을 검색 색인에 넣지 않았습니다.",
    "docs:too-large": "크기 상한을 넘은 문서는 본문을 추출하지 않았습니다.",
    "docs:zip-unreadable": "열지 못한 압축 파일 안의 문서는 확인하지 못했습니다.",
    "docs:zip-nested": "압축 파일 안에 다시 들어 있는 압축 파일은 열지 않았습니다.",
    "docs:msg-unreadable": "메일로 읽지 못한 MSG 파일은 찾은 문자열만 색인했습니다.",
    "docs:attachments": "본문을 색인하지 못한 메일 첨부가 있습니다.",
    "docs:mailbox-unreadable": "열지 못한 Outlook 메일함의 메일은 색인하지 못했습니다.",
    "docs:mailbox-items": "Outlook 메일함에서 읽지 못한 항목이 있습니다.",
    "docs:mailbox-damaged": "손상이 있는 Outlook 메일함은 빠진 메일이 있을 수 있습니다.",
    "docs:mailbox-limit": "일부 Outlook 메일함은 항목 상한까지만 색인했습니다.",
    "indicators:rules-skipped": "지원하지 않는 구문이 있어 적용하지 않은 탐지 규칙이 있습니다.",
}
_STEP_CODE_FAMILIES: Mapping[str, str] = {
    "scan-coverage": "검사하지 않은 후보 파일이 있습니다.",
    "ntfs-scan": "파일시스템 기록은 앞부분만 읽어 나머지 기록이 목록과 타임라인에 없습니다.",
    "records-not-read": "끝까지 읽지 못한 자료가 있어 나머지 기록이 결과에 없습니다.",
    "row-truncation": "내용의 일부만 저장한 기록이 있습니다.",
}
REASON_TEXT: Mapping[str, str] = {
    **TEXT_STATUS_LABELS,
    **SKIP_REASON_LABELS,
    "archive": "압축 파일",
    "audio": "음성",
    "binary-rejected": "글자가 아닌 내용",
    "database": "데이터베이스",
    "directory-unreadable": "읽지 못한 폴더",
    "file-unreadable": "열지 못한 파일",
    "stat-error": "정보를 읽지 못한 파일",
    "document": "설정·로그·마크업 파일",
    "email": "메일 보관 파일",
    "empty": "빈 파일",
    "encrypted": "암호화되어 열지 못함",
    "error": "추출 실패",
    "executable": "실행 파일",
    "image": "이미지",
    "no-text": "본문에 글자가 없음(스캔 이미지일 수 있음)",
    "other": "기타",
    "too-large": "크기 상한 초과",
    "unknown": "사유 기록 없음",
    "unsupported": "지원하지 않는 형식",
    "video": "영상",
}


def limit_sentence(code: str) -> str | None:
    """The Korean sentence of one disclosed limit key; ``None`` when the key is not known."""
    if code in _STEP_CODES:
        return _STEP_CODES[code]
    family, separator, _kind = code.partition(":")
    if separator and family in _STEP_CODE_FAMILIES:
        return _STEP_CODE_FAMILIES[family]
    if code.endswith("collection_status=partial"):
        return "수집이 끝까지 가지 않아 일부 결과만 있습니다."
    parts = code.split(".")
    leaf = parts[-1]
    if leaf in LOST_RECORDS:
        return re.sub(r" \{:,\}(?:개|통|건)", "", LOST_RECORDS[leaf].replace("파일 {:,}개는", "파일은"))
    if leaf in ("truncated", "limit_reached"):
        cut = CUT_OBJECTS.get(parts[-2] if len(parts) > 1 else "summary")
    else:
        cut = _cut_field(leaf)
    if cut is None:
        return None
    return cut if cut.endswith(".") else f"{_CUT_SHORT}({cut})."


def reasons_text(counts: Mapping[str, object]) -> tuple[str, list[str]]:
    """``크기 상한 초과 3건, 암호화 1건`` and the reason codes that have no Korean text."""
    shown, unknown, other = [], [], 0
    for code, count in counts.items():
        if not isinstance(count, int) or not count:
            continue
        # WHY: some artifact collectors record the reason itself in Korean instead of a key.
        text = REASON_TEXT.get(str(code)) or (str(code) if re.search("[가-힣]", str(code)) else None)
        if text:
            shown.append(f"{text} {count:,}건")
        else:
            unknown.append(str(code))
            other += count
    if other:
        shown.append(f"그 밖의 사유 {other:,}건")
    return ", ".join(shown), unknown


_ROW_CUT = re.compile(r"(?:[\w-]+: )?(?:행 단위 절단 (\d+)행 — 원문 일부만 보존됨|일부만 읽음 (\d+)행, 나머지는 결과에 없음) \((.*)\)")
_ROW_FLAG = re.compile(r"([\w.-]+)(?: |=)(\d+)(?:행)?")
_CAP_LIST = re.compile(r"상한/절단 적용 — 결과가 전수가 아님: (.*?)(?: 외 \d+건)?$")
_CUT_SHORT = "상한에 걸려 일부만 남겼습니다"
_SKIPPED_RULES = re.compile(r"규칙 (\d+)개는 지원하지 않는 구문이 있어 적용하지 않음 — (.*)")
NOT_CHOSEN = "선택하지 않은 처리입니다."
_CASE_DB_FAILED = re.compile(r"케이스 DB를 만들지 못했습니다\((.*)\)\.( 이전 실행의 케이스 DB는 그대로 두었습니다\.)? 검색은 .*", re.DOTALL)
_MESSAGES = (
    (re.compile(r"문서 (\d+)건: 비인쇄 문자 비율 초과로 본문 미색인.*"), "문서 {0}건은 글자가 아닌 내용이 많아 본문을 검색 색인에 넣지 않았습니다."),
    (re.compile(r"문서 (\d+)건: 크기 상한 초과로 본문 미추출.*"), "문서 {0}건은 크기 상한을 넘어 본문을 추출하지 않았습니다."),
    (re.compile(r"(?:[\w-]+: )?표시용 미리보기 절단 (\d+)행 .*"), "기록 {0}건은 화면용 미리보기만 줄였습니다. 전체 값은 원본 파일에 있습니다."),
    (re.compile(r"(?:[\w-]+: )?후보 (\d+)개 중 (\d+)개 파일 미선별 \((.*)\)"), "후보 파일 {0}개 중 {1}개를 검사하지 않았습니다({2})."),
    (re.compile(r"(\$.+?): 앞부분의 기록만 읽음 — .*"), "{0}는 앞부분의 기록만 읽어 나머지 기록이 목록과 타임라인에 없습니다."),
    (re.compile(r"(?:(?:[\w-]+ )?수집 건너뜀: )?(?:[\w-]+: )?옵션 꺼짐(?: \(\d+\))?"), NOT_CHOSEN),
    (re.compile(r"실행 전 제외\.?"), "실행하기 전에 제외한 항목입니다."),
    (re.compile(r"폴더 입력\.?"), "폴더를 입력해 이미지에서 추출할 것이 없었습니다."),
    (re.compile(r"extraction-disabled.*|추출은 기본으로 꺼져 있습니다\..*"), "파일을 따로 복사하는 추출은 선택하지 않았습니다."),
    (re.compile(r".*deepfake_lens.*"), "합성 미디어 선별 모듈이 설치되어 있지 않아 실행하지 않았습니다."),
    (re.compile(r"(?:[\w-]+ )?수집 건너뜀: (.*?) \(\d+\)"), "건너뛰었습니다. 사유: {0}"),
    (re.compile(r"누락 위험 점검: [\w-]+: 파서 오류가 있습니다\..*"), ""),
    # WHY: RunDisclosures names the build of evidence rows that another build wrote.
    (re.compile(r"다른 빌드가 만든 산출물을 재사용했습니다\..*"), ""),
    (
        re.compile(r"케이스 DB의 행 전체 색인을 만들지 못했습니다\((.*)\)\. 파일의 .*", re.DOTALL),
        "케이스 DB의 전체 색인을 만들지 못해({0}) 파일의 시각·크기·분류와 타임라인의 상세 값은 검색되지 않습니다.",
    ),
    (re.compile(r"읽지 못한 산출물이 있어 그 행은 케이스 DB에 없습니다: (.*)"), "처리 결과 일부를 읽지 못해 케이스 DB에 넣지 못했습니다({0})."),
    (re.compile(r"이전 판정·북마크 ([\d,]+)건은 .*"), "이 결과를 만들 때 이전 판정·북마크 {0}건은 같은 증거나 같은 행이라는 것을 확인하지 못해 붙이지 않았습니다. '다시 확인할 이전 판정'에 있습니다."),
)


def message_sentences(message: str, step: str) -> tuple[list[str], list[str]]:
    """The sentences of one recorded step message and the keys in it that have no Korean text."""
    if not message.strip():
        return [], []
    listed = _CAP_LIST.match(message)
    if listed:
        return limit_sentences(re.split(r", ", listed[1]))
    cut = _ROW_CUT.match(message)
    if cut:
        return row_cut_sentences({name: int(count) for name, count in _ROW_FLAG.findall(cut[3])}, int(cut[1] or cut[2]))
    skipped = _SKIPPED_RULES.fullmatch(message)
    if skipped:
        # WHY: the reason names a construct of the YARA rule format in English, so it goes to the appendix as recorded.
        return [f"탐지 규칙 {skipped[1]}개는 지원하지 않는 구문이 있어 적용하지 않았습니다."], [skipped[2]]
    failed = _CASE_DB_FAILED.fullmatch(message)
    if failed:
        return [f"케이스 DB를 만들지 못했습니다({message_text(failed[1])}).{failed[2] or ''} 검색 결과가 일부만 나올 수 있습니다."], []
    for pattern, text in _MESSAGES:
        found = pattern.fullmatch(message)
        if found:
            return ([text.format(*found.groups())] if text else []), []
    shown = message_text(message, step=step)
    if not re.search("[가-힣]", shown):
        return ["프로그램이 처리 메시지를 남겼습니다. 원문은 내부 코드에 있습니다."], [shown]
    return [_as_sentence(shown)], []


def limit_sentences(codes: list[str]) -> tuple[list[str], list[str]]:
    """One sentence naming everything a cap cut, then the sentences of other limits; the codes without a text."""
    cut: dict[str, None] = {}
    sentences: dict[str, None] = {}
    unknown: list[str] = []
    for code in codes:
        sentence = limit_sentence(code)
        if sentence is None:
            unknown.append(code)
        elif sentence.startswith(_CUT_SHORT):
            cut[sentence.removeprefix(_CUT_SHORT + "(").removesuffix(").")] = None
        else:
            sentences[sentence] = None
    return [*([f"{_CUT_SHORT}({', '.join(cut)})."] if cut else []), *sentences], unknown


_OF_THE_SERVER = "response_truncated"
_LOSSES = re.compile(
    "|".join(
        [
            *(re.escape(text).replace(re.escape("{:,}"), r"[\d,]+") for leaf, text in LOST_RECORDS.items() if leaf != _OF_THE_SERVER),
            *(re.escape(limit_sentence(leaf) or "") for leaf in LOST_RECORDS if leaf != _OF_THE_SERVER),
            *(re.escape(_STEP_CODE_FAMILIES[family]) for family in ("scan-coverage", "ntfs-scan", "records-not-read")),
            "상한까지만 읽은 자료가 있어 .*",
        ]
    )
)


def states_unread_evidence(sentence: str) -> bool:
    """Whether a sentence of this module says that records of the evidence are not in the result."""
    return _LOSSES.fullmatch(sentence) is not None


def names_unread_records(flag: str) -> bool:
    """Whether ``flag`` (``<artifact type>.<name>``) says that a part of a source was not read, not that a stored value or list is short."""
    leaf = flag.rsplit(".", 1)[-1]
    return leaf in LOST_RECORDS or leaf in _READ_LIMITS or flag == "collection-error.truncated"


def row_cut_sentences(flags: Mapping[str, object], rows: int) -> tuple[list[str], list[str]]:
    """What the rows of a collector say is missing from them, one sentence for each kind of loss, and the flags without a text.

    ``rows``: how many rows carry a flag, 0 when that is not known. A flag without a text gives a sentence that holds for
    every loss."""
    lost: dict[str, int] = {}
    kinds: dict[str, dict[str, int]] = {"value": {}, "list": {}, "read": {}}
    counts: dict[str, list[int]] = {"value": [], "list": [], "read": []}
    unknown: dict[str, int] = {}
    for name, value in flags.items():
        leaf, count = name.rsplit(".", 1)[-1], value if isinstance(value, int) else 0
        cut = _cut_field(leaf)
        if leaf in LOST_RECORDS:
            lost[leaf] = lost.get(leaf, 0) + count
        elif cut is None:
            unknown[name] = count
        elif not cut.endswith("."):
            kind = "read" if leaf in _READ_LIMITS else "value" if leaf in _SHORT_VALUES or leaf in _EVENT_VALUES else "list"
            kinds[kind][cut] = kinds[kind].get(cut, 0) + count
            counts[kind].append(count)
    groups = sum(map(bool, (lost, unknown, *kinds.values())))
    sentences = [text.format(count) for leaf, text in LOST_RECORDS.items() if (count := lost.get(leaf))]
    if kinds["read"]:
        sentences.append(f"상한까지만 읽은 자료가 있어 그 뒤의 기록은 결과에 없습니다({_counted(kinds['read'])}).")
    for kind, text in (("value", "긴 값의 일부만 저장"), ("list", "목록의 앞부분만 저장")):
        if listed := _counted(kinds[kind]):
            total = counts[kind][0] if len(counts[kind]) == 1 else rows if groups == 1 else 0
            sentences.append(f"기록 {total:,}건은 {text}했습니다({listed})." if total else f"{text}한 기록이 있습니다({listed}).")
    if unknown or (rows and not groups):
        total = sum(unknown.values()) or rows
        sentences.append(f"기록 {total:,}건은 내용의 일부만 결과에 있습니다.{' 해당 항목은 내부 코드에 있습니다.' if unknown else ''}")
    return sentences, list(unknown)


def _counted(cuts: Mapping[str, int]) -> str:
    return ", ".join(f"{cut} {count:,}건" for cut, count in cuts.items())


def _as_sentence(text: str) -> str:
    text = re.sub(r"\s*\(CLI [^)]*\)", "", detail_text(text)).strip()
    return text if not text or text[-1] in ".?!)" else f"{text}."


_COMPARISONS = (
    (re.compile(r"(.+) and (.+) match"), "{0}과(와) {1}은(는) 내용이 같습니다."),
    (re.compile(r"(.+) differs from (.+)"), "{0}과(와) {1}은(는) 내용이 다릅니다."),
    (re.compile(r"(.+) exists only on the left side"), "{0}은(는) 앞쪽 자료에만 있습니다."),
    (re.compile(r"(.+) exists only on the right side"), "{0}은(는) 뒤쪽 자료에만 있습니다."),
    (re.compile(r"Both compare inputs are missing"), "비교할 두 파일이 모두 없습니다."),
    (
        re.compile(r"(.+) and (.+) have the same length; content not verified \(no hashes\)"),
        "{0}과(와) {1}은(는) 크기가 같습니다. 해시가 없어 내용은 비교하지 못했습니다.",
    ),
)


def comparison_warning(reference: Mapping[str, object]) -> str:
    checks = reference.get("comparison_verification")
    if reference.get("command") != "compare":
        return ""
    states = []
    for side, label in (("left", "왼쪽"), ("right", "오른쪽")):
        check = checks.get(side) if isinstance(checks, Mapping) else None
        status = check.get("status") if isinstance(check, Mapping) else None
        if status != "matched":
            states.append(label + (" 파일 변경 감지" if status == "changed" else " 파일 재확인 불가"))
    return "비교 당시의 결과입니다. " + ", ".join(states) + "." if states else ""


def comparison_text(summary: object) -> str:
    """The recorded summary of a file comparison in Korean; any other summary as it is."""
    text = str(summary or "")
    for pattern, sentence in _COMPARISONS:
        found = pattern.fullmatch(text)
        if found:
            return sentence.format(*found.groups())
    return text
