"""Run step rows and warning-level helpers."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from pathlib import Path

from ..collector_errors import REASON_LABELS_KO, reason_next_actions
from ..docs.extraction import UNREAD_OUTLOOK_FILE
from ..extract import extract_manifest_disabled
from ..report_codes import names_unread_records
from ..report_text import NO_ROWS_NOTICE
from ..rules import RuleSet, date_undecided_message, skipped_rules_message

__all__ = [
    "annotate_step",
    "apply_cap_disclosures",
    "apply_case_db_warnings",
    "apply_other_build_warnings",
    "apply_row_truncation_warnings",
    "apply_silent_failure_verdicts",
    "apply_skipped_rules_warning",
    "apply_undecided_date_warnings",
    "build_extract_step",
    "build_silent_failure_step",
    "build_step_rows",
    "collect_cap_disclosures",
    "count_skip_reasons",
    "docs_warning_level",
    "docs_warning_messages",
    "extract_warning_level",
    "extract_warning_messages",
    "files_warning_level",
    "files_warning_messages",
    "highest_warning_level",
    "mark_reused_step",
]


def build_step_rows(
    *,
    manifest_payload: Mapping[str, object],
    docs_payload: Mapping[str, object],
    files_payload: Mapping[str, object],
    docs_extract_payload: Mapping[str, object],
    files_extract_payload: Mapping[str, object],
    artifact_payloads: Mapping[str, Mapping[str, object]],
    timeline_payload: Mapping[str, object],
    indicators_payload: Mapping[str, object],
    outputs: Mapping[str, Path],
    reused_outputs: set[str] | None = None,
) -> list[dict[str, object]]:
    provider_count = len(manifest_payload.get("providers", []))
    timeline_count = int(timeline_payload.get("summary", {}).get("event_count", 0))
    indicator_count = int(indicators_payload.get("summary", {}).get("indicator_count", 0))
    rows: list[dict[str, object]] = [
        annotate_step(
            {
                "name": "manifest",
                "status": "completed",
                "output": str(outputs["manifest"]),
                "provider_count": provider_count,
            },
            warning_level="notice" if provider_count == 0 else "none",
            warning_messages=["실행한 수집기가 없습니다."] if provider_count == 0 else [],
        ),
        annotate_step(
            {
                "name": "docs",
                "status": "completed",
                "output": str(outputs["docs"]),
                "candidate_count": int(docs_payload.get("summary", {}).get("candidate_count", 0)),
                "match_count": int(docs_payload.get("summary", {}).get("match_count", 0)),
            },
            warning_level=docs_warning_level(docs_payload),
            warning_messages=docs_warning_messages(docs_payload),
        ),
        annotate_step(
            {
                "name": "files",
                "status": "completed",
                "output": str(outputs["files"]),
                "scanned_file_count": int(files_payload.get("summary", {}).get("scanned_file_count", 0)),
                "candidate_count": int(files_payload.get("summary", {}).get("candidate_count", 0)),
            },
            warning_level=files_warning_level(files_payload),
            warning_messages=files_warning_messages(files_payload),
        ),
        *(
            _artifact_step(kind, payload, output=outputs[f"artifacts_{kind}"])
            for kind, payload in artifact_payloads.items()
        ),
        build_extract_step("docs-extract", outputs["docs_extract_manifest"], docs_extract_payload),
        build_extract_step("files-extract", outputs["files_extract_manifest"], files_extract_payload),
        annotate_step(
            {
                "name": "timeline",
                "status": "completed",
                "output": str(outputs["timeline"]),
                "event_count": timeline_count,
                "report": str(outputs["timeline_report"]),
            },
            warning_level="notice" if timeline_count == 0 else "none",
            warning_messages=[
                "타임라인 이벤트가 없습니다. 시각이 있는 기록이 증거에 있는지 확인하세요."
            ]
            if timeline_count == 0
            else [],
        ),
        annotate_step(
            {
                "name": "indicators",
                "status": "completed",
                "output": str(outputs["indicators"]),
                "indicator_count": indicator_count,
                "matched_indicator_count": int(indicators_payload.get("summary", {}).get("matched_indicator_count", 0)),
            },
            warning_level="notice" if indicator_count == 0 else "none",
            warning_messages=[
                "URL, 도메인, IP, 해시 지표가 없습니다."
            ]
            if indicator_count == 0
            else [],
        ),
    ]
    for row in rows:
        mark_reused_step(row, reused_outputs or set())
    payload_by_step: dict[str, Mapping[str, object]] = {
        "docs": docs_payload,
        "files": files_payload,
        "timeline": timeline_payload,
        "indicators": indicators_payload,
        **{f"artifacts-{kind}": payload for kind, payload in artifact_payloads.items()},
    }
    apply_cap_disclosures(rows, payload_by_step)
    apply_row_truncation_warnings(rows, timeline_payload=timeline_payload, docs_payload=docs_payload)
    return rows


def _artifact_step(kind: str, payload: Mapping[str, object], *, output: Path) -> dict[str, object]:
    """Step row of one provider: its row and error counts and why it has none or failed."""
    artifact_count = int(payload.get("summary", {}).get("artifact_count", 0))
    kind_summary = payload.get("summary", {}) if isinstance(payload.get("summary"), Mapping) else {}
    parser_error_count = int(kind_summary.get("parser_error_count", 0))
    skipped = str(kind_summary.get("collection_status") or "") == "skipped"
    notes = [str(item) for item in kind_summary.get("collection_notes") or [] if str(item)]
    skip_reasons = kind_summary.get("skip_reasons") if isinstance(kind_summary.get("skip_reasons"), Mapping) else {}
    error_reasons = (
        kind_summary.get("parser_error_reasons")
        if isinstance(kind_summary.get("parser_error_reasons"), Mapping)
        else {}
    )
    messages: list[str]
    if parser_error_count:
        level = "failed"
        # One message, as before: the reason breakdown and the next action ride
        # along so they do not inflate ``summary.counts.validation_issues``.
        parts = [f"{kind}: 파서 오류 {parser_error_count}건(나머지 처리는 계속함)."]
        if error_reasons:
            breakdown = ", ".join(
                f"{REASON_LABELS_KO.get(str(reason), str(reason))} {count}건"
                for reason, count in error_reasons.items()
            )
            parts.append(f"사유: {breakdown}.")
        parts.extend(reason_next_actions(error_reasons))
        messages = [" ".join(parts)]
    elif skipped:
        level = "notice"
        reasons = ", ".join(f"{reason} ({count})" for reason, count in skip_reasons.items()) or "의존성 없음"
        messages = [f"{kind} 수집 건너뜀: {reasons}"]
    elif artifact_count == 0:
        level = "notice"
        messages = [f"{kind}: {NO_ROWS_NOTICE}"]
    else:
        level = "none"
        messages = []
    messages.extend(f"{kind}: {note}" for note in notes)
    if notes and level == "none":
        level = "notice"
    row = {
        "name": f"artifacts-{kind}",
        "status": "failed_isolated" if parser_error_count else ("skipped" if skipped else "completed"),
        "output": str(output),
        "artifact_count": artifact_count,
        "parser_error_count": parser_error_count,
        **({"parser_error_reasons": dict(error_reasons)} if error_reasons else {}),
    }
    if notes:
        row["collection_notes"] = notes
    if skip_reasons:
        row["skip_reasons"] = dict(skip_reasons)
    row = annotate_step(row, warning_level=level, warning_messages=messages)
    for text in kind_summary.get("not_read") or []:
        _add_step_warning(row, f"{kind}: {text}", cap=f"not-read:{kind}")
    return row


# --- row-level truncation (parser-quality r2) --------------------------------

# Document text statuses that leave a document (partly) unindexed.
DOCS_WARNING_TEXT_STATUSES: dict[str, str] = {
    "too-large": "크기 상한 초과로 본문 미추출",
    "binary-rejected": "비인쇄 문자 비율 초과로 본문 미색인",
}


def _add_row_truncation_warnings(row: dict[str, object], kind: str, disclosure: Mapping[str, object]) -> None:
    """One warning for what was shortened inside rows and one for what was not read at all."""
    flags = disclosure.get("flag_counts") if isinstance(disclosure.get("flag_counts"), Mapping) else {}
    counts = disclosure.get("count_fields") if isinstance(disclosure.get("count_fields"), Mapping) else {}
    rows = int(disclosure.get("rows_with_truncation") or 0)
    unread_flags = {name: count for name, count in flags.items() if names_unread_records(str(name))}
    unread_counts = {name: count for name, count in counts.items() if names_unread_records(str(name))}
    for unread, text, cap in (
        (False, "행 단위 절단 {}행 — 원문 일부만 보존됨", "row-truncation"),
        (True, "일부만 읽음 {}행, 나머지는 결과에 없음", "records-not-read"),
    ):
        own = unread_flags if unread else {name: count for name, count in flags.items() if name not in unread_flags}
        tallies = unread_counts if unread else {name: count for name, count in counts.items() if name not in unread_counts}
        if not own and not tallies and (unread or not rows or unread_flags):
            continue
        parts = [f"{name} {count}행" for name, count in list(own.items())[:6]]
        parts.extend(f"{name}={count}" for name, count in list(tallies.items())[:4])
        shown = rows if len(own) == len(flags) else sum(own.values())
        _add_step_warning(row, f"{kind}: {text.format(shown)} ({', '.join(parts)})", cap=f"{cap}:{kind}")


SCAN_CAP_FLAGS = frozenset({"scan_capped", "capped"})


def _scan_coverage_message(kind: str, coverage: Mapping[str, object]) -> str:
    unscanned = int(coverage.get("unscanned") or 0)
    total = int(coverage.get("candidates") or 0)
    if coverage.get("reason") == "cpu-time-budget":
        budget = coverage.get("cpu_budget_seconds")
        reason = f"CPU 시간 예산{f' {budget:g}초' if isinstance(budget, (int, float)) else ''} 소진"
    else:
        reason = f"파일 수 상한 {coverage.get('max_files')}개" if coverage.get("max_files") else "스캔 상한"
    return f"{kind}: 후보 {total}개 중 {unscanned}개 파일 미선별 ({reason})"


def _without_scan_cap_flags(disclosure: Mapping[str, object]) -> dict[str, object]:
    flags = disclosure.get("flag_counts") if isinstance(disclosure.get("flag_counts"), Mapping) else {}
    kept = {name: count for name, count in flags.items() if str(name).rsplit(".", 1)[-1] not in SCAN_CAP_FLAGS}
    rows = int(disclosure.get("rows_with_truncation") or 0)
    if not kept:
        rows = 0
    return {**disclosure, "flag_counts": kept, "rows_with_truncation": rows}


def apply_row_truncation_warnings(
    rows: list[dict[str, object]],
    *,
    timeline_payload: Mapping[str, object],
    docs_payload: Mapping[str, object],
) -> None:
    """Promote row-level truncation to ``warning_level=warning`` on its step.

    Artifact rows disclose cuts with ``<field>_truncated: true`` (eventlog
    text/event_data/script block/command line, prefetch inline reference
    lists, jumplist streams), ``scan_capped`` (synthetic-media) or numeric
    ``*_truncated_rows``/``*_truncated_count`` (eventlog-file rows); the
    timeline pass counts them per kind (``input_row_truncation``). Documents
    with ``too-large``/``binary-rejected`` text status are disclosed on the
    docs step.
    """
    by_name = {str(row.get("name") or ""): row for row in rows}
    timeline_summary = timeline_payload.get("summary") if isinstance(timeline_payload.get("summary"), Mapping) else {}
    truncation = timeline_summary.get("input_row_truncation") if isinstance(timeline_summary, Mapping) else None
    missing = timeline_summary.get("missing_artifact_row_count")
    if isinstance(missing, int) and missing > 0 and "timeline" in by_name:
        _add_step_warning(by_name["timeline"], f"아티팩트 {missing:,}행을 읽지 못해 읽은 행만 타임라인에 반영했습니다.", cap="missing-artifact-rows")
    for kind, disclosure in (truncation.items() if isinstance(truncation, Mapping) else ()):
        row = by_name.get(f"artifacts-{kind}")
        if row is None or not isinstance(disclosure, Mapping):
            continue
        row["row_truncation"] = dict(disclosure)
        coverage = disclosure.get("scan_coverage") if isinstance(disclosure.get("scan_coverage"), Mapping) else None
        if coverage:
            # A capped scan is "N of M files not scanned", not a truncated row.
            _add_step_warning(row, _scan_coverage_message(str(kind), coverage), cap=f"scan-coverage:{kind}")
            disclosure = _without_scan_cap_flags(disclosure)
        flags = disclosure.get("flag_counts")
        if isinstance(flags, Mapping) and NTFS_METADATA_SCAN_FLAGS.keys() & flags.keys():
            _add_step_warning(row, _bounded_ntfs_scan_message(flags, disclosure.get("partly_read")), cap=f"ntfs-scan:{kind}")
            others = {name: count for name, count in flags.items() if name not in NTFS_METADATA_SCAN_FLAGS}
            disclosure = {**disclosure, "flag_counts": others, "rows_with_truncation": sum(others.values())}
        if int(disclosure.get("rows_with_truncation") or 0) or disclosure.get("count_fields"):
            _add_row_truncation_warnings(row, str(kind), disclosure)
        elif int(disclosure.get("preview_only_rows") or 0) or disclosure.get("preview_count_fields"):
            # Display previews only (EVTX message preview): disclosed, no warning.
            message = (
                f"{kind}: 표시용 미리보기 절단 {int(disclosure.get('preview_only_rows') or 0)}행 "
                "(원본 레코드 값은 보존, 경고 아님)"
            )
            messages = row.setdefault("warning_messages", [])
            if isinstance(messages, list) and message not in messages:
                messages.append(message)
            row["warning_level"] = highest_warning_level([str(row.get("warning_level") or "none"), "notice"])
    docs_row = by_name.get("docs")
    summary = docs_payload.get("summary") if isinstance(docs_payload.get("summary"), Mapping) else {}
    status_counts = summary.get("text_status_counts") if isinstance(summary, Mapping) else None
    if docs_row is not None and isinstance(status_counts, Mapping):
        for status, label in DOCS_WARNING_TEXT_STATUSES.items():
            count = int(status_counts.get(status) or 0)
            if count:
                _add_step_warning(docs_row, f"문서 {count}건: {label} ({status})", cap=f"docs:{status}")
    if docs_row is not None and isinstance(summary, Mapping):
        _add_archive_and_attachment_warnings(docs_row, summary)


UNREAD_ATTACHMENT_STATUSES: dict[str, str] = {
    "archive": "압축 파일",
    "encrypted": "암호화",
    "error": "추출 실패",
    "too-large": "크기 상한 초과",
    "binary-rejected": "비인쇄 문자 비율 초과",
}


def _add_archive_and_attachment_warnings(row: dict[str, object], summary: Mapping[str, object]) -> None:
    archives = summary.get("archives")
    if isinstance(archives, Mapping):
        if archives.get("unreadable_count"):
            _add_step_warning(row, f"ZIP {archives['unreadable_count']:,}개를 열지 못해 안의 문서를 확인하지 못함", cap="docs:zip-unreadable")
        closed = archives.get("closed_count")
        if closed:
            names = ", ".join(re.split(r"[\\/]", str(name))[-1] for name in (archives.get("closed") or [])[:3])
            _add_step_warning(
                row,
                f"압축 파일 {closed:,}개(7z·RAR·EGG·ALZ·CAB·ZIPX)는 안의 문서를 읽지 않음: {names}{' 등' if closed > 3 else ''}. 압축을 푼 폴더를 증거로 추가해야 함",
                cap="docs:archive-closed",
            )
        nested = (archives.get("unread_member_kind_counts") or {}).get("archive")
        if nested:
            _add_step_warning(
                row, f"ZIP 안의 압축 파일 {nested:,}개는 열지 않음 — 압축을 푼 폴더를 다시 분석해야 함", cap="docs:zip-nested"
            )
    _add_mailbox_warnings(row, summary.get("mailboxes"))
    methods = summary.get("extraction_method_counts")
    unread_msg = int(methods.get(UNREAD_OUTLOOK_FILE) or 0) if isinstance(methods, Mapping) else 0
    if unread_msg:
        _add_step_warning(row, f"MSG 파일 {unread_msg:,}개를 메일로 읽지 못해 찾은 문자열만 색인함", cap="docs:msg-unreadable")
    attachments = summary.get("attachments")
    counts = attachments.get("not_indexed_status_counts") if isinstance(attachments, Mapping) else None
    unread = {name: int(counts.get(name) or 0) for name in UNREAD_ATTACHMENT_STATUSES} if isinstance(counts, Mapping) else {}
    if any(unread.values()):
        reasons = ", ".join(f"{UNREAD_ATTACHMENT_STATUSES[name]} {count:,}" for name, count in unread.items() if count)
        _add_step_warning(row, f"메일 첨부 {sum(unread.values()):,}개의 본문을 색인하지 못함 ({reasons})", cap="docs:attachments")


def _add_mailbox_warnings(row: dict[str, object], mailboxes: object) -> None:
    if not isinstance(mailboxes, Mapping):
        return
    messages = (
        ("unreadable_count", "Outlook 메일함 {:,}개를 열지 못해 안의 메일을 색인하지 못함", "docs:mailbox-unreadable"),
        ("unread_item_count", "Outlook 메일함의 항목 {:,}개를 읽지 못함(메일 컨테이너 행에 위치가 있음)", "docs:mailbox-items"),
        ("damaged", "손상이 있는 Outlook 메일함 {:,}개: 빠진 메일이 있을 수 있음(메일 컨테이너 행에 내용이 있음)", "docs:mailbox-damaged"),
        ("truncated", "Outlook 메일함 {:,}개는 항목 상한까지만 색인함", "docs:mailbox-limit"),
    )
    for key, message, cap in messages:
        value = mailboxes.get(key)
        count = len(value) if isinstance(value, list) else int(value or 0)
        if count:
            _add_step_warning(row, message.format(count), cap=cap)


NTFS_METADATA_SCAN_FLAGS = {"mft-file.scan_truncated": "$MFT", "usn-journal-file.scan_truncated": "$UsnJrnl"}


def partly_read_text(name: str, counts: object) -> str:
    """``$MFT(312,064건 중 5,000건)``: how far a source was read."""
    read, total = (counts.get("read"), counts.get("total")) if isinstance(counts, Mapping) else (None, None)
    if not isinstance(read, int) or not read:
        return name
    return f"{name}({total:,}건 중 {read:,}건)" if isinstance(total, int) and total > read else f"{name}({read:,}건까지, 전체 수는 확인하지 않음)"


def _bounded_ntfs_scan_message(flags: Mapping[str, object], partly_read: object) -> str:
    counts = partly_read if isinstance(partly_read, Mapping) else {}
    names = "·".join(partly_read_text(label, counts.get(label)) for flag, label in NTFS_METADATA_SCAN_FLAGS.items() if flags.get(flag))
    renames = " $UsnJrnl은 나머지 부분에서 문서, 사진 등의 이름 변경만 더 찾아 넣음." if "$UsnJrnl" in names else ""
    return (
        f"{names}: 앞부분의 기록만 읽음 — 타임라인과 목록에 나머지 기록이 없음.{renames} "
        "전체는 콘솔의 'NTFS 메타 분석'이나 `rapidtriage ntfs-meta`로 확인하세요"
    )


def apply_skipped_rules_warning(rows: list[dict[str, object]], rule_set: RuleSet | None) -> None:
    """Rules of the rule file that were not applied are a warning of the indicators step."""
    message = skipped_rules_message(rule_set)
    for row in rows:
        if message and row.get("name") == "indicators":
            _add_step_warning(row, message, cap="indicators:rules-skipped")


def apply_undecided_date_warnings(rows: list[dict[str, object]], outputs: Mapping[str, Mapping[str, object]]) -> None:
    """A step whose rows hold times of unknown zone at the bound of a dated rule says how many were not decided."""
    for row in rows:
        payload = outputs.get(str(row.get("name")))
        if payload is not None and (message := date_undecided_message(payload)):
            _add_step_warning(row, message, cap="rules:date-zone-unknown")


def apply_other_build_warnings(rows: list[dict[str, object]], other_builds: Mapping[str, object]) -> None:
    """A step whose reused output another build wrote says so: its rows follow that build's rules."""
    for row in rows:
        if row.get("name") in other_builds:
            row["warning_messages"] = [
                *row.get("warning_messages", []),
                "다른 빌드가 만든 산출물을 재사용했습니다. 지금 빌드의 규칙으로 다시 만들려면 --resume 없이 실행하세요.",
            ]
            row["warning_level"] = highest_warning_level([str(row.get("warning_level") or "none"), "warning"])


def apply_case_db_warnings(rows: list[dict[str, object]], case_db_record: Mapping[str, object]) -> None:
    """The persist step says that the case DB is missing or incomplete, and which earlier decisions have no row in it."""
    messages: list[str] = []
    level = "warning"
    if case_db_record.get("status") == "failed":
        level = "failed"
        kept = " 이전 실행의 케이스 DB는 그대로 두었습니다." if case_db_record.get("previous_database_kept") else ""
        messages.append(
            f"케이스 DB를 만들지 못했습니다({case_db_record.get('error')}).{kept} 검색은 산출물을 훑어 찾으므로 시간 제한 때문에 "
            "일부만 나올 수 있습니다. 원인을 고친 뒤 --resume으로 다시 실행하면 케이스 DB를 다시 만듭니다."
        )
    if case_db_record.get("search_index_error"):
        messages.append(
            f"케이스 DB의 행 전체 색인을 만들지 못했습니다({case_db_record['search_index_error']}). 파일의 시각·크기·분류와 타임라인의 상세 필드는 "
            "검색되지 않습니다. case-db --rebuild-search-indexes로 다시 만드세요."
        )
    if case_db_record.get("unread_outputs"):
        messages.append(f"읽지 못한 산출물이 있어 그 행은 케이스 DB에 없습니다: {', '.join(map(str, case_db_record['unread_outputs']))}")  # type: ignore[call-overload]
    left = 0
    for name, key in (("review_marks", "not_linked"), ("bookmarks", "not_moved")):
        section = case_db_record.get(name)
        if isinstance(section, Mapping):
            left += len(section.get(key) or [])
    if left:
        messages.append(
            f"이전 판정·북마크 {left:,}건은 지금 결과의 행에 붙이지 않고 '다시 확인할 이전 판정'에 두었습니다. "
            "같은 증거라는 것이 확인되지 않았거나 같은 행을 하나로 정할 수 없습니다. 콘솔 보고 화면의 목록에 항목별 이유가 있습니다."
        )
    for row in rows:
        if messages and row.get("name") == "persist":
            row["warning_messages"] = [*(row.get("warning_messages") or []), *messages]
            row["warning_level"] = highest_warning_level([str(row.get("warning_level") or "none"), level])


def _add_step_warning(row: dict[str, object], message: str, *, cap: str) -> None:
    messages = row.setdefault("warning_messages", [])
    if isinstance(messages, list) and message not in messages:
        messages.append(message)
    caps = row.setdefault("cap_disclosures", [])
    if isinstance(caps, list) and cap not in caps:
        caps.append(cap)
    row["truncated"] = True
    row["warning_level"] = highest_warning_level([str(row.get("warning_level") or "none"), "warning"])


# --- cap / truncation disclosure (parser-quality r1) -------------------------

_CAP_SCAN_MAX_DEPTH = 4
# Keys that are row arrays (large) or per-row data: never walked for flags.
_CAP_SCAN_SKIP_KEYS = frozenset(
    {"artifacts", "candidates", "results", "events", "indicators", "entries", "skipped", "ioc_scanner_hits", "artifact_type_profiles"}
)


def collect_cap_disclosures(payload: Mapping[str, object]) -> list[str]:
    """Dotted paths of every ``*_truncated``/``truncated`` flag set, partial
    collection status and disclosed cap in a stage payload (not its rows)."""
    found: list[str] = []

    def walk(value: object, path: str, depth: int) -> None:
        if depth > _CAP_SCAN_MAX_DEPTH or not isinstance(value, Mapping):
            return
        for key, item in value.items():
            name = str(key)
            if name in _CAP_SCAN_SKIP_KEYS:
                continue
            dotted = f"{path}.{name}" if path else name
            if (name == "truncated" or name.endswith("_truncated") or name == "limit_reached") and item is True:
                # WHY: evidence: a file that could not be opened is told as unread, not as a limit that was reached.
                if name != "truncated" or value.get("truncation_reasons") != ["read_error"]:
                    found.append(dotted)
            elif name == "collection_status" and item == "partial":
                found.append(f"{dotted}=partial")
            elif isinstance(item, Mapping):
                walk(item, dotted, depth + 1)

    walk(payload, "", 0)
    return sorted(set(found))


def apply_cap_disclosures(rows: list[dict[str, object]], payload_by_step: Mapping[str, Mapping[str, object]]) -> None:
    """Promote every disclosed cap/truncation to ``warning_level=warning``."""
    for row in rows:
        payload = payload_by_step.get(str(row.get("name") or ""))
        if not isinstance(payload, Mapping):
            continue
        caps = collect_cap_disclosures(payload)
        if not caps:
            continue
        row["cap_disclosures"] = caps
        row["truncated"] = True
        messages = row.setdefault("warning_messages", [])
        if isinstance(messages, list):
            shown = ", ".join(caps[:6]) + (f" 외 {len(caps) - 6}건" if len(caps) > 6 else "")
            messages.append(f"상한/절단 적용 — 결과가 전수가 아님: {shown}")
        row["warning_level"] = highest_warning_level([str(row.get("warning_level") or "none"), "warning"])


_SILENT_CHECK_STEPS: tuple[tuple[str, str], ...] = (
    ("artifact-yield-", "artifacts-"),
    ("parser-errors-", "artifacts-"),
    ("files-scanned", "files"),
    ("documents-indexed", "docs"),
    ("keyword-search-yield", "docs"),
    ("timeline-yield", "timeline"),
    ("docs-extract-yield", "docs-extract"),
    ("files-extract-yield", "files-extract"),
    ("target-inventory-truncated", "silent-failure-detector"),
)


def apply_silent_failure_verdicts(rows: list[dict[str, object]], report: Mapping[str, object]) -> None:
    """Copy warning/failed silent-failure checks onto the step they concern."""
    by_name = {str(row.get("name") or ""): row for row in rows}
    checks = report.get("checks") if isinstance(report.get("checks"), list) else []
    for check in checks:
        if not isinstance(check, Mapping) or check.get("level") not in {"warning", "failed"}:
            continue
        check_id = str(check.get("id") or "")
        step_name = ""
        for prefix, target in _SILENT_CHECK_STEPS:
            if check_id.startswith(prefix):
                step_name = target + check_id[len(prefix) :] if target.endswith("-") else target
                break
        row = by_name.get(step_name)
        if row is None:
            continue
        message = f"누락 위험 점검: {check.get('message')} ({check.get('detail')})"
        messages = row.setdefault("warning_messages", [])
        if isinstance(messages, list) and message not in messages:
            messages.append(message)
        row.setdefault("silent_failure_checks", []).append(check_id)  # type: ignore[union-attr]
        row["warning_level"] = highest_warning_level([str(row.get("warning_level") or "none"), str(check.get("level"))])


def build_silent_failure_step(report: Mapping[str, object]) -> dict[str, object]:
    status = str(report.get("status") or "unknown")
    risk_count = int(report.get("risk_check_count") or 0)
    check_count = int(report.get("check_count") or 0)
    level = "none"
    if status == "failed":
        level = "failed"
    elif status == "warning":
        level = "warning"
    elif status == "notice":
        level = "notice"
    messages = []
    if level != "none":
        messages.append(
            f"누락 위험 점검 {check_count}건 중 확인이 필요한 항목이 {risk_count}건 있습니다."
        )
    return annotate_step(
        {
            "name": "silent-failure-detector",
            "status": status,
            "output": "",
            "check_count": check_count,
            "risk_check_count": risk_count,
            "silent_failure_risk": bool(report.get("silent_failure_risk")),
        },
        warning_level=level,
        warning_messages=messages,
    )


def mark_reused_step(row: dict[str, object], reused_outputs: set[str]) -> dict[str, object]:
    name = str(row.get("name") or "")
    if name in reused_outputs:
        row["status"] = "reused"
        row["reused"] = True
    else:
        row["reused"] = False
    return row


def build_extract_step(name: str, output: Path, payload: Mapping[str, object]) -> dict[str, object]:
    if extract_manifest_disabled(payload):
        kept_messages = [str(message) for message in payload.get("warnings") or ()]
        return annotate_step(
            {
                "name": name,
                "status": "skipped",
                "output": str(output),
                "disabled": True,
                "disabled_reason": str(payload.get("disabled_reason") or "extraction-disabled"),
                "selected_count": 0,
                "extracted_count": 0,
                "skipped_count": 0,
                "skip_reasons": {},
            },
            warning_level="notice" if kept_messages else "none",
            warning_messages=kept_messages,
        )
    summary = payload.get("summary", {})
    selected_count = int(summary.get("selected_count", 0)) if isinstance(summary, Mapping) else 0
    extracted_count = int(summary.get("extracted_count", 0)) if isinstance(summary, Mapping) else 0
    skipped_count = int(summary.get("skipped_count", 0)) if isinstance(summary, Mapping) else 0
    skip_reason_counts = count_skip_reasons(payload)
    warning_messages = extract_warning_messages(
        selected_count=selected_count,
        extracted_count=extracted_count,
        skipped_count=skipped_count,
        skip_reason_counts=skip_reason_counts,
    )
    warning_level = extract_warning_level(skip_reason_counts, selected_count=selected_count, skipped_count=skipped_count)
    status = "completed"
    if selected_count and skipped_count and not extracted_count:
        status = "skipped"
    elif skipped_count:
        status = "completed_with_warnings"
    return annotate_step(
        {
            "name": name,
            "status": status,
            "output": str(output),
            "selected_count": selected_count,
            "extracted_count": extracted_count,
            "skipped_count": skipped_count,
            "skip_reasons": skip_reason_counts,
        },
        warning_level=warning_level,
        warning_messages=warning_messages,
    )


def annotate_step(
    row: dict[str, object],
    *,
    warning_level: str,
    warning_messages: list[str],
) -> dict[str, object]:
    row["warning_level"] = warning_level
    row["warning_messages"] = warning_messages
    return row


def docs_warning_level(payload: Mapping[str, object]) -> str:
    summary = payload.get("summary", {})
    candidate_count = int(summary.get("candidate_count", 0)) if isinstance(summary, Mapping) else 0
    match_count = int(summary.get("match_count", 0)) if isinstance(summary, Mapping) else 0
    if candidate_count == 0:
        return "notice"
    if match_count == 0:
        return "notice"
    return "none"


def docs_warning_messages(payload: Mapping[str, object]) -> list[str]:
    summary = payload.get("summary", {})
    candidate_count = int(summary.get("candidate_count", 0)) if isinstance(summary, Mapping) else 0
    match_count = int(summary.get("match_count", 0)) if isinstance(summary, Mapping) else 0
    if candidate_count == 0:
        return ["본문을 읽을 수 있는 문서가 없습니다."]
    if match_count == 0:
        return ["문서에서 설정한 키워드가 나오지 않았습니다."]
    return []


def files_warning_level(payload: Mapping[str, object]) -> str:
    summary = payload.get("summary", {})
    scanned_count = int(summary.get("scanned_file_count", 0)) if isinstance(summary, Mapping) else 0
    candidate_count = int(summary.get("candidate_count", 0)) if isinstance(summary, Mapping) else 0
    if scanned_count == 0:
        return "warning"
    if candidate_count == 0:
        return "notice"
    return "none"


def files_warning_messages(payload: Mapping[str, object]) -> list[str]:
    summary = payload.get("summary", {})
    scanned_count = int(summary.get("scanned_file_count", 0)) if isinstance(summary, Mapping) else 0
    candidate_count = int(summary.get("candidate_count", 0)) if isinstance(summary, Mapping) else 0
    if scanned_count == 0:
        return ["스캔한 파일이 없습니다. 증거 경로나 마운트 위치를 확인하세요."]
    if candidate_count == 0:
        return ["스캔한 파일 중 이 분석 모드에 맞는 후보가 없습니다."]
    return []


def count_skip_reasons(payload: Mapping[str, object]) -> dict[str, int]:
    skipped = payload.get("skipped", [])
    counts: Counter[str] = Counter()
    if not isinstance(skipped, list):
        return {}
    for item in skipped:
        if not isinstance(item, dict):
            continue
        reason = str(item.get("reason") or "unknown")
        counts[reason] += 1
    return dict(sorted(counts.items()))


def extract_warning_level(
    skip_reason_counts: Mapping[str, int],
    *,
    selected_count: int,
    skipped_count: int,
) -> str:
    if not skipped_count:
        return "notice" if selected_count == 0 else "none"
    if any(reason in skip_reason_counts for reason in ("max-file-count", "max-extract-size", "missing", "unreadable")):
        return "warning"
    return "notice"


def extract_warning_messages(
    *,
    selected_count: int,
    extracted_count: int,
    skipped_count: int,
    skip_reason_counts: Mapping[str, int],
) -> list[str]:
    messages: list[str] = []
    if selected_count == 0:
        messages.append("추출 조건에 맞는 항목이 없습니다.")
    if skipped_count and not extracted_count:
        messages.append("선택한 항목을 하나도 추출하지 못했습니다. 보고하기 전에 건너뛴 사유를 확인하세요.")
    elif skipped_count:
        messages.append("선택한 항목 일부를 추출하지 않았습니다.")
    if "read-only" in skip_reason_counts:
        messages.append("읽기 전용이라 추출하지 않았습니다.")
    if "dry-run" in skip_reason_counts:
        messages.append("시험 실행이라 추출하지 않았습니다.")
    if "max-file-count" in skip_reason_counts:
        messages.append("추출 파일 수 상한에 걸려 일부만 추출했습니다.")
    if "max-extract-size" in skip_reason_counts:
        messages.append("추출 크기 상한에 걸려 일부만 추출했습니다.")
    if "missing" in skip_reason_counts:
        messages.append("선택한 원본 경로 일부를 찾을 수 없습니다.")
    if "unreadable" in skip_reason_counts:
        messages.append("선택한 원본 파일 일부를 읽지 못했습니다. 이유는 추출 목록에 있습니다.")
    if "destination-exists" in skip_reason_counts:
        messages.append("이미 있는 파일은 덮어쓰지 않았습니다.")
    return messages


def highest_warning_level(levels: list[str]) -> str:
    priority = {"none": 0, "notice": 1, "warning": 2, "failed": 3}
    if not levels:
        return "none"
    return max(levels, key=lambda level: priority.get(level, 0))
