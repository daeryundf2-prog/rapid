"""Case-memory appendix of the case report."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable, Mapping

from ...report_markdown import markdown_code, markdown_line, markdown_text
from .drafts import CLAIM_LABELS, KIND_LABELS, UNRESOLVED_TARGET
from .reads import (
    _entries,
    _verdict_changed,
    _with_row_factory,
    current_verdict,
    integrity_warnings,
)
from .schema import memory_tables_present

REPORT_SECTIONS = (
    ("fact", "A. 메모상 사실(근거 행과 주장 수준)"),
    ("decision", "B. 분석관 해석: 결정"),
    ("hypothesis", "C. 분석관 해석: 가설(의심 후보, 확인 안 됨)"),
    ("open_item", "D. 남은 일"),
)

RowCheck = Callable[[Mapping[str, object]], Mapping[str, object]]


def case_memory_report(
    connection: sqlite3.Connection, case_id: str, *, check_row: RowCheck | None = None
) -> dict[str, object]:
    """The report appendix data: active and done entries, closed ones only counted, warnings.

    ``check_row(source)`` re-reads a cited row (``{status: ok|hash-mismatch|row-missing|unresolved}``);
    without it the DB can still report changed verdicts and unresolved replay sources.
    """
    _with_row_factory(connection)
    entries = _entries(connection, case_id) if memory_tables_present(connection) else []
    shown = [entry for entry in entries if entry["state"] in ("active", "done")]
    warnings: list[dict[str, object]] = []
    for entry in shown:
        for source in entry["sources"]:  # type: ignore[union-attr]
            verdict = current_verdict(connection, case_id, str(source["target_type"]), str(source["target_id"]))
            source["verdict_now"] = verdict
            if _verdict_changed(source, verdict):
                warnings.append(
                    {"citation_id": entry["citation_id"], "locator": source["locator"], "type": "verdict-changed",
                     "was": source["verdict_status"] or "unreviewed", "now": verdict["status"], "by": verdict["by"], "at": verdict["at"]}
                )
            if source["target_type"] == UNRESOLVED_TARGET:
                checked = {"status": "unresolved", "row_sha256_matches": False}
            elif check_row is not None:
                checked = dict(check_row(source))
            else:
                continue
            source["row_check"] = checked
            if checked.get("status") != "ok":
                warnings.append({"citation_id": entry["citation_id"], "locator": source["locator"], "type": str(checked.get("status"))})
    return {
        "entries": shown,
        "closed_counts": {
            "superseded": sum(1 for entry in entries if entry["state"] == "superseded"),
            "withdrawn": sum(1 for entry in entries if entry["state"] == "withdrawn"),
        },
        "warnings": warnings + integrity_warnings(connection, case_id),
        "rows_rechecked": check_row is not None,
    }


_WARNING_TEXT = {
    "verdict-changed": "근거 행의 판정이 메모 작성 뒤 바뀜",
    "hash-mismatch": "근거 행 내용이 메모 작성 당시와 다름(행 해시 불일치)",
    "row-missing": "근거 행을 처리 작업 출력에서 찾지 못함",
    "unresolved": "재처리 뒤 근거 행을 다시 잇지 못함",
    "audit-mismatch": "메모 내용·작성자·근거가 작성 당시 감사 기록과 다름(케이스 DB를 직접 고친 흔적)",
    "state-unrecorded": "메모 상태가 기록된 변경 이력과 맞지 않음(케이스 DB를 직접 고친 흔적)",
    "entry-missing": "감사 기록에 있는 메모가 케이스 DB에 없음(케이스 DB를 직접 고친 흔적)",
}


def case_memory_markdown(report: Mapping[str, object]) -> str:
    """The ``분석 메모(참고)`` appendix of the case report (facts and interpretation apart)."""
    entries = list(report.get("entries") or [])  # type: ignore[call-overload]
    closed = report.get("closed_counts") or {}
    lines = [
        "## 부록. 분석 메모(참고)",
        "",
        "이 부록은 분석 과정의 작업 기록(분석 메모)이며 증거가 아니다. 행의 판정은 검토 표시가 정본이다.",
        "메모상 사실은 근거 행 로케이터와 작성 당시 행 SHA-256에 묶여 있다. "
        + ("보고서를 만들 때 근거 행을 처리 작업 출력에서 다시 읽어 해시와 현재 판정을 확인했다." if report.get("rows_rechecked")
           else "근거 행의 현재 판정을 확인했다(행 해시 재확인은 처리 작업 보고서에서 한다)."),
        "작성자는 기록된 그대로 적는다. 에이전트가 쓴 항목은 `agent:<이름>`(사람이 돌린 에이전트는 `agent:<이름>@<사람>`)이다. 시각은 UTC다.",
        f"대체된 항목 {int(closed.get('superseded') or 0)}건과 철회된 항목 {int(closed.get('withdrawn') or 0)}건은 싣지 않았다"  # type: ignore[union-attr]
        "(감사 기록에는 남아 있다).",
        "",
    ]
    warnings = list(report.get("warnings") or [])  # type: ignore[call-overload]
    if warnings:
        lines.extend(["### 경고", ""])
        for warning in warnings:
            detail = _WARNING_TEXT.get(str(warning.get("type")), str(warning.get("type")))
            if warning.get("type") == "verdict-changed":
                detail += f": {warning['was']} → {warning['now']} ({warning['by']}, {warning['at']})"
            located = f" 근거 {markdown_code(warning['locator'])}" if warning.get("locator") else ""
            lines.append(f"- {markdown_code(warning['citation_id'])}{located}: {markdown_text(detail)}")
        lines.append("")
    if not entries:
        lines.extend(["실을 분석 메모가 없다.", ""])
        return "\n".join(lines)
    for kind, title in REPORT_SECTIONS:
        group = [entry for entry in entries if entry["kind"] == kind]
        if not group:
            continue
        lines.extend([f"### {title}", ""])
        for entry in group:
            sources = list(entry.get("sources") or [])
            label = f"메모상 사실(근거 행 {len(sources)}건)" if kind == "fact" else KIND_LABELS[kind]
            state = " · 완료" if entry["state"] == "done" else ""
            lines.append(
                f"- {markdown_code(entry['citation_id'])} · {label} · {CLAIM_LABELS[str(entry['claim_level'])]}{state}"
                f" · 작성 {markdown_code(entry['author'])} {markdown_text(entry['created_at'])}"
            )
            lines.append(f"  - 내용: {markdown_text(' '.join(str(entry['text']).split()))}")
            if entry.get("valid_from") or entry.get("valid_to"):
                lines.append(f"  - 주장하는 시각 범위: {markdown_line(entry.get('valid_from') or '?')} ~ {markdown_line(entry.get('valid_to') or '?')}")
            for source in sources:
                check = source.get("row_check") or {}
                verdict = source.get("verdict_now") or {}
                parts = [
                    f"{source['collection']}{':' + str(source['kind']) if source['kind'] else ''} {source['locator']}",
                    str(source.get("event_type") or ""),
                    str(source.get("row_time") or ""),
                    f"행 SHA-256 {str(source['row_sha256'])[:16]}…",
                    f"재확인 {check.get('status')}" if check and check.get("status") != "unresolved" else "",
                    "재처리 근거 미연결" if source["target_type"] == UNRESOLVED_TARGET else
                    f"판정 {source.get('verdict_status') or 'unreviewed'}"
                    + (f" → 지금 {verdict.get('status')}" if verdict and _verdict_changed(source, verdict) else ""),
                ]
                lines.append(f"  - 근거: {markdown_line(' · '.join(part for part in parts if part))}")
        lines.append("")
    return "\n".join(lines)
