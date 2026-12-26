"""What a run and the console say about verdicts, notes and bookmarks that did not come along to new outputs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from .import_evidence import UNREAD

NAMED_ENTRIES = 3
"""Entries a message names; the run summary and the audit list all."""
CLEAR_REPORT_FLAG = "이전 판정은 검토 목록에서 보고서 포함을 해제하세요."


def _named(entries: Sequence[Mapping[str, object]]) -> str:
    named = [
        f"'{entry.get('title') or entry.get('bookmark_id') or '이름 없음'}'" + (f"({entry['reason']})" if entry.get("reason") else "")
        for entry in entries[:NAMED_ENTRIES]
    ]
    return ", ".join(named) + (f" 외 {len(entries) - len(named):,}건" if len(entries) > len(named) else "")


def carry_over_messages(record: Mapping[str, object]) -> list[str]:
    """Korean messages for the ``review_marks`` and ``bookmarks`` of a persist record or an import result."""
    marks, bookmarks = record.get("review_marks"), record.get("bookmarks")
    sections = [section for section in (marks if isinstance(marks, list) else [marks]) if isinstance(section, Mapping)]
    left_behind = [entry for section in sections for entry in section.get("not_linked") or []]
    waiting = [entry for entry in left_behind if entry.get("evidence") == UNREAD]
    lost = [entry for entry in left_behind if entry.get("evidence") != UNREAD]
    unproven = [entry for section in sections for entry in section.get("unproven") or []]
    behind = [entry for section in sections for entry in section.get("still_not_linked") or []]
    left = bookmarks.get("not_moved") or [] if isinstance(bookmarks, Mapping) else []
    messages = []
    if lost:
        # WHY: evidence: an examiner has to look first at the decisions whose file is another one now.
        lost.sort(key=lambda entry: not entry.get("evidence"))
        changed = sum(entry.get("evidence") == "changed" for entry in lost)
        unknown = sum(entry.get("evidence") not in (None, "changed") for entry in lost)
        messages.append(
            f"이전 판정·메모 {len(lost):,}건을 새 산출물의 행에 잇지 않았습니다(증거 파일의 내용이 바뀐 것 {changed:,}건, 같은 파일인지 확인하지 못한 것 "
            f"{unknown:,}건): {_named(lost)}. 판정과 메모의 내용은 그대로 있으며 검토 목록과 판정 이력, 메모 목록에서 볼 수 있습니다. "
            f"행을 확인해 다시 판정하고, {CLEAR_REPORT_FLAG} 건별 이유는 review_marks.not_linked에 있습니다."
        )
    if waiting:
        messages.append(
            f"이전 판정·메모 {len(waiting):,}건은 증거 파일을 아직 읽지 않아 새 산출물의 행에 잇지 않았습니다: {_named(waiting)}. "
            "다음 전체 처리(--resume)에서 비교하며, 그때까지 보고서에 넣지 않습니다. 목록은 review_marks.not_linked에 있습니다."
        )
    unread_files = record.get("unread_files")
    if isinstance(unread_files, list) and unread_files:
        # WHY: evidence: with equal fingerprints a decision on a large file is carried over although its content was not compared.
        messages.append(
            f"판정이나 북마크가 있는 파일 {len(unread_files):,}개는 한 요청에서 읽는 양을 넘어 내용을 비교하지 않았습니다: "
            f"{_named([{'title': str(path)} for path in unread_files])}. 다음 전체 처리(--resume)에서 비교합니다."
        )
    if behind:
        messages.append(
            f"앞선 처리에서 새 행에 잇지 않은 판정·메모 {len(behind):,}건이 이전 행에 남아 있습니다: {_named(behind)}. "
            f"필요하면 새 행을 다시 판정하고, {CLEAR_REPORT_FLAG} 목록은 review_marks.still_not_linked에 있습니다."
        )
    if unproven:
        messages.append(
            f"이전 판정·메모 {len(unproven):,}건은 경로와 크기가 같은 행에 이었지만 같은 파일인지 확인하지 못했습니다: {_named(unproven)}. "
            "다시 판정할 때까지 보고서에 넣지 않습니다. 목록은 review_marks.unproven에 있습니다."
        )
    if left:
        messages.append(
            f"북마크 {len(left):,}건은 지정했던 증거 행을 새 산출물에서 확인하지 못해 이전 위치에 그대로 두었습니다: {_named(left)}. "
            "행을 확인해 북마크를 다시 지정하거나 보고서에서 빼세요. 건별 이유와 명령은 bookmarks.not_moved에 있습니다."
        )
    return messages
