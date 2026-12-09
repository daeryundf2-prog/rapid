"""분석 못 한 데이터: run problems reshaped into what the run could not read, and why.

``run_problems.py`` already classifies every warning, parser error and skipped
step by a stable ``reason_id``; an examiner opening a case needs the subset of
those groups that mean "이 데이터는 읽지 못했습니다", each with the one thing
missing to read it (압축 해석, 문서 암호, 섀도 복사본 접근, ...), not every
informational notice mixed in. This module reshapes ``group_problems`` output
instead of re-deriving reason codes (plan: extend the existing payload).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

# WHY: keyed by the run_problems.py groups schema's reason_id; only "could not read" reasons appear.
MISSING_KO: dict[str, str] = {
    "parser-error-locked": "섀도 복사본(VSS) 접근",
    "parser-error-permission": "권한 상승 후 재수집",
    "parser-error-busy": "잠금 해제 후 재수집",
    "parser-error-io": "입출력 재시도",
    "parser-error-corrupt": "손상 복구·전용 도구",
    "parser-error-unknown": "원인 분석",
    "parser-error": "파서 원인 분석",
}

# WHY: these reason_id values (run_problems.py schema) all mean a parser read only part of the data.
PARTIAL_PARSER_REASON_IDS = frozenset(
    {"row-truncated", "preview-truncated", "cap-truncated", "size-cap", "binary-rejected", "file-count-cap"}
)
PARTIAL_PARSER_REASON_ID = "parser-partial"
PARTIAL_PARSER_LABEL_KO = "일부만 해석한 파서"
PARTIAL_PARSER_MISSING_KO = "건너뛴 항목 해석"

DOC_ENCRYPTED_REASON_ID = "doc-encrypted"
DOC_ENCRYPTED_LABEL_KO = "암호 걸린 문서"
DOC_ENCRYPTED_MISSING_KO = "문서 암호"


def _documents_encrypted_count(summary: Mapping[str, object] | None) -> int:
    if not isinstance(summary, Mapping):
        return 0
    disclosures = summary.get("disclosures")
    documents = disclosures.get("documents") if isinstance(disclosures, Mapping) else None
    count = documents.get("encrypted_count") if isinstance(documents, Mapping) else None
    return int(count) if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 0


def build_unanalyzed_summary(
    groups: Sequence[Mapping[str, Any]], *, run_summary: Mapping[str, object] | None
) -> dict[str, Any]:
    """``{total, groups: [{reason_id, label_ko, count, missing_ko}]}``, biggest first.

    ``groups`` is ``run_problems.group_problems`` output (already deduplicated
    and counted per run); this only selects the "could not read" reasons and
    adds the one count the problems payload does not carry: documents a parser
    found but could not decrypt.
    """
    items: list[dict[str, Any]] = []
    partial_count = 0
    for group in groups:
        reason_id = str(group["reason_id"])
        count = int(group["count"])
        if reason_id in PARTIAL_PARSER_REASON_IDS:
            partial_count += count
        elif reason_id in MISSING_KO:
            items.append(
                {
                    "reason_id": reason_id,
                    "label_ko": str(group["label_ko"]),
                    "count": count,
                    "missing_ko": MISSING_KO[reason_id],
                }
            )
    if partial_count:
        items.append(
            {
                "reason_id": PARTIAL_PARSER_REASON_ID,
                "label_ko": PARTIAL_PARSER_LABEL_KO,
                "count": partial_count,
                "missing_ko": PARTIAL_PARSER_MISSING_KO,
            }
        )
    encrypted = _documents_encrypted_count(run_summary)
    if encrypted:
        items.append(
            {
                "reason_id": DOC_ENCRYPTED_REASON_ID,
                "label_ko": DOC_ENCRYPTED_LABEL_KO,
                "count": encrypted,
                "missing_ko": DOC_ENCRYPTED_MISSING_KO,
            }
        )
    items.sort(key=lambda item: (-int(item["count"]), str(item["reason_id"])))
    return {"total": sum(int(item["count"]) for item in items), "groups": items}
