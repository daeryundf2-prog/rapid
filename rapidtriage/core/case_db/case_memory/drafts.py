"""Case-memory values: kinds, claim levels, cited rows and draft validation."""

from __future__ import annotations

import datetime as dt
import unicodedata
from dataclasses import dataclass, field

from ...evidence_text import json_text
from ..base import CaseDatabaseError

MEMORY_KINDS = ("fact", "decision", "open_item", "hypothesis")
KIND_LABELS = {"fact": "메모상 사실", "decision": "결정", "open_item": "남은 일", "hypothesis": "가설"}
CLAIM_LEVELS = ("observed", "heuristic", "analyst-judgement")
CLAIM_LABELS = {"observed": "관찰(observed)", "heuristic": "추정(heuristic)", "analyst-judgement": "분석관 판단"}
# WHY: a fact is an observation (CHARTER: claims allowed are observed / heuristic) of the evidence;
# an analyst's interpretation is a decision or a hypothesis, never a fact.
FACT_CLAIM_LEVELS = ("observed", "heuristic")
DEFAULT_CLAIM_LEVEL = {
    "fact": "observed",
    "decision": "analyst-judgement",
    "open_item": "analyst-judgement",
    "hypothesis": "heuristic",
}
MEMORY_STATES = ("active", "superseded", "withdrawn", "done")
CLOSED_STATES = ("superseded", "withdrawn")
TEXT_MAX = 1000
ENTRIES_MAX = 50
SOURCES_MAX = 200
VALID_TIME_MAX = 64
SESSION_REF_MAX = 200
UNRESOLVED_TARGET = "unresolved"


class CaseMemoryError(CaseDatabaseError):
    """A Korean, user-facing case-memory error with an HTTP status hint."""

    def __init__(self, message: str, *, status: int = 422) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True)
class MemorySource:
    """One cited row: its run locator, the case DB target it resolved to and what it held."""

    collection: str
    kind: str
    locator: str
    target_type: str
    target_id: str
    row_sha256: str
    event_type: str = ""
    row_time: str = ""
    # WHY: only set when copying an immutable source from an earlier run, to keep its original verdict provenance.
    original_verdict: tuple[str, int] | None = None


@dataclass
class MemoryDraft:
    kind: str
    text: str
    claim_level: str = ""
    sources: list[MemorySource] = field(default_factory=list)
    valid_from: str = ""
    valid_to: str = ""
    supersedes: str = ""


# WHY: embedding, override and isolate controls reorder how the rest of a line displays, so a note
# could name an evidence file differently in the brief and the report than it was written (U+202E RLO).
_BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def _clean_text(value: object, *, label: str, limit: int) -> str:
    # WHY: Windows clients send CRLF; LF is the one line end the brief and the report formats render.
    text = unicodedata.normalize("NFC", str(value or "")).replace("\r\n", "\n").strip()
    if any(unicodedata.category(ch) == "Cc" and ch not in "\n\t" for ch in text):
        raise CaseMemoryError(f"{label}에 제어 문자를 쓸 수 없습니다.")
    if any(ch in _BIDI_CONTROLS for ch in text):
        raise CaseMemoryError(f"{label}에 글자 방향 제어 문자(U+202A–U+202E, U+2066–U+2069)를 쓸 수 없습니다.")
    if len(text) > limit:
        raise CaseMemoryError(f"{label}은(는) {limit:,}자 이하여야 합니다(지금 {len(text):,}자).")
    # WHY: zero-width characters (format category) display as nothing, so a text of only those and
    # spaces is empty to a reader of the report formats.
    if all(ch.isspace() or unicodedata.category(ch) == "Cf" for ch in text):
        return ""
    return text


def _valid_time(value: object, label: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) > VALID_TIME_MAX:
        raise CaseMemoryError(f"{label}은(는) ISO 8601 시각이어야 합니다.")
    try:
        _instant(text)
    except ValueError:
        raise CaseMemoryError(f"{label}은(는) ISO 8601 시각이어야 합니다: {text[:40]}") from None
    return text


def _instant(text: str) -> dt.datetime:
    moment = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    # WHY: memory times are UTC (the report says so), so a time without an offset is read as UTC.
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=dt.timezone.utc)


def validate_draft(
    *,
    kind: object,
    text: object,
    claim_level: object = "",
    source_count: int = 0,
    valid_from: object = "",
    valid_to: object = "",
) -> tuple[str, str, str, str, str]:
    """``(kind, text, claim_level, valid_from, valid_to)`` checked and normalised; Korean 422 otherwise."""
    kind_text = str(kind or "").strip()
    if kind_text not in MEMORY_KINDS:
        raise CaseMemoryError("kind는 fact, decision, open_item, hypothesis 중 하나여야 합니다.")
    body = _clean_text(text, label="메모 본문(text)", limit=TEXT_MAX)
    if not body:
        raise CaseMemoryError("메모 본문(text)을 입력하세요.")
    level = str(claim_level or "").strip() or DEFAULT_CLAIM_LEVEL[kind_text]
    if level not in CLAIM_LEVELS:
        raise CaseMemoryError("claim_level은 observed, heuristic, analyst-judgement 중 하나여야 합니다.")
    if kind_text == "fact":
        if level not in FACT_CLAIM_LEVELS:
            raise CaseMemoryError(
                "사실(fact)의 claim_level은 observed 또는 heuristic만 쓸 수 있습니다. 분석관 판단은 decision이나 hypothesis로 적으세요."
            )
        if source_count < 1:
            raise CaseMemoryError("사실(fact)에는 근거 행이 하나 이상 필요합니다.")
    if source_count > SOURCES_MAX:
        raise CaseMemoryError(f"한 항목의 근거 행은 최대 {SOURCES_MAX}개입니다(지금 {source_count:,}개).")
    start, end = _valid_time(valid_from, "valid_from"), _valid_time(valid_to, "valid_to")
    if start and end and _instant(start) > _instant(end):
        raise CaseMemoryError("valid_from은 valid_to보다 늦을 수 없습니다.")
    return kind_text, body, level, start, end


def check_entry_count(count: int) -> None:
    if count < 1:
        raise CaseMemoryError("쓸 메모(entries)가 없습니다.")
    if count > ENTRIES_MAX:
        raise CaseMemoryError(f"한 번에 쓸 수 있는 메모는 최대 {ENTRIES_MAX}건입니다(지금 {count:,}건).")


def clean_session_ref(value: object) -> str:
    return _clean_text(value, label="session_ref", limit=SESSION_REF_MAX)


def clean_reason(value: object, *, label: str = "사유(reason)") -> str:
    return _clean_text(value, label=label, limit=TEXT_MAX)


def author_kind_of(author: str) -> str:
    return "agent" if author.casefold().startswith("agent:") else "human"


def _json(value: object) -> str:
    return json_text(value, sort_keys=True)
