"""What a comparison with local threat-intelligence feeds found and left out, in Korean sentences for the examiner."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

CONFLICTS_NAMED = 10


def feed_notes(sources: object) -> list[str]:
    """One sentence per feed: how many indicators were loaded, and which of its lines were not used and why."""
    notes = []
    for source in sources if isinstance(sources, Sequence) and not isinstance(sources, str) else ():
        if not isinstance(source, Mapping):
            continue
        parts = [f"{source.get('name') or '이름 없는 목록'}: 지표 {_count(source, 'indicator_count'):,}개와 대조"]
        parts += [
            text.format(count=f"{count:,}", samples=_samples(source.get(samples)))
            for key, samples, text in (
                ("skipped_range_count", "skipped_range_samples", "사설·예약 주소가 든 주소 대역 {count}개는 쓰지 않음{samples}"),
                ("skipped_value_count", "skipped_value_samples", "지표가 될 수 없는 값 {count}개는 쓰지 않음{samples}"),
                ("ignored_text_count", "ignored_text_samples", "값 뒤에 다른 글이 적힌 줄 {count}개는 값만 읽음{samples}"),
            )
            if (count := _count(source, key))
        ]
        notes.append(". ".join(parts))
    return notes


def match_text(enrichment: Mapping[str, object]) -> str:
    """The judgement of the listing a match leads with, and every other one when they disagree."""
    text = _listing(enrichment)
    if enrichment.get("feed_conflict"):
        others = enrichment.get("other_feed_rows")
        named = [_listing(row) for row in others if isinstance(row, Mapping)] if isinstance(others, list) else []
        text += f" / 목록끼리 판단이 다름: {', '.join(named)}"
    return text


def conflict_notes(indicators: Sequence[object]) -> list[str]:
    """The indicators whose feeds disagree, ``CONFLICTS_NAMED`` of them by value."""
    found = [
        f"{row.get('value')}: {match_text(enrichment)}"
        for row in indicators
        if isinstance(row, Mapping) and isinstance(enrichment := row.get("ti_enrichment"), Mapping) and enrichment.get("feed_conflict")
    ]
    rest = len(found) - CONFLICTS_NAMED
    return [*found[:CONFLICTS_NAMED], *([f"목록끼리 판단이 다른 지표가 {rest:,}개 더 있음"] if rest > 0 else [])]


def _listing(row: Mapping[str, object]) -> str:
    judged = " ".join(str(row[key]) for key in ("classification", "severity") if row.get(key)) or "분류 없음"
    held = f", {row['value']}" if row.get("matched_on") in ("cidr-range", "url-host-domain", "url-letter-case") and row.get("value") else ""
    return f"{judged}({row.get('feed_name') or row.get('source') or '이름 없는 목록'}{held})"


def _count(source: Mapping[str, object], key: str) -> int:
    value = source.get(key)
    return value if isinstance(value, int) else 0


def _samples(values: object) -> str:
    return f"(예: {', '.join(map(str, values[:3]))})" if isinstance(values, list) and values else ""
