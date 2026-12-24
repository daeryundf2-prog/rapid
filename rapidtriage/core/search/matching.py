"""Keyword normalisation and exact, stem, fuzzy, regex and proximity matching."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from ..evidence_text import plain_text
from ..search_index.regex_guard import RegexRejected, analyze_regex, required_literal
from ..textnorm import normalize_nfc, normalize_search_text
from .outputs import SearchError

SEARCH_FEATURE_GAP_ID = "#61"


def normalize_search_mode(value: str) -> str:
    normalized = str(value or "exact").strip().lower()
    supported = {"exact", "fuzzy", "regex"}
    if normalized not in supported:
        raise SearchError(f"unsupported search mode: {value!r}; expected one of: {', '.join(sorted(supported))}")
    return normalized


def reject_unsafe_regexes(patterns: Sequence[str]) -> None:
    """:class:`SearchError` (Korean, 400 on the API) for a pattern the search-page regex guard rejects.

    ``re`` cannot be interrupted, so ``(a+)+$`` on a long run of ``a`` would hold
    the scan for minutes. A pattern that does not compile keeps the existing
    behaviour: it matches nothing and ``query_validation`` reports it.
    """
    for pattern in patterns:
        try:
            analyze_regex(pattern, ignorecase=True)
        except RegexRejected as exc:
            raise SearchError(exc.reason) from exc
        except re.error:
            continue
        except (RecursionError, OverflowError) as exc:
            raise SearchError("정규식이 너무 복잡합니다(구조가 너무 깊습니다)") from exc


def normalize_keywords(keywords: Sequence[str], *, search_mode: str) -> list[str]:
    mode = normalize_search_mode(search_mode)
    output = []
    seen = set()
    for item in keywords:
        keyword = plain_text(str(item or "").strip())
        if not keyword:
            continue
        # Regex patterns get NFC only: casefolding would rewrite escapes
        # (``\D`` -> ``\d``); case is handled by re.IGNORECASE.
        normalized = normalize_nfc(keyword) if mode == "regex" else normalize_search_text(keyword)
        if normalized in seen:
            continue
        seen.add(normalized)
        output.append(normalized)
    return output


def build_keyword_match_plan(
    keywords: Sequence[str],
    *,
    search_options: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    """Precompute per-keyword match data once per query.

    Stem variants, simple-word checks, and regex compilation depend only
    on the keyword, not on the row; hoisting them out of the per-row
    loop avoids repeating that work for every candidate in a large
    corpus.
    """
    options = search_options or {}
    mode = normalize_search_mode(str(options.get("search_mode") or "exact"))
    plan: list[dict[str, object]] = []
    for keyword in keywords:
        entry: dict[str, object] = {
            "keyword": keyword,
            "mode": mode,
            "lower": normalize_nfc(keyword) if mode == "regex" else normalize_search_text(keyword),
        }
        if mode == "regex":
            try:
                entry["regex"] = re.compile(normalize_nfc(keyword), flags=re.IGNORECASE | re.MULTILINE)
                entry["literal"] = required_literal(normalize_nfc(keyword), "i").lower()
            except re.error:
                entry["regex"] = None
        elif mode == "fuzzy":
            entry["max_distance"] = max(0, min(int(options.get("fuzzy_distance") or 1), 2))
            entry["stems"] = keyword_stems(keyword) if is_simple_word(keyword) else None
        else:
            entry["stems"] = keyword_stems(keyword) if is_simple_word(keyword) else None
        plan.append(entry)
    return plan


def match_keywords(
    text: str,
    keywords: Sequence[str],
    *,
    search_options: Mapping[str, object] | None = None,
    plan: Sequence[Mapping[str, object]] | None = None,
) -> list[str]:
    entries = list(plan) if plan is not None else build_keyword_match_plan(keywords, search_options=search_options)
    lower: str | None = None
    nfc_text: str | None = None
    nfc_lower: str | None = None
    tokens: set[str] | None = None
    matched: list[str] = []
    for entry in entries:
        keyword = str(entry["keyword"])
        mode = str(entry["mode"])
        if mode == "regex":
            pattern = entry.get("regex")
            if pattern is None:
                continue
            if nfc_text is None:
                nfc_text = normalize_nfc(text)
            literal = str(entry.get("literal") or "")
            if literal:
                if nfc_lower is None:
                    nfc_lower = nfc_text.lower()
                if literal not in nfc_lower:
                    continue
            if pattern.search(nfc_text):
                matched.append(keyword)
            continue
        if mode == "fuzzy":
            if fuzzy_keyword_matches(
                text,
                keyword,
                max_distance=int(entry.get("max_distance") or 1),
                stems=entry.get("stems"),
            ):
                matched.append(keyword)
            continue
        if lower is None:
            lower = normalize_search_text(text)
        if str(entry["lower"]) in lower:
            matched.append(keyword)
            continue
        stems = entry.get("stems")
        if stems:
            if tokens is None:
                tokens = set(tokenize_folded_words(lower))
            if stems & tokens:
                matched.append(keyword)
    return matched


def exact_or_stem_matches(lower_text: str, keyword: str) -> bool:
    if keyword in lower_text:
        return True
    if not is_simple_word(keyword):
        return False
    tokens = set(tokenize_folded_words(lower_text))
    return any(stem in tokens for stem in keyword_stems(keyword))


def fuzzy_keyword_matches(
    text: str,
    keyword: str,
    *,
    max_distance: int,
    stems: object = None,
) -> bool:
    lower = normalize_search_text(text)
    keyword = normalize_search_text(keyword)
    if exact_or_stem_matches(lower, keyword):
        return True
    if not is_simple_word(keyword):
        return False
    keyword_variants = stems if isinstance(stems, (set, frozenset)) else keyword_stems(keyword)
    for token in tokenize_folded_words(lower):
        if abs(len(token) - len(keyword)) > max_distance + 1:
            continue
        if any(levenshtein_distance(token, variant, max_distance=max_distance) <= max_distance for variant in keyword_variants):
            return True
    return False


def build_search_match_metadata(
    text: str,
    keywords: Sequence[str],
    *,
    search_options: Mapping[str, object] | None = None,
) -> dict[str, object]:
    options = search_options or {}
    mode = normalize_search_mode(str(options.get("search_mode") or "exact"))
    proximity_window = max(0, min(int(options.get("proximity_window") or 0), 100))
    metadata: dict[str, object] = {
        "mode": mode,
        "matched_by": mode,
        "commercial_gap_ids": [SEARCH_FEATURE_GAP_ID],
        "ready_for_court_report": False,
    }
    if mode == "fuzzy":
        metadata["fuzzy_distance"] = max(0, min(int(options.get("fuzzy_distance") or 1), 2))
        metadata["matched_by"] = "fuzzy-or-stem"
    if proximity_window and len(keywords) >= 2:
        proximity = proximity_summary(text, keywords, window=proximity_window)
        metadata["proximity"] = proximity
        if proximity.get("matched"):
            metadata["matched_by"] = f"{metadata['matched_by']}+proximity"
    return metadata


def proximity_summary(text: str, keywords: Sequence[str], *, window: int) -> dict[str, object]:
    tokens = tokenize_words(text)
    if not tokens:
        return {"matched": False, "window": window}
    positions: dict[str, list[int]] = {}
    for keyword in keywords:
        if not is_simple_word(keyword):
            continue
        stems = set(keyword_stems(keyword))
        folded_keyword = normalize_search_text(keyword)
        hits = [index for index, token in enumerate(tokens) if token == folded_keyword or token in stems]
        if hits:
            positions[keyword] = hits
    if len(positions) < 2:
        return {"matched": False, "window": window, "matched_keyword_count": len(positions)}
    nearest: tuple[int, str, str] | None = None
    items = list(positions.items())
    for left_index, (left_keyword, left_positions) in enumerate(items):
        for right_keyword, right_positions in items[left_index + 1 :]:
            for left_pos in left_positions:
                for right_pos in right_positions:
                    distance = abs(left_pos - right_pos)
                    if nearest is None or distance < nearest[0]:
                        nearest = (distance, left_keyword, right_keyword)
    matched = nearest is not None and nearest[0] <= window
    return {
        "matched": matched,
        "window": window,
        "nearest_distance": nearest[0] if nearest else None,
        "nearest_keywords": [nearest[1], nearest[2]] if nearest else [],
        "matched_keyword_count": len(positions),
    }


def tokenize_words(text: str) -> list[str]:
    return tokenize_folded_words(normalize_search_text(text))


def tokenize_folded_words(folded_text: str) -> list[str]:
    """Tokenize text that already went through ``normalize_search_text``."""
    return re.findall(r"[\w가-힣]{2,}", folded_text)


def is_simple_word(value: str) -> bool:
    return re.fullmatch(r"[\w가-힣]{2,}", normalize_search_text(value)) is not None


def keyword_stems(keyword: str) -> set[str]:
    lower = normalize_search_text(keyword)
    stems = {lower}
    for suffix in ("ing", "edly", "edly", "ed", "es", "s"):
        if len(lower) > len(suffix) + 3 and lower.endswith(suffix):
            stems.add(lower[: -len(suffix)])
    return stems


def levenshtein_distance(left: str, right: str, *, max_distance: int) -> int:
    if left == right:
        return 0
    if abs(len(left) - len(right)) > max_distance:
        return max_distance + 1
    previous = list(range(len(right) + 1))
    for left_index, left_char in enumerate(left, start=1):
        current = [left_index]
        row_min = current[0]
        for right_index, right_char in enumerate(right, start=1):
            cost = 0 if left_char == right_char else 1
            value = min(
                current[right_index - 1] + 1,
                previous[right_index] + 1,
                previous[right_index - 1] + cost,
            )
            current.append(value)
            row_min = min(row_min, value)
        if row_min > max_distance:
            return max_distance + 1
        previous = current
    return previous[-1]
