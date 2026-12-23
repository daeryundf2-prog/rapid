"""Near-duplicate text candidates and their bounded comparison."""

from __future__ import annotations

import difflib
import hashlib
import json
from collections import Counter
from collections.abc import Iterator, Sequence
from functools import cache, lru_cache
from pathlib import Path
from typing import NamedTuple

from .. import collection_index, textdup_engine
from ..doc_text.decoding import decode_text_bytes
from ..models import FileCandidate
from ..native_engines import PYTHON as PYTHON_ENGINE
from ..native_engines import RUST as RUST_ENGINE
from ..native_engines import loaded_build_sha256
from ..provider_progress import (
    StageCancelled,
    raise_if_stage_cancelled,
    stage_cancelled,
)
from ..textnorm import normalize_nfc
from .duplicate_groups import DEDUPLICATE_CONTENT_GAP_ID, _duplicate_report_path

FUZZY_TEXT_MAX_BYTES = 256 * 1024
FUZZY_TEXT_EXTENSIONS = {
    ".txt",
    ".md",
    ".csv",
    ".tsv",
    ".json",
    ".jsonl",
    ".xml",
    ".html",
    ".htm",
    ".yaml",
    ".yml",
    ".ini",
    ".cfg",
    ".conf",
    ".log",
}

# WHY: The 200-log benchmark in docs/architecture/textdup-rust-engine.md used 1,016.1M
# characters at 32 KiB per file. Repeated matching-block searches also need a separate work limit.
FUZZY_TEXT_RATIO_CHAR_BUDGET = 2**30
FUZZY_TEXT_RATIO_PAIR_WORK_LIMIT = 2**19
FUZZY_TEXT_RATIO_WORK_BUDGET = 2**26


def fuzzy_text_size_and_extension_match(extension: str, size: int, max_bytes: int = FUZZY_TEXT_MAX_BYTES) -> bool:
    return extension in FUZZY_TEXT_EXTENSIONS and 0 < size <= max_bytes


def build_fuzzy_text_duplicate_groups(
    candidates: Sequence[FileCandidate],
    *,
    max_files: int = 200,
    max_text_bytes: int = FUZZY_TEXT_MAX_BYTES,
    min_similarity: float = 0.82,
    ratio_char_budget: int = FUZZY_TEXT_RATIO_CHAR_BUDGET,
    ratio_pair_work_limit: int = FUZZY_TEXT_RATIO_PAIR_WORK_LIMIT,
    ratio_work_budget: int = FUZZY_TEXT_RATIO_WORK_BUDGET,
    report_root: Path | None = None,
    stats: dict[str, object] | None = None,
    text_status: dict[str, str] | None = None,
) -> list[dict[str, object]]:
    text_items = []
    eligible = 0
    read_errors = 0
    skipped_cap = 0
    skipped_cancelled = 0
    # WHY: Copy timestamps can change between scans. Evidence-relative paths keep the same files
    # under the cap and the same left operand for difflib's asymmetric ratio.
    for candidate in sorted(candidates, key=lambda item: (item.relative_path or item.path, item.path)):
        if not fuzzy_text_size_and_extension_match(candidate.extension, int(candidate.size), max_text_bytes):
            continue
        eligible += 1
        if text_status is not None:
            text_status[candidate.path] = "unknown"
        if stage_cancelled():
            skipped_cancelled += 1
            continue
        if len(text_items) >= max_files:
            skipped_cap += 1
            continue
        try:
            normalized = normalized_text_for_duplicate_candidate(Path(candidate.path), max_text_bytes=max_text_bytes)
        except OSError:
            read_errors += 1
            continue
        tokens = set(normalized.split())
        qualifies = len(normalized) >= 16 and len(tokens) >= 3
        if text_status is not None:
            text_status[candidate.path] = "eligible" if qualifies else "ineligible"
        if not qualifies:
            continue
        text_items.append(
            {
                "candidate": candidate,
                "normalized": normalized,
                "tokens": tokens,
                "normalized_sha256": hashlib.sha256(normalized.encode("utf-8", "surrogatepass")).hexdigest(),
            }
        )
    comparison_cancelled = bool(skipped_cancelled)
    comparison = NearDuplicatePairs([], 0, 0, 0)
    if not comparison_cancelled:
        try:
            comparison = near_duplicate_text_pairs(
                [item["normalized"] for item in text_items],
                [item["tokens"] for item in text_items],
                min_similarity=min_similarity,
                ratio_char_budget=ratio_char_budget,
                ratio_pair_work_limit=ratio_pair_work_limit,
                ratio_work_budget=ratio_work_budget,
                stats=stats,
            )
        except StageCancelled:
            comparison_cancelled = True
    groups: list[dict[str, object]] = []
    for component in _linked_components(len(text_items), comparison.pairs):
        members = sorted((text_items[index] for index in component), key=lambda item: item["candidate"].path.lower())
        paths = [_duplicate_report_path(item["candidate"], report_root) for item in members[:20]]
        group_core = {
            "paths": paths,
            "normalized_sha256_values": [item["normalized_sha256"] for item in members],
            "min_similarity": min_similarity,
        }
        group_fingerprint = hashlib.sha256(json.dumps(group_core, sort_keys=True).encode("utf-8", "backslashreplace")).hexdigest()
        representative = members[0]["candidate"]
        groups.append(
            {
                "group_id": f"textdup-{group_fingerprint[:16]}",
                "group_fingerprint": group_fingerprint,
                "file_count": len(members),
                "representative_path": paths[0],
                "representative_name": representative.name,
                "paths": paths,
                "truncated_paths": len(members) > 20,
                "min_similarity": min_similarity,
                "match_type": "normalized-text-near-duplicate-candidate",
                "normalized_sha256_values": [item["normalized_sha256"] for item in members[:20]],
                "commercial_gap_ids": [DEDUPLICATE_CONTENT_GAP_ID],
                "duplicate_resolution_status": "near-duplicate-text-candidate",
                "report_suppression_status": "not-suppressed",
                "analyst_review_required": True,
                "suppression_policy": {
                    "safe_to_auto_suppress": False,
                    "reason": "near-duplicate text candidates require analyst semantic review before report suppression",
                },
            }
        )
    if stats is not None:
        truncation_reasons = []
        if read_errors:
            truncation_reasons.append("read_error")
        if skipped_cap:
            truncation_reasons.append("max_files")
        if comparison.char_skipped_pairs:
            truncation_reasons.append("ratio_char_budget")
        if comparison.pair_work_skipped_pairs:
            truncation_reasons.append("ratio_pair_work_limit")
        if comparison.run_work_skipped_pairs:
            truncation_reasons.append("ratio_work_budget")
        if comparison_cancelled:
            truncation_reasons.append("cancelled")
        stats.update(
            {
                "comparison_order": "relative-path-codepoint-ascending",
                "eligible_text_file_count": eligible,
                "read_error_file_count": read_errors,
                "skipped_cap_file_count": skipped_cap,
                "compared_text_file_count": 0 if comparison_cancelled else len(text_items),
                "max_files": max_files,
                "ratio_char_budget": ratio_char_budget,
                "ratio_char_count": comparison.ratio_chars,
                "ratio_pair_work_limit": ratio_pair_work_limit,
                "ratio_work_budget": ratio_work_budget,
                "ratio_work_count": comparison.ratio_work,
                "char_budget_skipped_pair_count": comparison.char_skipped_pairs,
                "pair_work_skipped_pair_count": comparison.pair_work_skipped_pairs,
                "run_work_skipped_pair_count": comparison.run_work_skipped_pairs,
                "ratio_pair_count": comparison.ratio_pairs,
                "budget_skipped_pair_count": comparison.budget_skipped_pairs,
                "budget_exhausted": bool(comparison.budget_skipped_pairs),
                "truncated": bool(truncation_reasons),
                "truncation_reasons": truncation_reasons,
                "engine": comparison.engine,
                "engine_requested": comparison.engine_requested,
                "engine_fallback_reason": comparison.engine_fallback_reason,
            }
        )
    return groups


def _linked_components(count: int, pairs: Sequence[tuple[int, int]]) -> Iterator[set[int]]:
    """The connected sets of two or more of ``count`` items, by their lowest member."""
    adjacency: dict[int, set[int]] = {}
    for left_index, right_index in pairs:
        adjacency.setdefault(left_index, set()).add(right_index)
        adjacency.setdefault(right_index, set()).add(left_index)
    visited: set[int] = set()
    for start in range(count):
        if start in visited or start not in adjacency:
            continue
        stack = [start]
        component: set[int] = set()
        while stack:
            index = stack.pop()
            if index in component:
                continue
            component.add(index)
            stack.extend(adjacency[index] - component)
        visited.update(component)
        yield component


class NearDuplicatePairs(NamedTuple):
    """Linked ``(left, right)`` text pairs (sorted), the ``ratio()`` budget accounting, and the
    engine that compared them (``None`` when there was no pair to compare)."""

    pairs: list[tuple[int, int]]
    ratio_pairs: int
    ratio_chars: int
    budget_skipped_pairs: int
    engine: str | None = None
    engine_requested: str | None = None
    engine_fallback_reason: str = ""
    ratio_work: int = 0
    pair_work_skipped_pairs: int = 0
    run_work_skipped_pairs: int = 0

    @property
    def char_skipped_pairs(self) -> int:
        return self.budget_skipped_pairs - self.pair_work_skipped_pairs - self.run_work_skipped_pairs


def near_duplicate_text_pairs(
    texts: Sequence[str],
    token_sets: Sequence[set[str]],
    *,
    min_similarity: float,
    ratio_char_budget: int,
    ratio_pair_work_limit: int = FUZZY_TEXT_RATIO_PAIR_WORK_LIMIT,
    ratio_work_budget: int = FUZZY_TEXT_RATIO_WORK_BUDGET,
    stats: dict[str, object] | None = None,
) -> NearDuplicatePairs:
    """The linked pairs of ``build_fuzzy_text_duplicate_groups`` on the engine
    ``RAPIDTRIAGE_TEXTDUP_ENGINE`` selects (``rapid_textdup_native`` or
    :func:`python_near_duplicate_pairs`, the reference; same pairs and accounting).
    A failure of the Rust engine reruns the comparison in Python and records why."""
    if stats is not None:
        stats.pop("engine_sha256", None)
    if len(texts) < 2:
        return NearDuplicatePairs([], 0, 0, 0)
    engine = textdup_engine.resolve_textdup_engine()
    fallback_reason = ""
    if engine.module is not None:
        try:
            pairs, ratio_pairs, ratio_chars, skipped, work, pair_skips, run_skips = engine.module.near_duplicate_pairs(
                list(texts), float(min_similarity), int(ratio_char_budget), textdup_engine.textdup_threads(),
                ratio_pair_work_limit, ratio_work_budget,
            )
            result = NearDuplicatePairs(
                [(int(left), int(right)) for left, right in pairs],
                int(ratio_pairs), int(ratio_chars), int(skipped), RUST_ENGINE, engine.requested,
                ratio_work=work, pair_work_skipped_pairs=pair_skips, run_work_skipped_pairs=run_skips,
            )
        except BaseException as exc:
            if not (isinstance(exc, Exception) or type(exc).__name__ == "PanicException"):
                raise
            fallback_reason = f"rust-failed: {type(exc).__name__}: {exc}"
            textdup_engine.LOGGER.warning("Rust 근사 중복 텍스트 엔진이 실패해 Python 엔진으로 다시 비교합니다(%s).", fallback_reason)
        else:
            if stats is not None:
                stats["engine_sha256"] = loaded_build_sha256(engine.module)
            return result
    result = python_near_duplicate_pairs(
        texts, token_sets, min_similarity=min_similarity, ratio_char_budget=ratio_char_budget,
        ratio_pair_work_limit=ratio_pair_work_limit, ratio_work_budget=ratio_work_budget,
    )
    return result._replace(engine=PYTHON_ENGINE, engine_requested=engine.requested, engine_fallback_reason=fallback_reason)


class _RatioWorkLimitReached(Exception):
    """The next matching-block search would exceed its deterministic work allowance."""


class _WorkLimitedMatcher(difflib.SequenceMatcher):
    """Charge a conservative bound before each difflib matching-block search."""

    def compare(self, left: str, left_counts: Counter[str], limit: int) -> float | None:
        self.set_seq1(left)
        self.left_counts = left_counts
        self.limit = limit
        self.work = 0
        try:
            return self.ratio()
        except _RatioWorkLimitReached:
            return None
        finally:
            # WHY: SequenceMatcher caches matching blocks by input identity. A repeated evidence text
            # must incur its own search cost even when Python reuses the same string object.
            self.set_seq1("")

    def find_longest_match(self, alo=0, ahi=None, blo=0, bhi=None):
        ahi = len(self.a) if ahi is None else ahi
        # WHY: Both engines charge the full right-hand index list because difflib can visit it even
        # for a narrow subrange (docs/architecture/textdup-rust-engine.md, Comparison limits).
        cost = ahi - alo
        if cost > self.limit - self.work:
            raise _RatioWorkLimitReached
        if alo == 0 and ahi == len(self.a):
            cost += sum(count * len(self.b2j.get(c, ())) for c, count in self.left_counts.items())
        else:
            cost += sum(len(self.b2j.get(c, ())) for c in self.a[alo:ahi])
        if cost > self.limit - self.work:
            raise _RatioWorkLimitReached
        self.work += cost
        return super().find_longest_match(alo, ahi, blo, bhi)


def python_near_duplicate_pairs(
    texts: Sequence[str],
    token_sets: Sequence[set[str]],
    *,
    min_similarity: float,
    ratio_char_budget: int,
    ratio_pair_work_limit: int = FUZZY_TEXT_RATIO_PAIR_WORK_LIMIT,
    ratio_work_budget: int = FUZZY_TEXT_RATIO_WORK_BUDGET,
) -> NearDuplicatePairs:
    """Reference comparison. A pair links when its token Jaccard similarity, else its
    ``difflib.SequenceMatcher(None, left, right)`` ratio, reaches ``min_similarity``. ``ratio()``
    gets at most ``ratio_char_budget`` characters (``len(left) + len(right)`` per pair) in
    ``(left, right)`` order: the first pair that does not fit and every later pair that needs
    ``ratio()`` are not linked and are counted in ``budget_skipped_pairs``."""
    pairs: list[tuple[int, int]] = []
    ratio_pairs = ratio_chars = char_skips = 0
    work = pair_skips = run_skips = 0
    character_counts = cache(Counter)

    @lru_cache(maxsize=2)
    def matcher_for(right: str) -> _WorkLimitedMatcher:
        return _WorkLimitedMatcher(None, "", right)

    for left_index, left in enumerate(texts):
        for right_index in range(left_index + 1, len(texts)):
            raise_if_stage_cancelled()
            right = texts[right_index]
            if jaccard_similarity(token_sets[left_index], token_sets[right_index]) < min_similarity:
                # WHY: Rejecting impossible matches before charging the budget keeps them out of the
                # duplicate manifest's count of unevaluated evidence pairs.
                cost = len(left) + len(right)
                if (2.0 * min(len(left), len(right)) / cost if cost else 1.0) < min_similarity:
                    continue
                left_counts = character_counts(left)
                if (2.0 * (left_counts & character_counts(right)).total() / cost if cost else 1.0) < min_similarity:
                    continue
                if char_skips or ratio_chars + cost > ratio_char_budget:
                    char_skips += 1
                    continue
                allowance = min(ratio_pair_work_limit, ratio_work_budget - work)
                ratio = None
                if len(left) <= allowance:
                    matcher = matcher_for(right)
                    ratio = matcher.compare(left, left_counts, allowance)
                    work += matcher.work
                if ratio is None:
                    if allowance == ratio_pair_work_limit:
                        pair_skips += 1
                    else:
                        run_skips += 1
                    continue
                ratio_chars += cost
                ratio_pairs += 1
                if ratio < min_similarity:
                    continue
            pairs.append((left_index, right_index))
    return NearDuplicatePairs(
        pairs, ratio_pairs, ratio_chars, char_skips + pair_skips + run_skips,
        ratio_work=work, pair_work_skipped_pairs=pair_skips, run_work_skipped_pairs=run_skips,
    )


def normalized_text_for_duplicate_candidate(path: Path, *, max_text_bytes: int) -> str:
    raw = collection_index.read_current_head(path, max_text_bytes)
    text = normalize_nfc(decode_text_bytes(raw)).lower()
    normalized_chars = [char if char.isalnum() else " " for char in text]
    return " ".join("".join(normalized_chars).split())


def jaccard_similarity(left: set[str], right: set[str]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)
