"""Rule evaluation against one record."""

from __future__ import annotations

import functools
import re
from collections import Counter
from collections.abc import Iterable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass

from ..provider_progress import StageCancelled, stage_cancelled
from ..textnorm import normalize_search_term, normalize_search_text
from .model import RecordContext, Rule, RuleSet
from .summaries import summarize_annotated_items
from .values import (
    compute_sha256,
    extract_domains,
    extract_urls,
    match_urls,
    matches_timestamp,
)


class _RuleEvaluator:
    def __init__(self, rule_set: RuleSet) -> None:
        self.rule_set = rule_set
        self._hash_cache: dict[str, str | None] = {}
        self.date_undecided: Counter[str] = Counter()
        """Records per rule that meet every other condition but have a time whose unknown zone decides the date."""

    def annotate_items(self, items: Sequence[MutableMapping[str, object]], contexts: Iterable[RecordContext]) -> dict[str, object]:
        """Annotate ``items`` in place; ``contexts`` is consumed one row at a time and may read the row's file.

        A cancelled run stage stops here with the rows annotated so far.
        """
        for item, context in zip(items, contexts):
            if stage_cancelled():
                break
            try:
                matched_rules, ioc_hits = self.evaluate_context(context)
            except StageCancelled:
                break
            if matched_rules:
                item["matched_rules"] = matched_rules
            if ioc_hits:
                item["ioc_hits"] = ioc_hits
        return {**summarize_annotated_items(items), "date_undecided": self.date_undecided}

    def evaluate_context(self, context: RecordContext) -> tuple[list[str], list[dict[str, object]]]:
        matched_rules: list[str] = []
        ioc_hits: list[dict[str, object]] = []
        # Normalize the record once (NFC + casefold), not once per rule.
        folded = _FoldedContext(
            path=normalize_search_text(context.path),
            text=tuple(normalize_search_text(value) for value in context.text_values if value),
            urls=tuple(normalize_search_text(value) for value in context.url_values if value),
            domains=tuple(normalize_search_text(value) for value in context.domain_values if value),
        )
        for rule in self.rule_set.rules:
            rule_hits = self._evaluate_rule(rule, context, folded)
            if rule_hits is None:
                continue
            matched_rules.append(rule.id)
            ioc_hits.extend(rule_hits)
        return matched_rules, dedupe_ioc_hits(ioc_hits)

    def _evaluate_rule(
        self,
        rule: Rule,
        context: RecordContext,
        folded: _FoldedContext,
    ) -> list[dict[str, object]] | None:
        path_lower = folded.path
        extension = context.extension.lower()
        artifact_type = context.artifact_type.lower()
        normalized_text = folded.text
        normalized_urls = folded.urls
        normalized_domains = folded.domains

        if rule.ext and extension not in rule.ext:
            return None
        if rule.path_terms and not any(normalize_search_term(term) in path_lower for term in rule.path_terms):
            return None
        if rule.artifact_types and artifact_type not in rule.artifact_types:
            return None
        in_time = matches_timestamp(context.timestamp, rule, zone_unknown=context.timestamp_zone_unknown)
        if in_time is False:
            return None

        rule_hits: list[dict[str, object]] = []

        keyword_hits = match_substrings(rule.keywords, normalized_text)
        if _terms_missing(rule, rule.keywords, keyword_hits):
            return None
        rule_hits.extend(build_ioc_hits(rule.id, "keyword", keyword_hits))

        hash_hits = match_hashes(rule.hashes, self._resolve_hash(context.hash_path))
        if _terms_missing(rule, rule.hashes, hash_hits):
            return None
        rule_hits.extend(build_ioc_hits(rule.id, "hash", hash_hits))

        domain_hits = match_domains(rule.domains, normalized_domains, normalized_urls, normalized_text)
        if _terms_missing(rule, rule.domains, domain_hits):
            return None
        rule_hits.extend(build_ioc_hits(rule.id, "domain", domain_hits))

        url_hits = match_urls(rule.urls, normalized_urls, normalized_text)
        if _terms_missing(rule, rule.urls, url_hits):
            return None
        rule_hits.extend(build_ioc_hits(rule.id, "url", url_hits))

        if in_time is None:
            self.date_undecided[rule.id] += 1
            return None
        return rule_hits

    def _resolve_hash(self, path: str | None) -> str | None:
        if not path:
            return None
        if path not in self._hash_cache:
            self._hash_cache[path] = compute_sha256(path)
        return self._hash_cache[path]


def _terms_missing(rule: Rule, terms: Sequence[str], hits: Sequence[str]) -> bool:
    return len(hits) < (len(terms) if rule.match_all else min(1, len(terms)))


@dataclass(frozen=True)
class _FoldedContext:
    """RecordContext values after ``normalize_search_text`` (matching only)."""

    path: str
    text: tuple[str, ...]
    urls: tuple[str, ...]
    domains: tuple[str, ...]


def build_context(
    *,
    path: str,
    extension: str,
    artifact_type: str = "",
    timestamp: str | None = None,
    timestamp_zone_unknown: bool = False,
    text_values: Sequence[str] = (),
    hash_path: str | None = None,
) -> RecordContext:
    normalized_text_values = tuple(value for value in text_values if value)
    urls = extract_urls(normalized_text_values)
    domains = extract_domains(normalized_text_values, urls)
    return RecordContext(
        path=path,
        extension=extension.lower(),
        artifact_type=artifact_type,
        timestamp=timestamp,
        timestamp_zone_unknown=timestamp_zone_unknown,
        text_values=normalized_text_values,
        url_values=tuple(urls),
        domain_values=tuple(domains),
        hash_path=hash_path,
    )


def build_ioc_hits(rule_id: str, hit_type: str, values: Sequence[str]) -> list[dict[str, object]]:
    return [{"rule_id": rule_id, "type": hit_type, "value": value} for value in values]


def dedupe_ioc_hits(hits: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    seen: set[tuple[str, str, str]] = set()
    deduped: list[dict[str, object]] = []
    for hit in hits:
        key = (str(hit.get("rule_id", "")), str(hit.get("type", "")), str(hit.get("value", "")))
        if not all(key) or key in seen:
            continue
        seen.add(key)
        deduped.append({"rule_id": key[0], "type": key[1], "value": key[2]})
    return deduped


def match_substrings(needles: Sequence[str], haystacks: Sequence[str]) -> list[str]:
    """Return ``needles`` found in ``haystacks``.

    Haystacks must already be ``normalize_search_text`` output; needles are
    normalized here and reported in their original (rule) form.
    """
    matched = []
    for needle in needles:
        folded = normalize_search_term(needle)
        if any(folded in haystack for haystack in haystacks):
            matched.append(needle)
    return matched


def match_hashes(needles: Sequence[str], file_hash: str | None) -> list[str]:
    if not file_hash:
        return []
    return [needle for needle in needles if needle == file_hash]


@functools.lru_cache(maxsize=1024)
def _domain_pattern(folded: str) -> re.Pattern[str]:
    """``folded`` as a whole domain name or the end of one: ``t.co`` in ``a.t.co/x``, not in ``microsoft.com``.

    A term without a dot is one label anywhere in a name: ``naver`` in ``mail.naver.com``, not in ``navercorp.com``.
    """
    # WHY: RFC 1034 3.5 labels are ASCII letters, digits and hyphens; Korean text joins particles directly to a domain.
    before = "(?<![a-z0-9_-])" if folded[:1].isalnum() else ""
    after = ""
    if folded[-1:].isalnum():
        after = r"(?![a-z0-9-]|\.[a-z0-9])" if "." in folded else "(?![a-z0-9-])"
    return re.compile(before + re.escape(folded) + after)


def domain_term_matches(term: str, domain: str) -> bool:
    """Whether ``domain`` is ``term`` or below it, or has a term without a dot as one of its labels."""
    return domain == term or domain.endswith(f".{term}") or ("." not in term and term in domain.split("."))


def match_domains(needles: Sequence[str], domains: Sequence[str], urls: Sequence[str], texts: Sequence[str]) -> list[str]:
    matched: list[str] = []
    for needle in needles:
        folded = normalize_search_term(needle)
        if any(domain_term_matches(folded, domain) for domain in domains):
            matched.append(needle)
            continue
        if any(folded in value and _domain_pattern(folded).search(value) for value in (*urls, *texts)):
            matched.append(needle)
    return matched
