"""Rule annotations on file, document, artifact and timeline payloads."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Mapping, MutableMapping
from pathlib import Path

from ..artifact_store import evidence_details
from ..filetime import is_undetermined_time
from ..models import document_positions
from .matching import _RuleEvaluator, build_context
from .model import RecordContext, RuleSet
from .summaries import apply_annotation_summary
from .text_extract import extract_text_for_rule_matching
from .values import find_primary_timestamp, iter_scalar_strings, string_or_none


def annotate_files_payload(payload: MutableMapping[str, object], rule_set: RuleSet) -> MutableMapping[str, object]:
    candidates = [item for item in payload.get("candidates", []) if isinstance(item, dict)]
    evaluator = _RuleEvaluator(rule_set)
    contexts = (context_from_file_candidate(item) for item in candidates)
    apply_annotation_summary(payload, evaluator.annotate_items(candidates, contexts), rule_set)
    return payload


def annotate_docs_payload(
    payload: MutableMapping[str, object],
    rule_set: RuleSet,
    *,
    text_by_path: Mapping[str | int, str] | None = None,
) -> MutableMapping[str, object]:
    results = [item for item in payload.get("results", []) if isinstance(item, dict)]
    candidates = [item for item in payload.get("candidates", []) if isinstance(item, dict)]
    positions, _ = document_positions(candidates, results)
    evaluator = _RuleEvaluator(rule_set)
    contexts = (
        context_from_doc_result(item, candidates[index] if index is not None else {}, text_by_path=text_by_path)
        for item, index in zip(results, positions, strict=True)
    )
    apply_annotation_summary(payload, evaluator.annotate_items(results, contexts), rule_set)
    return payload


def annotate_artifacts_payload(payload: MutableMapping[str, object], rule_set: RuleSet) -> MutableMapping[str, object]:
    artifacts = [item for item in payload.get("artifacts", []) if isinstance(item, dict)]
    evaluator = _RuleEvaluator(rule_set)
    contexts = [context_from_artifact(item) for item in artifacts]
    apply_annotation_summary(payload, evaluator.annotate_items(artifacts, contexts), rule_set)
    return payload


class _StreamingAnnotator:
    """Row-at-a-time annotation of rows that are never all in memory.

    annotate(row) sets matched_rules/ioc_hits on the row exactly as
    the payload-level annotators do; apply(payload) writes the same
    payload-level summary they would have written.
    """

    def __init__(self, rule_set: RuleSet, context_of: Callable[[Mapping[str, object]], RecordContext]) -> None:
        self.rule_set = rule_set
        self._context_of = context_of
        self._evaluator = _RuleEvaluator(rule_set)
        self._matched_rules: set[str] = set()
        self._hit_counts: Counter[tuple[str, str, str]] = Counter()

    def annotate(self, row: MutableMapping[str, object]) -> None:
        self._evaluator.annotate_items([row], [self._context_of(row)])
        for rule_id in row.get("matched_rules", []) or []:
            self._matched_rules.add(str(rule_id))
        for hit in row.get("ioc_hits", []) or []:
            if isinstance(hit, dict):
                self._hit_counts[(str(hit.get("rule_id", "")), str(hit.get("type", "")), str(hit.get("value", "")))] += 1

    def apply(self, payload: MutableMapping[str, object]) -> None:
        summary = {
            "matched_rules": sorted(self._matched_rules),
            "matched_rule_count": len(self._matched_rules),
            "ioc_hits": [
                {"rule_id": rule_id, "type": hit_type, "value": value, "count": count}
                for (rule_id, hit_type, value), count in sorted(self._hit_counts.items())
                if rule_id and hit_type and value
            ],
            "ioc_hit_count": int(sum(self._hit_counts.values())),
        }
        apply_annotation_summary(payload, summary, self.rule_set)


class StreamingArtifactAnnotator(_StreamingAnnotator):
    def __init__(self, rule_set: RuleSet) -> None:
        super().__init__(rule_set, context_from_artifact)


class StreamingTimelineAnnotator(_StreamingAnnotator):
    def __init__(self, rule_set: RuleSet) -> None:
        super().__init__(rule_set, context_from_timeline_event)


def context_from_file_candidate(candidate: Mapping[str, object]) -> RecordContext:
    path = str(candidate.get("path", ""))
    extension = str(candidate.get("extension") or Path(path).suffix)
    text_values = [
        path,
        str(candidate.get("name", "")),
        json.dumps(candidate.get("categories", []), ensure_ascii=False),
        json.dumps(candidate.get("reasons", {}), ensure_ascii=False),
    ]
    text_values.extend(extract_text_for_rule_matching(Path(path)))
    return build_context(
        path=path,
        extension=extension,
        timestamp=string_or_none(candidate.get("modified_at")),
        text_values=text_values,
        hash_path=path,
    )


def context_from_doc_result(
    result: Mapping[str, object],
    candidate: Mapping[str, object],
    *,
    text_by_path: Mapping[str | int, str] | None = None,
) -> RecordContext:
    path = str(result.get("path", ""))
    text_values = [
        path,
        str(result.get("preview", "")),
        json.dumps(result.get("matched_keywords", []), ensure_ascii=False),
    ]
    text_blob = ""
    if text_by_path is not None:
        position = result.get("candidate_index")
        key = position if type(position) is int and candidate else path
        text_blob = str(text_by_path.get(key, ""))
    elif path:
        text_blob = "\n".join(extract_text_for_rule_matching(Path(path)))
    if text_blob:
        text_values.append(text_blob)
    return build_context(
        path=path,
        extension=f".{str(result.get('kind', candidate.get('kind', ''))).lstrip('.')}" if (result.get("kind") or candidate.get("kind")) else Path(path).suffix,
        timestamp=string_or_none(candidate.get("modified_at")),
        text_values=text_values,
        hash_path=path,
    )


def context_from_artifact(artifact: Mapping[str, object]) -> RecordContext:
    path = str(artifact.get("path", ""))
    details = evidence_details(artifact)
    artifact_type = str(artifact.get("artifact_type", ""))
    strings = [path, str(artifact.get("provider", "")), artifact_type]
    strings.extend(iter_scalar_strings(details))
    return build_context(
        path=path,
        extension=Path(path).suffix,
        artifact_type=artifact_type,
        timestamp=find_primary_timestamp(details, artifact_type),
        text_values=strings,
        hash_path=path,
    )


def context_from_timeline_event(event: Mapping[str, object]) -> RecordContext:
    path = str(event.get("path", ""))
    details = event.get("details", {})
    strings = [path, str(event.get("summary", "")), str(event.get("event_type", "")), str(event.get("source", ""))]
    strings.extend(iter_scalar_strings(details))
    timestamp = string_or_none(event.get("timestamp"))
    if timestamp and isinstance(details, Mapping) and details.get("time_precision") == "date":
        timestamp = timestamp[:10]
    elif is_undetermined_time(timestamp, str(event.get("timezone") or "local-unknown")):
        timestamp = None
    return build_context(
        path=path,
        extension=Path(path).suffix,
        artifact_type=str(details.get("artifact_type", "")) if isinstance(details, dict) else "",
        timestamp=timestamp,
        text_values=strings,
        hash_path=path,
    )
