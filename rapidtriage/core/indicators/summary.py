"""Indicator summary of a run output."""

from __future__ import annotations

import datetime as dt
import json
import logging
import os
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from pathlib import Path

from ..artifact_profiles import resolve_records_path
from ..indicator_kernel import WORKER_ENV, IndicatorBatch, Span
from ..rules import (
    RuleSet,
    domain_term_matches,
    rule_set_record,
    skipped_rules_message,
)
from ..rules.annotate import context_from_artifact
from ..rules.matching import _RuleEvaluator
from ..rules.model import Rule
from ..run_summary_file import RunSummaryFileError, localize_run_outputs
from .extraction import (
    collect_indicators_from_artifact_records,
    collect_indicators_from_stream,
    collect_indicators_from_text,
)
from .field_policy import INDICATOR_SCANNED_OUTPUTS
from .row_walk import MAX_SCALAR_LENGTH, RowRules, iter_scalar_contexts
from .scanner_hits import (
    build_ioc_scanner_manifest,
    collect_ioc_scanner_hits_from_payload,
    finalize_ioc_scanner_hits,
)
from .ti_feeds import fold_feed_urls, load_ti_feeds, lookup_ti_enrichment
from .ti_policy import (
    DEFAULT_MAX_SOURCES_PER_INDICATOR,
    IOC_TI_GAP_ID,
    IndicatorSummaryError,
)
from .ti_validation import (
    attach_ioc_ti_indicator_manifests,
    build_ioc_ti_evidence_fields,
)
from .tokens import classify_indicator, indicator_risk_flags, may_hold_indicator

LOGGER = logging.getLogger(__name__)

DEFAULT_MAX_INDICATORS = 1000
INDICATOR_NATIVE_CAPABILITIES = {
    "url_domain_ip_hash_extraction": True,
    "local_rule_matching": True,
    "rule_based_ioc_scanner": True,
    "bounded_file_content_keyword_scanning": True,
    "offline_ti_feed_enrichment": True,
    "yara_string_rule_import": True,
    "yara_compatible_full_grammar": False,
    "native_yara_engine_integration": False,
    "external_ti_api_calls": False,
    "malware_sandbox_enrichment": False,
}


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
INDICATOR_LABEL_NO_RULES = "지표 후보"
INDICATOR_LABEL_WITH_RULES = "지표"
INDICATOR_FIELD_POLICY_NOTE = (
    "증거 유래 필드(경로·URL·호스트·IP·명령줄·레지스트리 값·증거 내부 해시)만 스캔합니다. "
    "도구 출처 필드(출력 파일의 머리글, manifest/validation plan/row hash/source_hashes/artifact id)와 타임라인 사본은 제외합니다."
)
YARA_STATUS = {
    "engine_available": False,
    "native_yara_engine_integration": False,
    "string_rule_import": True,
    "message": "YARA 엔진 없음: .yar 파일은 텍스트 문자열 규칙(yara-lite)으로만 가져오며, 문자열 이름의 and/or/any/all/N of 밖의 condition이나 정규식·16진 문자열·모듈을 쓰는 규칙은 건너뛰고 rule_set.skipped_rules에 적습니다.",
}


def _conditional(rule: Rule) -> bool:
    groups = sum(bool(items) for items in (rule.keywords, rule.domains, rule.urls, rule.hashes))
    return bool(rule.artifact_types or rule.ext or rule.path_terms or rule.date_on or rule.date_after or rule.date_before
                or groups > 1 or rule.match_all)


class _ConditionalRules:
    """:class:`RowRules` of the rules whose other conditions a stored row must meet."""

    def __init__(self, rule_set: RuleSet, rules: tuple[Rule, ...]) -> None:
        self._rules = rules
        # WHY: The indicator supplies its own digest. Stored conditions must not depend on the present file.
        self._evaluator = _RuleEvaluator(replace(rule_set, rules=tuple(replace(rule, hashes=()) for rule in rules)))

    def names(self, indicator_type: str, value: str) -> bool:
        return any(_rule_names(rule, indicator_type, value.lower()) for rule in self._rules)

    def matching(self, row: Mapping[str, object]) -> list[str]:
        context = context_from_artifact(row if "details" in row else {**row, "details": row})
        return self._evaluator.evaluate_context(replace(context, hash_path=None))[0]


def _row_evaluator(rule_set: RuleSet | None) -> RowRules | None:
    rules = tuple(rule for rule in rule_set.rules if _conditional(rule)) if rule_set else ()
    return _ConditionalRules(rule_set, rules) if rules else None


def _rule_names(rule: Rule, indicator_type: str, value: str) -> bool:
    """Whether ``rule`` lists the lower-case indicator ``value``."""
    return (
        (indicator_type == "domain" and any(domain_term_matches(item, value) for item in rule.domains))
        or (indicator_type == "url" and any(item.lower() in value for item in rule.urls))
        or (indicator_type in {"md5", "sha1", "sha256"} and value in rule.hashes)
    )


def build_indicator_summary(
    run_output: Path | Mapping[str, object],
    *,
    rule_set: RuleSet | None = None,
    ti_feeds: Sequence[Path] | None = None,
    max_indicators: int | None = DEFAULT_MAX_INDICATORS,
    max_sources_per_indicator: int = DEFAULT_MAX_SOURCES_PER_INDICATOR,
    output_payloads: Mapping[str, Mapping[str, object]] | None = None,
    streamed_outputs: Iterable[str] | None = None,
) -> dict[str, object]:
    summary = load_run_summary(run_output)
    outputs = summary.get("outputs")
    if not isinstance(outputs, Mapping):
        raise IndicatorSummaryError("run summary does not include outputs")

    streamed = set(streamed_outputs or ())
    accumulator: dict[tuple[str, str], dict[str, object]] = {}
    scanner_accumulator: dict[tuple[str, str, str], dict[str, object]] = {}
    source_counts: Counter[str] = Counter()
    rejections: Counter[str] = Counter()

    def apply_row(text: str, source: Mapping[str, str], spans: list[Span] | None) -> None:
        collect_indicators_from_text(
            text, accumulator, source=source, max_sources_per_indicator=max_sources_per_indicator,
            rejections=rejections, spans=spans,
        )

    batch = IndicatorBatch(apply_row) if os.environ.get(WORKER_ENV) == "1" else None
    row_rules = _row_evaluator(rule_set)
    errors = []
    for output_name, output_path in iter_run_json_outputs(outputs):
        try:
            if _scan_output(
                output_name,
                output_path,
                accumulator,
                scanner_accumulator,
                streamed=output_name in streamed,
                row_rules=row_rules,
                payload=(output_payloads or {}).get(output_name),
                max_sources_per_indicator=max_sources_per_indicator,
                rejections=rejections,
                batch=batch,
            ):
                source_counts[output_name] += 1
                continue
            reason = "invalid-json" if output_path.is_file() else "missing"
        except ValueError as exc:
            # WHY: Callers must see malformed JSONL records to count losses.
            if output_name not in streamed:
                raise
            reason = type(exc).__name__
        except OSError as exc:
            reason = type(exc).__name__
        errors.append({"output": output_name, "path": str(output_path), "reason": reason})
    if batch is not None:
        batch.flush()

    enrichment, ti_feed_sources = load_ti_feeds(ti_feeds or [])
    folded_urls = fold_feed_urls(enrichment)
    indicators = []
    for record in accumulator.values():
        indicator = finalize_indicator(record, rule_set=rule_set, enrichment=enrichment, folded_urls=folded_urls)
        indicators.append(indicator)
    indicators.sort(key=lambda item: (SEVERITY_ORDER.get(str(item.get("severity")), 9), -int(item["count"]), str(item["type"]), str(item["value"])))
    total_before_cap = len(indicators)
    type_counts_before_cap = Counter(str(item["type"]) for item in indicators)
    if max_indicators:
        indicators = indicators[:max_indicators]
    truncated = len(indicators) < total_before_cap
    cap_policy = indicator_cap_policy(max_indicators, total_before_cap=total_before_cap, kept=len(indicators))
    sources_truncated_count = sum(1 for item in indicators if item.get("sources_truncated"))
    indicators = attach_ioc_ti_indicator_manifests(indicators)
    ioc_scanner_hits = finalize_ioc_scanner_hits(scanner_accumulator, limit=max_indicators)
    ioc_scanner_manifest = build_ioc_scanner_manifest(
        hits=ioc_scanner_hits,
        source_output_counts=source_counts,
        rule_set=rule_set,
    )
    type_counts = Counter(str(item["type"]) for item in indicators)
    rule_counts = Counter(rule for item in indicators for rule in item.get("matched_rules", []))
    scanner_rule_counts = Counter(str(item.get("rule_id") or "") for item in ioc_scanner_hits if item.get("rule_id"))
    return {
        "command": "indicators",
        **({"indicator_kernel": batch.metadata} if batch is not None else {}),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "run_summary": str(summary.get("outputs", {}).get("summary", "")),
        "options": {
            "max_indicators": max_indicators,
            "max_sources_per_indicator": max_sources_per_indicator,
            "rule_set": rule_set.path if rule_set else "",
            "ti_feeds": [str(path) for path in (ti_feeds or [])],
        },
        "summary": {
            "indicator_count": len(indicators),
            "total_before_cap": total_before_cap,
            "truncated": truncated,
            "max_indicators": max_indicators,
            "cap_policy": cap_policy,
            "type_counts_before_cap": dict(type_counts_before_cap),
            "sources_truncated_indicator_count": sources_truncated_count,
            "max_sources_per_indicator": max_sources_per_indicator,
            "severity_counts": dict(Counter(str(item.get("severity") or "") for item in indicators)),
            "rejected_token_counts": dict(sorted(rejections.items())),
            "scanned_outputs": sorted(source_counts),
            "complete": not errors and not rejections["field:too-long"],
            "max_scalar_length": MAX_SCALAR_LENGTH,
            "output_errors": errors,
            "field_policy": INDICATOR_FIELD_POLICY_NOTE,
            "rule_count": rule_set.rule_count if rule_set else 0,
            "rules_loaded": bool(rule_set and rule_set.rule_count),
            "display_label": INDICATOR_LABEL_WITH_RULES if rule_set and rule_set.rule_count else INDICATOR_LABEL_NO_RULES,
            **({"skipped_rules": rule_set_record(rule_set)["skipped_rules"]} if rule_set and rule_set.skipped_rules else {}),
            "rule_status_message": (
                f"규칙 {rule_set.rule_count}개 적용 ({rule_set.format})" + (f", {skipped_rules_message(rule_set)}" if rule_set.skipped_rules else "")
                if rule_set and rule_set.rule_count
                else "적용된 탐지 규칙 0개: 아래 항목은 규칙 일치가 아닌 '지표 후보'(증거에서 추출한 URL·도메인·IP·해시)입니다."
            ),
            "yara": dict(YARA_STATUS),
            "type_counts": dict(type_counts),
            "source_output_counts": dict(source_counts),
            "matched_rule_counts": dict(rule_counts),
            "matched_indicator_count": sum(1 for item in indicators if item.get("matched_rules")),
            "ioc_scanner_hit_count": sum(int(item.get("count") or 0) for item in ioc_scanner_hits),
            "ioc_scanner_row_count": len(ioc_scanner_hits),
            "ioc_scanner_row_count_before_cap": len(scanner_accumulator),
            "ioc_scanner_truncated": len(ioc_scanner_hits) < len(scanner_accumulator),
            "ioc_scanner_rule_count": len(scanner_rule_counts),
            "enriched_indicator_count": sum(1 for item in indicators if item.get("ti_enrichment")),
            "ti_feed_count": len(ti_feed_sources),
            "commercial_gap_ids": [IOC_TI_GAP_ID],
            "commercial_grade_ready": False,
        },
        "ti_feed_sources": ti_feed_sources,
        "indicator_native_capabilities": dict(INDICATOR_NATIVE_CAPABILITIES),
        "ioc_scanner_hits": ioc_scanner_hits,
        "ioc_scanner_manifest": ioc_scanner_manifest,
        "ioc_scanner_manifest_hash": ioc_scanner_manifest["manifest_hash"],
        **build_ioc_ti_evidence_fields(
            plan_context="indicator-summary",
            indicators=indicators,
            ti_feed_sources=ti_feed_sources,
            max_indicators=max_indicators,
            max_sources_per_indicator=max_sources_per_indicator,
        ),
        "indicators": indicators,
    }


def _scan_output(
    output_name: str,
    output_path: Path,
    accumulator: dict[tuple[str, str], dict[str, object]],
    scanner_accumulator: dict[tuple[str, str, str], dict[str, object]],
    *,
    streamed: bool,
    row_rules: RowRules | None,
    payload: Mapping[str, object] | None,
    max_sources_per_indicator: int,
    rejections: Counter[str],
    batch: IndicatorBatch | None,
) -> bool:
    """Collect the indicators and scanner hits of one run output; ``False`` when it cannot be read."""
    source = {
        "output": output_name,
        "output_path": str(output_path),
    }
    if streamed:
        if not output_path.is_file():
            return False
        collect_indicators_from_stream(
            output_path,
            accumulator,
            scanner_accumulator,
            source=source,
            max_sources_per_indicator=max_sources_per_indicator,
            rejections=rejections,
            batch=batch,
            row_rules=row_rules,
        )
        return True
    if payload is None:
        payload = read_json_path(output_path)
    if payload is None:
        return False
    if output_name.startswith("artifacts_") and (payload.get("records_path") or payload.get("records_file")):
        try:
            resolve_records_path(payload, output_path)
        except PermissionError as exc:
            LOGGER.warning("%s is not scanned for indicators: %s", output_name, exc)
            return False
        collect_indicators_from_artifact_records(
            payload,
            output_path,
            accumulator,
            scanner_accumulator,
            source=source,
            max_sources_per_indicator=max_sources_per_indicator,
            rejections=rejections,
            batch=batch,
            row_rules=row_rules,
        )
        return True
    collect_ioc_scanner_hits_from_payload(
        payload,
        scanner_accumulator,
        source=source,
        max_sources_per_hit=max_sources_per_indicator,
    )
    for pointer, value, context in iter_scalar_contexts(payload, wanted=may_hold_indicator if batch is None else None, rejections=rejections, row_rules=row_rules):
        collect_indicators_from_text(
            value,
            accumulator,
            source={
                **source,
                "pointer": pointer,
                **context,
            },
            max_sources_per_indicator=max_sources_per_indicator,
            rejections=rejections,
            batch=batch,
        )
    return True


def indicator_cap_policy(max_indicators: int | None, *, total_before_cap: int, kept: int) -> dict[str, object]:
    """Disclosure of the indicator cap (``None``/``0`` = uncapped)."""
    if not max_indicators:
        return {
            "mode": "uncapped",
            "max_indicators": None,
            "kept": kept,
            "total_before_cap": total_before_cap,
            "note": "상한 없음: 추출된 지표 후보를 모두 기록했습니다 (CLI `indicators --limit N`으로 상한 지정 가능).",
        }
    return {
        "mode": "capped",
        "max_indicators": int(max_indicators),
        "kept": kept,
        "total_before_cap": total_before_cap,
        "note": (
            f"상한 {int(max_indicators)}개 적용: 전체 {total_before_cap}개 중 {kept}개만 기록 "
            "(심각도·출현 빈도 순)."
            if kept < total_before_cap
            else f"상한 {int(max_indicators)}개 (도달하지 않음)."
        ),
    }


def load_run_summary(run_output: Path | Mapping[str, object]) -> Mapping[str, object]:
    if isinstance(run_output, Mapping):
        return run_output
    path = Path(run_output).expanduser().resolve()
    if path.is_dir():
        path = path / "rapidtriage-run-summary.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise IndicatorSummaryError(f"run summary not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise IndicatorSummaryError(f"invalid run summary JSON: {path}") from exc
    if not isinstance(payload, Mapping):
        raise IndicatorSummaryError(f"run summary must be a JSON object: {path}")
    try:
        localize_run_outputs(payload, path.parent)
    except RunSummaryFileError as exc:
        raise IndicatorSummaryError(str(exc)) from exc
    return payload


def iter_run_json_outputs(outputs: Mapping[str, object]) -> Iterable[tuple[str, Path]]:
    for name, raw_path in sorted(outputs.items()):
        output_name = str(name)
        if not output_name.startswith("artifacts_") and output_name not in INDICATOR_SCANNED_OUTPUTS:
            continue
        path = Path(str(raw_path)).expanduser().resolve()
        yield output_name, path


def read_json_path(path: Path) -> Mapping[str, object] | None:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    return payload if isinstance(payload, Mapping) else None


def finalize_indicator(
    record: Mapping[str, object],
    *,
    rule_set: RuleSet | None,
    enrichment: Mapping[tuple[str, str], Mapping[str, object]] | None = None,
    folded_urls: Mapping[str, tuple[str, str]] | None = None,
) -> dict[str, object]:
    indicator = {
        "type": str(record.get("type", "")),
        "value": str(record.get("value", "")),
        **({"value_fold": str(record.get("value_fold") or "")} if record.get("value_fold") else {}),
        "count": int(record.get("count", 0)),
        "classification": classify_indicator(str(record.get("type", "")), str(record.get("value", ""))),
        "risk_flags": indicator_risk_flags(str(record.get("type", "")), str(record.get("value", ""))),
        "sources_truncated": bool(record.get("sources_truncated")),
        "sources": list(record.get("sources", [])) if isinstance(record.get("sources"), list) else [],
        "commercial_gap_ids": [IOC_TI_GAP_ID],
        "ready_for_court_report": False,
    }
    matched_rules = match_indicator_rules(record, rule_set)
    if matched_rules:
        indicator["matched_rules"] = matched_rules
        indicator["rule_provenance"] = [
            {"rule_id": rule_id, "rule_set": rule_set.path if rule_set else "", "format": rule_set.format if rule_set else ""}
            for rule_id in matched_rules
        ]
    enrichment_hit = lookup_ti_enrichment(indicator, enrichment or {}, folded_urls)
    if enrichment_hit:
        indicator["ti_enrichment"] = dict(enrichment_hit)
        indicator["risk_flags"] = sorted(set(indicator["risk_flags"]) | {"ti-enriched"})
    indicator["severity"] = indicator_severity(indicator)
    return indicator


def indicator_severity(indicator: Mapping[str, object]) -> str:
    """``high`` (rule/TI hit), ``medium`` (global IP, cleartext/IP-host URL), ``low``, ``info``."""
    if indicator.get("matched_rules") or indicator.get("ti_enrichment"):
        return "high"
    classification = str(indicator.get("classification") or "")
    if classification in {"private", "loopback", "reserved", "non-global"}:
        return "info"
    flags = set(indicator.get("risk_flags") or [])
    if flags & {"global-ip", "url-ip-host", "cleartext-url"}:
        return "medium"
    if str(indicator.get("type")) in {"md5", "sha1", "sha256"}:
        return "info"
    return "low"


def match_indicator_rules(indicator: Mapping[str, object], rule_set: RuleSet | None) -> list[str]:
    if rule_set is None:
        return []
    indicator_type = str(indicator.get("type", ""))
    value = str(indicator.get("value", "")).lower()
    matched: list[str] = []
    if indicator_type == "ip" and classify_indicator(indicator_type, value) in {"private", "loopback"}:
        return []  # private addresses are flagged, never rule-matched
    for rule in rule_set.rules:
        if _conditional(rule) and rule.id not in (indicator.get("_rule_ids") or ()):
            continue
        if rule.hashes and (indicator_type not in {"md5", "sha1", "sha256"} or (rule.match_all and len(rule.hashes) > 1)):
            continue
        if _rule_names(rule, indicator_type, value):
            matched.append(rule.id)
    return sorted(set(matched))
