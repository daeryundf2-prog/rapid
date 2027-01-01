"""Build the run summary payload."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping, Sequence
from pathlib import Path

from .... import __version__
from ...rules import RuleSet, rule_set_record, summarize_payload_annotations
from ...run_workflow import build_run_workflow_contract
from ...silent_failure import build_silent_failure_report
from ..incremental_indexing import other_build_producer
from ..planned_out import apply_plan_to_steps, plan_step_rows, stage_timing_step_rows
from ..profiles import RunProfile
from ..steps import (
    apply_case_db_warnings,
    apply_other_build_warnings,
    apply_silent_failure_verdicts,
    apply_skipped_rules_warning,
    apply_undecided_date_warnings,
    build_silent_failure_step,
    build_step_rows,
)
from .counts import (
    count_artifact_types,
    count_matched_keywords,
    count_warning_levels,
    manifest_provider_artifact_count,
)
from .disclosures import build_run_disclosures
from .highlights import (
    collect_preferred_candidates,
    summarize_document_hits,
    summarize_file_candidates,
    summarize_large_file_candidates,
)
from .processing import build_processing_summary


def build_run_summary(
    *,
    root: Path,
    output_dir: Path,
    profile: RunProfile,
    manifest_payload: Mapping[str, object],
    docs_payload: Mapping[str, object],
    files_payload: Mapping[str, object],
    docs_extract_payload: Mapping[str, object],
    files_extract_payload: Mapping[str, object],
    artifact_payloads: Mapping[str, Mapping[str, object]],
    timeline_payload: Mapping[str, object],
    indicators_payload: Mapping[str, object],
    outputs: Mapping[str, Path],
    safety: Mapping[str, object],
    rule_set: RuleSet | None = None,
    source: Mapping[str, object] | None = None,
    extra_steps: Sequence[Mapping[str, object]] = (),
    plan: Mapping[str, object] | None = None,
    case_db_record: Mapping[str, object] | None = None,
    unread_partitions: Mapping[str, object] | None = None,
) -> dict[str, object]:
    provider_counts = {
        str(provider["name"]): manifest_provider_artifact_count(provider)
        for provider in manifest_payload.get("providers", [])
        if isinstance(provider, dict) and provider.get("name")
    }
    windows_provider_counts = {
        name: count for name, count in provider_counts.items() if name.startswith("windows-")
    }
    artifact_type_counts = dict(count_artifact_types(manifest_payload.get("providers", [])))
    keyword_counts = dict(count_matched_keywords(docs_payload.get("results", [])))
    file_category_counts = dict(files_payload.get("summary", {}).get("category_counts", {}))
    artifact_summary = {
        kind: {
            "artifact_count": int(payload.get("summary", {}).get("artifact_count", 0)),
            "artifact_type_counts": dict(payload.get("summary", {}).get("artifact_type_counts", {})),
            "output": str(outputs.get(f"artifacts_{kind}", "")),
        }
        for kind, payload in artifact_payloads.items()
    }
    preferred_candidates = collect_preferred_candidates(
        files_payload.get("candidates", []),
        preferred_locations=profile.preferred_locations,
    )
    recent_candidates = summarize_file_candidates(files_payload.get("candidates", []), limit=5)
    large_candidates = summarize_large_file_candidates(files_payload.get("candidates", []), limit=5)

    reused_outputs = {str(item) for item in safety.get("reused_outputs", [])} if isinstance(safety.get("reused_outputs"), list) else set()
    step_rows = build_step_rows(
        manifest_payload=manifest_payload,
        docs_payload=docs_payload,
        files_payload=files_payload,
        docs_extract_payload=docs_extract_payload,
        files_extract_payload=files_extract_payload,
        artifact_payloads=artifact_payloads,
        timeline_payload=timeline_payload,
        indicators_payload=indicators_payload,
        outputs=outputs,
        reused_outputs=reused_outputs,
    )
    apply_skipped_rules_warning(step_rows, rule_set)
    apply_undecided_date_warnings(
        step_rows, {**{f"artifacts-{kind}": payload for kind, payload in artifact_payloads.items()}, "timeline": timeline_payload or {}}
    )
    other_builds = {
        name: [producer]
        for name, payload in (
            *((f"artifacts-{kind}", payload) for kind, payload in artifact_payloads.items()),
            ("docs-extract", docs_extract_payload),
            ("files-extract", files_extract_payload),
        )
        if (producer := other_build_producer(payload)) is not None
    }
    apply_other_build_warnings(step_rows, other_builds)
    # Steps that run after the outputs exist (e.g. ``triage-flags``), already shaped as step rows.
    step_rows.extend(dict(step) for step in extra_steps)
    # Run plan (P2 U-P2-6): skipped/cancelled/partial tasks carry their status,
    # Korean reason and who/when on the step rows; tasks that never produced a
    # step row (skipped providers, cancelled stages) get one.
    apply_plan_to_steps(step_rows, plan)
    step_rows.extend(plan_step_rows(plan, {str(step.get("name")) for step in step_rows}))
    # WHY: evidence (N4) is these stage tasks otherwise never reach the summary/report with a duration.
    step_rows.extend(stage_timing_step_rows(plan, {str(step.get("name")) for step in step_rows}))
    apply_case_db_warnings(step_rows, case_db_record or {})
    silent_failure = build_silent_failure_report(
        root=root,
        docs_payload=docs_payload,
        files_payload=files_payload,
        docs_extract_payload=docs_extract_payload,
        files_extract_payload=files_extract_payload,
        artifact_payloads=artifact_payloads,
        timeline_payload=timeline_payload,
        safety=safety,
        image_incomplete=bool((source or {}).get("image_parts_missing")),
    )
    apply_silent_failure_verdicts(step_rows, silent_failure)
    step_rows.append(build_silent_failure_step(silent_failure))
    processing_summary = build_processing_summary(step_rows, safety=safety)
    workflow_contract = build_run_workflow_contract(
        steps=step_rows,
        outputs=outputs,
        safety=safety,
        source=source,
    )

    payload = {
        "command": "run",
        "mode": profile.mode,
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "tool_version": __version__,
        "root": str(root),
        "source": dict(source or {}),
        "scan_scope_root": str(files_payload.get("scan_scope_root") or docs_payload.get("scan_scope_root") or root),
        "output_dir": str(output_dir),
        "profile": {
            "description": profile.description,
            "keywords": list(profile.keywords),
            "docs_extract_kinds": list(profile.docs_extract_kinds),
            "file_extract_categories": list(profile.file_extract_categories),
            "file_scan_categories": list(profile.file_scan_categories),
            "file_scan_path_contains": list(profile.file_scan_path_contains),
            "preferred_locations": list(profile.preferred_locations),
            "artifacts_kinds": list(profile.artifacts_kinds),
        },
        "safety": dict(safety),
        "resource_caps": {
            "max_extract_size_bytes": safety.get("max_extract_size_bytes", 0),
            "max_file_count": safety.get("max_file_count", 0),
            "memory_cap_bytes": safety.get("memory_cap_bytes", 0),
            "fingerprint_max_files": 5000,
            "structured_preview_max_bytes": "see API source-preview constants",
            "bounded_outputs": True,
        },
        "outputs": {name: str(path) for name, path in outputs.items()},
        "steps": step_rows,
        "workflow": workflow_contract,
        "processing": processing_summary,
        # Every step warning (caps/truncations, silent-failure verdicts,
        # skipped providers) in one list for the report and the issues node.
        "warnings": list(processing_summary.get("warnings") or []),
        "disclosures": {
            **build_run_disclosures(
                files_payload=files_payload,
                docs_payload=docs_payload,
                timeline_payload=timeline_payload,
                indicators_payload=indicators_payload,
                artifact_payloads=artifact_payloads,
                steps=step_rows,
                image_extraction_notes=(source or {}).get("extraction_notes") or (),
                image_reading_notes=(source or {}).get("extraction_reading_notes") or (),
                image_damage_notes=(source or {}).get("damage_notes") or (),
                unread_partitions=unread_partitions,
            ),
            # WHY: provenance of reused outputs that another build wrote (empty values: not recorded).
            "reused_from_other_builds": other_builds,
        },
        "silent_failure_detection": silent_failure,
        "summary": {
            "document_candidate_count": int(docs_payload.get("summary", {}).get("candidate_count", 0)),
            "document_match_count": int(docs_payload.get("summary", {}).get("match_count", 0)),
            "scanned_file_count": int(files_payload.get("summary", {}).get("scanned_file_count", 0)),
            "file_candidate_count": int(files_payload.get("summary", {}).get("candidate_count", 0)),
            "provider_artifact_counts": provider_counts,
            "windows_provider_artifact_counts": windows_provider_counts,
            "artifact_type_counts": artifact_type_counts,
            "matched_keyword_counts": keyword_counts,
            "file_category_counts": file_category_counts,
            "artifacts": artifact_summary,
            "docs_extracted_count": int(docs_extract_payload.get("summary", {}).get("extracted_count", 0)),
            "files_extracted_count": int(files_extract_payload.get("summary", {}).get("extracted_count", 0)),
            "preferred_location_candidate_count": len(preferred_candidates),
            "timeline_event_count": int(timeline_payload.get("summary", {}).get("event_count", 0)),
            "silent_failure_risk": bool(silent_failure.get("silent_failure_risk")),
            "silent_failure_risk_check_count": int(silent_failure.get("risk_check_count", 0)),
            # Canonical counters — the UI must read every headline number from
            # this block instead of re-deriving counts with local formulas.
            "counts": {
                # Only warning-level items are issues; notices are counted apart.
                "validation_issues": count_warning_levels(processing_summary.get("warnings") or [])[0]
                + sum(int(step.get("parser_error_count") or 0) for step in step_rows),
                "validation_notices": count_warning_levels(processing_summary.get("warnings") or [])[1],
                "validation_issue_breakdown": {
                    "step_warnings": count_warning_levels(processing_summary.get("warnings") or [])[0],
                    "step_notices": count_warning_levels(processing_summary.get("warnings") or [])[1],
                    "parser_errors": sum(int(step.get("parser_error_count") or 0) for step in step_rows),
                },
                "outputs": len(outputs),
                "artifacts": sum(
                    int(entry.get("artifact_count") or 0) for entry in artifact_summary.values()
                ),
                "docs": int(docs_payload.get("summary", {}).get("match_count", 0)),
                "document_candidates": int(docs_payload.get("summary", {}).get("candidate_count", 0)),
                "files": int(files_payload.get("summary", {}).get("candidate_count", 0)),
                "timeline_events": int(timeline_payload.get("summary", {}).get("event_count", 0)),
                # Review state lives in the case file and changes after the run
                # completes; the summary endpoint refreshes this at read time.
                "review_items": 0,
                "indicators": int(indicators_payload.get("summary", {}).get("indicator_count", 0)),
            },
        },
        "highlights": {
            "document_hits": summarize_document_hits(docs_payload.get("results", []), limit=5),
            "recent_file_candidates": recent_candidates,
            "large_file_candidates": large_candidates,
            "preferred_location_candidates": preferred_candidates[:5],
        },
    }
    if isinstance(plan, Mapping):
        payload["plan"] = dict(plan)
    if rule_set is not None:
        annotation_summary = summarize_payload_annotations(files_payload, docs_payload, *artifact_payloads.values())
        payload["rule_set"] = rule_set_record(rule_set)
        if annotation_summary["matched_rules"]:
            payload["matched_rules"] = annotation_summary["matched_rules"]
        if annotation_summary["ioc_hits"]:
            payload["ioc_hits"] = annotation_summary["ioc_hits"]
        payload["summary"]["matched_rule_count"] = int(annotation_summary["matched_rule_count"])
        payload["summary"]["ioc_hit_count"] = int(annotation_summary["ioc_hit_count"])
    return payload
