"""IOC/TI manifests, validation plan, trusted diff and reportability evidence."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..forensic_accuracy import build_accuracy_gate
from .ti_policy import (
    IOC_TI_GAP_ID,
    IOC_TI_REPORT_GRADE_BLOCKERS,
    IOC_TI_REPORT_GRADE_VALIDATION_BLOCKERS,
    IOC_TI_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    IOC_TI_TRUSTED_DIFF_BLOCKER_63,
    stable_ioc_ti_sha256,
)


def ti_enrichment_assessment(
    *,
    ti_feed_sources: Sequence[Mapping[str, object]],
    enrichment_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    return {
        "component": "ioc-ti-enrichment-plugin",
        "status": "offline-feed-enabled" if ti_feed_sources else "available-no-feed-loaded",
        "commercial_gap_ids": [IOC_TI_GAP_ID],
        "feed_count": len(ti_feed_sources),
        "ioc_ti_enrichment_manifest_hash": str(enrichment_manifest.get("manifest_hash") or "") if enrichment_manifest else "",
        "indicator_row_hash_count": int(enrichment_manifest.get("indicator_row_hash_count") or 0) if enrichment_manifest else 0,
        "ioc_ti_report_grade_validation_plan": validation_plan if isinstance(validation_plan, Mapping) else {},
        "ioc_ti_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_sha256") or "") if isinstance(validation_plan, Mapping) else "",
        "report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0) if isinstance(validation_plan, Mapping) else 0,
        "report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0) if isinstance(validation_plan, Mapping) else 0,
        "ready_for_court_report": False,
        "blockers": list(IOC_TI_REPORT_GRADE_BLOCKERS),
        "recommended_validation": [
            "Preserve local TI feed files with name/version/path and explain why they were trusted.",
            "Treat enrichment as a triage label until corroborated by source evidence, timestamps, and network context.",
        ],
        "core_accuracy_gates": ioc_ti_core_accuracy_gates(
            indicators=[],
            ti_feed_sources=ti_feed_sources,
            enrichment_manifest=enrichment_manifest,
            validation_plan=validation_plan,
        ),
    }


def attach_ioc_ti_indicator_manifests(indicators: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    output = []
    for index, indicator in enumerate(indicators):
        item = dict(indicator)
        manifest = build_ioc_ti_indicator_manifest(item, index=index)
        item["ioc_ti_indicator_manifest"] = manifest
        item["ioc_ti_indicator_manifest_hash"] = manifest["manifest_hash"]
        item["indicator_row_hash"] = manifest["indicator_row_hash"]
        output.append(item)
    return output


def build_ioc_ti_indicator_manifest(indicator: Mapping[str, object], *, index: int) -> dict[str, object]:
    enrichment = indicator.get("ti_enrichment") if isinstance(indicator.get("ti_enrichment"), Mapping) else {}
    source_rows = []
    for source_index, source in enumerate(indicator.get("sources") or []):
        if not isinstance(source, Mapping):
            continue
        source_core = {
            "index": source_index,
            "output": str(source.get("output") or ""),
            "output_path": str(source.get("output_path") or ""),
            "pointer": str(source.get("pointer") or ""),
            "path": str(source.get("path") or source.get("source_path") or ""),
        }
        source_rows.append({**source_core, "source_row_hash": stable_ioc_ti_sha256(source_core)})
    indicator_row_core = {
        "index": index,
        "type": str(indicator.get("type") or ""),
        "value": str(indicator.get("value") or ""),
        "count": int(indicator.get("count") or 0),
        "matched_rules": sorted(str(rule) for rule in indicator.get("matched_rules") or []),
        "matched_on": str(enrichment.get("matched_on") or ""),
        "feed_name": str(enrichment.get("feed_name") or ""),
        "feed_version": str(enrichment.get("feed_version") or ""),
        "feed_row_hash": str(enrichment.get("feed_row_hash") or ""),
    }
    manifest_core: dict[str, object] = {
        "manifest_version": "ioc-ti-indicator-manifest-v1",
        "item_number": 63,
        "commercial_gap_ids": [IOC_TI_GAP_ID],
        **indicator_row_core,
        "indicator_value_hash": stable_ioc_ti_sha256(
            {"type": indicator_row_core["type"], "value": indicator_row_core["value"]}
        ),
        "source_row_hashes": [str(row.get("source_row_hash") or "") for row in source_rows],
        "source_row_count": len(source_rows),
        "source_rows_head_hash": stable_ioc_ti_sha256(source_rows),
        "source_viewer_locator": {
            "viewer": "indicator-source-review",
            "open_action": "open-indicator-source",
            "type": indicator_row_core["type"],
            "value_hash": stable_ioc_ti_sha256(
                {"type": indicator_row_core["type"], "value": indicator_row_core["value"]}
            ),
        },
        "report_use_boundary": "indicator and local TI enrichment are pivots, not standalone maliciousness proof",
        "commercial_claim_allowed": False,
    }
    manifest_core["indicator_row_hash"] = stable_ioc_ti_sha256(indicator_row_core)
    return {**manifest_core, "manifest_hash": stable_ioc_ti_sha256(manifest_core)}


def build_ioc_ti_enrichment_manifest(
    *,
    indicators: Sequence[Mapping[str, object]],
    ti_feed_sources: Sequence[Mapping[str, object]],
    max_indicators: int | None,
    max_sources_per_indicator: int,
) -> dict[str, object]:
    indicator_rows = []
    for indicator in indicators:
        manifest = indicator.get("ioc_ti_indicator_manifest") if isinstance(indicator.get("ioc_ti_indicator_manifest"), Mapping) else {}
        indicator_rows.append(
            {
                "type": str(indicator.get("type") or ""),
                "value_hash": str(manifest.get("indicator_value_hash") or ""),
                "matched_rules": sorted(str(rule) for rule in indicator.get("matched_rules") or []),
                "matched_on": str((indicator.get("ti_enrichment") or {}).get("matched_on") if isinstance(indicator.get("ti_enrichment"), Mapping) else ""),
                "indicator_row_hash": str(manifest.get("indicator_row_hash") or ""),
                "indicator_manifest_hash": str(manifest.get("manifest_hash") or ""),
                "source_row_count": int(manifest.get("source_row_count") or 0),
            }
        )
    feed_rows = []
    for source in ti_feed_sources:
        manifest = source.get("ti_feed_manifest") if isinstance(source.get("ti_feed_manifest"), Mapping) else {}
        feed_rows.append(
            {
                "feed_name": str(source.get("name") or ""),
                "feed_version": str(source.get("version") or ""),
                "feed_sha256": str(source.get("sha256") or ""),
                "feed_manifest_hash": str(manifest.get("manifest_hash") or ""),
                "feed_row_hash_count": int(manifest.get("feed_row_hash_count") or 0),
            }
        )
    manifest_core: dict[str, object] = {
        "manifest_version": "ioc-ti-enrichment-manifest-v1",
        "item_number": 63,
        "commercial_gap_ids": [IOC_TI_GAP_ID],
        "indicator_count": len(indicators),
        "enriched_indicator_count": sum(1 for indicator in indicators if indicator.get("ti_enrichment")),
        "ti_feed_count": len(ti_feed_sources),
        "indicator_row_hash_count": sum(1 for row in indicator_rows if row.get("indicator_row_hash")),
        "feed_manifest_hash_count": sum(1 for row in feed_rows if row.get("feed_manifest_hash")),
        "indicator_rows": indicator_rows,
        "feed_rows": feed_rows,
        "indicator_rows_head_hash": stable_ioc_ti_sha256(indicator_rows),
        "feed_rows_head_hash": stable_ioc_ti_sha256(feed_rows),
        "max_indicators": max_indicators,
        "max_sources_per_indicator": max_sources_per_indicator,
        "local_only": True,
        "no_external_calls": True,
        "blockers": [
            "signed-feed-package-validation",
            "stix-taxii-import",
            "confidence-decay-workflow",
            "external-ti-api-governance",
            IOC_TI_TRUSTED_DIFF_BLOCKER_63,
        ],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "manifest_hash": stable_ioc_ti_sha256(manifest_core)}


def build_ioc_ti_report_grade_validation_plan(
    *,
    plan_context: str,
    indicators: Sequence[Mapping[str, object]],
    ti_feed_sources: Sequence[Mapping[str, object]],
    enrichment_manifest: Mapping[str, object],
    max_indicators: int | None,
    max_sources_per_indicator: int,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff if isinstance(trusted_diff, Mapping) else {}
    enriched_count = sum(1 for indicator in indicators if indicator.get("ti_enrichment"))
    matched_on_count = sum(
        1
        for indicator in indicators
        if isinstance(indicator.get("ti_enrichment"), Mapping) and indicator["ti_enrichment"].get("matched_on")
    )
    feed_manifest_hash_count = int(enrichment_manifest.get("feed_manifest_hash_count") or 0)
    indicator_row_hash_count = int(enrichment_manifest.get("indicator_row_hash_count") or 0)

    def slot(
        slot_id: str,
        *,
        ready: bool,
        evidence: str,
        blocker_id: str | None = None,
        operator_action: str = "",
    ) -> dict[str, object]:
        row: dict[str, object] = {
            "slot_id": slot_id,
            "status": "complete" if ready else "external-required",
            "evidence": evidence,
        }
        if blocker_id and not ready:
            row["blocker_id"] = blocker_id
        if operator_action:
            row["operator_action"] = operator_action
        return row

    validation_slots = [
        slot(
            "ioc-ti-local-only-boundary-recorded",
            ready=True,
            evidence="local_only=true no_external_calls=true",
            blocker_id="ioc-ti-local-only-boundary-required",
            operator_action="Preserve the local-only/no-external-call warning with every TI enrichment output.",
        ),
        slot(
            "ioc-ti-enrichment-manifest-emitted",
            ready=bool(enrichment_manifest.get("manifest_hash")),
            evidence=f"ioc_ti_enrichment_manifest_hash={enrichment_manifest.get('manifest_hash', '')}",
            blocker_id="ioc-ti-enrichment-manifest-required",
            operator_action="Attach the enrichment manifest before reviewing IOC/TI labels.",
        ),
        slot(
            "ioc-ti-indicator-row-hashes",
            ready=indicator_row_hash_count >= max(0, min(len(indicators), 1)),
            evidence=f"indicator_row_hash_count={indicator_row_hash_count} indicator_count={len(indicators)}",
            blocker_id="ioc-ti-indicator-row-hashes-required",
            operator_action="Preserve per-indicator row hashes and source locators for review.",
        ),
        slot(
            "ioc-ti-feed-provenance-recorded",
            ready=bool(ti_feed_sources),
            evidence=f"ti_feed_count={len(ti_feed_sources)}",
            blocker_id="ioc-ti-feed-provenance-required",
            operator_action="Record feed name, version, path, SHA-256, size, and row hashes.",
        ),
        slot(
            "ioc-ti-feed-manifest-hashes",
            ready=feed_manifest_hash_count >= max(0, min(len(ti_feed_sources), 1)),
            evidence=f"feed_manifest_hash_count={feed_manifest_hash_count}",
            blocker_id="ioc-ti-feed-manifest-hashes-required",
            operator_action="Attach feed manifests for every local TI feed used.",
        ),
        slot(
            "ioc-ti-match-mode-recorded",
            ready=enriched_count == 0 or matched_on_count >= enriched_count,
            evidence=f"enriched_indicator_count={enriched_count} matched_on_count={matched_on_count}",
            blocker_id="ioc-ti-match-mode-required",
            operator_action="Record exact or URL-host-domain match mode for enriched indicators.",
        ),
        slot(
            "ioc-ti-signed-feed-package",
            ready=False,
            evidence="signed_ti_feed_package=false",
            blocker_id="signed-ti-feed-package-required",
            operator_action="Attach signed feed package provenance, freshness, and retention metadata.",
        ),
        slot(
            "ioc-ti-stix-taxii-provider-validation",
            ready=False,
            evidence="stix_taxii_provider_validation=false",
            blocker_id="stix-taxii-provider-validation-required",
            operator_action="Validate STIX/TAXII/provider-native import semantics against known provider exports.",
        ),
        slot(
            "ioc-ti-confidence-decay-policy",
            ready=False,
            evidence="confidence_decay_policy=false",
            blocker_id="confidence-decay-policy-required",
            operator_action="Document feed age, revocation, scoring, and confidence decay before report-grade use.",
        ),
        slot(
            "ioc-ti-trusted-enrichment-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id="trusted-ioc-ti-enrichment-diff-required",
            operator_action="Attach a trusted IOC/TI enrichment diff before commercial verdict claims.",
        ),
        slot(
            "ioc-ti-external-api-governance",
            ready=False,
            evidence="external_ti_api_governance=false external_calls=false",
            blocker_id="external-ti-api-governance-required",
            operator_action="Define external API authority, logging, rate-limit, and evidence-sharing controls before live TI use.",
        ),
        slot(
            "ioc-ti-false-positive-correlation-corpus",
            ready=False,
            evidence=f"max_indicators={max_indicators} max_sources_per_indicator={max_sources_per_indicator} fp_corpus=false",
            blocker_id="ioc-ti-false-positive-correlation-corpus-required",
            operator_action="Validate IOC/TI false positives against benign corpora and source-context correlation cases.",
        ),
    ]
    blockers = sorted(
        {
            str(slot_row["blocker_id"])
            for slot_row in validation_slots
            if slot_row.get("status") != "complete" and slot_row.get("blocker_id")
        }
    )
    plan_core: dict[str, object] = {
        "profile_version": IOC_TI_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 63,
        "gap_id": IOC_TI_GAP_ID,
        "batch_id": "commercial-uplift-061-065",
        "plan_context": plan_context,
        "selected_track": "offline-ioc-ti-enrichment-gate",
        "indicator_count": len(indicators),
        "enriched_indicator_count": enriched_count,
        "ti_feed_count": len(ti_feed_sources),
        "max_indicators": max_indicators,
        "max_sources_per_indicator": max_sources_per_indicator,
        "ioc_ti_enrichment_manifest_sha256": str(enrichment_manifest.get("manifest_hash") or ""),
        "indicator_row_hash_count": indicator_row_hash_count,
        "feed_manifest_hash_count": feed_manifest_hash_count,
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": sum(1 for slot_row in validation_slots if slot_row.get("status") == "complete"),
        "blocking_slot_count": sum(1 for slot_row in validation_slots if slot_row.get("status") != "complete"),
        "validation_status": "report-validation-blocked" if blockers else "ready-for-report-review",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(IOC_TI_REPORT_GRADE_VALIDATION_BLOCKERS),
        "validation_commands": [
            "rapidtriage indicators <run-output> --ti-feed <local-feed.json> --json",
            "rapidtriage cross-tool-validate --rapid-output rapidtriage-indicators.json --reference-output <trusted-ioc-ti-manifest> --backlog-item 63 --json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-061-070-known-answer.json --limit 63 --json",
        ],
        "report_guidance": {
            "allowed_use": "offline-ioc-ti-triage-pivot",
            "forbidden_claims": [
                "IOC/TI match proves maliciousness",
                "local feed match is a live TI verdict",
                "feed freshness and confidence are validated",
                "external TI API governance is enabled",
            ],
            "required_disclaimer": (
                "IOC/TI enrichment is an offline triage label. Do not report maliciousness or live TI verdicts "
                "until signed feed provenance, provider/schema validation, confidence decay, source-context "
                "correlation, and trusted enrichment diff evidence are attached."
            ),
        },
    }
    return {**plan_core, "validation_plan_sha256": stable_ioc_ti_sha256(plan_core)}


def build_ioc_ti_trusted_diff(
    rapid_indicators: Sequence[Mapping[str, object]],
    trusted_indicators: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str = "ioc-ti-ground-truth-manifest",
) -> dict[str, object]:
    rapid_index = {ioc_ti_diff_key(item): ioc_ti_diff_value(item) for item in rapid_indicators}
    trusted_index = {ioc_ti_diff_key(item): ioc_ti_diff_value(item) for item in trusted_indicators}
    missing = sorted(key for key in trusted_index if key not in rapid_index)
    unexpected = sorted(key for key in rapid_index if key not in trusted_index)
    mismatched = [
        {"key": key, "rapid": rapid_index[key], "trusted": trusted_index[key]}
        for key in sorted(set(rapid_index).intersection(trusted_index))
        if rapid_index[key] != trusted_index[key]
    ]
    status = "pass" if not missing and not unexpected and not mismatched else "fail"
    return {
        "profile": "ioc-ti-trusted-enrichment-diff-v1",
        "item_number": 63,
        "trusted_tool": trusted_tool,
        "status": status,
        "rapid_count": len(rapid_index),
        "trusted_count": len(trusted_index),
        "missing": missing,
        "unexpected": unexpected,
        "mismatched": mismatched,
        "commercial_gap_ids": [IOC_TI_GAP_ID],
        "commercial_claim_allowed": status == "pass",
    }


def ioc_ti_diff_key(item: Mapping[str, object]) -> str:
    return f"{str(item.get('type') or '').lower()}|{str(item.get('value') or '').lower()}"


def ioc_ti_diff_value(item: Mapping[str, object]) -> dict[str, object]:
    enrichment = item.get("ti_enrichment")
    enrichment_map = enrichment if isinstance(enrichment, Mapping) else {}
    return {
        "matched_rules": sorted(str(rule) for rule in item.get("matched_rules") or []),
        "matched_on": str(enrichment_map.get("matched_on") or item.get("matched_on") or ""),
        "feed_name": str(enrichment_map.get("feed_name") or item.get("feed_name") or ""),
        "severity": str(enrichment_map.get("severity") or item.get("severity") or ""),
    }


def ioc_ti_core_accuracy_gates(
    *,
    indicators: Sequence[Mapping[str, object]],
    ti_feed_sources: Sequence[Mapping[str, object]],
    trusted_diff: Mapping[str, object] | None = None,
    enrichment_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = ["local-only/no-external-call warning"]
    if any(item.get("sources") for item in indicators):
        satisfied.append("indicator extraction and source links")
    if any(item.get("matched_rules") for item in indicators):
        satisfied.append("local rule match preservation")
    if ti_feed_sources:
        satisfied.append("offline feed provenance")
    if any(isinstance(item.get("ti_enrichment"), Mapping) and item["ti_enrichment"].get("matched_on") for item in indicators):
        satisfied.append("match mode recorded")
    if enrichment_manifest and enrichment_manifest.get("manifest_hash"):
        satisfied.append("ioc-ti enrichment manifest")
    if any(item.get("indicator_row_hash") for item in indicators):
        satisfied.append("indicator row hashes")
    if any(isinstance(item.get("ti_feed_manifest"), Mapping) or item.get("ti_feed_manifest_hash") for item in ti_feed_sources):
        satisfied.append("feed manifest hashes")
    if validation_plan and validation_plan.get("validation_plan_sha256"):
        satisfied.append("ioc-ti report-grade validation plan")
    if validation_plan and int(validation_plan.get("ready_slot_count") or 0) >= 6:
        satisfied.append("ioc-ti report-grade ready slots")
    evidence_refs = [
        f"indicator_count:{len(indicators)}",
        f"ti_feed_count:{len(ti_feed_sources)}",
        f"matched_rule_count:{sum(1 for item in indicators if item.get('matched_rules'))}",
    ]
    if enrichment_manifest and enrichment_manifest.get("manifest_hash"):
        evidence_refs.append(f"ioc_ti_enrichment_manifest_hash:{enrichment_manifest.get('manifest_hash', '')}")
    if validation_plan and validation_plan.get("validation_plan_sha256"):
        evidence_refs.append(f"ioc_ti_report_grade_validation_plan_hash:{validation_plan['validation_plan_sha256']}")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted IOC/TI enrichment diff pass")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    return [
        build_accuracy_gate(
            63,
            satisfied_checks=satisfied,
            evidence_refs=evidence_refs,
        )
    ]


def ioc_ti_commercial_uplift_evidence(
    *,
    indicators: Sequence[Mapping[str, object]],
    ti_feed_sources: Sequence[Mapping[str, object]],
    core_accuracy_gates: Sequence[Mapping[str, object]],
    assessment: Mapping[str, object],
    max_indicators: int | None,
    max_sources_per_indicator: int,
    enrichment_manifest: Mapping[str, object] | None = None,
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    passed = []
    for gate in core_accuracy_gates:
        if gate.get("gap_id") == IOC_TI_GAP_ID:
            passed.extend(str(item) for item in gate.get("satisfied_checks") or [])
    return {
        "batch_id": "commercial-uplift-061-065",
        "item_numbers": [63],
        "implementation_track": "offline-ioc-ti-enrichment-gate",
        "source_refs": [
            f"indicator_count:{len(indicators)}",
            f"ti_feed_count:{len(ti_feed_sources)}",
            *[f"ti_feed:{item.get('name', '')}:{item.get('version', '')}" for item in ti_feed_sources[:5]],
            f"ioc_ti_enrichment_manifest_hash:{enrichment_manifest.get('manifest_hash', '') if enrichment_manifest else ''}",
        ],
        "reportability_decision": ioc_ti_reportability_decision(
            failed_validation_check_ids=[
                "signed-feed-package-validation",
                "stix-taxii-import",
                "confidence-decay-workflow",
                "external-ti-api-governance",
                IOC_TI_TRUSTED_DIFF_BLOCKER_63,
            ],
            commercial_blockers=list(assessment.get("blockers") or []),
            indicator_count=len(indicators),
            ti_feed_count=len(ti_feed_sources),
            validation_plan=validation_plan,
        ),
        "passed_validation_check_ids": sorted(set(passed)),
        "failed_validation_check_ids": sorted(set([
            "signed-feed-package-validation",
            "stix-taxii-import",
            "confidence-decay-workflow",
            "external-ti-api-governance",
            IOC_TI_TRUSTED_DIFF_BLOCKER_63,
            *[str(item) for item in (validation_plan.get("blockers") if isinstance(validation_plan, Mapping) else []) or []],
        ])),
        "commercial_blockers": sorted(
            set(
                [
                    *[str(item) for item in assessment.get("blockers") or []],
                    *IOC_TI_REPORT_GRADE_VALIDATION_BLOCKERS,
                ]
            )
        ),
        "large_data_controls": {
            "max_indicators": max_indicators,
            "max_sources_per_indicator": max_sources_per_indicator,
            "indicator_count": len(indicators),
            "ti_feed_count": len(ti_feed_sources),
            "external_ti_api_calls": False,
            "local_only_enrichment": True,
            "ioc_ti_enrichment_manifest_hash": str(enrichment_manifest.get("manifest_hash") or "") if enrichment_manifest else "",
            "indicator_row_hash_count": int(enrichment_manifest.get("indicator_row_hash_count") or 0) if enrichment_manifest else 0,
            "feed_manifest_hash_count": int(enrichment_manifest.get("feed_manifest_hash_count") or 0) if enrichment_manifest else 0,
            "ioc_ti_report_grade_validation_plan_present": isinstance(validation_plan, Mapping),
            "ioc_ti_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_sha256") or "") if isinstance(validation_plan, Mapping) else "",
            "ioc_ti_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0) if isinstance(validation_plan, Mapping) else 0,
            "ioc_ti_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0) if isinstance(validation_plan, Mapping) else 0,
            "signed_feed_packages": False,
            "trusted_enrichment_diff": False,
        },
        "reporting_status": "offline-feed-enabled" if ti_feed_sources else "available-no-feed-loaded",
    }


def ioc_ti_reportability_decision(
    *,
    failed_validation_check_ids: Sequence[str],
    commercial_blockers: Sequence[str],
    indicator_count: int,
    ti_feed_count: int,
    validation_plan: Mapping[str, object] | None = None,
) -> dict[str, object]:
    blockers = {str(item) for item in commercial_blockers if str(item)}
    blockers.update(f"check:{item}" for item in failed_validation_check_ids)
    if isinstance(validation_plan, Mapping):
        blockers.update(str(item) for item in validation_plan.get("blockers") or [])
    return {
        "profile_version": "ioc-ti-reportability-decision-v1",
        "commercial_gap_ids": [IOC_TI_GAP_ID],
        "decision": "do-not-report-ioc-enrichment-as-live-ti-verdict",
        "allowed_use": "offline-ioc-ti-triage-pivot",
        "blockers": sorted(blockers),
        "indicator_count": indicator_count,
        "ti_feed_count": ti_feed_count,
        "ioc_ti_report_grade_validation_plan_present": isinstance(validation_plan, Mapping),
        "ioc_ti_report_grade_validation_plan_hash": str(validation_plan.get("validation_plan_sha256") or "") if isinstance(validation_plan, Mapping) else "",
        "ioc_ti_report_grade_ready_slot_count": int(validation_plan.get("ready_slot_count") or 0) if isinstance(validation_plan, Mapping) else 0,
        "ioc_ti_report_grade_blocking_slot_count": int(validation_plan.get("blocking_slot_count") or 0) if isinstance(validation_plan, Mapping) else 0,
        "ready_for_court_report": False,
        "required_before_report": [
            "attach signed feed package provenance, versioning, and freshness evidence",
            "document STIX/TAXII or provider-native import validation and confidence-decay policy",
            "record local-only versus external TI API governance before reporting maliciousness",
        ],
    }
