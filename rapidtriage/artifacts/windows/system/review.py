"""Validation matrix, report-grade assessment and review evidence for Windows system artifacts."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ....core.forensic_accuracy import build_accuracy_gate
from ..._shared import mapping_field
from ..common import build_forensic_review
from .constants import (
    SYSTEM_NATIVE_CAPABILITIES,
    SYSTEM_REPORT_GRADE_BLOCKERS,
    WER_REPORT_GRADE_BLOCKERS,
    WMI_SCAN_LIMIT,
)


def system_review_fields(
    artifact_family: str,
    path: Path,
    source_hashes: Mapping[str, object],
    validation_checks: dict[str, object],
    *,
    gate_evidence: Mapping[str, object],
    primary_evidence: list[str],
) -> dict[str, object]:
    """Validation, accuracy-gate and review fields shared by the system rows, in row order."""
    return {
        "validation_checks": validation_checks,
        "core_accuracy_gates": system_core_accuracy_gates(
            artifact_family,
            {
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "validation_checks": validation_checks,
                **gate_evidence,
            },
        ),
        "system_validation_matrix": system_validation_matrix(artifact_family, validation_checks),
        "system_report_grade_assessment": system_report_grade_assessment(artifact_family, validation_checks),
        "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
        # WHY: keeps this key's place in the evidence row; with_system_deep_parser_manifest fills in the value.
        "commercial_uplift_evidence": {},
        "forensic_review": system_forensic_review(artifact_family, primary_evidence, validation_checks),
    }


def system_validation_matrix(artifact_family: str, checks: dict[str, object]) -> list[dict[str, object]]:
    base = [
        {
            "id": f"{artifact_family}-source-parsed",
            "label": "Source artifact parsed into normalized triage fields",
            "passed": True,
            "severity": "medium",
        },
    ]
    if artifact_family == "task-scheduler":
        base.extend(
            [
                {
                    "id": "task-exec-action",
                    "label": "Task XML has an executable action and command pivot",
                    "passed": bool(checks.get("has_exec_action") and checks.get("has_command")),
                    "severity": "high",
                },
                {
                    "id": "task-temporal-metadata",
                    "label": "Task XML registration, trigger, and source file time metadata preserved",
                    "passed": bool(checks.get("has_task_temporal_metadata")),
                    "severity": "medium",
                },
                {
                    "id": "task-report-grade-correlation",
                    "label": "TaskCache registry, security descriptor, and TaskScheduler event history correlated",
                    "passed": False,
                    "severity": "critical",
                },
            ]
        )
    elif artifact_family == "defender":
        base.extend(
            [
                {
                    "id": "defender-interesting-entries",
                    "label": "Defender support log contains triage-worthy threat/quarantine/exclusion lines",
                    "passed": bool(checks.get("interesting_entries_present")),
                    "severity": "medium",
                },
                {
                    "id": "defender-report-grade-correlation",
                    "label": "Defender EVTX, MpCmdRun, quarantine metadata, and signature versions correlated",
                    "passed": False,
                    "severity": "critical",
                },
            ]
        )
    elif artifact_family == "firewall":
        base.extend(
            [
                {
                    "id": "firewall-w3c-rows",
                    "label": "Firewall W3C rows parsed",
                    "passed": bool(checks.get("w3c_fields_present")),
                    "severity": "medium",
                },
                {
                    "id": "firewall-report-grade-correlation",
                    "label": "Firewall policy/rule store and event-log context correlated",
                    "passed": False,
                    "severity": "critical",
                },
            ]
        )
    elif artifact_family == "wer":
        base.extend(
            [
                {
                    "id": "wer-core-fields",
                    "label": "WER report has application, exception, identifier, and event-time pivots",
                    "passed": bool(
                        checks.get("has_application")
                        and checks.get("has_exception_code")
                        and checks.get("has_report_identifier")
                    ),
                    "severity": "high",
                },
                {
                    "id": "wer-report-grade-correlation",
                    "label": "Dump files, CAB metadata, queue/archive state, and event logs correlated",
                    "passed": False,
                    "severity": "critical",
                },
            ]
        )
    elif artifact_family == "wmi":
        base.extend(
            [
                {
                    "id": "wmi-persistence-pivots",
                    "label": "WMI repository string pivots include persistence terms or path/URL pivots",
                    "passed": bool(
                        checks.get("persistence_terms_present") or checks.get("path_or_url_pivots_present")
                    ),
                    "severity": "high",
                },
                {
                    "id": "wmi-subscription-class-markers",
                    "label": "WMI event-subscription class names located with file offsets",
                    "passed": bool(checks.get("persistence_class_markers_present")),
                    "severity": "high",
                },
                {
                    "id": "wmi-native-report-grade",
                    "label": "Native WMI repository namespaces/classes/consumer-filter bindings decoded",
                    "passed": False,
                    "severity": "critical",
                },
            ]
        )
    return base


def system_report_grade_assessment(artifact_family: str, checks: dict[str, object]) -> dict[str, object]:
    matrix = system_validation_matrix(artifact_family, checks)
    failed = [item for item in matrix if not item["passed"]]
    family_blockers = {
        "task-scheduler": [
            "task-cache-registry-correlation-not-implemented",
            "task-security-descriptor-validation-not-implemented",
            "task-history-event-correlation-not-implemented",
        ],
        "defender": ["defender-event-and-mpcmdrun-correlation-not-implemented"],
        "firewall": ["firewall-rule-store-correlation-not-implemented"],
        "wer": list(WER_REPORT_GRADE_BLOCKERS),
        "wmi": ["native-wmi-repository-decoding-not-implemented"],
    }
    return {
        "status": "validation-required",
        "commercial_gap_ids": ["#18"],
        "artifact_family": artifact_family,
        "failed_check_ids": [str(item["id"]) for item in failed],
        "blockers": family_blockers.get(artifact_family, SYSTEM_REPORT_GRADE_BLOCKERS),
        "ready_for_court_report": False,
        "recommended_validation": [
            "Correlate this artifact family with EVTX, registry hives, filesystem timeline, and known-answer fixtures.",
            "Do not present this row as standalone report-grade attribution until failed critical checks are resolved.",
        ],
    }


def system_core_accuracy_gates(artifact_family: str, details: dict[str, object]) -> list[dict[str, object]]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), dict) else {}
    hashes = details.get("source_hashes") if isinstance(details.get("source_hashes"), dict) else {}
    trusted_diff = mapping_field(details, "system_trusted_diff")
    evidence_refs = [f"source_path:{details.get('source_path', '')}", f"family:{artifact_family}"]
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")

    satisfied: list[str] = []
    if details.get("risk_flags") or checks.get("interesting_entries_present") or checks.get("blocked_entries_present") or checks.get("persistence_terms_present"):
        satisfied.append("event semantics and risk rules")
    if artifact_family == "task-scheduler" and checks.get("has_task_temporal_metadata"):
        satisfied.append("task temporal metadata provenance")
    if artifact_family == "task-scheduler" and checks.get("taskcache_registry_validated"):
        satisfied.append("Task XML/TaskCache correlation")
    if artifact_family in {"defender", "firewall"} and (details.get("interesting_entries") or details.get("sample_entries")):
        satisfied.append("Defender/Firewall field normalization")
    if artifact_family == "wer" and checks.get("dump_file_correlated") and checks.get("cab_metadata_validated"):
        satisfied.append("WER dump/cab linkage")
    if artifact_family == "wmi" and checks.get("consumer_filter_binding_reconstructed"):
        satisfied.append("WMI consumer/filter binding validation")
    if trusted_diff.get("status") == "pass":
        satisfied.append("trusted system artifact diff pass")
    return [build_accuracy_gate(18, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


def system_commercial_uplift_evidence(artifact_family: str, details: Mapping[str, object]) -> dict[str, object]:
    matrix = details.get("system_validation_matrix") if isinstance(details.get("system_validation_matrix"), list) else []
    report_grade = mapping_field(details, "system_report_grade_assessment")
    hashes = mapping_field(details, "source_hashes")
    trusted_diff = (
        details.get("system_trusted_diff")
        if isinstance(details.get("system_trusted_diff"), Mapping)
        else {"status": "not-attached"}
    )
    citation_profile = mapping_field(details, "system_source_citation_profile")
    reportability_decision = system_reportability_decision(artifact_family, report_grade)
    return {
        "batch_id": "commercial-uplift-016-020",
        "item_numbers": [18],
        "implementation_track": "native-parser-depth",
        "objective": "Expose Windows system artifact semantics, risk-rule evidence, and correlation blockers.",
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
            f"artifact_type:{details.get('artifact_type', '')}",
            f"artifact_family:{artifact_family}",
            f"source_citation_profile_sha256:{citation_profile.get('profile_sha256', '')}",
        ],
        "implemented_controls": {
            "source_citation_profile_present": bool(citation_profile),
            "source_citation_profile_hash": str(citation_profile.get("profile_sha256") or ""),
            "field_citation_count": len(citation_profile.get("field_citations") or []),
            "line_reference_count": len(citation_profile.get("line_references") or []),
            "binary_offset_reference_count": len(citation_profile.get("binary_offset_references") or []),
        },
        "passed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
        ],
        "failed_validation_matrix_ids": [
            str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
        ],
        "report_grade_status": str(report_grade.get("status") or ""),
        "reportability_decision": reportability_decision,
        "commercial_blockers": list(report_grade.get("blockers") or []),
        "system_trusted_diff": trusted_diff,
        "large_data_controls": {
            "bounded_wmi_scan_bytes": WMI_SCAN_LIMIT if artifact_family == "wmi" else 0,
            "actual_scan_bytes": int(details.get("scan_bytes") or 0),
            "cross_artifact_correlation_required_for_commercial_claims": True,
            "native_repository_or_rule_store_decode_required": artifact_family in {"wmi", "firewall", "task-scheduler"},
            "source_citation_profile_present": bool(citation_profile),
            "source_citation_profile_hash": str(citation_profile.get("profile_sha256") or ""),
        },
        "next_internal_step": "Finish TaskCache, Defender/EventLog, Firewall rule-store, WER dump/CAB, and WMI repository correlation validation.",
        "external_evidence_required": True,
    }


def system_reportability_decision(
    artifact_family: str,
    report_grade: Mapping[str, object],
) -> dict[str, object]:
    blockers = set(str(item) for item in report_grade.get("blockers") or [])
    blockers.add("windows-system-cross-artifact-correlation-required")
    blockers.add("windows-system-trusted-artifact-diff-required")
    if artifact_family == "task-scheduler":
        blockers.add("taskcache-registry-and-eventlog-correlation-required")
    elif artifact_family == "wmi":
        blockers.add("wmi-native-consumer-filter-binding-decode-required")
    elif artifact_family == "firewall":
        blockers.add("firewall-policy-store-correlation-required")
    elif artifact_family == "defender":
        blockers.add("defender-event-policy-and-quarantine-correlation-required")
    elif artifact_family == "wer":
        blockers.add("wer-dump-cab-linkage-validation-required")
    return {
        "profile_version": "windows-system-reportability-decision-v1",
        "commercial_gap_id": "#18",
        "artifact_family": artifact_family,
        "decision": "do-not-report-system-artifact-as-fully-correlated",
        "allowed_use": "windows-system-artifact-triage-pivot",
        "blockers": sorted(blockers),
        "required_before_report": [
            "source hashes and parser version captured",
            "artifact-specific event semantics validated",
            "registry/event/policy/dump/WMI correlation completed where applicable",
            "trusted-tool or known-answer diff attached for critical findings",
        ],
    }


def system_forensic_review(
    artifact_family: str,
    primary_evidence: list[str],
    validation_checks: dict[str, object],
) -> dict[str, object]:
    return build_forensic_review(
        gap_id="#18",
        artifact_goal=f"Windows {artifact_family} artifact semantics, risk rules, and correlation evidence",
        primary_evidence=primary_evidence,
        validation_required=True,
        report_grade_assessment=system_report_grade_assessment(artifact_family, validation_checks),
        blockers=SYSTEM_REPORT_GRADE_BLOCKERS,
        caveats=[
            "This row is triage-grade until correlated with EVTX, registry, filesystem timeline, and known-answer fixtures.",
            "Report conclusions should cite the source hash and unresolved critical validation checks.",
        ],
    )
