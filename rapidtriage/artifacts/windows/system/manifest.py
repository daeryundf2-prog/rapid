"""Deep-parser manifest and source citations for Windows system artifacts."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from ..._shared import mapping_field, read_prefix, stable_json_sha256_lossy
from .constants import (
    PARSER_VERSION,
    SYSTEM_NATIVE_CAPABILITIES,
    SYSTEM_REPORT_GRADE_BLOCKERS,
    WMI_SCAN_LIMIT,
)
from .review import system_commercial_uplift_evidence, system_reportability_decision
from .values import read_bounded_text


def with_system_deep_parser_manifest(artifact_family: str, details: dict[str, object]) -> dict[str, object]:
    enriched = dict(details)
    citation_profile = system_source_citation_profile(artifact_family, enriched)
    enriched["system_source_citation_profile"] = citation_profile
    enriched["system_source_citation_profile_hash"] = citation_profile["profile_sha256"]
    enriched["commercial_uplift_evidence"] = system_commercial_uplift_evidence(artifact_family, enriched)
    enriched["system_analyst_review_profile"] = system_analyst_review_profile(artifact_family, enriched)
    manifest = system_deep_parser_manifest(artifact_family, enriched)
    enriched["system_deep_parser_manifest"] = manifest
    enriched["system_deep_parser_manifest_hash"] = manifest["manifest_sha256"]
    return enriched


def system_analyst_review_profile(artifact_family: str, details: Mapping[str, object]) -> dict[str, object]:
    report_grade = mapping_field(details, "system_report_grade_assessment")
    checks = mapping_field(details, "validation_checks")
    semantics = system_manifest_semantics(artifact_family, details)
    citation_profile = mapping_field(details, "system_source_citation_profile")
    family_guidance = {
        "task-scheduler": {
            "severity": "high" if details.get("risk_flags") else "medium",
            "not_proof_of": ["TaskCache registry state", "task execution without event-log correlation", "user intent"],
            "correlation_targets": ["TaskCache Registry", "Security EVTX", "TaskScheduler EVTX", "Prefetch", "Amcache", "MFT/USN"],
            "questions": [
                "Does TaskCache registry confirm the same task URI and action?",
                "Do TaskScheduler operational events show creation, update, or execution?",
                "Do execution artifacts corroborate the command line?",
            ],
        },
        "defender": {
            "severity": "high",
            "not_proof_of": ["final malware verdict", "quarantine state without Defender event/policy correlation"],
            "correlation_targets": ["Defender EVTX", "MpCmdRun logs", "Quarantine", "Firewall", "MFT/USN"],
            "questions": [
                "Do Defender operational events confirm the same detection/action?",
                "Is quarantine, exclusion, or signature state available?",
                "Does filesystem timeline support the detection time?",
            ],
        },
        "firewall": {
            "severity": "medium",
            "not_proof_of": ["policy rule intent", "complete network session attribution"],
            "correlation_targets": ["Firewall policy store", "Security EVTX", "SRUM", "Browser", "MFT/USN"],
            "questions": [
                "Does the policy/rule store explain this log row?",
                "Are source/destination IPs correlated with process, SRUM, or browser evidence?",
                "Is log rotation or dropped-field behavior documented?",
            ],
        },
        "wer": {
            "severity": "medium",
            "not_proof_of": ["malware attribution", "dump/CAB contents without linkage validation"],
            "correlation_targets": ["WER dump/CAB", "Application EVTX", "Prefetch", "Amcache", "MFT/USN"],
            "questions": [
                "Does a dump or CAB exist for this report ID?",
                "Do Application/System events confirm the same crash?",
                "Is the faulting module path present in filesystem evidence?",
            ],
        },
        "wmi": {
            "severity": "high" if details.get("interesting_strings") else "medium",
            "not_proof_of": ["complete WMI repository binding", "persistent consumer/filter relationship"],
            "correlation_targets": ["WMI repository decoder", "Autoruns", "EVTX", "Registry", "MFT/USN"],
            "questions": [
                "Can a WMI parser decode the namespace, class, consumer, filter, and binding?",
                "Do strings indicate persistence or only repository residue?",
                "Do event logs or Autoruns corroborate the same WMI object?",
            ],
        },
    }
    guidance = family_guidance.get(
        artifact_family,
        {
            "severity": "medium",
            "not_proof_of": ["fully correlated Windows system event"],
            "correlation_targets": ["EVTX", "Registry", "MFT/USN"],
            "questions": ["Which trusted parser validates this row?"],
        },
    )
    source_values = {key: value for key, value in semantics.items() if value not in ("", None, [], {})}
    failed_checks = sorted(str(key) for key, value in checks.items() if value is False)
    blockers = sorted(set(str(item) for item in report_grade.get("blockers", []) if str(item)) | set(SYSTEM_REPORT_GRADE_BLOCKERS))
    return {
        "profile_version": "windows-system-analyst-review-profile-v1",
        "artifact_family": artifact_family,
        "artifact_type": str(details.get("artifact_type") or ""),
        "severity": guidance["severity"],
        "summary": f"Windows {artifact_family} artifact pivot with normalized semantics and correlation blockers.",
        "evidence_interpretation": "system artifact triage row requiring registry/event/filesystem correlation before final testimony",
        "not_proof_of": guidance["not_proof_of"],
        "analyst_questions": guidance["questions"],
        "primary_pivots": list(source_values.keys())[:12],
        "source_field_values": source_values,
        "source_citation_profile_hash": str(citation_profile.get("profile_sha256") or ""),
        "source_citation_field_count": len(citation_profile.get("field_citations") or []),
        "correlation_targets": guidance["correlation_targets"],
        "risk_tags": sorted(set(str(item) for item in details.get("risk_flags") or []) | {"windows-system-review"}),
        "validation_required": True,
        "failed_validation_checks": failed_checks,
        "report_grade_ready": bool(report_grade.get("report_grade_ready")),
        "commercial_blockers": blockers,
        "report_guidance": (
            "Use this system row as a triage/correlation pivot. Do not report full semantics until artifact-specific "
            "trusted diff and cross-source correlation are attached."
        ),
    }


def system_deep_parser_manifest(artifact_family: str, details: Mapping[str, object]) -> dict[str, object]:
    hashes = mapping_field(details, "source_hashes")
    report_grade = mapping_field(details, "system_report_grade_assessment")
    reportability = system_reportability_decision(artifact_family, report_grade)
    validation_checks = mapping_field(details, "validation_checks")
    matrix = details.get("system_validation_matrix") if isinstance(details.get("system_validation_matrix"), list) else []
    capabilities = (
        details.get("system_native_capabilities")
        if isinstance(details.get("system_native_capabilities"), Mapping)
        else SYSTEM_NATIVE_CAPABILITIES
    )
    citation_profile = mapping_field(details, "system_source_citation_profile")
    manifest_payload = {
        "manifest_version": "windows-system-deep-parser-manifest-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 18,
        "gap_id": "#18",
        "artifact_family": artifact_family,
        "artifact_type": str(details.get("artifact_type") or ""),
        "source": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "source_format": str(details.get("source_format") or ""),
            "entry_name": str(details.get("entry_name") or details.get("task_uri") or details.get("report_id") or ""),
        },
        "normalized_semantics": system_manifest_semantics(artifact_family, details),
        "risk_and_review": {
            "risk_flags": list(details.get("risk_flags") or [])[:50],
            "risk_score": int(details.get("risk_score") or 0),
            "coverage_status": str(details.get("coverage_status") or ""),
            "parser_confidence": str(details.get("parser_confidence") or ""),
            "validation_required": bool(details.get("validation_required", True)),
        },
        "source_citation_profile": {
            "profile_version": str(citation_profile.get("profile_version") or ""),
            "profile_sha256": str(citation_profile.get("profile_sha256") or ""),
            "field_citation_count": len(citation_profile.get("field_citations") or []),
            "line_reference_count": len(citation_profile.get("line_references") or []),
            "binary_offset_reference_count": len(citation_profile.get("binary_offset_references") or []),
            "viewer": (
                citation_profile.get("source_viewer_locator", {}).get("viewer")
                if isinstance(citation_profile.get("source_viewer_locator"), Mapping)
                else ""
            ),
        },
        "validation": {
            "validation_checks": dict(validation_checks),
            "passed_validation_matrix_ids": [
                str(item.get("id")) for item in matrix if isinstance(item, Mapping) and item.get("passed")
            ],
            "failed_validation_matrix_ids": [
                str(item.get("id")) for item in matrix if isinstance(item, Mapping) and not item.get("passed")
            ],
            "trusted_diff_attached": isinstance(details.get("system_trusted_diff"), Mapping),
            "known_answer_corpus_attached": False,
        },
        "native_depth": {
            "task_xml_normalization": bool(capabilities.get("task_xml_normalization")),
            "task_action_trigger_principal_pivots": bool(capabilities.get("task_action_trigger_principal_pivots")),
            "defender_mplog_triage": bool(capabilities.get("defender_mplog_triage")),
            "firewall_w3c_log_parsing": bool(capabilities.get("firewall_w3c_log_parsing")),
            "wer_key_value_normalization": bool(capabilities.get("wer_key_value_normalization")),
            "wmi_repository_string_pivots": bool(capabilities.get("wmi_repository_string_pivots")),
            "taskcache_registry_correlation": bool(capabilities.get("taskcache_registry_correlation")),
            "task_security_descriptor_validation": bool(capabilities.get("task_security_descriptor_validation")),
            "defender_event_mpcmdrun_correlation": bool(capabilities.get("defender_event_mpcmdrun_correlation")),
            "firewall_rule_store_correlation": bool(capabilities.get("firewall_rule_store_correlation")),
            "wer_dump_cab_reportqueue_correlation": bool(capabilities.get("wer_dump_cab_reportqueue_correlation")),
            "native_wmi_repository_decode": bool(capabilities.get("native_wmi_repository_decode")),
        },
        "citation_refs": system_manifest_citation_refs(artifact_family, details, hashes),
        "reportability": {
            "allowed_use": reportability["allowed_use"],
            "decision": reportability["decision"],
            "ready_for_court_report": bool(report_grade.get("ready_for_court_report")),
            "commercial_grade_ready": False,
            "blockers": reportability["blockers"],
        },
        "required_before_commercial_grade": [
            "correlate Task Scheduler XML with TaskCache registry and operational EVTX",
            "correlate Defender support rows with Defender EVTX, MpCmdRun history, exclusions, quarantine, and signature state",
            "correlate Firewall W3C rows with policy/rule store and Security/Firewall EVTX context",
            "correlate WER reports with dump/CAB files, queue/archive state, and application/event timelines",
            "decode WMI repository namespaces/classes/consumer-filter bindings or attach trusted parser diff",
            "attach known-answer corpus and trusted-tool diff for every critical row used in a report",
        ],
    }
    manifest_payload["manifest_sha256"] = stable_json_sha256_lossy(manifest_payload)
    return manifest_payload


def system_manifest_semantics(artifact_family: str, details: Mapping[str, object]) -> dict[str, object]:
    if artifact_family == "task-scheduler":
        return {
            "task_uri": str(details.get("task_uri") or ""),
            "command_line": str(details.get("command_line") or ""),
            "executable_name": str(details.get("executable_name") or ""),
            "action_count": int(details.get("action_count") or 0),
            "trigger_count": int(details.get("trigger_count") or 0),
            "principal_count": int(details.get("principal_count") or 0),
            "hidden": bool(details.get("hidden")),
        }
    if artifact_family == "defender" and "defender_policy_profile" in details:
        policy = mapping_field(details, "defender_policy_profile")
        return {key: policy.get(key) for key in ("policy_entry_count", "exclusion_entry_count",
                                                 "disabled_protection_entry_count", "policy_entries")}
    if artifact_family == "defender":
        return {
            "entry_count": int(details.get("entry_count") or 0),
            "interesting_entry_count": int(details.get("interesting_entry_count") or 0),
            "interesting_entries": list(details.get("interesting_entries") or [])[:10],
        }
    if artifact_family == "firewall":
        return {
            "entry_count": int(details.get("entry_count") or 0),
            "blocked_count": int(details.get("blocked_count") or 0),
            "sample_entries": list(details.get("sample_entries") or [])[:10],
        }
    if artifact_family == "wer":
        return {
            "report_id": str(details.get("report_id") or ""),
            "report_store": str(details.get("report_store") or ""),
            "application_name": str(details.get("application_name") or details.get("application") or ""),
            "fault_module_name": str(details.get("fault_module_name") or ""),
            "exception_code": str(details.get("exception_code") or ""),
            "event_time": str(details.get("event_time") or ""),
            "bucket_id": str(details.get("bucket_id") or ""),
        }
    if artifact_family == "wmi":
        return {
            "entry_name": str(details.get("entry_name") or ""),
            "scan_bytes": int(details.get("scan_bytes") or 0),
            "extracted_string_count": int(details.get("extracted_string_count") or 0),
            "interesting_string_count": len(details.get("interesting_strings") or []),
            "path_candidate_count": len(details.get("path_candidates") or []),
            "url_candidate_count": len(details.get("url_candidates") or []),
        }
    return {"artifact_family": artifact_family}


def system_manifest_citation_refs(
    artifact_family: str,
    details: Mapping[str, object],
    hashes: Mapping[str, object],
) -> list[dict[str, object]]:
    refs = [
        {
            "kind": "windows-system-source",
            "artifact_family": artifact_family,
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
        }
    ]
    citation_profile = mapping_field(details, "system_source_citation_profile")
    if citation_profile:
        refs.append(
            {
                "kind": "windows-system-source-citation-profile",
                "artifact_family": artifact_family,
                "profile_sha256": str(citation_profile.get("profile_sha256") or ""),
                "field_citation_count": len(citation_profile.get("field_citations") or []),
            }
        )
    if artifact_family == "task-scheduler":
        refs.append(
            {
                "kind": "task-action-trigger-principal",
                "task_uri": str(details.get("task_uri") or ""),
                "action_count": int(details.get("action_count") or 0),
                "trigger_count": int(details.get("trigger_count") or 0),
                "principal_count": int(details.get("principal_count") or 0),
            }
        )
    elif artifact_family == "defender":
        refs.append(
            {
                "kind": "defender-support-interesting-lines",
                "interesting_entry_count": int(details.get("interesting_entry_count") or 0),
            }
        )
    elif artifact_family == "firewall":
        refs.append(
            {
                "kind": "firewall-w3c-rows",
                "entry_count": int(details.get("entry_count") or 0),
                "blocked_count": int(details.get("blocked_count") or 0),
            }
        )
    elif artifact_family == "wer":
        refs.append(
            {
                "kind": "wer-report-core-fields",
                "report_id": str(details.get("report_id") or ""),
                "application_name": str(details.get("application_name") or details.get("application") or ""),
                "exception_code": str(details.get("exception_code") or ""),
            }
        )
    elif artifact_family == "wmi":
        refs.append(
            {
                "kind": "wmi-repository-string-pivots",
                "scan_bytes": int(details.get("scan_bytes") or 0),
                "interesting_string_count": len(details.get("interesting_strings") or []),
                "path_candidate_count": len(details.get("path_candidates") or []),
                "url_candidate_count": len(details.get("url_candidates") or []),
            }
        )
    return refs


def system_source_citation_profile(artifact_family: str, details: Mapping[str, object]) -> dict[str, object]:
    hashes = mapping_field(details, "source_hashes")
    source_path = Path(str(details.get("source_path") or "")) if details.get("source_path") else None
    semantics = system_manifest_semantics(artifact_family, details)
    field_citations = system_field_citations(artifact_family, semantics, details)
    line_references = source_line_references(source_path, field_citations)
    binary_refs = source_binary_offset_references(source_path, field_citations, artifact_family)
    report_grade = mapping_field(details, "system_report_grade_assessment")
    profile_payload = {
        "profile_version": "windows-system-source-citation-profile-v1",
        "parser_version": PARSER_VERSION,
        "commercial_batch_id": "commercial-uplift-016-020",
        "item_number": 18,
        "gap_id": "#18",
        "artifact_family": artifact_family,
        "artifact_type": str(details.get("artifact_type") or ""),
        "source": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "source_format": str(details.get("source_format") or ""),
            "source_size": int(details.get("source_size") or 0),
        },
        "source_viewer_locator": {
            "viewer": system_source_viewer(artifact_family, details),
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "line_mode": artifact_family in {"task-scheduler", "defender", "firewall", "wer"},
            "binary_offset_mode": artifact_family == "wmi",
            "bounded_scan_bytes": WMI_SCAN_LIMIT if artifact_family == "wmi" else int(details.get("source_size") or 0),
        },
        "field_citations": field_citations,
        "line_references": line_references,
        "binary_offset_references": binary_refs,
        "semantic_identity_hash": stable_json_sha256_lossy(semantics),
        "correlation_targets": system_correlation_targets(artifact_family),
        "reportability_decision": system_reportability_decision(artifact_family, report_grade),
        "validation_summary": {
            "validation_required": True,
            "commercial_grade_ready": False,
            "commercial_blockers": list(report_grade.get("blockers") or SYSTEM_REPORT_GRADE_BLOCKERS),
        },
    }
    hash_payload = dict(profile_payload)
    hash_payload["source"] = {**profile_payload["source"], "source_path": ""}
    hash_payload["source_viewer_locator"] = {
        **profile_payload["source_viewer_locator"],
        "source_path": "",
    }
    profile_payload["profile_sha256"] = stable_json_sha256_lossy(hash_payload)
    return profile_payload


def system_source_viewer(artifact_family: str, details: Mapping[str, object]) -> str:
    source_format = str(details.get("source_format") or "")
    if artifact_family == "task-scheduler":
        return "task-scheduler-xml"
    if artifact_family == "firewall":
        return "firewall-w3c-log"
    if artifact_family == "wer":
        return "wer-key-value-report"
    if artifact_family == "wmi":
        return "wmi-repository-string-offset-view"
    if artifact_family == "defender" and source_format == "defender-policy-export":
        return "defender-policy-export"
    if artifact_family == "defender":
        return "defender-support-log"
    return f"windows-system-{artifact_family}"


def system_field_citations(
    artifact_family: str,
    semantics: Mapping[str, object],
    details: Mapping[str, object],
) -> list[dict[str, object]]:
    citations: list[dict[str, object]] = []
    for field, value in semantics.items():
        if value in ("", None, [], {}):
            continue
        if isinstance(value, list):
            for index, item in enumerate(value[:10]):
                citation_value = system_citation_value(item)
                if citation_value:
                    citations.append(
                        {
                            "field": field,
                            "value": citation_value,
                            "value_index": index,
                            **({"line_number": details["interesting_line_numbers"][index]}
                               if field == "interesting_entries" and index < len(details.get("interesting_line_numbers") or []) else {}),
                            **({"line_number": item["line_number"]} if isinstance(item, Mapping) and "line_number" in item else {}),
                            "structure": system_field_structure(artifact_family, field),
                            "reportability": "source-context-candidate",
                        }
                    )
            continue
        citations.append(
            {
                "field": field,
                "value": system_citation_value(value),
                "structure": system_field_structure(artifact_family, field),
                "reportability": "source-context-candidate",
            }
        )
    if artifact_family == "wmi":
        for field in ("interesting_strings", "path_candidates", "url_candidates"):
            for index, value in enumerate(list(details.get(field) or [])[:12]):
                citations.append(
                    {
                        "field": field,
                        "value": system_citation_value(value),
                        "value_index": index,
                        "structure": "bounded repository string pivot",
                        "reportability": "review-only-string-offset-candidate",
                    }
                )
    return [item for item in citations if item.get("value") not in ("", None)]


def system_citation_value(value: object) -> str:
    if isinstance(value, Mapping):
        for key in (
            "command",
            "command_line",
            "message",
            "entry",
            "action",
            "src-ip",
            "dst-ip",
            "app_name",
            "value",
            "name",
        ):
            candidate = value.get(key)
            if candidate not in (None, ""):
                return str(candidate)
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)[:300]
    return str(value)


def system_field_structure(artifact_family: str, field: str) -> str:
    if artifact_family == "task-scheduler":
        mapping = {
            "task_uri": "RegistrationInfo/URI",
            "command_line": "Actions/Exec",
            "executable_name": "Actions/Exec/Command",
            "action_count": "Actions",
            "trigger_count": "Triggers",
            "principal_count": "Principals",
            "hidden": "Settings/Hidden",
        }
        return mapping.get(field, "Task XML")
    if artifact_family == "firewall":
        return "W3C firewall log row"
    if artifact_family == "wer":
        return "Report.wer key/value field"
    if artifact_family == "wmi":
        return "bounded repository string pivot"
    if artifact_family == "defender":
        return "Defender support/policy text line"
    return "Windows system artifact source"


def source_line_references(
    source_path: Path | None,
    field_citations: Sequence[Mapping[str, object]],
) -> list[dict[str, object]]:
    if source_path is None or not source_path.is_file():
        return []
    try:
        text = read_bounded_text(source_path, limit=512 * 1024)
    except OSError:
        return []
    lines = text.splitlines()
    refs: list[dict[str, object]] = []
    seen: set[tuple[str, int]] = set()
    for citation in field_citations:
        value = str(citation.get("value") or "").strip()
        if citation.get("line_number"):
            line_number = int(citation["line_number"])
            if not 1 <= line_number <= len(lines):
                continue
            line_text = lines[line_number - 1]
        elif len(value) < 4:
            continue
        elif citation.get("field") in {"command_line", "executable_name"}:
            candidates = [(i, line) for i, line in enumerate(lines, 1)
                          if re.search(r"<(?:[\w.-]+:)?Command(?:\s[^>]*)?>", line)
                          and value.casefold() in line.casefold()]
            if len(candidates) != 1:
                continue
            line_number, line_text = candidates[0]
        else:
            line_number, line_text = first_line_containing(lines, value)
        if not line_number:
            continue
        key = (str(citation.get("field") or ""), line_number)
        if key in seen:
            continue
        seen.add(key)
        refs.append(
            {
                "field": str(citation.get("field") or ""),
                "line_number": line_number,
                "line_preview": line_text[:240],
                "value_sha256": stable_json_sha256_lossy(value),
            }
        )
        if len(refs) >= 25:
            break
    return refs


def first_line_containing(lines: Sequence[str], value: str) -> tuple[int, str]:
    needle = value.strip().lower()
    if not needle:
        return 0, ""
    for index, line in enumerate(lines, start=1):
        if needle in line.lower():
            return index, line.strip()
    tokens = [token for token in re.split(r"[\s=,;|]+", needle) if len(token) >= 4][:4]
    if not tokens:
        return 0, ""
    for index, line in enumerate(lines, start=1):
        lowered = line.lower()
        if all(token in lowered for token in tokens):
            return index, line.strip()
    return 0, ""


def source_binary_offset_references(
    source_path: Path | None,
    field_citations: Sequence[Mapping[str, object]],
    artifact_family: str,
) -> list[dict[str, object]]:
    if artifact_family != "wmi" or source_path is None or not source_path.is_file():
        return []
    lowered_blob = read_prefix(source_path, WMI_SCAN_LIMIT).lower()
    refs: list[dict[str, object]] = []
    seen: set[tuple[str, int, str]] = set()
    for citation in field_citations:
        value = str(citation.get("value") or "")
        if len(value) < 4:
            continue
        for encoding in ("utf-8", "utf-16le"):
            needle = value.encode(encoding, errors="ignore")
            if not needle:
                continue
            offset = lowered_blob.find(needle.lower())
            if offset < 0:
                continue
            key = (str(citation.get("field") or ""), offset, encoding)
            if key in seen:
                continue
            seen.add(key)
            refs.append(
                {
                    "field": str(citation.get("field") or ""),
                    "offset": offset,
                    "encoding": encoding,
                    "length": len(needle),
                    "value_sha256": stable_json_sha256_lossy(value),
                }
            )
            break
        if len(refs) >= 25:
            break
    return refs


def system_correlation_targets(artifact_family: str) -> list[str]:
    targets = {
        "task-scheduler": ["TaskCache Registry", "TaskScheduler EVTX", "Security EVTX", "Prefetch", "Amcache", "MFT/USN"],
        "defender": ["Defender EVTX", "MpCmdRun logs", "Quarantine metadata", "Defender policy store", "MFT/USN"],
        "firewall": ["Firewall rule store", "Firewall/Security EVTX", "SRUM", "Process execution", "Browser/network artifacts"],
        "wer": ["WER dump/CAB", "ReportQueue/ReportArchive state", "Application EVTX", "Prefetch", "Amcache", "MFT/USN"],
        "wmi": ["Native WMI repository parser", "Autoruns", "WMI/PowerShell EVTX", "Registry", "MFT/USN"],
    }
    return targets.get(artifact_family, ["EVTX", "Registry", "MFT/USN"])
