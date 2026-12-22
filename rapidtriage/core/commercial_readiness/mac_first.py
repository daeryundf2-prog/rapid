"""Mac-first preparatory evidence: discovery, loading and summary."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..artifact_store import sha256_file
from .constants import CommercialReadinessError

MAC_FIRST_PREPARABLE_BACKLOG_ITEMS = [61, 64, 65, 66, 68, 74, 78, 79]
MAC_FIRST_EVIDENCE_COMMANDS = {
    "macos-live-smoke",
    "large-case-readiness",
    "email-external-parse",
    "image-workflow-validate",
    "source-read",
    "source-search",
    "cloud-export",
}
MAC_FIRST_EVIDENCE_FILENAMES = {
    "macos-live-smoke.json",
    "large-case-readiness.json",
    "email-external-parser.json",
    "image-workflow-validate.json",
    "image-workflow-trusted-diff.json",
    "e01-workflow-trusted-diff.json",
    "raw-workflow-trusted-diff.json",
    "virtual-disk-workflow-trusted-diff.json",
    "container-workflow-trusted-diff.json",
    "source-read.json",
    "source-search.json",
    "cloud-export-artifacts.json",
    "cloud-artifacts.json",
    "cloud-ai-archive-artifacts.json",
    "cloud-archive-artifacts.json",
    "cloud-csv-artifacts.json",
    "iaas-cloud-artifacts.json",
}
MAC_FIRST_EVIDENCE_DISCOVERY_MAX_FILES = 100


def _string_list(value: object) -> list[str]:
    if not isinstance(value, list):
        return []
    rows: list[str] = []
    for item in value:
        text = str(item).strip()
        if text and text not in rows:
            rows.append(text)
    return rows


def _mapping(source: Mapping[str, object], key: str) -> Mapping[str, object]:
    value = source.get(key)
    return value if isinstance(value, Mapping) else {}


def _count(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _append_new(rows: list[str], values: Iterable[str]) -> None:
    for value in values:
        if value and value not in rows:
            rows.append(value)


def _mac_first_evidence_command(raw: Mapping[str, object]) -> str:
    command = str(raw.get("command") or "")
    if command:
        return command
    kind = str(raw.get("kind") or "")
    if kind == "cloud-export":
        return kind
    return ""


def _cloud_export_evidence_summary(raw: Mapping[str, object]) -> dict[str, object]:
    artifacts = raw.get("artifacts")
    if not isinstance(artifacts, list):
        artifacts = []
    artifact_type_counts: dict[str, int] = {}
    service_counts: dict[str, int] = {}
    ai_service_counts: dict[str, int] = {}
    manifest_hashes: set[str] = set()
    archive_manifest_hashes: set[str] = set()
    commercial_blockers: list[str] = []
    reportability_blockers: list[str] = []
    required_before_report: list[str] = []
    supported_items: set[int] = set()
    ai_conversation_count = 0
    ai_complete_pair_count = 0
    ai_orphan_question_count = 0
    ai_orphan_answer_count = 0
    ai_incomplete_conversation_count = 0
    ai_completeness_scores: list[float] = []
    ready_for_court_report_count = 0

    for artifact in artifacts:
        if not isinstance(artifact, Mapping):
            continue
        artifact_type = str(artifact.get("artifact_type") or "")
        if artifact_type:
            artifact_type_counts[artifact_type] = artifact_type_counts.get(artifact_type, 0) + 1
        details = _mapping(artifact, "details")
        service = str(details.get("service") or details.get("profile") or "")
        family = str(details.get("cloud_family") or "").lower()
        service_key = (service or family or artifact_type or "unknown").lower()
        service_counts[service_key] = service_counts.get(service_key, 0) + 1

        if artifact_type == "ai-service-export-conversation":
            supported_items.add(21)
            ai_conversation_count += 1
            if service_key:
                ai_service_counts[service_key] = ai_service_counts.get(service_key, 0) + 1
            ai_complete_pair_count += _count(details.get("complete_pair_count"))
            ai_orphan_question_count += _count(details.get("orphan_question_count"))
            ai_orphan_answer_count += _count(details.get("orphan_answer_count"))
            try:
                ai_completeness_scores.append(float(details.get("transcript_completeness_score") or 0.0))
            except (TypeError, ValueError):
                ai_completeness_scores.append(0.0)
            if str(details.get("transcript_validation_status") or "").lower() != "complete":
                ai_incomplete_conversation_count += 1
        if "google" in family or "google" in service_key or "gmail" in service_key:
            supported_items.add(37)
        if "apple" in family or "icloud" in family or "icloud" in service_key:
            supported_items.add(38)
        if "microsoft" in family or "m365" in service_key or "teams" in service_key or "onedrive" in service_key:
            supported_items.add(39)

        for key in (
            "cloud_export_import_manifest_hash",
            "google_takeout_parser_manifest_hash",
            "icloud_export_parser_manifest_hash",
            "m365_export_parser_manifest_hash",
            "ai_service_export_parser_manifest_hash",
        ):
            value = str(details.get(key) or "")
            if value:
                manifest_hashes.add(value)
        archive_hash = str(details.get("cloud_archive_manifest_hash") or "")
        if archive_hash:
            archive_manifest_hashes.add(archive_hash)
        blockers = details.get("commercial_grade_blockers")
        if isinstance(blockers, list):
            _append_new(commercial_blockers, map(str, blockers))
        uplift = _mapping(details, "commercial_uplift_evidence")
        reportability = _mapping(uplift, "reportability_decision")
        if reportability.get("ready_for_court_report") is True:
            ready_for_court_report_count += 1
        _append_new(reportability_blockers, _string_list(reportability.get("blockers")))
        _append_new(required_before_report, _string_list(reportability.get("required_before_report")))

    summary = _mapping(raw, "summary")
    return {
        "artifact_count": summary.get("artifact_count", len(artifacts)),
        "artifact_type_counts": dict(sorted(artifact_type_counts.items())),
        "service_counts": dict(sorted(service_counts.items())),
        "ai_service_counts": dict(sorted(ai_service_counts.items())),
        "parser_manifest_hash_count": len(manifest_hashes),
        "archive_manifest_hash_count": len(archive_manifest_hashes),
        "ai_conversation_count": ai_conversation_count,
        "ai_complete_pair_count": ai_complete_pair_count,
        "ai_orphan_question_count": ai_orphan_question_count,
        "ai_orphan_answer_count": ai_orphan_answer_count,
        "ai_incomplete_conversation_count": ai_incomplete_conversation_count,
        "ai_min_completeness_score": min(ai_completeness_scores) if ai_completeness_scores else None,
        "ready_for_court_report_count": ready_for_court_report_count,
        "supported_backlog_items": sorted(supported_items),
        "commercial_grade_blockers": commercial_blockers,
        "reportability_blockers": reportability_blockers,
        "required_before_report": required_before_report,
    }


def _mac_first_evidence_target_items(
    raw: Mapping[str, object], cloud_export_summary: Mapping[str, object]
) -> list[int]:
    target_items: list[int] = []
    candidate_containers = [
        raw.get("readiness_attachment"),
        raw.get("commercial_uplift_evidence"),
        raw.get("summary"),
    ]
    for container in candidate_containers:
        if not isinstance(container, Mapping):
            continue
        values = (
            container.get("supported_backlog_items")
            or container.get("supports_backlog_items")
            or container.get("target_items")
            or []
        )
        for value in values if isinstance(values, list) else [values]:
            try:
                number = int(str(value).lstrip("#"))
            except ValueError:
                continue
            if 1 <= number <= 120 and number not in target_items:
                target_items.append(number)
    if not target_items:
        command = _mac_first_evidence_command(raw)
        if command in {"macos-live-smoke", "large-case-readiness"}:
            target_items.extend(MAC_FIRST_PREPARABLE_BACKLOG_ITEMS)
        elif command == "source-read":
            target_items.extend([52, 64, 65])
        elif command == "source-search":
            target_items.extend([52, 61, 64, 65])
        elif command == "image-workflow-validate":
            try:
                item_number = int(str(raw.get("item_number") or raw.get("gap_id") or "").lstrip("#"))
            except ValueError:
                item_number = 0
            if item_number in {22, 23, 24, 25}:
                target_items.append(item_number)
        elif command == "cloud-export":
            target_items.extend(cloud_export_summary["supported_backlog_items"])
    return target_items


def discover_mac_first_evidence_paths(root: Path) -> list[Path]:
    resolved = root.expanduser().resolve()
    if not resolved.exists():
        raise CommercialReadinessError(f"Mac-first evidence path not found: {resolved}")
    if resolved.is_file():
        return [resolved]
    if not resolved.is_dir():
        raise CommercialReadinessError(f"Mac-first evidence path is not a file or directory: {resolved}")

    discovered: list[Path] = []
    seen: set[str] = set()
    for name in sorted(MAC_FIRST_EVIDENCE_FILENAMES):
        for candidate in resolved.rglob(name):
            candidate_resolved = candidate.resolve()
            key = str(candidate_resolved)
            if key in seen:
                continue
            seen.add(key)
            discovered.append(candidate_resolved)
            if len(discovered) >= MAC_FIRST_EVIDENCE_DISCOVERY_MAX_FILES:
                return discovered
    if not discovered:
        raise CommercialReadinessError(
            f"no supported Mac-first evidence JSON found under {resolved}; expected one of "
            f"{sorted(MAC_FIRST_EVIDENCE_FILENAMES)}"
        )
    return discovered


def resolve_mac_first_evidence_paths(paths: Iterable[Path] | None = None) -> list[Path]:
    resolved_paths: list[Path] = []
    seen: set[str] = set()
    for path in paths or []:
        for discovered in discover_mac_first_evidence_paths(path):
            key = str(discovered)
            if key in seen:
                continue
            seen.add(key)
            resolved_paths.append(discovered)
    return resolved_paths


def _large_case_columns(large_case: Mapping[str, object]) -> dict[str, object]:
    large_case_summary = _mapping(large_case, "summary")
    case_db_profile = _mapping(large_case, "case_db_profile")
    search_diagnostics = _mapping(case_db_profile, "search_diagnostics")
    cursor_diagnostics = _mapping(search_diagnostics, "cursor_diagnostics")
    cursor_diagnostics_summary = _mapping(cursor_diagnostics, "summary")
    search_index_health = _mapping(case_db_profile, "search_index_health")
    search_index_health_summary = _mapping(search_index_health, "summary")
    return {
        "large_case_status": str(large_case.get("status") or ""),
        "large_case_largest_record_count": large_case_summary.get("largest_benchmark_record_count"),
        "large_case_search_diagnostics_ready": large_case_summary.get("case_db_search_diagnostics_ready"),
        "large_case_search_diagnostics_hash": str(search_diagnostics.get("profile_hash") or ""),
        "large_case_search_diagnostics_fts_table_count": search_diagnostics.get("fts_table_count"),
        "large_case_cursor_diagnostics_ready": large_case_summary.get("case_db_cursor_diagnostics_ready"),
        "large_case_cursor_diagnostics_hash": str(
            large_case_summary.get("case_db_cursor_diagnostics_hash")
            or cursor_diagnostics.get("profile_hash")
            or ""
        ),
        "large_case_cursor_pagination_proven_tables": (
            large_case_summary.get("case_db_cursor_pagination_proven_tables")
            if large_case_summary.get("case_db_cursor_pagination_proven_tables") is not None
            else cursor_diagnostics_summary.get("pagination_proven_table_count")
        ),
        "large_case_search_index_healthy": large_case_summary.get("case_db_search_index_healthy"),
        "large_case_search_index_health_status": str(search_index_health.get("status") or ""),
        "large_case_search_index_health_hash": str(search_index_health.get("profile_hash") or ""),
        "large_case_search_index_missing_rows": search_index_health_summary.get("missing_index_rows"),
    }


def _source_viewer_columns(raw: Mapping[str, object], summary: Mapping[str, object]) -> dict[str, object]:
    source_locator = _mapping(raw, "source_locator")
    source_citation_package = _mapping(raw, "source_citation_package")
    reportability_decision = _mapping(raw, "reportability_decision")
    source_accuracy_gates = _mapping(source_citation_package, "core_accuracy_gates")
    source_required_before_report = _string_list(reportability_decision.get("required_before_report"))
    source_reportability_blockers = [
        *_string_list(reportability_decision.get("blockers")),
        *_string_list(source_accuracy_gates.get("remaining_blockers")),
    ]
    source_reportability_blockers = list(dict.fromkeys(source_reportability_blockers))
    return {
        "source_relative_path": str(raw.get("relative_path") or raw.get("path") or ""),
        "source_locator_type": str(source_locator.get("locator_type") or ""),
        "source_match_count": summary.get("match_count"),
        "source_searchable": raw.get("searchable"),
        "source_citation_package_hash": str(source_citation_package.get("package_hash") or ""),
        "source_ready_for_review_note": source_citation_package.get("ready_for_review_note"),
        "source_ready_for_court_report": source_citation_package.get("ready_for_court_report"),
        "source_reportability_decision": str(reportability_decision.get("decision") or ""),
        "source_required_before_report": source_required_before_report,
        "source_required_before_report_count": len(source_required_before_report),
        "source_reportability_blockers": source_reportability_blockers,
        "source_reportability_blocker_count": len(source_reportability_blockers),
    }


def _cloud_export_columns(cloud_export_summary: Mapping[str, object]) -> dict[str, object]:
    return {
        "cloud_export_artifact_count": cloud_export_summary.get("artifact_count"),
        "cloud_export_artifact_type_counts": cloud_export_summary.get("artifact_type_counts", {}),
        "cloud_export_service_counts": cloud_export_summary.get("service_counts", {}),
        "cloud_export_ai_service_counts": cloud_export_summary.get("ai_service_counts", {}),
        "cloud_export_parser_manifest_hash_count": cloud_export_summary.get("parser_manifest_hash_count"),
        "cloud_export_archive_manifest_hash_count": cloud_export_summary.get("archive_manifest_hash_count"),
        "cloud_export_ai_conversation_count": cloud_export_summary.get("ai_conversation_count"),
        "cloud_export_ai_complete_pair_count": cloud_export_summary.get("ai_complete_pair_count"),
        "cloud_export_ai_orphan_question_count": cloud_export_summary.get("ai_orphan_question_count"),
        "cloud_export_ai_orphan_answer_count": cloud_export_summary.get("ai_orphan_answer_count"),
        "cloud_export_ai_incomplete_conversation_count": cloud_export_summary.get("ai_incomplete_conversation_count"),
        "cloud_export_ai_min_completeness_score": cloud_export_summary.get("ai_min_completeness_score"),
        "cloud_export_ready_for_court_report_count": cloud_export_summary.get("ready_for_court_report_count"),
        "cloud_export_reportability_blockers": cloud_export_summary.get("reportability_blockers", []),
        "cloud_export_reportability_blocker_count": len(cloud_export_summary.get("reportability_blockers", [])),
        "cloud_export_required_before_report": cloud_export_summary.get("required_before_report", []),
        "cloud_export_required_before_report_count": len(cloud_export_summary.get("required_before_report", [])),
    }


def _image_workflow_columns(raw: Mapping[str, object]) -> dict[str, object]:
    """Image-workflow columns; every other evidence command passes an empty mapping."""
    return {
        "image_workflow_status": str(raw.get("status") or ""),
        "image_workflow_gap_id": str(raw.get("gap_id") or ""),
        "image_workflow_trusted_tool": str(raw.get("trusted_tool") or ""),
        "image_workflow_matched_count": raw.get("matched_count"),
        "image_workflow_mismatch_count": raw.get("mismatch_count"),
        "image_workflow_missing_count": raw.get("missing_count"),
        "image_workflow_extra_count": raw.get("extra_count"),
        "image_workflow_commercial_grade_evidence": raw.get("commercial_grade_evidence"),
        "image_workflow_reportability_decision": str(_mapping(raw, "reportability_decision").get("decision") or ""),
    }


def load_mac_first_evidence(path: Path) -> dict[str, object]:
    resolved = path.expanduser().resolve()
    try:
        raw = json.loads(resolved.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise CommercialReadinessError(f"failed to read Mac-first evidence: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise CommercialReadinessError("Mac-first evidence must be a JSON object")
    command = _mac_first_evidence_command(raw)
    if command not in MAC_FIRST_EVIDENCE_COMMANDS:
        raise CommercialReadinessError(
            f"unsupported Mac-first evidence command in {resolved}: {command or '<missing>'}"
        )
    summary = _mapping(raw, "summary")
    outputs = _mapping(raw, "outputs")
    blockers = raw.get("commercial_grade_blockers")
    blocker_list = list(blockers) if isinstance(blockers, list) else []
    embedded_large_case = _mapping(raw, "large_case_readiness")
    large_case = raw if command == "large-case-readiness" else embedded_large_case
    selected_tool = _mapping(raw, "selected_tool")
    evidence_manifest = _mapping(raw, "evidence_manifest")
    uplift = _mapping(raw, "commercial_uplift_evidence")
    cloud_export_summary = _cloud_export_evidence_summary(raw) if command == "cloud-export" else {}
    _append_new(blocker_list, cloud_export_summary.get("commercial_grade_blockers", []))
    return {
        "path": str(resolved),
        "path_sha256": sha256_file(resolved),
        "command": command,
        "profile_version": str(raw.get("profile_version") or ""),
        "status": str(raw.get("status") or large_case.get("status") or "observed"),
        "local_smoke_score": summary.get("local_smoke_score"),
        "passed_count": summary.get("passed_count"),
        "failed_count": summary.get("failed_count"),
        "failed_check_ids": list(summary.get("failed_check_ids") or []),
        "failed_or_blocked_checks": list(uplift.get("failed_or_blocked_checks") or []),
        "commercial_grade_blockers": blocker_list,
        **_large_case_columns(large_case),
        "supported_backlog_items": _mac_first_evidence_target_items(raw, cloud_export_summary),
        "evidence_manifest_hash": str(
            evidence_manifest.get("manifest_sha256") or uplift.get("evidence_manifest_hash") or ""
        ),
        "export_file_count": summary.get("export_file_count"),
        "ready_for_trusted_diff": summary.get("ready_for_trusted_diff"),
        "selected_tool": str(selected_tool.get("tool") or ""),
        "selected_tool_available": selected_tool.get("available"),
        **_source_viewer_columns(raw, summary),
        **_cloud_export_columns(cloud_export_summary),
        **_image_workflow_columns(raw if command == "image-workflow-validate" else {}),
        "output_keys": sorted(str(key) for key in outputs),
    }


def build_mac_first_evidence_summary(
    mac_first_evidence_paths: Iterable[Path] | None = None,
) -> dict[str, object]:
    rows = [load_mac_first_evidence(path) for path in resolve_mac_first_evidence_paths(mac_first_evidence_paths)]
    blocker_counts: dict[str, int] = {}
    failed_check_counts: dict[str, int] = {}
    for row in rows:
        for blocker in row.get("commercial_grade_blockers", []):
            text = str(blocker)
            blocker_counts[text] = blocker_counts.get(text, 0) + 1
        for check_id in row.get("failed_check_ids", []):
            text = str(check_id)
            failed_check_counts[text] = failed_check_counts.get(text, 0) + 1
        for check_id in row.get("failed_or_blocked_checks", []):
            text = str(check_id)
            failed_check_counts[text] = failed_check_counts.get(text, 0) + 1
    supported_items = sorted(
        set(MAC_FIRST_PREPARABLE_BACKLOG_ITEMS)
        | {
            int(number)
            for row in rows
            for number in row.get("supported_backlog_items", [])
            if isinstance(number, int)
        }
    )
    return {
        "profile_version": "mac-first-evidence-attachment-v1",
        "attached": bool(rows),
        "evidence_count": len(rows),
        "rows": rows,
        "blocker_counts": dict(sorted(blocker_counts.items())),
        "failed_check_counts": dict(sorted(failed_check_counts.items())),
        "large_case_search_diagnostics_ready_count": sum(
            1 for row in rows if row.get("large_case_search_diagnostics_ready") is True
        ),
        "large_case_cursor_diagnostics_ready_count": sum(
            1 for row in rows if row.get("large_case_cursor_diagnostics_ready") is True
        ),
        "large_case_cursor_pagination_proven_table_count": sum(
            int(row.get("large_case_cursor_pagination_proven_tables") or 0) for row in rows
        ),
        "source_review_handoff_ready_count": sum(
            1 for row in rows if row.get("source_ready_for_review_note") is True
        ),
        "source_court_report_ready_count": sum(
            1 for row in rows if row.get("source_ready_for_court_report") is True
        ),
        "source_required_before_report_count": sum(
            int(row.get("source_required_before_report_count") or 0) for row in rows
        ),
        "source_reportability_blocker_count": sum(
            int(row.get("source_reportability_blocker_count") or 0) for row in rows
        ),
        "cloud_export_evidence_count": sum(1 for row in rows if row.get("command") == "cloud-export"),
        "cloud_export_artifact_count": sum(
            int(row.get("cloud_export_artifact_count") or 0) for row in rows
        ),
        "cloud_export_parser_manifest_hash_count": sum(
            int(row.get("cloud_export_parser_manifest_hash_count") or 0) for row in rows
        ),
        "cloud_export_ai_conversation_count": sum(
            int(row.get("cloud_export_ai_conversation_count") or 0) for row in rows
        ),
        "cloud_export_ai_incomplete_conversation_count": sum(
            int(row.get("cloud_export_ai_incomplete_conversation_count") or 0) for row in rows
        ),
        "cloud_export_reportability_blocker_count": sum(
            int(row.get("cloud_export_reportability_blocker_count") or 0) for row in rows
        ),
        "cloud_export_required_before_report_count": sum(
            int(row.get("cloud_export_required_before_report_count") or 0) for row in rows
        ),
        "image_workflow_evidence_count": sum(1 for row in rows if row.get("command") == "image-workflow-validate"),
        "image_workflow_pass_count": sum(
            1
            for row in rows
            if row.get("command") == "image-workflow-validate" and row.get("image_workflow_status") == "pass"
        ),
        "supports_backlog_items": supported_items,
        "claim_effect": (
            "Mac-first evidence is preparatory only: it can prove local plumbing, source-viewer handoff, "
            "external-parser wrapper evidence, and synthetic benchmark execution, but it does not by itself satisfy "
            "validated or commercial_grade gates."
        ),
        "next_internal_use": [
            "Attach macos-live-smoke.json after every Mac hardening batch.",
            "Attach large-case-readiness.json for search/index scalability review.",
            "Attach email-external-parser.json for PST/OST/MSG external-parser evidence and trusted diff planning.",
            "Attach cloud-export-artifacts.json for Gmail/Takeout, iCloud, M365, and AI service export parser evidence.",
            "Keep Windows image, independent lab, signed release, and 1TB-10TB hardware blockers separate.",
        ],
    }
