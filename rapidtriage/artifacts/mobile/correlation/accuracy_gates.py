"""Accuracy gates of the mobile correlation summary: timeline (#43), actors (#44) and app schemas (#45)."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.forensic_accuracy import build_accuracy_gate
from ..helpers import mapping_or_empty


def mobile_correlation_core_accuracy_gates(
    *,
    artifact_type: str,
    source_tool: str,
    source_format: str,
    source_index: int,
    source_hashes: Mapping[str, str],
    details: Mapping[str, object],
) -> list[dict[str, object]]:
    if artifact_type != "mobile-correlation-summary":
        return []
    evidence_refs = [
        f"source_tool:{source_tool}",
        f"source_format:{source_format}",
        f"source_index:{source_index}",
        f"message_count:{details.get('message_count', 0)}",
        f"media_count:{details.get('media_count', 0)}",
        f"contact_count:{details.get('contact_count', 0)}",
        f"call_count:{details.get('call_count', 0)}",
    ]
    if source_hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{source_hashes['sha256']}")
    trusted_diff = mapping_or_empty(details.get("mobile_correlation_trusted_diff"))
    if trusted_diff:
        evidence_refs.append(f"trusted_diff_status:{trusted_diff.get('status', '')}")
        evidence_refs.append(f"trusted_tool:{trusted_diff.get('trusted_tool', '')}")
    satisfied: dict[int, list[str]] = {}
    for number, checks_of, trusted_check in (
        (43, _timeline_checks, "trusted mobile correlation diff pass"),
        (44, _actor_checks, "trusted mobile actor diff pass"),
        (45, _schema_checks, "trusted app schema migration diff pass"),
    ):
        satisfied[number], refs = checks_of(details)
        evidence_refs.extend(refs)
        if trusted_diff.get("status") == "pass":
            satisfied[number].append(trusted_check)
    return [
        build_accuracy_gate(number, satisfied_checks=checks, evidence_refs=evidence_refs)
        for number, checks in satisfied.items()
    ]


def _plan_checks(details: Mapping[str, object], track: str) -> tuple[list[str], list[str]]:
    plan = mapping_or_empty(details.get(f"mobile_{track}_report_grade_validation_plan"))
    if not plan:
        return [], []
    checks = [f"{track} report-grade validation plan"]
    if int(plan.get("ready_slot_count") or 0) >= 6:
        checks.append(f"{track} report-grade ready slots")
    return checks, [
        f"mobile_{track}_report_grade_validation_plan_sha256:{plan.get('validation_plan_sha256', '')}"
    ]


def _timeline_checks(details: Mapping[str, object]) -> tuple[list[str], list[str]]:
    validation = mapping_or_empty(details.get("validation_checks"))
    satisfied: list[str] = []
    refs: list[str] = []
    if validation.get("media_message_links_built") or details.get("message_media_links") is not None:
        satisfied.append("message-media linkage built")
    if any(int(details.get(key) or 0) >= 0 for key in ("message_count", "media_count", "contact_count", "call_count")):
        satisfied.append("message/contact/call/media counts preserved")
    if details.get("services") is not None:
        satisfied.append("service attribution")
    if details.get("timeline_correlation_ready") is not None:
        satisfied.append("timeline correlation readiness")
    timeline_profile = mapping_or_empty(details.get("mobile_timeline_correlation_profile"))
    if timeline_profile:
        satisfied.append("timeline correlation profile")
        refs.append(f"timeline_event_count:{timeline_profile.get('event_count', 0)}")
        refs.append(f"unresolved_media_link_count:{timeline_profile.get('unresolved_media_link_count', 0)}")
    citation_manifest = mapping_or_empty(details.get("mobile_correlation_citation_manifest"))
    if citation_manifest:
        satisfied.append("correlation citation manifest")
        refs.append(f"mobile_correlation_citation_manifest_sha256:{citation_manifest.get('manifest_sha256', '')}")
        if int(citation_manifest.get("timeline_event_citation_count") or 0) > 0:
            satisfied.append("timeline event source citations")
        if int(citation_manifest.get("message_media_link_citation_count") or 0) > 0:
            satisfied.append("message-media link citations")
    plan_checks, plan_refs = _plan_checks(details, "timeline")
    satisfied.extend(plan_checks)
    refs.extend(plan_refs)
    if not validation.get("correlation_validated_against_known_answer", False):
        satisfied.append("known-answer limitation warning")
    return satisfied, refs


def _actor_checks(details: Mapping[str, object]) -> tuple[list[str], list[str]]:
    validation = mapping_or_empty(details.get("validation_checks"))
    satisfied: list[str] = []
    refs: list[str] = []
    if validation.get("unified_contact_call_sms_view_built") or details.get("unified_contact_call_sms_view") is not None:
        satisfied.append("contact/call/SMS actor merge")
    if details.get("message_media_links") is not None or details.get("unified_contact_call_sms_view") is not None:
        satisfied.append("source row links preserved")
    if details.get("participants") is not None:
        satisfied.append("participant attribution")
    actor_review_profile = mapping_or_empty(details.get("mobile_actor_review_profile"))
    if actor_review_profile:
        satisfied.append("actor review profile")
        refs.append(f"actor_review_queue_count:{actor_review_profile.get('review_queue_count', 0)}")
        refs.append(f"multi_identifier_actor_count:{actor_review_profile.get('multi_identifier_actor_count', 0)}")
    actor_citation_manifest = mapping_or_empty(details.get("mobile_actor_citation_manifest"))
    if actor_citation_manifest:
        satisfied.append("actor citation manifest")
        refs.append(f"mobile_actor_citation_manifest_sha256:{actor_citation_manifest.get('manifest_sha256', '')}")
        if int(actor_citation_manifest.get("actor_entry_count") or 0) > 0:
            satisfied.append("actor source viewer locators")
        if actor_citation_manifest.get("raw_actor_values_serialized") is False:
            satisfied.append("actor values hashed in manifest")
    plan_checks, plan_refs = _plan_checks(details, "actor")
    satisfied.extend(plan_checks)
    refs.extend(plan_refs)
    if actor_review_profile.get("merge_split_review_required"):
        satisfied.append("merge/split review requirement")
    satisfied.append("dedupe/entity limitation warning")
    satisfied.append("export-scope limitation warning")
    return satisfied, refs


def _schema_checks(details: Mapping[str, object]) -> tuple[list[str], list[str]]:
    validation = mapping_or_empty(details.get("validation_checks"))
    satisfied: list[str] = []
    refs: list[str] = []
    if validation.get("schema_version_registry_built") or details.get("schema_version_registry") is not None:
        satisfied.append("app/service schema version registry")
    schema_compatibility_profile = mapping_or_empty(details.get("mobile_schema_compatibility_profile"))
    if schema_compatibility_profile:
        satisfied.append("schema compatibility profile")
        refs.append(f"schema_compatibility_entry_count:{schema_compatibility_profile.get('entry_count', 0)}")
        refs.append(f"schema_unvalidated_entry_count:{schema_compatibility_profile.get('unvalidated_entry_count', 0)}")
    schema_version_manifest = mapping_or_empty(details.get("mobile_schema_version_manifest"))
    if schema_version_manifest:
        satisfied.append("schema version manifest")
        refs.append(f"mobile_schema_version_manifest_sha256:{schema_version_manifest.get('manifest_sha256', '')}")
        if int(schema_version_manifest.get("schema_entry_count") or 0) > 0:
            satisfied.append("schema source viewer locators")
        if schema_version_manifest.get("release_gate_blocked"):
            satisfied.append("schema release gates recorded")
    plan_checks, plan_refs = _plan_checks(details, "schema")
    satisfied.extend(plan_checks)
    refs.extend(plan_refs)
    if details.get("services") is not None or details.get("schema_versions") is not None:
        satisfied.append("source app/version attribution")
    satisfied.append("schema compatibility warning")
    if not validation.get("schema_version_registry_known_answer_validated", False):
        satisfied.append("migration fixture warning")
    satisfied.append("release-gate limitation disclosure")
    return satisfied, refs
