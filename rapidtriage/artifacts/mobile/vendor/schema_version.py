"""Schema version registry, compatibility profile, version manifest and validation plan."""

from __future__ import annotations

from collections.abc import Mapping

from ..constants import (
    MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS,
    MOBILE_SCHEMA_REPORT_GRADE_BLOCKERS,
    MOBILE_SCHEMA_REPORT_GRADE_VALIDATION_PLAN_VERSION,
)
from ..helpers import optional_text, sha256_text, source_record_id, stable_mobile_sha256


def build_schema_version_registry(rows: list[Mapping[str, object]], *, limit: int = 200) -> list[dict[str, object]]:
    registry: dict[tuple[str, str, str], dict[str, object]] = {}
    for row in rows:
        app_identifier = optional_text(row.get("package") or row.get("service") or row.get("app_name") or "unknown")
        version = optional_text(row.get("schema_version") or row.get("version") or "unknown")
        event_type = optional_text(row.get("event_type") or row.get("artifact_type") or "unknown")
        key = (app_identifier, version, event_type)
        entry = registry.setdefault(
            key,
            {
                "app_identifier": app_identifier,
                "schema_or_app_version": version,
                "event_type": event_type,
                "row_count": 0,
                "known_schema_validated": False,
                "validation_status": "candidate",
            },
        )
        entry["row_count"] = int(entry["row_count"]) + 1
    values = sorted(registry.values(), key=lambda item: (str(item["app_identifier"]), str(item["schema_or_app_version"])))
    return values[:limit]


def build_mobile_schema_compatibility_profile(registry: list[Mapping[str, object]]) -> dict[str, object]:
    known_validated = [row for row in registry if row.get("known_schema_validated")]
    unvalidated = [row for row in registry if not row.get("known_schema_validated")]
    app_ids = sorted({optional_text(row.get("app_identifier") or "unknown") for row in registry})
    versions = sorted({optional_text(row.get("schema_or_app_version") or "unknown") for row in registry})
    release_gate_entries = [
        {
            "app_identifier": optional_text(row.get("app_identifier") or "unknown"),
            "schema_or_app_version": optional_text(row.get("schema_or_app_version") or "unknown"),
            "event_type": optional_text(row.get("event_type") or "unknown"),
            "row_count": int(row.get("row_count") or 0),
            "known_schema_validated": bool(row.get("known_schema_validated")),
            "release_gate_status": "blocked-pending-known-answer-fixture"
            if not row.get("known_schema_validated")
            else "validated-fixture-attached",
        }
        for row in registry[:200]
    ]
    return {
        "profile_version": "mobile-schema-compatibility-v1",
        "selected_track": "app-schema-version-registry-with-release-gates",
        "entry_count": len(registry),
        "app_identifier_count": len(app_ids),
        "schema_or_app_version_count": len(versions),
        "validated_entry_count": len(known_validated),
        "unvalidated_entry_count": len(unvalidated),
        "app_identifiers": app_ids[:100],
        "schema_or_app_versions": versions[:100],
        "release_gate_entries": release_gate_entries,
        "release_gate_entry_count": len(release_gate_entries),
        "known_answer_fixture_required": bool(unvalidated),
        "schema_migration_matrix_required": True,
        "commercial_release_blocked": bool(unvalidated),
        "reporting_status": "schema-compatibility-validation-required",
        "required_before_report": [
            "attach app/version-specific schema fixtures for every message/contact/media database family",
            "record migration behavior when app schema versions change across releases",
            "block commercial parser claims for unvalidated app/schema combinations",
        ],
    }


def build_mobile_schema_version_manifest(
    *,
    registry: list[Mapping[str, object]],
    source_rows: list[Mapping[str, object]],
    limit: int = 200,
) -> dict[str, object]:
    schema_entries: list[dict[str, object]] = []
    for index, row in enumerate(registry[:limit], start=1):
        app_identifier = optional_text(row.get("app_identifier") or "unknown")
        version = optional_text(row.get("schema_or_app_version") or "unknown")
        event_type = optional_text(row.get("event_type") or "unknown")
        linked_sources: list[dict[str, object]] = []
        for source in source_rows:
            source_app = optional_text(source.get("package") or source.get("service") or source.get("app_name") or "unknown")
            source_version = optional_text(
                source.get("schema_version")
                or source.get("version")
                or source.get("app_version")
                or source.get("appversion")
                or "unknown"
            )
            source_event_type = optional_text(source.get("event_type") or source.get("artifact_type") or "unknown")
            if (source_app, source_version, source_event_type) != (app_identifier, version, event_type):
                continue
            linked_sources.append(
                {
                    "source_index": int(source.get("source_index") or len(linked_sources) + 1),
                    "source_record_id": optional_text(source.get("source_record_id") or source_record_id(source, len(linked_sources))),
                    "source_path_sha256": sha256_text(optional_text(source.get("source_path"))),
                    "source_hash_sha256": optional_text(
                        (source.get("source_hashes") or {}).get("sha256")
                        if isinstance(source.get("source_hashes"), Mapping)
                        else ""
                    ),
                }
            )
        entry_payload = {
            "entry_index": index,
            "app_identifier": app_identifier,
            "schema_or_app_version": version,
            "event_type": event_type,
            "row_count": int(row.get("row_count") or 0),
            "known_schema_validated": bool(row.get("known_schema_validated")),
            "validation_status": optional_text(row.get("validation_status") or "candidate"),
            "linked_source_count": len(linked_sources),
            "release_gate_status": "validated-fixture-attached"
            if row.get("known_schema_validated")
            else "blocked-pending-known-answer-fixture",
        }
        schema_entries.append(
            {
                **entry_payload,
                "entry_hash": stable_mobile_sha256(entry_payload),
                "linked_source_refs": linked_sources[:25],
                "linked_source_refs_truncated": len(linked_sources) > 25,
                "source_viewer_locator": {
                    "viewer": "mobile-schema-version-review",
                    "app_identifier": app_identifier,
                    "schema_or_app_version": version,
                    "event_type": event_type,
                    "open_requires_known_answer_fixture": not row.get("known_schema_validated"),
                },
                "required_fixture_id": stable_mobile_sha256(
                    {
                        "app_identifier": app_identifier,
                        "schema_or_app_version": version,
                        "event_type": event_type,
                    }
                )[:16],
            }
        )
    manifest: dict[str, object] = {
        "manifest_version": "mobile-schema-version-manifest-v1",
        "item_number": 45,
        "batch_id": "commercial-uplift-041-045",
        "selected_track": "app-schema-version-registry-release-gates",
        "schema_entry_count": len(schema_entries),
        "schema_entry_cap": limit,
        "schema_entries_truncated": len(registry) > limit,
        "schema_entries": schema_entries,
        "source_row_count": len(source_rows),
        "known_answer_fixture_required": any(not row.get("known_schema_validated") for row in registry),
        "schema_migration_matrix_required": True,
        "release_gate_blocked": any(not row.get("known_schema_validated") for row in registry),
        "passed_validation_check_ids": [
            "mobile-schema-version-manifest-emitted",
            "schema-source-viewer-locators-built",
            "schema-release-gates-recorded",
        ],
        "failed_validation_check_ids": [
            "schema-version-registry-known-answer-not-attached",
            "schema-migration-matrix-not-attached",
            MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS[45],
        ],
        "commercial_blockers": [
            "schema-version-registry-known-answer-not-attached",
            "schema-migration-matrix-not-attached",
            MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS[45],
        ],
        "ready_for_court_report": False,
    }
    manifest["manifest_sha256"] = stable_mobile_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_mobile_schema_report_grade_validation_plan(
    *,
    registry: list[Mapping[str, object]],
    source_rows: list[Mapping[str, object]],
    schema_compatibility_profile: Mapping[str, object],
    schema_version_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    trusted_diff = trusted_diff or {}
    schema_profile_hash = stable_mobile_sha256(schema_compatibility_profile)
    schema_manifest_hash = optional_text(schema_version_manifest.get("manifest_sha256"))
    schema_entries = schema_version_manifest.get("schema_entries")
    if not isinstance(schema_entries, list):
        schema_entries = []
    locators_present = all(
        isinstance(entry, Mapping) and isinstance(entry.get("source_viewer_locator"), Mapping)
        for entry in schema_entries
    )
    fixture_ids_present = all(
        isinstance(entry, Mapping) and optional_text(entry.get("required_fixture_id"))
        for entry in schema_entries
    )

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
            "mobile-schema-version-registry-built",
            ready=bool(registry),
            evidence=f"schema_entry_count={len(registry)} source_row_count={len(source_rows)}",
            blocker_id="mobile-schema-version-registry-required",
            operator_action="Regenerate mobile correlation so app/schema version registry entries are present.",
        ),
        slot(
            "mobile-schema-compatibility-profile-emitted",
            ready=schema_compatibility_profile.get("profile_version") == "mobile-schema-compatibility-v1",
            evidence=f"schema_compatibility_profile_sha256={schema_profile_hash}",
            blocker_id="mobile-schema-compatibility-profile-required",
            operator_action="Regenerate mobile correlation so compatibility/release-gate profile is emitted.",
        ),
        slot(
            "mobile-schema-version-manifest-emitted",
            ready=bool(schema_manifest_hash),
            evidence=f"schema_version_manifest_sha256={schema_manifest_hash}",
            blocker_id="mobile-schema-version-manifest-required",
            operator_action="Generate the schema version manifest before release/report review.",
        ),
        slot(
            "mobile-schema-source-viewer-locators",
            ready=locators_present and bool(schema_entries),
            evidence=f"schema_entry_count={len(schema_entries)} locators_present={locators_present}",
            blocker_id="mobile-schema-source-viewer-locator-required",
            operator_action="Attach source viewer locators for every app/schema entry.",
        ),
        slot(
            "mobile-schema-release-gates-recorded",
            ready=bool(schema_version_manifest.get("release_gate_blocked")) or bool(schema_entries),
            evidence=f"release_gate_blocked={bool(schema_version_manifest.get('release_gate_blocked'))}",
            blocker_id="mobile-schema-release-gates-required",
            operator_action="Record release gates for every unvalidated app/schema combination.",
        ),
        slot(
            "mobile-schema-fixture-ids-emitted",
            ready=fixture_ids_present and bool(schema_entries),
            evidence=f"fixture_ids_present={fixture_ids_present} schema_entry_count={len(schema_entries)}",
            blocker_id="mobile-schema-fixture-id-required",
            operator_action="Generate stable fixture IDs so missing schema corpora are trackable.",
        ),
        slot(
            "mobile-schema-version-fixture-corpus",
            ready=False,
            evidence="schema_version_fixture_corpus_attached=false",
            blocker_id="mobile-schema-version-fixture-corpus-required",
            operator_action="Attach known-answer fixtures for every supported app/schema/event family.",
        ),
        slot(
            "mobile-schema-migration-matrix",
            ready=False,
            evidence="schema_migration_matrix_attached=false",
            blocker_id="mobile-schema-migration-matrix-required",
            operator_action="Attach schema migration behavior across app upgrades and DB version changes.",
        ),
        slot(
            "mobile-schema-trusted-migration-diff",
            ready=trusted_diff.get("status") == "pass",
            evidence=f"trusted_diff_status={trusted_diff.get('status', 'missing')}",
            blocker_id=MOBILE_CORRELATION_TRUSTED_DIFF_BLOCKERS[45],
            operator_action="Attach a passing trusted app-schema migration diff.",
        ),
        slot(
            "mobile-schema-release-policy-approval",
            ready=False,
            evidence="operator_release_policy_approved=false",
            blocker_id="mobile-schema-release-policy-approval-required",
            operator_action="Require an operator-approved release gate before marking a schema parser supported.",
        ),
        slot(
            "mobile-schema-upgrade-deleted-state-corpus",
            ready=False,
            evidence="upgrade_deleted_state_corpus_attached=false",
            blocker_id="mobile-schema-upgrade-deleted-state-corpus-required",
            operator_action="Validate deleted/edited/read-state semantics across schema upgrades.",
        ),
        slot(
            "mobile-schema-independent-review",
            ready=False,
            evidence="independent_review_signoff_present=false",
            blocker_id="mobile-schema-independent-review-required",
            operator_action="Attach independent reviewer signoff before release-safe schema wording.",
        ),
    ]
    blockers = sorted(
        {
            str(item.get("blocker_id"))
            for item in validation_slots
            if item.get("status") != "complete" and item.get("blocker_id")
        }
    )
    plan: dict[str, object] = {
        "profile_version": MOBILE_SCHEMA_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 45,
        "gap_id": "#45",
        "batch_id": "commercial-uplift-041-045",
        "selected_track": "app-schema-version-release-gate-report-validation",
        "schema_entry_count": len(registry),
        "source_row_count": len(source_rows),
        "schema_compatibility_profile_sha256": schema_profile_hash,
        "schema_version_manifest_sha256": schema_manifest_hash,
        "schema_manifest_entry_count": int(schema_version_manifest.get("schema_entry_count") or 0),
        "schema_unvalidated_entry_count": int(schema_compatibility_profile.get("unvalidated_entry_count") or 0),
        "release_gate_entry_count": int(schema_compatibility_profile.get("release_gate_entry_count") or 0),
        "release_gate_blocked": bool(schema_version_manifest.get("release_gate_blocked")),
        "known_answer_fixture_required": bool(schema_version_manifest.get("known_answer_fixture_required")),
        "schema_migration_matrix_required": bool(schema_version_manifest.get("schema_migration_matrix_required")),
        "trusted_diff_status": str(trusted_diff.get("status") or "missing"),
        "ready_slot_count": sum(1 for item in validation_slots if item.get("status") == "complete"),
        "blocking_slot_count": sum(1 for item in validation_slots if item.get("status") != "complete"),
        "validation_status": "report-validation-blocked" if blockers else "ready-for-report-review",
        "commercial_grade": False,
        "commercial_grade_ready": False,
        "validation_slots": validation_slots,
        "blockers": blockers,
        "commercial_grade_blockers": list(MOBILE_SCHEMA_REPORT_GRADE_BLOCKERS),
        "validation_commands": [
            "rapidtriage artifacts <mobile-export-root> --kind mobile-export --output rapidtriage-mobile-export.json",
            "rapidtriage cross-tool-validate --rapid-output rapidtriage-mobile-export.json --reference-output <trusted-schema-migration-fixture> --backlog-item 45 --json",
            "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-041-050-known-answer.json --limit 45 --json",
        ],
        "report_guidance": {
            "allowed_use": "mobile-app-schema-version-release-gate-pivot",
            "forbidden_claims": [
                "all app schemas are supported",
                "schema migration behavior is validated",
                "deleted/read-state semantics are release-safe",
                "parser compatibility is commercial-grade for unvalidated app versions",
            ],
            "required_disclaimer": (
                "Schema/version entries are release-gate candidates. Do not claim parser support for an app/version "
                "until fixture corpora, migration matrices, trusted diffs, release approval, upgrade/deleted-state "
                "tests, and independent review are attached."
            ),
        },
    }
    plan["validation_plan_sha256"] = stable_mobile_sha256(
        {key: value for key, value in plan.items() if key != "validation_plan_sha256"}
    )
    return plan
