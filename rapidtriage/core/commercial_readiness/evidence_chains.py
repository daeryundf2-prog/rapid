"""Outputs and trusted diffs each tracked control range must produce."""

from __future__ import annotations


def review_scale_surface_map() -> dict[str, dict[str, object]]:
    return {
        "76": {
            "component": "hash-cache",
            "primary_outputs": ["files.hash_cache_assessment", "api metadata hash assessment"],
            "trusted_manifest": "hash-cache-manifest",
        },
        "77": {
            "component": "duplicate-detection",
            "primary_outputs": [
                "files.duplicate_detection_assessment",
                "duplicate_content_groups",
                "duplicate_content_manifest",
            ],
            "trusted_manifest": "duplicate-file-manifest",
        },
        "78": {
            "component": "cursor-api",
            "primary_outputs": [
                "api pagination.cursor",
                "next_cursor",
                "previous_cursor",
                "pagination-cursor-manifest-v1",
                "page_window_id",
            ],
            "trusted_manifest": "pagination-cursor-manifest",
        },
        "79": {
            "component": "ui-virtualization",
            "primary_outputs": [
                "api pagination.ui_virtualization",
                "ui-virtualization-manifest-v1",
                "ui-virtualization-report-grade-validation-plan-v1",
                "web bounded row rendering notice",
                "web virtual row-window controls",
            ],
            "trusted_manifest": "ui-virtualization-manifest",
        },
        "80": {
            "component": "cancel-retry",
            "primary_outputs": [
                "run job cancellation_retry_assessment",
                "cancellation-retry-manifest-v1",
                "cancellation-retry-report-grade-validation-plan-v1",
                "retry_lineage_profile",
                "partial_output_policy",
                "job step operational_gap_ids",
            ],
            "trusted_manifest": "cancellation-retry-transition-manifest",
        },
    }


def validation_spine_evidence_chain() -> list[dict[str, object]]:
    return [
        {
            "item_number": 81,
            "component": "known-answer-validation",
            "produces": "known_answer_validation.datasets",
            "primary_outputs": [
                "known_answer_validation.datasets",
                "known_answer_validation.manifest_digest",
                "known_answer_validation.known_answer_report_grade_validation_plan_hash",
                "datasets[].dataset_hash",
                "datasets[].evidence_files[].sha256",
            ],
            "trusted_diff": "trusted-known-answer-manifest-diff",
        },
        {
            "item_number": 82,
            "component": "parser-fixture-corpus",
            "produces": "parser_fixture_corpus.areas",
            "primary_outputs": [
                "parser_fixture_corpus.areas",
                "parser_fixture_corpus.fixture_corpus_digest",
                "parser_fixture_corpus.fixture_corpus_report_grade_validation_plan_hash",
                "areas[].area_manifest_hash",
                "areas[].fixture_file_manifest[].sha256",
                "areas[].test_file_manifest[].sha256",
            ],
            "trusted_diff": "trusted-fixture-corpus-manifest-diff",
        },
        {
            "item_number": 83,
            "component": "fp-fn-risk-register",
            "produces": "parser_false_positive_false_negative_notes",
            "primary_outputs": [
                "parser_false_positive_false_negative_notes[].risk_note_hash",
                "parser_false_positive_false_negative_notes[].fp_fn_report_grade_validation_plan_hash",
                "parser_false_positive_false_negative_notes[].minimum_quantification_fields",
                "parser_false_positive_false_negative_notes[].reportability_boundary",
                "parser_fp_fn_risk_register_profile.register_digest",
            ],
            "trusted_diff": "trusted-fp-fn-risk-register-diff",
        },
        {
            "item_number": 84,
            "component": "independent-validation-report",
            "produces": "independent_validation_report.sha256",
            "primary_outputs": [
                "independent_validation_report.sha256",
                "independent_validation_report.independent_validation_manifest.report_manifest_hash",
                "independent_validation_report.independent_validation_report_grade_validation_plan_hash",
                "independent_validation_report.minimum_section_presence",
                "independent_validation_report.signoff_slots",
            ],
            "trusted_diff": "trusted-independent-validation-signoff-diff",
        },
        {
            "item_number": 85,
            "component": "validation-package",
            "produces": "rapidtriage-validation-artifacts.json",
            "primary_outputs": [
                "rapidtriage-validation-artifacts.json",
                "validation_package_manifest.package_manifest_hash",
                "validation_package_assessment.validation_package_report_grade_validation_plan_hash",
                "validation_package_manifest.artifact_hashes",
                "validation_package_manifest.reproduction_commands",
            ],
            "trusted_diff": "trusted-validation-package-manifest-diff",
        },
    ]


def forensic_integrity_evidence_chain() -> list[dict[str, object]]:
    return [
        {
            "item_number": 86,
            "component": "chain-of-custody",
            "produces": "case-db-report-export.custody_workflow",
            "primary_outputs": [
                "case-db-report-export.custody_workflow",
                "custody_workflow.custody_event_manifest.manifest_hash",
                "custody_workflow.custody_report_grade_validation_plan_hash",
                "custody_workflow.evidence_sources[].custody_row_hash",
                "custody_workflow.custody_events[].custody_row_hash",
            ],
            "trusted_diff": "trusted-custody-event-manifest-diff",
        },
        {
            "item_number": 87,
            "component": "acquisition-hash-workflow",
            "produces": "case-db-report-export.acquisition_hash_workflow",
            "primary_outputs": [
                "case-db-report-export.acquisition_hash_workflow",
                "acquisition_hash_workflow.acquisition_hash_manifest.manifest_hash",
                "acquisition_hash_workflow.acquisition_hash_report_grade_validation_plan_hash",
                "acquisition_hash_workflow.hashes[].acquisition_hash_row_hash",
                "acquisition_hash_workflow.acquisition_hash_manifest.algorithm_coverage",
            ],
            "trusted_diff": "trusted-acquisition-hash-manifest-diff",
        },
        {
            "item_number": 88,
            "component": "immutable-audit-log",
            "produces": "case-db-report-export.audit_integrity",
            "primary_outputs": [
                "case-db-report-export.audit_integrity",
                "audit_integrity.audit_hash_chain_manifest.manifest_hash",
                "audit_integrity.immutable_audit_report_grade_validation_plan_hash",
                "audit_integrity.events[].previous_event_hash",
                "audit_integrity.events[].event_hash",
                "audit_integrity.summary.head_hash",
            ],
            "trusted_diff": "trusted-audit-hash-chain-manifest-diff",
        },
        {
            "item_number": 89,
            "component": "report-reproducibility",
            "produces": "case-db-report-export.reproducibility",
            "primary_outputs": [
                "case-db-report-export.reproducibility",
                "reproducibility.stable_payload_sha256",
                "reproducibility.report_replay_manifest.manifest_hash",
                "reproducibility.report_reproducibility_report_grade_validation_plan_hash",
                "reproducibility.report_replay_manifest.item_row_hashes",
                "reproducibility.report_replay_manifest.citation_row_hashes",
            ],
            "trusted_diff": "trusted-report-replay-manifest-diff",
        },
        {
            "item_number": 90,
            "component": "report-item-provenance",
            "produces": "case-db-report-export.items[].provenance",
            "primary_outputs": [
                "case-db-report-export.items[].provenance",
                "items[].provenance.provenance_row_hash",
                "items[].provenance.provenance_manifest.manifest_hash",
                "items[].provenance.source_provenance_report_grade_validation_plan_hash",
                "items[].provenance.source_path",
                "items[].provenance.parser_version",
                "items[].provenance.record_offset",
            ],
            "trusted_diff": "trusted-report-provenance-manifest-diff",
        },
    ]


def report_quality_evidence_chain() -> list[dict[str, object]]:
    return [
        {
            "item_number": 91,
            "component": "parser-confidence-scoring",
            "produces": "case-db-report-export.items[].validation_assessment.parser_confidence",
            "primary_outputs": [
                "case-db-report-export.items[].validation_assessment",
                "items[].validation_assessment.parser_confidence",
                "items[].validation_assessment.confidence_band",
                "items[].validation_assessment.reportability_score",
                "items[].validation_assessment.parser_confidence_calibration_manifest.manifest_hash",
                "items[].validation_assessment.parser_confidence_report_grade_validation_plan_hash",
            ],
            "trusted_diff": "trusted-parser-confidence-calibration-diff",
        },
        {
            "item_number": 92,
            "component": "validation-warning-ux",
            "produces": "case-db-report-export.items[].validation_assessment.warnings",
            "primary_outputs": [
                "case-db-report-export.items[].validation_assessment.warnings",
                "items[].validation_assessment.warning_details",
                "items[].validation_assessment.warning_ux_badges",
                "items[].validation_assessment.validation_warning_checklist_manifest.manifest_hash",
                "items[].validation_assessment.validation_warning_report_grade_validation_plan_hash",
                "case-db-report-export.summary.validation_warning_count",
            ],
            "trusted_diff": "trusted-validation-warning-checklist-diff",
        },
        {
            "item_number": 93,
            "component": "legal-limitation-statements",
            "produces": "case-db-report-export.items[].legal_limitations_assessment",
            "primary_outputs": [
                "case-db-report-export.items[].legal_limitations",
                "items[].legal_limitations_assessment.limitation_details",
                "items[].legal_limitations_assessment.limitation_category_counts",
                "items[].legal_limitations_assessment.legal_limitation_manifest.manifest_hash",
                "items[].legal_limitations_assessment.legal_limitation_report_grade_validation_plan_hash",
            ],
            "trusted_diff": "trusted-legal-limitation-wording-diff",
        },
        {
            "item_number": 94,
            "component": "court-exhibit-package",
            "produces": "reviewer-bundle.exhibit_index",
            "primary_outputs": [
                "reviewer-bundle.rapidtriage-court-exhibit-index.json",
                "court_exhibit_index.exhibits[].exhibit_id",
                "court_exhibit_index.exhibits[].exhibit_row_hash",
                "court_exhibit_index.court_exhibit_manifest.selected_evidence_manifest_hash",
                "court_exhibit_index.court_exhibit_manifest.manifest_hash",
                "court_exhibit_index.court_exhibit_report_grade_validation_plan_hash",
                "court_exhibit_index.signing_slots.external_signature",
            ],
            "trusted_diff": "trusted-court-exhibit-manifest-diff",
        },
        {
            "item_number": 95,
            "component": "external-tool-version-capture",
            "produces": "validation-package.external_tool_versions",
            "primary_outputs": [
                "validation-package.external_tool_versions[]",
                "external_tool_versions[].command",
                "external_tool_versions[].version_output_sha256",
                "external_tool_versions[].tool_version_row_hash",
                "external_tool_version_assessment.external_tool_version_manifest.manifest_hash",
                "external_tool_version_assessment.external_tool_version_report_grade_validation_plan_hash",
                "external_tool_version_assessment.trusted_external_tool_version_diff",
            ],
            "trusted_diff": "trusted-external-tool-transcript-diff",
        },
    ]


def acquisition_quality_evidence_chain() -> list[dict[str, object]]:
    return [
        {
            "item_number": 96,
            "component": "write-blocker-acquisition-metadata",
            "produces": "case-db-report-export.acquisition_metadata",
            "primary_outputs": [
                "case-db-report-export.acquisition_metadata.records[]",
                "acquisition_metadata.records[].acquisition_metadata_row_hash",
                "acquisition_metadata.evidence_sources[].acquisition_evidence_source_row_hash",
                "acquisition_metadata.acquisition_metadata_handoff_manifest.manifest_hash",
                "acquisition_metadata.validation_assessment.ready_for_submission",
                "acquisition_metadata.acquisition_metadata_report_grade_validation_plan_hash",
                "acquisition_metadata.trusted_acquisition_metadata_diff",
            ],
            "trusted_diff": "trusted-acquisition-metadata-handoff-diff",
        },
        {
            "item_number": 97,
            "component": "timezone-normalization-validation",
            "produces": "case-db-report-export.timezone_validation",
            "primary_outputs": [
                "case-db-report-export.timezone_validation.summary.timezone_counts",
                "timezone_validation.samples[].timezone_sample_row_hash",
                "timezone_validation.timezone_normalization_manifest.manifest_hash",
                "timezone_validation.validation_assessment.normalized_utc_assumption",
                "timezone_validation.timezone_report_grade_validation_plan_hash",
                "timezone_validation.trusted_timezone_validation_diff",
            ],
            "trusted_diff": "trusted-timezone-normalization-matrix-diff",
        },
        {
            "item_number": 98,
            "component": "clock-skew-analysis",
            "produces": "case-db-report-export.clock_skew_analysis",
            "primary_outputs": [
                "case-db-report-export.clock_skew_analysis.summary.earliest_timestamp",
                "clock_skew_analysis.summary.latest_timestamp",
                "clock_skew_analysis.warnings[].clock_skew_warning_row_hash",
                "clock_skew_analysis.clock_skew_baseline_manifest.manifest_hash",
                "clock_skew_analysis.validation_assessment.baseline_required",
                "clock_skew_analysis.clock_skew_report_grade_validation_plan_hash",
                "clock_skew_analysis.trusted_clock_skew_diff",
            ],
            "trusted_diff": "trusted-clock-skew-baseline-diff",
        },
        {
            "item_number": 99,
            "component": "evidence-contamination-warning",
            "produces": "case-db-report-export.contamination_warnings",
            "primary_outputs": [
                "case-db-report-export.contamination_warnings.warnings[]",
                "contamination_warnings.warnings[].contamination_warning_row_hash",
                "contamination_warnings.contamination_checklist_manifest.manifest_hash",
                "contamination_warnings.validation_assessment.checks[]",
                "contamination_warnings.contamination_report_grade_validation_plan_hash",
                "contamination_warnings.trusted_contamination_warning_diff",
            ],
            "trusted_diff": "trusted-contamination-checklist-diff",
        },
        {
            "item_number": 100,
            "component": "tamper-evident-audit-bundle",
            "produces": "reviewer-bundle.rapidtriage-tamper-evident-audit-bundle.json",
            "primary_outputs": [
                "reviewer-bundle.rapidtriage-tamper-evident-audit-bundle.json",
                "tamper_evident_audit_bundle.entries[].entry_hash",
                "tamper_evident_audit_bundle.summary.head_hash",
                "tamper_evident_audit_bundle.tamper_evident_manifest.manifest_hash",
                "tamper_evident_audit_bundle.signing_slots.external_signature",
                "tamper_evident_audit_bundle.tamper_evident_report_grade_validation_plan_hash",
            ],
            "trusted_diff": "trusted-tamper-signature-attestation-diff",
        },
    ]


def release_operations_evidence_chain() -> list[dict[str, object]]:
    return [
        {
            "item_number": 101,
            "component": "windows-signed-installer",
            "produces": "release-manifest.package_readiness.windows_signed_installer",
            "primary_outputs": [
                "release-manifest.package_readiness.windows_signed_installer",
                "windows_signed_installer.windows_signing_evidence_manifest.manifest_hash",
                "windows_signed_installer.windows_signing_report_grade_validation_plan_hash",
                "windows_signed_installer.signing_slots.signature_log",
                "windows_signed_installer.signing_slots.timestamp_authority",
                "windows_signed_installer.signing_slots.fresh_windows_smoke",
                "windows_signed_installer.trusted_windows_signing_diff",
                "packaging-plan.platform_packages.windows",
            ],
            "trusted_diff": "trusted-windows-signing-evidence-diff",
        },
        {
            "item_number": 102,
            "component": "macos-notarized-package",
            "produces": "release-manifest.package_readiness.macos_notarized_package",
            "primary_outputs": [
                "release-manifest.package_readiness.macos_notarized_package",
                "macos_notarized_package.macos_notarization_evidence_manifest.manifest_hash",
                "macos_notarized_package.macos_notarization_report_grade_validation_plan_hash",
                "macos_notarized_package.notarization_slots.codesign_verification",
                "macos_notarized_package.notarization_slots.notarytool_submission",
                "macos_notarized_package.notarization_slots.gatekeeper_assessment",
                "macos_notarized_package.trusted_macos_notarization_diff",
                "packaging-plan.platform_packages.macos",
            ],
            "trusted_diff": "trusted-macos-notarization-evidence-diff",
        },
        {
            "item_number": 103,
            "component": "linux-package",
            "produces": "release-manifest.package_readiness.linux_package",
            "primary_outputs": [
                "release-manifest.package_readiness.linux_package",
                "linux_package.linux_package_evidence_manifest.manifest_hash",
                "linux_package.linux_package_report_grade_validation_plan_hash",
                "linux_package.package_evidence_slots.deb_build_log",
                "linux_package.package_evidence_slots.rpm_build_log",
                "linux_package.package_evidence_slots.appimage_build_log",
                "linux_package.package_evidence_slots.install_uninstall_smoke",
                "linux_package.trusted_linux_package_diff",
                "packaging-plan.platform_packages.linux",
            ],
            "trusted_diff": "trusted-linux-package-smoke-diff",
        },
        {
            "item_number": 104,
            "component": "auto-update-channel",
            "produces": "update-manifest.json",
            "primary_outputs": [
                "update-manifest.json",
                "update-manifest.auto_update_evidence_manifest.manifest_hash",
                "update-manifest.auto_update_report_grade_validation_plan_hash",
                "update-manifest.update_evidence_slots.signed_manifest",
                "update-manifest.update_evidence_slots.hosted_channel",
                "update-manifest.update_evidence_slots.rollback_test",
                "release-manifest.package_readiness.auto_update_channel",
            ],
            "trusted_diff": "trusted-auto-update-channel-diff",
        },
        {
            "item_number": 105,
            "component": "local-crash-reporting",
            "produces": "crash-report.json",
            "primary_outputs": [
                "crash-report.json",
                "crash-report.crash_export_evidence_manifest.manifest_hash",
                "crash-report.crash_report_grade_validation_plan_hash",
                "crash-report.export_evidence_slots.operator_export_ui_smoke",
                "crash-report.export_evidence_slots.redaction_checklist",
                "crash-report.export_evidence_slots.enterprise_no_upload_review",
                "crash-report.trusted_crash_report_diff",
            ],
            "trusted_diff": "trusted-crash-redaction-export-diff",
        },
    ]


def enterprise_governance_evidence_chain() -> list[dict[str, object]]:
    return [
        {
            "item_number": 106,
            "component": "telemetry-free-local-only-mode",
            "produces": "enterprise-policy.telemetry",
            "primary_outputs": [
                "enterprise-policy.telemetry",
                "enterprise-policy.telemetry.local_only_evidence_manifest.manifest_hash",
                "enterprise-policy.telemetry.local_only_report_grade_validation_plan_hash",
                "enterprise-policy.telemetry.local_only_evidence_slots.network_egress_smoke",
                "enterprise-policy.telemetry.local_only_evidence_slots.remote_bind_auth_smoke",
                "enterprise-policy.network",
            ],
            "trusted_diff": "trusted-local-only-deployment-policy-diff",
        },
        {
            "item_number": 107,
            "component": "license-activation-policy",
            "produces": "enterprise-policy.license_activation",
            "primary_outputs": [
                "enterprise-policy.license_activation",
                "enterprise-policy.license_activation.license_evidence_manifest.manifest_hash",
                "enterprise-policy.license_activation.license_report_grade_validation_plan_hash",
                "enterprise-policy.license_activation.license_evidence_slots.license_authority_review",
                "enterprise-policy.license_activation.license_evidence_slots.offline_activation_smoke",
            ],
            "trusted_diff": "trusted-license-authority-diff",
        },
        {
            "item_number": 108,
            "component": "role-based-access-control",
            "produces": "enterprise-policy.rbac",
            "primary_outputs": [
                "enterprise-policy.rbac",
                "enterprise-policy.rbac.rbac_evidence_manifest.manifest_hash",
                "enterprise-policy.rbac.rbac_report_grade_validation_plan_hash",
                "enterprise-policy.rbac.rbac_evidence_slots.per_action_enforcement_test",
                "enterprise-policy.rbac.rbac_evidence_slots.export_control_review",
            ],
            "trusted_diff": "trusted-rbac-enforcement-diff",
        },
        {
            "item_number": 109,
            "component": "multi-user-case-server",
            "produces": "enterprise-policy.multi_user_case_server",
            "primary_outputs": [
                "enterprise-policy.multi_user_case_server",
                "enterprise-policy.multi_user_case_server.multi_user_evidence_manifest.manifest_hash",
                "enterprise-policy.multi_user_case_server.multi_user_report_grade_validation_plan_hash",
                "enterprise-policy.multi_user_case_server.multi_user_evidence_slots.architecture_security_review",
                "enterprise-policy.multi_user_case_server.multi_user_evidence_slots.locking_conflict_test",
            ],
            "trusted_diff": "trusted-multi-user-server-review-diff",
        },
        {
            "item_number": 110,
            "component": "collaboration-audit-trail",
            "produces": "enterprise-policy.collaboration_audit_trail",
            "primary_outputs": [
                "enterprise-policy.collaboration_audit_trail",
                "enterprise-policy.collaboration_audit_trail.collaboration_audit_evidence_manifest.manifest_hash",
                "enterprise-policy.collaboration_audit_trail.collaboration_audit_report_grade_validation_plan_hash",
                "enterprise-policy.collaboration_audit_trail.collaboration_audit_evidence_slots.audit_append_only_review",
                "enterprise-policy.collaboration_audit_trail.collaboration_audit_evidence_slots.identity_attribution_review",
            ],
            "trusted_diff": "trusted-collaboration-audit-diff",
        },
    ]


def operations_continuity_evidence_chain() -> list[dict[str, object]]:
    return [
        {
            "item_number": 111,
            "component": "backup-restore-migration",
            "produces": "case-backup/case-restore payloads",
            "primary_outputs": [
                "case-backup/case-restore payloads",
                "case-backup.backup_restore_evidence_manifest.manifest_hash",
                "case-restore.backup_restore_evidence_manifest.manifest_hash",
                "case-backup.backup_restore_report_grade_validation_plan_hash",
                "case-restore.backup_restore_report_grade_validation_plan_hash",
                "case-restore.rehearsal_evidence_slots.restore_drill_log",
                "case-backup.migration_readiness",
            ],
            "trusted_diff": "trusted-backup-restore-rehearsal-diff",
        },
        {
            "item_number": 112,
            "component": "release-notes-changelog-discipline",
            "produces": "release-manifest.package_readiness.operations_documents",
            "primary_outputs": [
                "release-manifest.package_readiness.operations_documents",
                "operations_documents.document_evidence_manifests.112.manifest_hash",
                "operations_documents.document_report_grade_validation_plan_hashes.112",
                "operations_documents.document_evidence_slots.112.ci_changelog_gate",
            ],
            "trusted_diff": "trusted-release-notes-ci-gate-diff",
        },
        {
            "item_number": 113,
            "component": "lts-hotfix-policy",
            "produces": "docs/rapidtriage-lts-hotfix-policy.md",
            "primary_outputs": [
                "docs/rapidtriage-lts-hotfix-policy.md",
                "operations_documents.document_evidence_manifests.113.manifest_hash",
                "operations_documents.document_report_grade_validation_plan_hashes.113",
                "operations_documents.document_evidence_slots.113.maintained_branch_proof",
            ],
            "trusted_diff": "trusted-lts-hotfix-policy-diff",
        },
        {
            "item_number": 114,
            "component": "support-sla-documentation",
            "produces": "docs/rapidtriage-support-sla.md",
            "primary_outputs": [
                "docs/rapidtriage-support-sla.md",
                "operations_documents.document_evidence_manifests.114.manifest_hash",
                "operations_documents.document_report_grade_validation_plan_hashes.114",
                "operations_documents.document_evidence_slots.114.staffed_support_attestation",
            ],
            "trusted_diff": "trusted-support-desk-sla-diff",
        },
        {
            "item_number": 115,
            "component": "training-curriculum",
            "produces": "docs/rapidtriage-training-curriculum.md",
            "primary_outputs": [
                "docs/rapidtriage-training-curriculum.md",
                "operations_documents.document_evidence_manifests.115.manifest_hash",
                "operations_documents.document_report_grade_validation_plan_hashes.115",
                "operations_documents.document_evidence_slots.115.training_delivery_log",
            ],
            "trusted_diff": "trusted-training-delivery-diff",
        },
    ]


def final_delivery_evidence_chain() -> list[dict[str, object]]:
    return [
        {
            "item_number": 116,
            "component": "analyst-quickstart-lab",
            "produces": "docs/rapidtriage-training-curriculum.md quickstart lab section",
            "primary_outputs": [
                "docs/rapidtriage-training-curriculum.md quickstart lab section",
                "operations_documents.document_evidence_manifests.116.manifest_hash",
                "operations_documents.document_report_grade_validation_plan_hashes.116",
                "operations_documents.document_evidence_slots.116.quickstart_lab_run_log",
            ],
            "trusted_diff": "trusted-quickstart-lab-run-diff",
        },
        {
            "item_number": 117,
            "component": "admin-deployment-guide",
            "produces": "docs/rapidtriage-admin-deployment-guide.md",
            "primary_outputs": [
                "docs/rapidtriage-admin-deployment-guide.md",
                "operations_documents.document_evidence_manifests.117.manifest_hash",
                "operations_documents.document_report_grade_validation_plan_hashes.117",
                "operations_documents.document_evidence_slots.117.fresh_deployment_proof",
            ],
            "trusted_diff": "trusted-admin-deployment-proof-diff",
        },
        {
            "item_number": 118,
            "component": "security-hardening-review",
            "produces": "enterprise-policy.security_hardening",
            "primary_outputs": [
                "enterprise-policy.security_hardening",
                "enterprise-policy.security_hardening.security_hardening_report_grade_validation_plan_hash",
                "operations_documents.document_evidence_manifests.118.manifest_hash",
                "operations_documents.document_evidence_slots.118.independent_appsec_review",
            ],
            "trusted_diff": "trusted-security-hardening-review-diff",
        },
        {
            "item_number": 119,
            "component": "malicious-evidence-sandboxing",
            "produces": "enterprise-policy.security_hardening.trusted_malicious_sandbox_diff",
            "primary_outputs": [
                "enterprise-policy.security_hardening.trusted_malicious_sandbox_diff",
                "enterprise-policy.security_hardening.malicious_sandbox_report_grade_validation_plan_hash",
                "operations_documents.document_evidence_manifests.119.manifest_hash",
                "operations_documents.document_evidence_slots.119.malicious_corpus_validation",
            ],
            "trusted_diff": "trusted-malicious-evidence-sandbox-diff",
        },
        {
            "item_number": 120,
            "component": "dependency-vulnerability-monitoring",
            "produces": "dependency-monitoring.json",
            "primary_outputs": [
                "dependency-monitoring.json",
                "dependency-monitoring.json.dependency_report_grade_validation_plan_hash",
                "operations_documents.document_evidence_manifests.120.manifest_hash",
                "operations_documents.document_evidence_slots.120.scheduled_ci_advisory_scan",
            ],
            "trusted_diff": "trusted-dependency-advisory-sbom-diff",
        },
    ]
