"""Validation matrix, uplift evidence, accuracy gates and review profiles for Android rows."""

from __future__ import annotations

from collections.abc import Mapping

from ...core.forensic_accuracy import build_accuracy_gate
from ..review import build_forensic_review
from .constants import (
    ANDROID_QC_PREP_CONTRACT,
    ANDROID_QC_PREP_ITEM_NUMBER,
    ANDROID_REPORT_GRADE_BLOCKERS,
    ANDROID_TRUSTED_DIFF_BLOCKERS,
    APK_STRING_SCAN_LIMIT,
    FUNCTIONAL_EXPANSION_BATCH_ID,
    MAX_APP_DATA_FILES,
)


def android_validation_matrix(checks: dict[str, object]) -> list[dict[str, object]]:
    return [
        {
            "id": "source-readable",
            "label": "APK/export source is readable and hashed",
            "passed": bool(checks.get("valid_zip", True) or checks.get("source_hash_present")),
            "severity": "critical",
        },
        {
            "id": "manifest-or-package-context",
            "label": "Package or manifest context is available",
            "passed": bool(checks.get("manifest_decoded") or checks.get("package_present") or checks.get("package_inferred_from_path")),
            "severity": "high",
        },
        {
            "id": "payload-inventory",
            "label": "Executable/app-data payload is inventoried",
            "passed": bool(checks.get("dex_present") or checks.get("file_payload_parsed") is False),
            "severity": "medium",
        },
        {
            "id": "signature-and-binary-manifest",
            "label": "Binary manifest and signature/certificate chain are validated",
            "passed": bool(checks.get("binary_manifest_decoder_available")) and bool(checks.get("certificate_entry_present")),
            "severity": "critical",
        },
        {
            "id": "app-data-report-grade",
            "label": "App databases, encrypted stores, and deleted records are decoded with known-answer validation",
            "passed": bool(checks.get("app_specific_database_decoded")) and bool(checks.get("commercial_validation_corpus")),
            "severity": "critical",
        },
    ]


def android_commercial_uplift_evidence(details: dict[str, object], *, gap_ids: list[int]) -> dict[str, object]:
    checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), dict) else {}
    matrix = details.get("android_validation_matrix")
    if not isinstance(matrix, list):
        matrix = android_validation_matrix(checks)
    hashes = details.get("hashes") if isinstance(details.get("hashes"), dict) else {}
    objectives = {
        29: "Expose Android backup/app-data package attribution, source hashing, category risk flags, and encrypted-store/app-schema blockers.",
        30: "Expose Android APK package metadata, permission/component inventory, DEX/native string pivots, and signature/binary-manifest blockers.",
    }
    passed_validation_matrix_ids = [
        str(item.get("id")) for item in matrix if isinstance(item, dict) and item.get("passed")
    ]
    failed_validation_matrix_ids = [
        str(item.get("id")) for item in matrix if isinstance(item, dict) and not item.get("passed")
    ]
    trusted_diff = (
        details.get("android_trusted_diff")
        if isinstance(details.get("android_trusted_diff"), dict)
        else {"status": "not-attached", "commercial_grade_evidence": False}
    )
    android_manifest = details.get("android_parser_manifest") if isinstance(details.get("android_parser_manifest"), dict) else {}
    app_data_deep_manifest = (
        details.get("android_app_data_deep_parser_manifest")
        if isinstance(details.get("android_app_data_deep_parser_manifest"), dict)
        else {}
    )
    apk_deep_manifest = (
        details.get("android_apk_deep_analysis_manifest")
        if isinstance(details.get("android_apk_deep_analysis_manifest"), dict)
        else {}
    )
    apk_validation_plan = (
        details.get("android_apk_report_grade_validation_plan")
        if isinstance(details.get("android_apk_report_grade_validation_plan"), dict)
        else {}
    )
    app_data_validation_plan = (
        details.get("android_app_data_report_grade_validation_plan")
        if isinstance(details.get("android_app_data_report_grade_validation_plan"), dict)
        else {}
    )
    return {
        "batch_id": "commercial-uplift-026-030",
        "item_numbers": sorted(gap_ids),
        "qc_prep_item_numbers": [ANDROID_QC_PREP_ITEM_NUMBER],
        "qc_prep_contracts": [dict(ANDROID_QC_PREP_CONTRACT)],
        "implementation_track": "android-app-and-backup-validation",
        "objective": " ".join(objectives[number] for number in sorted(gap_ids) if number in objectives),
        "reportability_decision": android_reportability_decision(
            details,
            gap_ids=sorted(gap_ids),
            checks=checks,
            failed_validation_matrix_ids=failed_validation_matrix_ids,
            trusted_diff=trusted_diff,
        ),
        "android_trusted_diff": trusted_diff,
        "functional_priority_profiles": android_functional_expansion_profiles(
            details,
            gap_ids=sorted(gap_ids),
            checks=checks,
            hashes=hashes,
            trusted_diff=trusted_diff,
        ),
        "source_refs": [
            f"source_path:{details.get('source_path', '')}",
            f"source_format:{details.get('source_format', '')}",
            f"package:{details.get('package', '')}",
            f"source_sha256:{hashes.get('sha256', '')}",
        ],
        "passed_validation_matrix_ids": passed_validation_matrix_ids,
        "failed_validation_matrix_ids": failed_validation_matrix_ids,
        "commercial_blockers": list(ANDROID_REPORT_GRADE_BLOCKERS),
        "large_data_controls": {
            "apk_string_scan_limit": APK_STRING_SCAN_LIMIT,
            "max_app_data_files": MAX_APP_DATA_FILES,
            "source_size": int(details.get("source_size") or 0),
            "dex_count": int(details.get("dex_count") or 0),
            "native_library_count": int(details.get("native_library_count") or 0),
            "apk_profile_present": isinstance(details.get("apk_analysis_profile"), dict),
            "android_app_data_profile_present": isinstance(details.get("android_app_data_profile"), dict),
            "android_parser_manifest_hash": str(android_manifest.get("manifest_sha256") or ""),
            "android_source_locator_present": isinstance(android_manifest.get("source_viewer_locator"), dict),
            "android_app_data_deep_parser_manifest_hash": str(app_data_deep_manifest.get("manifest_sha256") or ""),
            "android_app_data_deep_parser_source_locator_present": isinstance(
                app_data_deep_manifest.get("source_viewer_locator"), dict
            ),
            "android_app_data_report_grade_validation_plan_hash": str(
                app_data_validation_plan.get("manifest_sha256") or ""
            ),
            "android_app_data_report_grade_validation_ready_slot_count": int(
                app_data_validation_plan.get("ready_slot_count") or 0
            ),
            "android_app_data_report_grade_validation_blocking_slot_count": int(
                app_data_validation_plan.get("blocking_slot_count") or 0
            ),
            "android_apk_deep_analysis_manifest_hash": str(apk_deep_manifest.get("manifest_sha256") or ""),
            "android_apk_deep_analysis_source_locator_present": isinstance(
                apk_deep_manifest.get("source_viewer_locator"), dict
            ),
            "android_apk_report_grade_validation_plan_hash": str(apk_validation_plan.get("manifest_sha256") or ""),
            "android_apk_report_grade_validation_ready_slot_count": int(apk_validation_plan.get("ready_slot_count") or 0),
            "android_apk_report_grade_validation_blocking_slot_count": int(
                apk_validation_plan.get("blocking_slot_count") or 0
            ),
            "secret_values_extracted": bool(checks.get("secret_values_extracted")),
            "known_answer_android_corpus_required": True,
        },
        "next_internal_step": "Add binary AndroidManifest decoding, signature-chain verification, app-specific schema decoders, and Android known-answer validation.",
        "external_evidence_required": True,
    }


def android_functional_expansion_profiles(
    details: dict[str, object],
    *,
    gap_ids: list[int],
    checks: dict[str, object],
    hashes: dict[str, object],
    trusted_diff: dict[str, object],
) -> list[dict[str, object]]:
    android_manifest = details.get("android_parser_manifest") if isinstance(details.get("android_parser_manifest"), dict) else {}
    app_data_deep_manifest = (
        details.get("android_app_data_deep_parser_manifest")
        if isinstance(details.get("android_app_data_deep_parser_manifest"), dict)
        else {}
    )
    apk_deep_manifest = (
        details.get("android_apk_deep_analysis_manifest")
        if isinstance(details.get("android_apk_deep_analysis_manifest"), dict)
        else {}
    )
    apk_validation_plan = (
        details.get("android_apk_report_grade_validation_plan")
        if isinstance(details.get("android_apk_report_grade_validation_plan"), dict)
        else {}
    )
    app_data_validation_plan = (
        details.get("android_app_data_report_grade_validation_plan")
        if isinstance(details.get("android_app_data_report_grade_validation_plan"), dict)
        else {}
    )
    profiles = [
        {
            "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
            "item_number": 52,
            "implementation_track": "mobile-vendor-export-import",
            "status": "usable-internal-triage-not-commercial-grade",
            "source_tool": "android-apk-app-data",
            "source_format": str(details.get("source_format") or ""),
            "source_index": int(details.get("source_index") or 0),
            "source_sha256": str(hashes.get("sha256") or ""),
            "implemented_controls": {
                "source_hash_preserved": bool(hashes.get("sha256")),
                "source_row_identity_preserved": bool(details.get("source_path")),
                "vendor_export_settings_verified": False,
                "schema_version_registry_present": bool(details.get("package") or details.get("data_category")),
                "android_parser_manifest_hash": str(android_manifest.get("manifest_sha256") or ""),
                "android_parser_manifest_emitted": bool(android_manifest),
                "source_viewer_locator_emitted": isinstance(android_manifest.get("source_viewer_locator"), dict),
            },
            "trusted_diff_status": str(trusted_diff.get("status") or "not-attached"),
            "failed_validation_check_ids": [
                "vendor-export-settings-not-verified",
                "vendor-schema-not-validated",
                "trusted-vendor-export-diff-required",
            ],
            "ready_for_court_report": False,
        }
    ]
    if any(number in gap_ids for number in (29, 30)):
        profiles.append(
            {
                "batch_id": FUNCTIONAL_EXPANSION_BATCH_ID,
                "item_number": 54,
                "qc_prep_item_numbers": [ANDROID_QC_PREP_ITEM_NUMBER],
                "qc_prep_contracts": [dict(ANDROID_QC_PREP_CONTRACT)],
                "implementation_track": "android-backup-app-data-parser",
                "status": "usable-internal-inventory-not-app-specific-commercial-grade",
                "package": str(details.get("package") or ""),
                "data_category": str(details.get("data_category") or ""),
                "implemented_controls": {
                    "sms_call_contact_browser_media_app_db_inventory": True,
                    "package_path_attribution": bool(details.get("package") or details.get("source_path")),
                    "apk_manifest_permission_inventory": True,
                    "secret_values_extracted": bool(checks.get("secret_values_extracted")),
                    "encrypted_store_limitation_recorded": True,
                    "android_parser_manifest_hash": str(android_manifest.get("manifest_sha256") or ""),
                    "android_parser_manifest_emitted": bool(android_manifest),
                    "android_app_data_deep_parser_manifest_hash": str(
                        app_data_deep_manifest.get("manifest_sha256") or ""
                    ),
                    "android_app_data_deep_parser_manifest_emitted": bool(app_data_deep_manifest),
                    "android_app_data_report_grade_validation_plan_hash": str(
                        app_data_validation_plan.get("manifest_sha256") or ""
                    ),
                    "android_app_data_report_grade_validation_plan_emitted": bool(app_data_validation_plan),
                    "android_apk_deep_analysis_manifest_hash": str(apk_deep_manifest.get("manifest_sha256") or ""),
                    "android_apk_deep_analysis_manifest_emitted": bool(apk_deep_manifest),
                    "android_apk_report_grade_validation_plan_hash": str(
                        apk_validation_plan.get("manifest_sha256") or ""
                    ),
                    "android_apk_report_grade_validation_plan_emitted": bool(apk_validation_plan),
                    "source_viewer_locator_emitted": isinstance(android_manifest.get("source_viewer_locator"), dict),
                },
                "failed_validation_check_ids": [
                    check
                    for check, failed in {
                        "android-backup-payload-not-natively-decoded": not checks.get("android_backup_payload_decoded"),
                        "app-specific-schema-not-validated": not checks.get("app_schema_validated"),
                        "android-parser-manifest-not-emitted": not android_manifest,
                        "android-app-data-deep-parser-manifest-not-emitted": 29 in gap_ids
                        and not app_data_deep_manifest,
                        "android-app-data-report-grade-validation-plan-not-emitted": 29 in gap_ids
                        and not app_data_validation_plan,
                        "android-apk-deep-analysis-manifest-not-emitted": 30 in gap_ids and not apk_deep_manifest,
                        "android-apk-report-grade-validation-plan-not-emitted": 30 in gap_ids
                        and not apk_validation_plan,
                        "deleted-record-known-answer-corpus-required": not checks.get("commercial_validation_corpus"),
                    }.items()
                    if failed
                ],
                "passed_validation_check_ids": [
                    check
                    for check, passed in {
                        "android-parser-manifest-emitted": bool(android_manifest),
                        "android-source-locator-emitted": isinstance(android_manifest.get("source_viewer_locator"), dict),
                        "android-app-data-deep-parser-manifest-emitted": bool(app_data_deep_manifest),
                        "android-app-data-report-grade-validation-plan-emitted": bool(app_data_validation_plan),
                        "android-apk-deep-analysis-manifest-emitted": bool(apk_deep_manifest),
                        "android-apk-report-grade-validation-plan-emitted": bool(apk_validation_plan),
                        "android-secret-boundary-recorded": not checks.get("secret_values_extracted"),
                    }.items()
                    if passed
                ],
                "ready_for_court_report": False,
            }
        )
    return profiles


def android_reportability_decision(
    details: dict[str, object],
    *,
    gap_ids: list[int],
    checks: dict[str, object],
    failed_validation_matrix_ids: list[str],
    trusted_diff: dict[str, object] | None = None,
) -> dict[str, object]:
    blockers = set(ANDROID_REPORT_GRADE_BLOCKERS)
    if "signature-and-binary-manifest" in failed_validation_matrix_ids:
        blockers.add("binary-manifest-or-signature-not-validated")
    if "app-data-report-grade" in failed_validation_matrix_ids:
        blockers.add("app-data-schema-or-deleted-record-validation-missing")
    if not checks.get("commercial_validation_corpus"):
        blockers.add("known-answer-android-corpus-not-attached")
    if not checks.get("binary_manifest_decoder_available"):
        blockers.add("binary-android-manifest-decoder-not-available")
    if not checks.get("secret_values_extracted", False):
        blockers.add("secret-values-not-extracted-in-inventory-mode")
    if not trusted_diff or trusted_diff.get("status") != "pass":
        for number in gap_ids:
            blocker = ANDROID_TRUSTED_DIFF_BLOCKERS.get(number)
            if blocker:
                blockers.add(blocker)
    primary = gap_ids[0] if gap_ids else 30
    return {
        "profile_version": "android-reportability-decision-v1",
        "commercial_gap_ids": [f"#{number}" for number in gap_ids],
        "qc_prep_item_numbers": [ANDROID_QC_PREP_ITEM_NUMBER],
        "qc_prep_contracts": [dict(ANDROID_QC_PREP_CONTRACT)],
        "decision": (
            "do-not-report-android-app-data-as-decoded-content"
            if primary == 29
            else "do-not-report-android-apk-as-malware-or-signature-validated"
        ),
        "allowed_use": (
            "android-app-data-inventory-triage-pivot"
            if primary == 29
            else "android-apk-risk-inventory-triage-pivot"
        ),
        "blockers": sorted(blockers),
        "failed_validation_matrix_ids": list(failed_validation_matrix_ids),
        "package": str(details.get("package") or ""),
        "source_format": str(details.get("source_format") or ""),
        "secret_values_redacted_by_default": not bool(checks.get("secret_values_extracted")),
        "ready_for_court_report": False,
        "required_before_report": [
            "validate binary AndroidManifest parsing and package identity against known-good APKs",
            "verify signature/certificate chain and signing lineage with trusted Android tooling",
            "decode app-specific databases with schema-version fixtures before claiming content",
            "validate malware or behavior conclusions with dedicated mobile/malware-analysis tooling",
        ],
    }


def android_report_grade_assessment(gap_ids: list[str]) -> dict[str, object]:
    return {
        "status": "validation-required",
        "commercial_gap_ids": list(gap_ids),
        "blockers": list(ANDROID_REPORT_GRADE_BLOCKERS),
        "ready_for_court_report": False,
        "recommended_validation": [
            "Validate APK/app-data findings with Android-specific mobile forensic or malware-analysis tooling.",
            "Preserve acquisition/export logs, package source, signature data, and app version context before reporting.",
        ],
    }


def android_core_accuracy_gates(number: int, details: dict[str, object]) -> list[dict[str, object]]:
    evidence_refs = [
        f"source_path:{details.get('source_path', '')}",
        f"package:{details.get('package', '')}",
        f"source_format:{details.get('source_format', '')}",
    ]
    hashes = details.get("hashes") if isinstance(details.get("hashes"), dict) else {}
    if hashes.get("sha256"):
        evidence_refs.append(f"source_sha256:{hashes['sha256']}")
    android_manifest = details.get("android_parser_manifest") if isinstance(details.get("android_parser_manifest"), dict) else {}
    if android_manifest.get("manifest_sha256"):
        evidence_refs.append(f"android_parser_manifest_sha256:{android_manifest['manifest_sha256']}")
    app_data_deep_manifest = (
        details.get("android_app_data_deep_parser_manifest")
        if isinstance(details.get("android_app_data_deep_parser_manifest"), dict)
        else {}
    )
    if app_data_deep_manifest.get("manifest_sha256"):
        evidence_refs.append(
            f"android_app_data_deep_parser_manifest_sha256:{app_data_deep_manifest['manifest_sha256']}"
        )
    app_data_validation_plan = (
        details.get("android_app_data_report_grade_validation_plan")
        if isinstance(details.get("android_app_data_report_grade_validation_plan"), dict)
        else {}
    )
    if app_data_validation_plan.get("manifest_sha256"):
        evidence_refs.append(
            f"android_app_data_report_grade_validation_plan_sha256:{app_data_validation_plan['manifest_sha256']}"
        )
    apk_deep_manifest = (
        details.get("android_apk_deep_analysis_manifest")
        if isinstance(details.get("android_apk_deep_analysis_manifest"), dict)
        else {}
    )
    if apk_deep_manifest.get("manifest_sha256"):
        evidence_refs.append(f"android_apk_deep_analysis_manifest_sha256:{apk_deep_manifest['manifest_sha256']}")
    apk_validation_plan = (
        details.get("android_apk_report_grade_validation_plan")
        if isinstance(details.get("android_apk_report_grade_validation_plan"), dict)
        else {}
    )
    if apk_validation_plan.get("manifest_sha256"):
        evidence_refs.append(
            f"android_apk_report_grade_validation_plan_sha256:{apk_validation_plan['manifest_sha256']}"
        )
    validation = details.get("validation_checks") if isinstance(details.get("validation_checks"), dict) else {}
    risk_flags = details.get("risk_flags") if isinstance(details.get("risk_flags"), list) else []
    trusted_diff = details.get("android_trusted_diff") if isinstance(details.get("android_trusted_diff"), dict) else {}
    satisfied: list[str] = []
    if number == 29:
        if details.get("package") and details.get("source_path"):
            satisfied.append("package/path attribution")
        if any(flag in risk_flags for flag in ("communication-store-candidate", "android-app-data-database")):
            satisfied.append("SMS/call/contact row validation")
        if any(flag in risk_flags for flag in ("browser-store-candidate", "media-store-candidate")):
            satisfied.append("browser/media source linkage")
        if not validation.get("secret_values_extracted") and details.get("commercial_grade_blockers"):
            satisfied.append("encrypted-store limitation")
        if details.get("app_schema_profile") or validation.get("app_specific_schema_version_tracked"):
            satisfied.append("app-specific schema version tracking")
        if details.get("android_app_data_profile"):
            satisfied.append("android app-data profile")
        profile = details.get("android_app_data_profile") if isinstance(details.get("android_app_data_profile"), dict) else {}
        sqlite_inventory = profile.get("sqlite_schema_inventory") if isinstance(profile.get("sqlite_schema_inventory"), dict) else {}
        if sqlite_inventory.get("opened_readonly") and sqlite_inventory.get("values_redacted"):
            satisfied.append("SQLite schema inventory without value extraction")
        if profile.get("artifact_family_matrix"):
            satisfied.append("Android artifact family matrix")
        if profile.get("source_layout_profile"):
            satisfied.append("backup/filesystem layout classification")
        if android_manifest:
            satisfied.append("Android parser manifest")
            if isinstance(android_manifest.get("source_viewer_locator"), dict):
                satisfied.append("Android source locator")
        if app_data_deep_manifest:
            satisfied.append("Android app-data deep parser manifest")
            if isinstance(app_data_deep_manifest.get("source_viewer_locator"), dict):
                satisfied.append("Android app-data deep parser source locator")
        if app_data_validation_plan:
            satisfied.append("Android app-data report-grade validation plan")
            if int(app_data_validation_plan.get("ready_slot_count") or 0) >= 5:
                satisfied.append("Android app-data validation ready slots")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted Android artifact export diff pass")
    elif number == 30:
        if details.get("manifest_format") or not details.get("android_native_capabilities", {}).get("binary_manifest_decode", True):
            satisfied.append("binary manifest decode or limitation")
        if details.get("permissions") is not None and details.get("component_counts") is not None:
            satisfied.append("permission/component normalization")
        if details.get("certificate_entries") is not None or not details.get("android_native_capabilities", {}).get("signature_chain_validation", True):
            satisfied.append("signature chain validation")
        if details.get("string_pivots") is not None or details.get("dex_count") is not None or details.get("native_library_count") is not None:
            satisfied.append("DEX/native string pivot bounds")
        if details.get("apk_analysis_profile"):
            satisfied.append("APK analysis profile")
        signing_inventory = details.get("apk_signing_inventory")
        if isinstance(signing_inventory, dict) and signing_inventory.get("entry_count"):
            satisfied.append("APK signing entry inventory")
        if details.get("legal_warning") and details.get("commercial_grade_blockers"):
            satisfied.append("app-data schema and secret-handling warnings")
        if android_manifest:
            satisfied.append("Android parser manifest")
            if isinstance(android_manifest.get("source_viewer_locator"), dict):
                satisfied.append("Android source locator")
        if apk_deep_manifest:
            satisfied.append("Android APK deep analysis manifest")
            if isinstance(apk_deep_manifest.get("source_viewer_locator"), dict):
                satisfied.append("Android APK deep analysis source locator")
        if apk_validation_plan:
            satisfied.append("Android APK report-grade validation plan")
            if int(apk_validation_plan.get("ready_slot_count") or 0) >= 6:
                satisfied.append("Android APK validation ready slots")
        if trusted_diff.get("status") == "pass":
            satisfied.append("trusted APK/tool analysis diff pass")
    return [build_accuracy_gate(number, satisfied_checks=satisfied, evidence_refs=evidence_refs)]


def android_forensic_review(
    *,
    gap_ids: list[str],
    artifact_goal: str,
    primary_evidence: list[str],
) -> dict[str, object]:
    return build_forensic_review(
        gap_id=gap_ids[0] if gap_ids else "#30",
        artifact_goal=artifact_goal,
        primary_evidence=primary_evidence,
        validation_required=True,
        report_grade_assessment=android_report_grade_assessment(gap_ids),
        blockers=ANDROID_REPORT_GRADE_BLOCKERS,
        caveats=[
            "Android outputs are triage-grade until binary manifest, signature chain, DEX behavior, and app schema parsing are validated.",
            "Encrypted stores, secrets, and deleted records are not extracted by this parser.",
        ],
    )


def build_android_analyst_review_profile(details: Mapping[str, object], *, gap_ids: list[str]) -> dict[str, object]:
    artifact_type = "android-app-data" if details.get("source_format") == "android-export-file" else "android-apk"
    parser_manifest = details.get("android_parser_manifest") if isinstance(details.get("android_parser_manifest"), Mapping) else {}
    app_data_manifest = (
        details.get("android_app_data_deep_parser_manifest")
        if isinstance(details.get("android_app_data_deep_parser_manifest"), Mapping)
        else {}
    )
    apk_manifest = (
        details.get("android_apk_deep_analysis_manifest")
        if isinstance(details.get("android_apk_deep_analysis_manifest"), Mapping)
        else {}
    )
    viewer_locator = parser_manifest.get("source_viewer_locator") if isinstance(parser_manifest.get("source_viewer_locator"), Mapping) else {}
    validation_checks = details.get("validation_checks") if isinstance(details.get("validation_checks"), Mapping) else {}
    risk_flags = details.get("risk_flags") if isinstance(details.get("risk_flags"), list) else []
    hashes = details.get("hashes") if isinstance(details.get("hashes"), Mapping) else {}
    package = str(details.get("package") or "")
    not_proof_of = [
        "malware verdict",
        "signature trust or certificate chain validation",
        "complete DEX/native behavior analysis",
        "encrypted store decryption",
        "deleted record recovery",
    ]
    if artifact_type == "android-app-data":
        not_proof_of.append("decoded app-specific message/account contents")
    else:
        not_proof_of.append("binary AndroidManifest equivalence when manifest is unsupported")
    manifest_hashes = [
        str(value)
        for value in (
            parser_manifest.get("manifest_sha256"),
            app_data_manifest.get("manifest_sha256"),
            apk_manifest.get("manifest_sha256"),
        )
        if value
    ]
    return {
        "profile_version": "android-analyst-review-profile-v1",
        "gap_ids": list(gap_ids),
        "artifact_type": artifact_type,
        "package": package,
        "severity": "high" if risk_flags else "medium",
        "summary": f"{artifact_type} / {package or 'unknown-package'} / risk={details.get('risk_score', 0)}",
        "evidence_interpretation": (
            "Android app-data inventory and schema redaction pivot"
            if artifact_type == "android-app-data"
            else "Android APK manifest/permission/signing/string pivot inventory"
        ),
        "not_proof_of": not_proof_of,
        "analyst_questions": [
            "Does package identity match the acquisition path and trusted Android tooling?",
            "Are binary manifest, signature chain, and app schema results verified by known-answer fixtures?",
            "Do risky permissions or string pivots need malware-tool correlation?",
            "Should app data be correlated with mobile messages, browser records, media, or contacts?",
        ],
        "primary_pivots": [
            value
            for value in (
                package,
                str(details.get("source_path") or ""),
                str(details.get("data_category") or ""),
                str(details.get("manifest_format") or ""),
            )
            if value
        ],
        "source_field_values": {
            "source_path": str(details.get("source_path") or ""),
            "source_sha256": str(hashes.get("sha256") or ""),
            "source_format": str(details.get("source_format") or ""),
            "package": package,
            "manifest_format": str(details.get("manifest_format") or ""),
            "data_category": str(details.get("data_category") or ""),
            "dex_count": int(details.get("dex_count") or 0),
            "native_library_count": int(details.get("native_library_count") or 0),
            "dangerous_permission_count": len(details.get("dangerous_permissions") or [])
            if isinstance(details.get("dangerous_permissions"), list)
            else 0,
            "sqlite_table_count": int(
                (
                    details.get("android_app_data_profile", {}).get("sqlite_schema_inventory", {}).get("table_count")
                    if isinstance(details.get("android_app_data_profile"), Mapping)
                    and isinstance(details.get("android_app_data_profile", {}).get("sqlite_schema_inventory"), Mapping)
                    else 0
                )
                or 0
            ),
            "manifest_hashes": manifest_hashes,
            "viewer": str(viewer_locator.get("viewer") or ""),
        },
        "correlation_targets": [
            "aapt/apkanalyzer/MobSF/ALEAPP diff",
            "Android acquisition manifest",
            "package signature lineage",
            "mobile timeline",
            "network IOC/string pivot review",
        ],
        "risk_tags": sorted(set(map(str, risk_flags)) | {"android-validation-required"}),
        "validation_required": True,
        "report_grade_ready": False,
        "validation_snapshot": dict(validation_checks),
        "commercial_blockers": list(ANDROID_REPORT_GRADE_BLOCKERS),
        "report_guidance": "Use as a triage/review pivot until trusted Android tooling, known-answer corpora, and acquisition metadata validate the row.",
    }
