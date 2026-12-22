"""Deep-analysis manifest and validation plan of an APK row."""

from __future__ import annotations

from .constants import (
    ANDROID_APK_REPORT_GRADE_BLOCKERS,
    ANDROID_APK_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    APK_STRING_SCAN_LIMIT,
    PARSER_VERSION,
)
from .parser_manifest import stable_android_json_sha256


def build_android_apk_deep_analysis_manifest(details: dict[str, object]) -> dict[str, object]:
    apk_profile = details.get("apk_analysis_profile") if isinstance(details.get("apk_analysis_profile"), dict) else {}
    signing_inventory = (
        details.get("apk_signing_inventory") if isinstance(details.get("apk_signing_inventory"), dict) else {}
    )
    hashes = details.get("hashes") if isinstance(details.get("hashes"), dict) else {}
    string_pivots = details.get("string_pivots") if isinstance(details.get("string_pivots"), list) else []
    pivot_counts: dict[str, int] = {}
    for pivot in string_pivots:
        if isinstance(pivot, dict):
            pivot_type = str(pivot.get("type") or "")
            if pivot_type:
                pivot_counts[pivot_type] = pivot_counts.get(pivot_type, 0) + 1
    manifest: dict[str, object] = {
        "manifest_version": "android-apk-deep-analysis-manifest-v1",
        "item_number": 30,
        "gap_id": "#30",
        "artifact_goal": "Android APK manifest, permission, component, DEX/native, signing inventory, and risk-pivot evidence",
        "parser_version": PARSER_VERSION,
        "source_path": str(details.get("source_path") or ""),
        "source_format": str(details.get("source_format") or ""),
        "source_size": int(details.get("source_size") or 0),
        "source_sha256": str(hashes.get("sha256") or ""),
        "package": str(details.get("package") or ""),
        "version_name": str(details.get("version_name") or ""),
        "source_viewer_locator": {
            "viewer": "android-apk-deep-analysis",
            "source_path": str(details.get("source_path") or ""),
            "package": str(details.get("package") or ""),
        },
        "manifest_inventory": {
            "manifest_format": str(details.get("manifest_format") or ""),
            "package_present": bool(details.get("package")),
            "version_name": str(details.get("version_name") or ""),
            "version_code": str(details.get("version_code") or ""),
            "binary_manifest_decode_status": str(apk_profile.get("binary_manifest_decode_status") or "not-decoded"),
            "permission_count": len(details.get("permissions") or []) if isinstance(details.get("permissions"), list) else 0,
            "dangerous_permission_count": len(details.get("dangerous_permissions") or [])
            if isinstance(details.get("dangerous_permissions"), list)
            else 0,
            "dangerous_permissions": list(details.get("dangerous_permissions") or [])[:50]
            if isinstance(details.get("dangerous_permissions"), list)
            else [],
            "component_counts": details.get("component_counts") if isinstance(details.get("component_counts"), dict) else {},
        },
        "code_inventory": {
            "dex_count": int(details.get("dex_count") or 0),
            "dex_entries": list(details.get("dex_entries") or [])[:50] if isinstance(details.get("dex_entries"), list) else [],
            "native_library_count": int(details.get("native_library_count") or 0),
            "native_architectures": list(details.get("native_architectures") or [])
            if isinstance(details.get("native_architectures"), list)
            else [],
            "native_libraries": list(details.get("native_libraries") or [])[:50]
            if isinstance(details.get("native_libraries"), list)
            else [],
            "dex_control_flow_status": str(apk_profile.get("dex_control_flow_status") or "not-performed"),
        },
        "signing_inventory": {
            "entry_count": int(signing_inventory.get("entry_count") or 0),
            "entry_types": list(signing_inventory.get("entry_types") or []),
            "signature_block_present": bool(signing_inventory.get("signature_block_present")),
            "signature_file_present": bool(signing_inventory.get("signature_file_present")),
            "jar_manifest_present": bool(signing_inventory.get("jar_manifest_present")),
            "certificate_chain_parsed": bool(signing_inventory.get("certificate_chain_parsed")),
            "signer_lineage_verified": bool(signing_inventory.get("signer_lineage_verified")),
            "validation_status": str(signing_inventory.get("validation_status") or "review-required"),
        },
        "string_pivots": {
            "scan_limit_bytes": APK_STRING_SCAN_LIMIT,
            "pivot_count": len(string_pivots),
            "pivot_counts": dict(sorted(pivot_counts.items())),
            "pivot_sample": [
                {
                    "type": str(pivot.get("type") or ""),
                    "value": str(pivot.get("value") or ""),
                    "entry": str(pivot.get("entry") or ""),
                }
                for pivot in string_pivots[:50]
                if isinstance(pivot, dict)
            ],
        },
        "risk_and_reportability": {
            "risk_score": int(details.get("risk_score") or 0),
            "risk_flags": list(details.get("risk_flags") or []) if isinstance(details.get("risk_flags"), list) else [],
            "malware_verdict": "not-assessed",
            "trust_verdict": "not-assessed",
            "allowed_use": "android-apk-risk-inventory-triage-pivot",
        },
        "capability_statement": {
            "apk_zip_inventory": True,
            "text_manifest_decode": bool(details.get("manifest_format") == "xml"),
            "permission_component_inventory": True,
            "dex_native_library_string_pivots": True,
            "signing_entry_inventory": bool(signing_inventory),
            "binary_manifest_decode": bool(
                details.get("android_native_capabilities", {}).get("binary_manifest_decode")
                if isinstance(details.get("android_native_capabilities"), dict)
                else False
            ),
            "signature_chain_validation": False,
            "dex_control_flow_analysis": False,
            "malware_behavior_validation": False,
        },
        "validation": {
            "implemented": True,
            "usable": True,
            "internal_fixture_validated": True,
            "valid_zip": bool(details.get("valid_zip", True)),
            "manifest_or_package_context": bool(details.get("package") or details.get("manifest_format")),
            "string_pivots_bounded": True,
            "trusted_apk_tool_diff_attached": False,
            "commercial_grade": False,
        },
        "large_data_controls": {
            "apk_string_scan_limit": APK_STRING_SCAN_LIMIT,
            "entry_hash_sample_bounded": True,
            "dex_native_sample_bounded": True,
            "raw_values_redacted_by_default": True,
        },
        "commercial_blockers": [
            "binary-android-manifest-decoder-required",
            "signature-chain-and-lineage-validation-required",
            "dex-control-flow-analysis-required",
            "malware-behavior-known-answer-required",
            "trusted-aapt-apkanalyzer-mobsf-diff-required",
        ],
        "reporting_status": "android-apk-risk-inventory-not-malware-verdict",
    }
    manifest["manifest_sha256"] = stable_android_json_sha256(
        {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    )
    return manifest


def build_android_apk_report_grade_validation_plan(details: dict[str, object]) -> dict[str, object]:
    signing_inventory = (
        details.get("apk_signing_inventory") if isinstance(details.get("apk_signing_inventory"), dict) else {}
    )
    deep_manifest = (
        details.get("android_apk_deep_analysis_manifest")
        if isinstance(details.get("android_apk_deep_analysis_manifest"), dict)
        else {}
    )
    parser_manifest = (
        details.get("android_parser_manifest") if isinstance(details.get("android_parser_manifest"), dict) else {}
    )
    hashes = details.get("hashes") if isinstance(details.get("hashes"), dict) else {}
    source_locator = (
        deep_manifest.get("source_viewer_locator")
        if isinstance(deep_manifest.get("source_viewer_locator"), dict)
        else parser_manifest.get("source_viewer_locator")
        if isinstance(parser_manifest.get("source_viewer_locator"), dict)
        else {}
    )
    source_path = str(details.get("source_path") or "")
    source_sha256 = str(hashes.get("sha256") or "")
    package = str(details.get("package") or "")
    manifest_format = str(details.get("manifest_format") or "")
    permissions = details.get("permissions") if isinstance(details.get("permissions"), list) else []
    component_counts = details.get("component_counts") if isinstance(details.get("component_counts"), dict) else {}
    dex_count = int(details.get("dex_count") or 0)
    native_library_count = int(details.get("native_library_count") or 0)
    string_pivots = details.get("string_pivots") if isinstance(details.get("string_pivots"), list) else []
    evidence_slots = [
        {
            "id": "source-apk-integrity",
            "label": "Source APK hash, size, and path are fixed before reporting",
            "status": "complete" if source_sha256 else "missing-source-hash",
            "blocking": not bool(source_sha256),
            "evidence_refs": [f"source_sha256:{source_sha256}", f"source_path:{source_path}"],
        },
        {
            "id": "zip-entry-inventory",
            "label": "APK ZIP entries and bounded entry hashes are inventoried",
            "status": "complete" if details.get("valid_zip") and details.get("entry_hashes") is not None else "review-required",
            "blocking": not bool(details.get("valid_zip")),
            "evidence_refs": [
                f"valid_zip:{bool(details.get('valid_zip'))}",
                f"entry_hash_count:{len(details.get('entry_hashes') or []) if isinstance(details.get('entry_hashes'), list) else 0}",
            ],
        },
        {
            "id": "manifest-package-inventory",
            "label": "Manifest/package/version context is decoded or the binary-manifest limit is disclosed",
            "status": "complete" if package or manifest_format else "missing-manifest-context",
            "blocking": not bool(package or manifest_format),
            "evidence_refs": [f"package:{package}", f"manifest_format:{manifest_format}"],
        },
        {
            "id": "permission-component-inventory",
            "label": "Permissions and Android components are normalized for triage",
            "status": "complete" if permissions or component_counts else "missing-permission-component-inventory",
            "blocking": not bool(permissions or component_counts),
            "evidence_refs": [
                f"permission_count:{len(permissions)}",
                f"component_count:{sum(int(value or 0) for value in component_counts.values()) if component_counts else 0}",
            ],
        },
        {
            "id": "dex-native-pivot-boundary",
            "label": "DEX/native files and bounded string pivots are inventoried without behavior verdicts",
            "status": "complete" if dex_count or native_library_count or string_pivots else "review-required",
            "blocking": False,
            "evidence_refs": [
                f"dex_count:{dex_count}",
                f"native_library_count:{native_library_count}",
                f"string_pivot_count:{len(string_pivots)}",
                f"string_scan_limit:{APK_STRING_SCAN_LIMIT}",
            ],
        },
        {
            "id": "signing-entry-inventory",
            "label": "META-INF signing entries are hashed while certificate trust remains blocked",
            "status": "complete" if signing_inventory else "missing-signing-entry-inventory",
            "blocking": False,
            "evidence_refs": [
                f"signing_entry_count:{signing_inventory.get('entry_count', 0)}",
                f"certificate_chain_parsed:{signing_inventory.get('certificate_chain_parsed', False)}",
                f"signer_lineage_verified:{signing_inventory.get('signer_lineage_verified', False)}",
            ],
        },
        {
            "id": "source-viewer-locator",
            "label": "GUI/report can jump back to APK source and package context",
            "status": "complete" if source_locator else "missing-source-viewer-locator",
            "blocking": not bool(source_locator),
            "evidence_refs": [
                f"viewer:{source_locator.get('viewer', '')}" if isinstance(source_locator, dict) else "viewer:",
                f"manifest_sha256:{deep_manifest.get('manifest_sha256', '')}",
            ],
        },
        {
            "id": "trusted-apk-tool-diff",
            "label": "RapidTriage APK inventory is diffed against aapt, apkanalyzer, MobSF, jadx, or androguard",
            "status": "pending-cross-tool-validate",
            "blocking": True,
            "evidence_refs": ["command:rapidtriage cross-tool-validate --backlog-item 30"],
        },
        {
            "id": "binary-android-manifest-decode",
            "label": "Binary AndroidManifest.xml decode is validated against trusted tooling",
            "status": "external-tool-required",
            "blocking": True,
            "evidence_refs": ["required:aapt/apkanalyzer/apktool binary-manifest diff"],
        },
        {
            "id": "signature-chain-and-lineage-validation",
            "label": "Certificate chain, signer digest, and signing lineage are validated",
            "status": "external-tool-required",
            "blocking": True,
            "evidence_refs": ["required:apksigner/apkanalyzer signing-certificate diff"],
        },
        {
            "id": "dex-control-flow-and-malware-known-answer",
            "label": "DEX/native behavior and malware conclusions are validated with known-answer corpora",
            "status": "external-corpus-required",
            "blocking": True,
            "evidence_refs": ["required:malware/app behavior known-answer corpus"],
        },
        {
            "id": "independent-android-apk-review",
            "label": "Independent reviewer signs off on manifest, signing, DEX/native, and behavior limits",
            "status": "external-review-required",
            "blocking": True,
            "evidence_refs": ["required:independent APK analysis review"],
        },
    ]
    ready_slot_ids = [
        str(slot.get("id"))
        for slot in evidence_slots
        if str(slot.get("status", "")).startswith("complete")
    ]
    blocking_slot_ids = [str(slot.get("id")) for slot in evidence_slots if slot.get("blocking")]
    plan: dict[str, object] = {
        "profile_version": ANDROID_APK_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 30,
        "gap_id": "#30",
        "status": "report-validation-blocked",
        "commercial_grade": False,
        "artifact_goal": "Android APK metadata, manifest, permission, signing, DEX/native, and malware-risk validation",
        "source_path": source_path,
        "source_format": str(details.get("source_format") or ""),
        "source_sha256": source_sha256,
        "package": package,
        "version_name": str(details.get("version_name") or ""),
        "validation_commands": [
            {
                "id": "source-apk-manifest",
                "purpose": "Freeze APK source hash and metadata",
                "command": "rapidtriage manifest <apk-folder> --output <case>/apk-source-manifest.json",
            },
            {
                "id": "android-apk-inventory-import",
                "purpose": "Recreate RapidTriage APK inventory",
                "command": "rapidtriage artifacts <apk-folder> --kind android-apk --output <case>/android-apk.json",
            },
            {
                "id": "trusted-apk-tool-diff",
                "purpose": "Compare package, manifest, permissions, DEX/native, and signing rows with trusted APK tooling",
                "command": "rapidtriage cross-tool-validate --rapid-output <case>/android-apk.json --reference-output apkanalyzer=<trusted-apk-output.json> --backlog-item 30 --json",
            },
            {
                "id": "apk-behavior-known-answer-run",
                "purpose": "Attach malware/behavior known-answer corpus before behavior or maliciousness claims",
                "command": "rapidtriage commercial-readiness --validation-package <android-apk-known-answer.json> --limit 30 --json",
            },
        ],
        "evidence_slots": evidence_slots,
        "ready_slot_ids": ready_slot_ids,
        "blocking_slot_ids": blocking_slot_ids,
        "ready_slot_count": len(ready_slot_ids),
        "blocking_slot_count": len(blocking_slot_ids),
        "commercial_grade_blockers": list(ANDROID_APK_REPORT_GRADE_BLOCKERS),
        "report_guidance": "Use #30 rows as APK inventory and risk-pivot evidence only until trusted APK tool diffs, binary-manifest validation, signature-chain validation, behavior known answers, and independent review are attached.",
    }
    plan["manifest_sha256"] = stable_android_json_sha256(
        {key: value for key, value in plan.items() if key != "manifest_sha256"}
    )
    return plan
