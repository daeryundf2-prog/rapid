"""Rows for services, mounted devices, LSA secrets, privileges and groups of a .reg export."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from .constants import OS_ACCOUNT_NATIVE_CAPABILITIES, PARSER_VERSION, PROVIDER_NAME
from .manifests import sam_security_system_row_manifest
from .principals import normalized_group_memberships, privilege_principal_hints
from .review import (
    os_account_commercial_uplift_evidence,
    os_account_core_accuracy_gates,
    os_account_report_grade_assessment,
    os_account_validation_matrix,
    sam_security_system_validation_profile,
)
from .risk import (
    group_membership_risk_flags,
    privilege_risk_flags,
    service_risk_flags,
    service_start_type_label,
)


def build_system_security_records(path: Path, hints: dict[str, object], source_hashes: dict[str, str]) -> Iterable[ArtifactRecord]:
    for index, service in enumerate(sorted(hints["services"].values(), key=lambda item: str(item.get("service_name") or ""))):
        risk_flags = service_risk_flags(service)
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="windows-service-config",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-system-service-reg-export",
                "parser_version": PARSER_VERSION,
                "coverage_status": "mapped-reg-export",
                "reportability": "review",
                "source_path": str(path.resolve()),
                "source_format": "reg",
                "source_hashes": dict(source_hashes),
                "source_index": index,
                "service_name": service.get("service_name", ""),
                "key": service.get("key", ""),
                "image_path": service.get("image_path", ""),
                "display_name": service.get("display_name", ""),
                "object_name": service.get("object_name", ""),
                "start_type": service.get("start_type", ""),
                "start_type_label": service_start_type_label(service.get("start_type", "")),
                "service_type": service.get("service_type", ""),
                "parser_confidence": 0.86,
                "evidence_strength": "system-service-configuration",
                "validation_required": False,
                "risk_flags": risk_flags,
                "risk_score": min(100, len(risk_flags) * 25),
                "raw_preview": str(service.get("key", "")),
            },
        )
    for index, device in enumerate(sorted(hints["mounted_devices"].values(), key=lambda item: str(item.get("key") or ""))):
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="windows-mounted-device",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-mounted-device-reg-export",
                "parser_version": PARSER_VERSION,
                "coverage_status": "mapped-reg-export",
                "reportability": "review",
                "source_path": str(path.resolve()),
                "source_format": "reg",
                "source_hashes": dict(source_hashes),
                "source_index": index,
                "key": device.get("key", ""),
                "device_id": device.get("device_id", ""),
                "volume_guid": device.get("volume_guid", ""),
                "drive_letter": device.get("drive_letter", ""),
                "friendly_name": device.get("friendly_name", ""),
                "parser_confidence": 0.78,
                "evidence_strength": "mounted-device-registry-key",
                "validation_required": False,
                "risk_flags": ["mounted-device-history"],
                "risk_score": 20,
                "raw_preview": str(device.get("key", "")),
            },
        )
    for index, item in enumerate(sorted(hints["lsa_policy_locations"].values(), key=lambda row: str(row.get("key") or ""))):
        validation_checks = security_policy_validation_checks(item)
        report_grade = os_account_report_grade_assessment(
            os_account_validation_matrix(validation_checks),
            validation_required=True,
            gap_ids=["#6"],
            extra_blockers=["security-secret-decryption-not-implemented", "lsa-policy-context-validation-required"],
        )
        row_manifest = sam_security_system_row_manifest(
            row_type="secret",
            source_path=str(path.resolve()),
            source_hashes=dict(source_hashes),
            identity={
                "secret_name": item.get("secret_name", ""),
                "key": item.get("key", ""),
                "secret_values_redacted": True,
            },
            evidence={
                "value_names": sorted((item.get("values") or {}).keys()) if isinstance(item.get("values"), dict) else [],
                "exported_value_count": validation_checks.get("exported_value_count", 0),
                "hashed_value_count": validation_checks.get("hashed_value_count", 0),
                "timestamp_candidate_count": validation_checks.get("timestamp_candidate_count", 0),
            },
            validation_checks=validation_checks,
            report_grade=report_grade,
        )
        validation_profile = sam_security_system_validation_profile(
            artifact_scope="security-lsa-secret-metadata",
            row_type="secret",
            source_path=str(path.resolve()),
            source_hashes=dict(source_hashes),
            validation_checks=validation_checks,
            report_grade=report_grade,
            row_manifest_hash=row_manifest["manifest_sha256"],
            evidence_fields={
                "secret_name": item.get("secret_name", ""),
                "value_names": sorted((item.get("values") or {}).keys()) if isinstance(item.get("values"), dict) else [],
                "secret_values_redacted": True,
            },
        )
        core_accuracy_gates = os_account_core_accuracy_gates(
            {
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "secret_name": item.get("secret_name", ""),
                "secret_value_metadata": item.get("values", {}),
                "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
                "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
                "validation_checks": validation_checks,
            }
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="windows-lsa-policy-location",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-security-lsa-reg-export",
                "parser_version": PARSER_VERSION,
                "coverage_status": "sensitive-location-present",
                "reportability": "review",
                "source_path": str(path.resolve()),
                "source_format": "reg",
                "source_hashes": dict(source_hashes),
                "source_index": index,
                "key": item.get("key", ""),
                "secret_name": item.get("secret_name", ""),
                "value_names": sorted((item.get("values") or {}).keys()) if isinstance(item.get("values"), dict) else [],
                "secret_value_metadata": item.get("values", {}),
                "parser_confidence": 0.72,
                "evidence_strength": "security-policy-sensitive-location",
                "validation_required": True,
                "validation_checks": validation_checks,
                "os_account_validation_matrix": os_account_validation_matrix(validation_checks),
                "os_account_report_grade_assessment": report_grade,
                "core_accuracy_gates": core_accuracy_gates,
                "sam_security_system_row_manifest": row_manifest,
                "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
                "sam_security_system_validation_profile": validation_profile,
                "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
                "commercial_uplift_evidence": os_account_commercial_uplift_evidence(
                    {
                        "source_path": str(path.resolve()),
                        "source_hashes": dict(source_hashes),
                        "source_index": index,
                        "rid": "",
                        "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
                        "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
                        "os_account_validation_matrix": os_account_validation_matrix(validation_checks),
                        "os_account_report_grade_assessment": report_grade,
                    }
                ),
                "os_account_native_capabilities": OS_ACCOUNT_NATIVE_CAPABILITIES,
                "validation_guidance": "This row identifies sensitive LSA/SECURITY policy locations only; secrets are not decrypted and must be handled under legal authorization.",
                "commercial_grade_ready": False,
                "commercial_grade_blockers": report_grade["blockers"],
                "risk_flags": ["security-sensitive-registry-location"],
                "risk_score": 45,
                "raw_preview": str(item.get("key", "")),
            },
        )
    for index, item in enumerate(sorted(hints["privilege_assignments"].values(), key=lambda row: str(row.get("privilege") or ""))):
        validation_checks = {
            "has_privilege": bool(item.get("privilege")),
            "has_assigned_sid": bool(item.get("assigned_sids")),
            "has_principal_resolution_hint": bool(privilege_principal_hints(item)),
            "requires_lsa_policy_validation": True,
        }
        report_grade = os_account_report_grade_assessment(
            os_account_validation_matrix(validation_checks),
            validation_required=True,
            gap_ids=["#6"],
            extra_blockers=["lsa-policy-export-or-native-validation-required"],
        )
        row_manifest = sam_security_system_row_manifest(
            row_type="privilege",
            source_path=str(path.resolve()),
            source_hashes=dict(source_hashes),
            identity={
                "privilege": item.get("privilege", ""),
                "assigned_sids": list(item.get("assigned_sids") or []),
            },
            evidence={
                "assigned_principal_hints": privilege_principal_hints(item),
                "risk_flags": privilege_risk_flags(item),
            },
            validation_checks=validation_checks,
            report_grade=report_grade,
        )
        validation_profile = sam_security_system_validation_profile(
            artifact_scope="security-privilege-assignment",
            row_type="privilege",
            source_path=str(path.resolve()),
            source_hashes=dict(source_hashes),
            validation_checks=validation_checks,
            report_grade=report_grade,
            row_manifest_hash=row_manifest["manifest_sha256"],
            evidence_fields={
                "privilege": item.get("privilege", ""),
                "assigned_sids": list(item.get("assigned_sids") or []),
                "assigned_principal_hints": privilege_principal_hints(item),
            },
        )
        core_accuracy_gates = os_account_core_accuracy_gates(
            {
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "privilege": item.get("privilege", ""),
                "assigned_sids": list(item.get("assigned_sids") or []),
                "assigned_principal_hints": privilege_principal_hints(item),
                "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
                "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
                "validation_checks": validation_checks,
            }
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="windows-privilege-assignment",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-security-privilege-reg-export",
                "parser_version": PARSER_VERSION,
                "coverage_status": "mapped-reg-export",
                "reportability": "review",
                "source_path": str(path.resolve()),
                "source_format": "reg",
                "source_hashes": dict(source_hashes),
                "source_index": index,
                "key": item.get("key", ""),
                "privilege": item.get("privilege", ""),
                "assigned_sids": list(item.get("assigned_sids") or []),
                "assigned_principal_hints": privilege_principal_hints(item),
                "parser_confidence": 0.74,
                "evidence_strength": "security-privilege-assignment",
                "validation_required": True,
                "validation_checks": validation_checks,
                "os_account_validation_matrix": os_account_validation_matrix(validation_checks),
                "os_account_report_grade_assessment": report_grade,
                "core_accuracy_gates": core_accuracy_gates,
                "sam_security_system_row_manifest": row_manifest,
                "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
                "sam_security_system_validation_profile": validation_profile,
                "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
                "os_account_native_capabilities": OS_ACCOUNT_NATIVE_CAPABILITIES,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": report_grade["blockers"],
                "validation_guidance": "Validate privilege assignments against secedit/LSA policy exports before final testimony.",
                "risk_flags": privilege_risk_flags(item),
                "risk_score": min(100, 30 + len(privilege_risk_flags(item)) * 25),
                "raw_preview": str(item.get("key", "")),
            },
        )
    for index, group in enumerate(normalized_group_memberships(hints["group_memberships"])):
        risk_flags = group_membership_risk_flags(group)
        validation_checks = {
            "has_group_name": bool(group.get("group_name")),
            "has_member_sid": bool(group.get("member_sids")),
            "has_member_name": bool(group.get("member_names")),
            "native_membership_reconstruction_available": False,
            "requires_native_sam_alias_validation": True,
        }
        report_grade = os_account_report_grade_assessment(
            os_account_validation_matrix(validation_checks),
            validation_required=True,
            gap_ids=["#6"],
            extra_blockers=["native-sam-alias-member-binary-decoding-required", "domain-context-validation-required"],
        )
        row_manifest = sam_security_system_row_manifest(
            row_type="group",
            source_path=str(path.resolve()),
            source_hashes=dict(source_hashes),
            identity={
                "group_name": group.get("group_name", ""),
                "member_sids": list(group.get("member_sids") or []),
                "member_names": list(group.get("member_names") or []),
                "group_sid_candidates": list(group.get("group_sid_candidates") or []),
            },
            evidence={
                "member_count": group.get("member_count", 0),
                "member_identifier_count": group.get("member_identifier_count", 0),
                "membership_source_types": list(group.get("membership_source_types") or []),
                "privileged_group": bool(group.get("privileged_group")),
            },
            validation_checks=validation_checks,
            report_grade=report_grade,
        )
        validation_profile = sam_security_system_validation_profile(
            artifact_scope="sam-group-membership-export-hint",
            row_type="group",
            source_path=str(path.resolve()),
            source_hashes=dict(source_hashes),
            validation_checks=validation_checks,
            report_grade=report_grade,
            row_manifest_hash=row_manifest["manifest_sha256"],
            evidence_fields={
                "group_name": group.get("group_name", ""),
                "member_sids": list(group.get("member_sids") or []),
                "member_names": list(group.get("member_names") or []),
                "group_sid_candidates": list(group.get("group_sid_candidates") or []),
            },
        )
        core_accuracy_gates = os_account_core_accuracy_gates(
            {
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "group_name": group.get("group_name", ""),
                "member_sids": list(group.get("member_sids") or []),
                "member_names": list(group.get("member_names") or []),
                "group_sid_candidates": list(group.get("group_sid_candidates") or []),
                "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
                "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
                "validation_checks": validation_checks,
            }
        )
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="windows-group-membership",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "windows-sam-group-membership-reg-export",
                "parser_version": PARSER_VERSION,
                "coverage_status": "mapped-reg-export",
                "reportability": "review",
                "source_path": str(path.resolve()),
                "source_format": "reg",
                "source_hashes": dict(source_hashes),
                "source_index": index,
                "key": group.get("key", ""),
                "group_name": group.get("group_name", ""),
                "member_sids": list(group.get("member_sids") or []),
                "member_names": list(group.get("member_names") or []),
                "member_count": group.get("member_count", 0),
                "member_identifier_count": group.get("member_identifier_count", 0),
                "member_count_semantics": group.get("member_count_semantics", ""),
                "membership_source_types": list(group.get("membership_source_types") or []),
                "group_sid_candidates": list(group.get("group_sid_candidates") or []),
                "privileged_group": bool(group.get("privileged_group")),
                "parser_confidence": 0.76,
                "evidence_strength": "exported-group-membership-hint",
                "validation_required": True,
                "validation_checks": validation_checks,
                "os_account_validation_matrix": os_account_validation_matrix(validation_checks),
                "os_account_report_grade_assessment": report_grade,
                "core_accuracy_gates": core_accuracy_gates,
                "sam_security_system_row_manifest": row_manifest,
                "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
                "sam_security_system_validation_profile": validation_profile,
                "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
                "os_account_native_capabilities": OS_ACCOUNT_NATIVE_CAPABILITIES,
                "validation_guidance": "Registry exports can identify group membership hints, but validate against native SAM alias member attributes and domain context before final testimony.",
                "commercial_grade_ready": False,
                "commercial_grade_blockers": report_grade["blockers"],
                "risk_flags": risk_flags,
                "risk_score": min(100, len(risk_flags) * 25 + (20 if group.get("privileged_group") else 0)),
                "raw_preview": str(group.get("key", "")),
            },
        )


def security_policy_validation_checks(item: dict[str, object]) -> dict[str, object]:
    values = item.get("values") if isinstance(item.get("values"), dict) else {}
    metadata_values = [value for value in values.values() if isinstance(value, dict)]
    return {
        "has_secret_name": bool(item.get("secret_name")),
        "has_exported_values": bool(values),
        "exported_value_count": len(values),
        "hashed_value_count": sum(1 for value in metadata_values if value.get("sha256")),
        "timestamp_candidate_count": sum(1 for value in metadata_values if value.get("timestamp_candidate")),
        "secret_decryption_attempted": False,
        "requires_legal_authorization": True,
    }
