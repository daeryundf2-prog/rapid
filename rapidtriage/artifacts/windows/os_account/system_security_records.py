"""Rows for services, mounted devices, LSA secrets, privileges and groups of a .reg export."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from .constants import OS_ACCOUNT_NATIVE_CAPABILITIES
from .principals import normalized_group_memberships, privilege_principal_hints
from .review import (
    os_account_commercial_uplift_evidence,
    os_account_report_grade_assessment,
    os_account_validation_matrix,
)
from .risk import (
    group_membership_risk_flags,
    privilege_risk_flags,
    service_risk_flags,
    service_start_type_label,
)
from .rows import reg_export_record, row_review


def build_system_security_records(path: Path, hints: dict[str, object], source_hashes: dict[str, str]) -> Iterable[ArtifactRecord]:
    source_path = str(path.resolve())
    for index, service in enumerate(sorted(hints["services"].values(), key=lambda item: str(item.get("service_name") or ""))):
        yield _service_record(source_path, source_hashes, index, service)
    for index, device in enumerate(sorted(hints["mounted_devices"].values(), key=lambda item: str(item.get("key") or ""))):
        yield _mounted_device_record(source_path, source_hashes, index, device)
    for index, item in enumerate(sorted(hints["lsa_policy_locations"].values(), key=lambda row: str(row.get("key") or ""))):
        yield _lsa_policy_record(source_path, source_hashes, index, item)
    for index, item in enumerate(sorted(hints["privilege_assignments"].values(), key=lambda row: str(row.get("privilege") or ""))):
        yield _privilege_record(source_path, source_hashes, index, item)
    for index, group in enumerate(normalized_group_memberships(hints["group_memberships"])):
        yield _group_membership_record(source_path, source_hashes, index, group)


def _service_record(source_path: str, source_hashes: dict[str, str], index: int, service: dict[str, object]) -> ArtifactRecord:
    risk_flags = service_risk_flags(service)
    return reg_export_record(
        source_path,
        source_hashes,
        index,
        {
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
        parser="windows-system-service-reg-export",
        artifact_type="windows-service-config",
    )


def _mounted_device_record(source_path: str, source_hashes: dict[str, str], index: int, device: dict[str, object]) -> ArtifactRecord:
    return reg_export_record(
        source_path,
        source_hashes,
        index,
        {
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
        parser="windows-mounted-device-reg-export",
        artifact_type="windows-mounted-device",
    )


def _lsa_policy_record(source_path: str, source_hashes: dict[str, str], index: int, item: dict[str, object]) -> ArtifactRecord:
    secret_name = item.get("secret_name", "")
    value_names = sorted((item.get("values") or {}).keys()) if isinstance(item.get("values"), dict) else []
    validation_checks = security_policy_validation_checks(item)
    report_grade = os_account_report_grade_assessment(
        os_account_validation_matrix(validation_checks),
        validation_required=True,
        gap_ids=["#6"],
        extra_blockers=["security-secret-decryption-not-implemented", "lsa-policy-context-validation-required"],
    )
    review = row_review(
        row_type="secret",
        artifact_scope="security-lsa-secret-metadata",
        source_path=source_path,
        source_hashes=source_hashes,
        validation_checks=validation_checks,
        report_grade=report_grade,
        identity={
            "secret_name": secret_name,
            "key": item.get("key", ""),
            "secret_values_redacted": True,
        },
        evidence={
            "value_names": list(value_names),
            "exported_value_count": validation_checks.get("exported_value_count", 0),
            "hashed_value_count": validation_checks.get("hashed_value_count", 0),
            "timestamp_candidate_count": validation_checks.get("timestamp_candidate_count", 0),
        },
        evidence_fields={
            "secret_name": secret_name,
            "value_names": list(value_names),
            "secret_values_redacted": True,
        },
        gate_fields={
            "secret_name": secret_name,
            "secret_value_metadata": item.get("values", {}),
        },
    )
    return reg_export_record(
        source_path,
        source_hashes,
        index,
        {
            "key": item.get("key", ""),
            "secret_name": secret_name,
            "value_names": value_names,
            "secret_value_metadata": item.get("values", {}),
            "parser_confidence": 0.72,
            "evidence_strength": "security-policy-sensitive-location",
            "validation_required": True,
            "validation_checks": validation_checks,
            **review,
            "commercial_uplift_evidence": os_account_commercial_uplift_evidence(
                {
                    **review,
                    "source_path": source_path,
                    "source_hashes": source_hashes,
                    "source_index": index,
                    "rid": "",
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
        parser="windows-security-lsa-reg-export",
        coverage_status="sensitive-location-present",
        artifact_type="windows-lsa-policy-location",
    )


def _privilege_record(source_path: str, source_hashes: dict[str, str], index: int, item: dict[str, object]) -> ArtifactRecord:
    risk_flags = privilege_risk_flags(item)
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
    assignment = {
        "privilege": item.get("privilege", ""),
        "assigned_sids": list(item.get("assigned_sids") or []),
        "assigned_principal_hints": privilege_principal_hints(item),
    }
    review = row_review(
        row_type="privilege",
        artifact_scope="security-privilege-assignment",
        source_path=source_path,
        source_hashes=source_hashes,
        validation_checks=validation_checks,
        report_grade=report_grade,
        identity={
            "privilege": item.get("privilege", ""),
            "assigned_sids": list(item.get("assigned_sids") or []),
        },
        evidence={
            "assigned_principal_hints": privilege_principal_hints(item),
            "risk_flags": list(risk_flags),
        },
        evidence_fields={
            "privilege": item.get("privilege", ""),
            "assigned_sids": list(item.get("assigned_sids") or []),
            "assigned_principal_hints": privilege_principal_hints(item),
        },
        gate_fields=assignment,
    )
    return reg_export_record(
        source_path,
        source_hashes,
        index,
        {
            "key": item.get("key", ""),
            **assignment,
            "parser_confidence": 0.74,
            "evidence_strength": "security-privilege-assignment",
            "validation_required": True,
            "validation_checks": validation_checks,
            **review,
            "os_account_native_capabilities": OS_ACCOUNT_NATIVE_CAPABILITIES,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "validation_guidance": "Validate privilege assignments against secedit/LSA policy exports before final testimony.",
            "risk_flags": risk_flags,
            "risk_score": min(100, 30 + len(risk_flags) * 25),
            "raw_preview": str(item.get("key", "")),
        },
        parser="windows-security-privilege-reg-export",
        artifact_type="windows-privilege-assignment",
    )


def _group_membership_record(source_path: str, source_hashes: dict[str, str], index: int, group: dict[str, object]) -> ArtifactRecord:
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
    review = row_review(
        row_type="group",
        artifact_scope="sam-group-membership-export-hint",
        source_path=source_path,
        source_hashes=source_hashes,
        validation_checks=validation_checks,
        report_grade=report_grade,
        identity=_group_identity(group),
        evidence={
            "member_count": group.get("member_count", 0),
            "member_identifier_count": group.get("member_identifier_count", 0),
            "membership_source_types": list(group.get("membership_source_types") or []),
            "privileged_group": bool(group.get("privileged_group")),
        },
        evidence_fields=_group_identity(group),
        gate_fields=group,
    )
    return reg_export_record(
        source_path,
        source_hashes,
        index,
        {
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
            **review,
            "os_account_native_capabilities": OS_ACCOUNT_NATIVE_CAPABILITIES,
            "validation_guidance": "Registry exports can identify group membership hints, but validate against native SAM alias member attributes and domain context before final testimony.",
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "risk_flags": risk_flags,
            "risk_score": min(100, len(risk_flags) * 25 + (20 if group.get("privileged_group") else 0)),
            "raw_preview": str(group.get("key", "")),
        },
        parser="windows-sam-group-membership-reg-export",
        artifact_type="windows-group-membership",
    )


def _group_identity(group: dict[str, object]) -> dict[str, object]:
    return {
        "group_name": group.get("group_name", ""),
        "member_sids": list(group.get("member_sids") or []),
        "member_names": list(group.get("member_names") or []),
        "group_sid_candidates": list(group.get("group_sid_candidates") or []),
    }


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
