"""Key-name candidates of a SAM hive whose structure cannot be walked."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import file_hashes
from ..._walk import sorted_evidence_files
from ..registry import (
    MAX_HIVE_CELL_SCAN_BYTES,
    iter_registry_cell_candidates,
    parse_registry_hive_header,
)
from .constants import (
    OS_ACCOUNT_NATIVE_CAPABILITIES,
    PARSER_VERSION,
    PROVIDER_NAME,
    SAM_BUILTIN_GROUP_RIDS,
    SAM_BUILTIN_GROUP_SIDS,
    SAM_HIVE_NAME,
)
from .keys import (
    account_type_hint,
    is_builtin_group_rid_key_name,
    is_privileged_group_name,
    is_rid_key_name,
    is_sam_account_key_name,
    is_sam_group_key_name,
)
from .manifests import sam_security_system_row_manifest
from .native_sam import collect_native_sam_records
from .review import (
    account_privilege_deep_parse_profile,
    os_account_core_accuracy_gates,
    os_account_report_grade_assessment,
    os_account_validation_matrix,
    sam_security_system_validation_profile,
)
from .risk import sam_account_risk_flags, sam_group_risk_flags
from .values import rid_decimal


def collect_sam_hive_candidates(root: Path) -> Iterable[ArtifactRecord]:
    for path in candidate_sam_hive_paths(root):
        native_records, structure_found = collect_native_sam_records(path)
        if structure_found:
            # The decoded F/V/C rows replace the name-pattern cell candidates (which
            # duplicated every key name and picked up unrelated cells as "accounts").
            yield from native_records
            continue
        try:
            stat_result = path.stat()
            with path.open("rb") as handle:
                header = handle.read(4096)
                handle.seek(0)
                scan_blob = handle.read(min(stat_result.st_size, MAX_HIVE_CELL_SCAN_BYTES))
        except OSError:
            continue
        metadata = parse_registry_hive_header(header)
        if not metadata.get("regf_valid"):
            continue
        key_candidates = [item for item in iter_registry_cell_candidates(scan_blob) if item.get("cell_kind") == "key-node"]
        cell_candidates = [item for item in key_candidates if is_sam_account_key_name(str(item.get("name") or ""))]
        rid_candidates = [item for item in cell_candidates if is_rid_key_name(str(item.get("name") or ""))]
        group_candidates = [item for item in key_candidates if is_sam_group_key_name(str(item.get("name") or ""))]
        group_rid_candidates = [item for item in group_candidates if is_builtin_group_rid_key_name(str(item.get("name") or ""))]
        source_hashes = file_hashes(path)
        for candidate in cell_candidates:
            details = sam_account_candidate_details(path, candidate, rid_candidates, metadata, source_hashes)
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="windows-sam-account-candidate",
                path=str(path.resolve()),
                supported=True,
                details=details,
            )
        for candidate in group_candidates:
            details = sam_group_candidate_details(path, candidate, group_rid_candidates, metadata, source_hashes)
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="windows-sam-group-candidate",
                path=str(path.resolve()),
                supported=True,
                details=details,
            )


def candidate_sam_hive_paths(root: Path) -> Iterable[Path]:
    seen: set[Path] = set()
    for path in sorted_evidence_files(root):
        if path.name.upper() != SAM_HIVE_NAME:
            continue
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        yield path


def sam_account_candidate_details(
    path: Path,
    candidate: dict[str, object],
    rid_candidates: list[dict[str, object]],
    metadata: dict[str, object],
    source_hashes: dict[str, str],
) -> dict[str, object]:
    name = str(candidate.get("name") or "")
    rid_hex = name.upper() if is_rid_key_name(name) else ""
    nearby_rid = nearest_rid_candidate(candidate, rid_candidates) if not rid_hex else None
    if nearby_rid is not None:
        rid_hex = str(nearby_rid.get("name") or "").upper()
    user_name = "" if is_rid_key_name(name) else name
    risk_flags = sam_account_risk_flags(user_name, rid_hex, candidate)
    validation_checks = {
        "regf_header_valid": bool(metadata.get("regf_valid")),
        "has_user_name_candidate": bool(user_name),
        "has_rid_candidate": bool(rid_hex),
        "allocated_key_cell": candidate.get("allocation_status") == "allocated",
        "native_sam_fv_decoding_available": False,
        "requires_second_parser_validation": True,
    }
    report_grade = os_account_report_grade_assessment(
        os_account_validation_matrix(validation_checks),
        validation_required=True,
        gap_ids=["#6"],
        extra_blockers=["native-sam-account-fv-binary-decoding-required"],
    )
    row_manifest = sam_security_system_row_manifest(
        row_type="account",
        source_path=str(path.resolve()),
        source_hashes=dict(source_hashes),
        identity={
            "user_name": user_name,
            "rid": rid_decimal(rid_hex),
            "rid_hex": rid_hex,
            "cell_offset": candidate.get("cell_offset", 0),
            "cell_size": candidate.get("cell_size", 0),
            "allocation_status": candidate.get("allocation_status", ""),
        },
        evidence={
            "candidate_role": "rid-key" if is_rid_key_name(name) else "account-name-key",
            "nearby_rid_cell_offset": nearby_rid.get("cell_offset", 0) if nearby_rid is not None else 0,
            "last_written_at": candidate.get("last_written_at", ""),
            "native_sam_fv_report_grade": False,
        },
        validation_checks=validation_checks,
        report_grade=report_grade,
    )
    validation_profile = sam_security_system_validation_profile(
        artifact_scope="native-sam-account-key-candidate",
        row_type="account",
        source_path=str(path.resolve()),
        source_hashes=dict(source_hashes),
        validation_checks=validation_checks,
        report_grade=report_grade,
        row_manifest_hash=row_manifest["manifest_sha256"],
        evidence_fields={
            "user_name_candidate": user_name,
            "rid_hex": rid_hex,
            "cell_offset": candidate.get("cell_offset", 0),
            "allocation_status": str(candidate.get("allocation_status") or ""),
        },
    )
    core_accuracy_gates = os_account_core_accuracy_gates(
        {
            "source_path": str(path.resolve()),
            "source_hashes": dict(source_hashes),
            "cell_offset": candidate.get("cell_offset", 0),
            "user_name": user_name,
            "rid": rid_hex,
            "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
            "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
            "validation_checks": validation_checks,
            "uac_flags": [],
        }
    )
    return {
        "parser": "windows-sam-hive-native-account-scan",
        "parser_version": PARSER_VERSION,
        "coverage_status": "native-sam-key-candidate",
        "reportability": "triage",
        "source_path": str(path.resolve()),
        "source_format": "registry-hive-sam",
        "source_hashes": dict(source_hashes),
        "hive_name": path.name,
        "regf_valid": bool(metadata.get("regf_valid")),
        "hive_last_written_at": metadata.get("last_written_at", ""),
        "candidate_role": "rid-key" if is_rid_key_name(name) else "account-name-key",
        "user_name_candidate": user_name,
        "account_type_hint": account_type_hint(user_name) if user_name else "",
        "rid_hex": rid_hex,
        "rid_decimal": rid_decimal(rid_hex),
        "nearby_rid_cell_offset": nearby_rid.get("cell_offset", 0) if nearby_rid is not None else 0,
        "cell_offset": candidate.get("cell_offset", 0),
        "cell_size": candidate.get("cell_size", 0),
        "allocation_status": candidate.get("allocation_status", ""),
        "last_written_at": candidate.get("last_written_at", ""),
        "parser_confidence": 0.55 if user_name and rid_hex else 0.45,
        "evidence_strength": "sam-hive-key-candidate",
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
        "account_privilege_deep_parse_profile": account_privilege_deep_parse_profile(
            artifact_scope="native-sam-account-key-candidate",
            validation_checks=validation_checks,
            report_grade=report_grade,
            evidence_fields={
                "user_name_candidate": user_name,
                "rid_hex": rid_hex,
                "allocation_status": str(candidate.get("allocation_status") or ""),
            },
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": report_grade["blockers"],
        "validation_guidance": "Native SAM rows identify account-name/RID key candidates only; validate full F/V account attributes with a dedicated SAM parser before final testimony.",
        "risk_flags": risk_flags,
        "risk_score": min(100, len(risk_flags) * 20 + (20 if user_name.lower() in {"administrator", "admin"} else 0)),
        "raw_preview": " ".join(part for part in [user_name, rid_hex] if part),
    }


def sam_group_candidate_details(
    path: Path,
    candidate: dict[str, object],
    group_rid_candidates: list[dict[str, object]],
    metadata: dict[str, object],
    source_hashes: dict[str, str],
) -> dict[str, object]:
    name = str(candidate.get("name") or "")
    alias_rid_hex = name.upper() if is_builtin_group_rid_key_name(name) else ""
    nearby_rid = nearest_rid_candidate(candidate, group_rid_candidates) if not alias_rid_hex else None
    if nearby_rid is not None:
        alias_rid_hex = str(nearby_rid.get("name") or "").upper()
    group_name = SAM_BUILTIN_GROUP_RIDS.get(alias_rid_hex, "") if is_builtin_group_rid_key_name(name) else name
    risk_flags = sam_group_risk_flags(group_name, alias_rid_hex, candidate)
    validation_checks = {
        "regf_header_valid": bool(metadata.get("regf_valid")),
        "has_group_name_candidate": bool(group_name),
        "has_builtin_alias_rid_candidate": bool(alias_rid_hex),
        "allocated_key_cell": candidate.get("allocation_status") == "allocated",
        "native_membership_reconstruction_available": False,
        "requires_sam_alias_member_binary_decoding": True,
    }
    report_grade = os_account_report_grade_assessment(
        os_account_validation_matrix(validation_checks),
        validation_required=True,
        gap_ids=["#6"],
        extra_blockers=["native-sam-alias-member-binary-decoding-required"],
    )
    row_manifest = sam_security_system_row_manifest(
        row_type="group",
        source_path=str(path.resolve()),
        source_hashes=dict(source_hashes),
        identity={
            "group_name": group_name,
            "rid": rid_decimal(alias_rid_hex),
            "alias_rid_hex": alias_rid_hex,
            "cell_offset": candidate.get("cell_offset", 0),
            "cell_size": candidate.get("cell_size", 0),
            "allocation_status": candidate.get("allocation_status", ""),
        },
        evidence={
            "candidate_role": "builtin-alias-rid-key" if is_builtin_group_rid_key_name(name) else "group-name-key",
            "nearby_alias_rid_cell_offset": nearby_rid.get("cell_offset", 0) if nearby_rid is not None else 0,
            "native_membership_reconstruction_available": False,
        },
        validation_checks=validation_checks,
        report_grade=report_grade,
    )
    validation_profile = sam_security_system_validation_profile(
        artifact_scope="native-sam-group-alias-candidate",
        row_type="group",
        source_path=str(path.resolve()),
        source_hashes=dict(source_hashes),
        validation_checks=validation_checks,
        report_grade=report_grade,
        row_manifest_hash=row_manifest["manifest_sha256"],
        evidence_fields={
            "group_name_candidate": group_name,
            "alias_rid_hex": alias_rid_hex,
            "cell_offset": candidate.get("cell_offset", 0),
            "allocation_status": str(candidate.get("allocation_status") or ""),
        },
    )
    core_accuracy_gates = os_account_core_accuracy_gates(
        {
            "source_path": str(path.resolve()),
            "source_hashes": dict(source_hashes),
            "cell_offset": candidate.get("cell_offset", 0),
            "group_name": group_name,
            "rid": alias_rid_hex,
            "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
            "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
            "validation_checks": validation_checks,
            "group_sid_candidates": [SAM_BUILTIN_GROUP_SIDS[group_name]]
            if group_name in SAM_BUILTIN_GROUP_SIDS
            else [],
        }
    )
    return {
        "parser": "windows-sam-hive-native-group-scan",
        "parser_version": PARSER_VERSION,
        "coverage_status": "native-sam-group-key-candidate",
        "reportability": "triage",
        "source_path": str(path.resolve()),
        "source_format": "registry-hive-sam",
        "source_hashes": dict(source_hashes),
        "hive_name": path.name,
        "regf_valid": bool(metadata.get("regf_valid")),
        "hive_last_written_at": metadata.get("last_written_at", ""),
        "candidate_role": "builtin-alias-rid-key" if is_builtin_group_rid_key_name(name) else "group-name-key",
        "group_name_candidate": group_name,
        "alias_rid_hex": alias_rid_hex,
        "alias_rid_decimal": rid_decimal(alias_rid_hex),
        "nearby_alias_rid_cell_offset": nearby_rid.get("cell_offset", 0) if nearby_rid is not None else 0,
        "cell_offset": candidate.get("cell_offset", 0),
        "cell_size": candidate.get("cell_size", 0),
        "allocation_status": candidate.get("allocation_status", ""),
        "last_written_at": candidate.get("last_written_at", ""),
        "parser_confidence": 0.54 if group_name and alias_rid_hex else 0.48,
        "evidence_strength": "sam-hive-group-key-candidate",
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
        "account_privilege_deep_parse_profile": account_privilege_deep_parse_profile(
            artifact_scope="native-sam-group-alias-candidate",
            validation_checks=validation_checks,
            report_grade=report_grade,
            evidence_fields={
                "group_name_candidate": group_name,
                "alias_rid_hex": alias_rid_hex,
                "allocation_status": str(candidate.get("allocation_status") or ""),
            },
        ),
        "validation_guidance": "Native SAM group rows identify group/alias key candidates only; validate membership from alias member binary attributes with a dedicated SAM parser before final testimony.",
        "commercial_grade_ready": False,
        "commercial_grade_blockers": report_grade["blockers"],
        "risk_flags": risk_flags,
        "risk_score": min(100, len(risk_flags) * 20 + (20 if is_privileged_group_name(group_name) else 0)),
        "raw_preview": " ".join(part for part in [group_name, alias_rid_hex] if part),
    }


def nearest_rid_candidate(candidate: dict[str, object], rid_candidates: list[dict[str, object]]) -> dict[str, object] | None:
    if not rid_candidates:
        return None
    candidate_offset = int(candidate.get("cell_offset") or 0)
    nearest = min(rid_candidates, key=lambda item: abs(int(item.get("cell_offset") or 0) - candidate_offset))
    if abs(int(nearest.get("cell_offset") or 0) - candidate_offset) <= 4096:
        return nearest
    return None
