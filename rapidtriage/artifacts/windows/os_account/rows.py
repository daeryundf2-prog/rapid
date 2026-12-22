"""Parts shared by the account rows: .reg provenance and the validation review of one row."""

from __future__ import annotations

from collections.abc import Mapping

from ....core.models import ArtifactRecord
from .constants import PARSER_VERSION, PROVIDER_NAME
from .manifests import sam_security_system_row_manifest
from .review import (
    os_account_core_accuracy_gates,
    os_account_validation_matrix,
    sam_security_system_validation_profile,
)


def reg_export_record(
    artifact_type: str,
    source_path: str,
    source_hashes: Mapping[str, str],
    index: int,
    fields: Mapping[str, object],
    *,
    parser: str,
    coverage_status: str = "mapped-reg-export",
) -> ArtifactRecord:
    """One row of a .reg export: the provenance keys first, then ``fields``."""
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=artifact_type,
        path=source_path,
        supported=True,
        details={
            "parser": parser,
            "parser_version": PARSER_VERSION,
            "coverage_status": coverage_status,
            "reportability": "review",
            "source_path": source_path,
            "source_format": "reg",
            "source_hashes": dict(source_hashes),
            "source_index": index,
            **fields,
        },
    )


def row_review(
    *,
    row_type: str,
    artifact_scope: str,
    source_path: str,
    source_hashes: Mapping[str, str],
    validation_checks: Mapping[str, object],
    report_grade: Mapping[str, object],
    identity: Mapping[str, object],
    evidence: Mapping[str, object],
    evidence_fields: Mapping[str, object],
    gate_fields: Mapping[str, object],
    security_context_manifest_hash: str = "",
) -> dict[str, object]:
    """Validation matrix, grade, accuracy gates, row manifest and validation profile, in output order."""
    row_manifest = sam_security_system_row_manifest(
        row_type=row_type,
        source_path=source_path,
        source_hashes=source_hashes,
        identity=identity,
        evidence=evidence,
        validation_checks=validation_checks,
        report_grade=report_grade,
    )
    validation_profile = sam_security_system_validation_profile(
        artifact_scope=artifact_scope,
        row_type=row_type,
        source_path=source_path,
        source_hashes=source_hashes,
        validation_checks=validation_checks,
        report_grade=report_grade,
        row_manifest_hash=row_manifest["manifest_sha256"],
        security_context_manifest_hash=security_context_manifest_hash,
        evidence_fields=evidence_fields,
    )
    manifest_hashes = {
        "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
        "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
    }
    core_accuracy_gates = os_account_core_accuracy_gates(
        {
            "source_path": source_path,
            "source_hashes": source_hashes,
            **gate_fields,
            **manifest_hashes,
            "validation_checks": validation_checks,
        }
    )
    return {
        "os_account_validation_matrix": os_account_validation_matrix(validation_checks),
        "os_account_report_grade_assessment": report_grade,
        "core_accuracy_gates": core_accuracy_gates,
        "sam_security_system_row_manifest": row_manifest,
        "sam_security_system_row_manifest_hash": row_manifest["manifest_sha256"],
        "sam_security_system_validation_profile": validation_profile,
        "sam_security_system_validation_profile_hash": validation_profile["profile_sha256"],
    }
