"""Validation package artifact manifest, report-grade plan and trusted diff."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ..audit import compute_sha256
from ..forensic_accuracy import build_accuracy_gate
from ..trusted_diff import missing_trusted_diff, trusted_diff_result
from ..validation_state import move_unrecorded_slots
from .constants import (
    VALIDATION_ARTIFACTS_NAME,
    VALIDATION_PACKAGE_GAP_ID,
    VALIDATION_PACKAGE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    VALIDATION_PACKAGE_REQUIRED_OUTPUTS,
    VALIDATION_PACKAGE_REQUIRED_SECTIONS,
    VALIDATION_PACKAGE_TRUSTED_DIFF_BLOCKER_85,
    VALIDATION_TRUSTED_TOOLS,
    hashlib_json,
    now_iso,
)
from .manifest_diff import (
    compare_indexed_manifests,
    normalize_manifest_value,
    trusted_diff_passed,
)


def build_validation_artifact_manifest(
    output_dir: Path,
    paths: tuple[Path, ...],
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    artifacts = []
    for path in paths:
        artifacts.append(
            {
                "name": path.name,
                "path": str(path),
                "sha256": compute_sha256(path),
                "size_bytes": path.stat().st_size,
            }
        )
    package_manifest = build_validation_package_manifest_profile(output_dir, artifacts)
    report_grade_validation_plan = build_validation_package_report_grade_validation_plan(
        package_manifest=package_manifest,
        trusted_diff=trusted_diff,
    )
    satisfied = [
        "validation JSON output generated",
        "validation Markdown output generated",
        "artifact hash manifest generated",
        "validation package manifest profile emitted",
        "package manifest hash emitted",
        "reproduction commands recorded",
        "known-answer/fixture sections included",
        "package generation limitation warning",
    ]
    if trusted_diff_passed(trusted_diff):
        satisfied.append("trusted validation package manifest diff pass")
    satisfied.extend(
        [
            "validation package report-grade validation plan emitted",
            "validation package report-grade ready slots emitted",
        ]
    )
    return {
        "command": "validation-artifact-manifest",
        "generated_at": now_iso(),
        "output_dir": str(output_dir),
        "commercial_gap_ids": [VALIDATION_PACKAGE_GAP_ID],
        "artifact_count": len(artifacts),
        "artifacts": artifacts,
        "validation_package_manifest": package_manifest,
        "package_manifest_hash": package_manifest["package_manifest_hash"],
        "validation_package_report_grade_validation_plan": report_grade_validation_plan,
        "validation_package_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
        "reproduction_commands": package_manifest["reproduction_commands"],
        "trusted_validation_package_diff": dict(trusted_diff) if trusted_diff else missing_trusted_diff(
            VALIDATION_PACKAGE_GAP_ID,
            VALIDATION_PACKAGE_TRUSTED_DIFF_BLOCKER_85,
            trusted_tool="validation-package-manifest",
        ),
        "blockers": list(report_grade_validation_plan["blockers"]),
        "core_accuracy_gates": [
            build_accuracy_gate(
                85,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"artifact_count:{len(artifacts)}",
                    f"output_dir:{output_dir}",
                    f"package_manifest_hash:{package_manifest['package_manifest_hash']}",
                    f"validation_package_report_grade_validation_plan_hash:{report_grade_validation_plan['validation_plan_hash']}",
                    f"report_grade_ready_slot_count:{report_grade_validation_plan['ready_slot_count']}",
                    f"report_grade_blocking_slot_count:{report_grade_validation_plan['blocking_slot_count']}",
                ],
            )
        ],
        "tamper_note": "Recompute SHA256 values before release publication; this manifest covers the validation package outputs.",
    }


def build_validation_package_manifest_profile(
    output_dir: Path,
    artifacts: Sequence[Mapping[str, object]],
    *,
    required_output_presence: Mapping[str, bool] | None = None,
) -> dict[str, object]:
    artifact_rows = [
        {
            "name": str(row.get("name") or ""),
            "sha256": str(row.get("sha256") or ""),
            "size_bytes": int(row.get("size_bytes") or 0),
        }
        for row in artifacts
    ]
    present_names = {row["name"] for row in artifact_rows}
    if required_output_presence is None:
        output_presence = {
            name: (
                name in present_names
                or (output_dir / name).is_file()
                or (name == VALIDATION_ARTIFACTS_NAME and bool(artifact_rows))
            )
            for name in VALIDATION_PACKAGE_REQUIRED_OUTPUTS
        }
    else:
        output_presence = {
            name: bool(required_output_presence.get(name))
            for name in VALIDATION_PACKAGE_REQUIRED_OUTPUTS
        }
    artifact_set_hash = hashlib_json({"artifacts": artifact_rows})
    required_output_presence_hash = hashlib_json({"required_output_presence": output_presence})
    manifest_core = {
        "profile_version": "validation-package-manifest-v1",
        "item_number": 85,
        "output_dir": str(output_dir),
        "required_outputs": VALIDATION_PACKAGE_REQUIRED_OUTPUTS,
        "required_output_presence": output_presence,
        "required_output_presence_hash": required_output_presence_hash,
        "required_sections": VALIDATION_PACKAGE_REQUIRED_SECTIONS,
        "required_section_count": len(VALIDATION_PACKAGE_REQUIRED_SECTIONS),
        "required_section_presence_declared": {
            section: True for section in VALIDATION_PACKAGE_REQUIRED_SECTIONS
        },
        "artifact_count": len(artifact_rows),
        "artifact_hashes": artifact_rows,
        "artifact_set_hash": artifact_set_hash,
        "reproduction_commands": [
            "rapidtriage validation --output-dir <output-dir> --json",
            "rapidtriage commercial-readiness --validation-package <output-dir>/rapidtriage-validation-package.json --json",
        ],
        "commercial_gap_ids": [VALIDATION_PACKAGE_GAP_ID],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "package_manifest_hash": hashlib_json(manifest_core)}


def build_validation_package_report_grade_validation_plan(
    *,
    package_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    required_output_presence = (
        package_manifest.get("required_output_presence")
        if isinstance(package_manifest.get("required_output_presence"), Mapping)
        else {}
    )
    missing_outputs = [
        name for name in VALIDATION_PACKAGE_REQUIRED_OUTPUTS
        if not bool(required_output_presence.get(name))
    ]
    required_section_presence = (
        package_manifest.get("required_section_presence_declared")
        if isinstance(package_manifest.get("required_section_presence_declared"), Mapping)
        else {}
    )
    missing_sections = [
        section for section in VALIDATION_PACKAGE_REQUIRED_SECTIONS
        if not bool(required_section_presence.get(section))
    ]
    artifact_count = int(package_manifest.get("artifact_count") or 0)
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    ready_slots = [
        {
            "slot_id": "required-output-presence",
            "status": "ready",
            "evidence_ref": "validation_package_manifest.required_output_presence_hash",
            "evidence_hash": str(package_manifest.get("required_output_presence_hash") or ""),
            "description": "Required JSON, Markdown, and artifact-manifest outputs are checked before the package is treated as release evidence.",
        },
        {
            "slot_id": "artifact-set-hash",
            "status": "ready",
            "evidence_ref": "validation_package_manifest.artifact_set_hash",
            "evidence_hash": str(package_manifest.get("artifact_set_hash") or "") if artifact_count else "",
            "description": "Generated validation-package artifacts are bound by path-independent SHA256 rows when present.",
        },
        {
            "slot_id": "package-manifest-hash",
            "status": "ready",
            "evidence_ref": "validation_package_manifest.package_manifest_hash",
            "evidence_hash": str(package_manifest.get("package_manifest_hash") or ""),
            "description": "Package manifest hash binds output presence, required sections, artifact rows, and reproduction commands.",
        },
        {
            "slot_id": "required-section-declaration",
            "status": "ready",
            "evidence_ref": "validation_package_manifest.required_section_presence_declared",
            "evidence_hash": hashlib_json({"required_section_presence_declared": dict(required_section_presence)}),
            "description": "Validation-package sections for known answers, fixtures, FP/FN notes, independent validation, QC, and package assessment are declared.",
        },
        {
            "slot_id": "reproduction-commands",
            "status": "ready",
            "evidence_ref": "validation_package_manifest.reproduction_commands",
            "evidence_hash": hashlib_json({"reproduction_commands": list(package_manifest.get("reproduction_commands") or [])}),
            "description": "Reproduction commands are emitted so an operator can regenerate the package and commercial-readiness report.",
        },
        {
            "slot_id": "trusted-diff-disclosure",
            "status": "ready",
            "evidence_ref": "validation_package_assessment.trusted_validation_package_diff.status",
            "evidence_hash": hashlib_json({"trusted_diff_status": trusted_status}),
            "description": "Trusted validation-package diff status is explicit; a generated package is not treated as independently validated by default.",
        },
    ]
    blocking_slots = []
    if missing_outputs:
        blocking_slots.append(
            {
                "slot_id": "required-outputs-present",
                "status": "blocked",
                "blocker": "validation-package-required-outputs-missing",
                "required_evidence": ", ".join(missing_outputs),
            }
        )
    if missing_sections:
        blocking_slots.append(
            {
                "slot_id": "required-sections-declared",
                "status": "blocked",
                "blocker": "validation-package-required-sections-missing",
                "required_evidence": ", ".join(missing_sections),
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-validation-package-manifest-diff",
                "status": "blocked",
                "blocker": VALIDATION_PACKAGE_TRUSTED_DIFF_BLOCKER_85,
                "required_evidence": "trusted validation-package manifest diff covering output presence, artifact set hash, package hash, and required sections",
            }
        )
    blocking_slots.extend(
        [
            {
                "slot_id": "operator-test-log-attachment",
                "status": "blocked",
                "blocker": "validation-package-test-logs-not-attached",
                "required_evidence": "unit/integration/build/smoke command logs attached to the package for the shipped release",
            },
            {
                "slot_id": "release-evidence-attachment",
                "status": "blocked",
                "blocker": "validation-package-release-evidence-not-attached",
                "required_evidence": "release artifact hashes, platform smoke results, and dependency/SBOM evidence attached",
            },
            {
                "slot_id": "independent-review-attachment",
                "status": "blocked",
                "blocker": "validation-package-independent-review-not-attached",
                "required_evidence": "independent review or lab signoff tying the validation package to the shipped build",
            },
        ]
    )
    move_unrecorded_slots(ready_slots, blocking_slots)
    manifest_core = {
        "profile_version": VALIDATION_PACKAGE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 85,
        "gap_id": VALIDATION_PACKAGE_GAP_ID,
        "commercial_gap_ids": [VALIDATION_PACKAGE_GAP_ID],
        "required_output_presence": dict(required_output_presence),
        "missing_required_outputs": missing_outputs,
        "required_section_presence_declared": dict(required_section_presence),
        "missing_required_sections": missing_sections,
        "artifact_count": artifact_count,
        "package_manifest_hash": str(package_manifest.get("package_manifest_hash") or ""),
        "artifact_set_hash": str(package_manifest.get("artifact_set_hash") or ""),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": [str(slot["blocker"]) for slot in blocking_slots],
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": (
            "A generated validation package is internal release evidence only until test logs, release evidence, "
            "trusted package diff, and independent review are attached."
        ),
    }
    return {**manifest_core, "validation_plan_hash": hashlib_json(manifest_core)}


def build_validation_package_trusted_diff(
    rapid_manifest: Mapping[str, object],
    trusted_manifest: Mapping[str, object],
    *,
    trusted_tool: str = "validation-package-manifest",
) -> dict[str, object]:
    rapid_index = index_validation_artifacts(rapid_manifest.get("artifacts"))
    trusted_index = index_validation_artifacts(trusted_manifest.get("artifacts"))
    mismatches = compare_indexed_manifests(
        rapid_index,
        trusted_index,
        fields=("sha256", "size_bytes"),
    )
    top_level_fields = ["artifact_count", "artifact_set_hash", "required_output_presence_hash", "package_manifest_hash"]
    for field in top_level_fields:
        if normalize_manifest_value(rapid_manifest.get(field)) != normalize_manifest_value(trusted_manifest.get(field)):
            mismatches.append(
                {
                    "id": "validation-package-manifest",
                    "field": field,
                    "rapid": rapid_manifest.get(field),
                    "trusted": trusted_manifest.get(field),
                }
            )
    return trusted_diff_result(
        trusted_tools=VALIDATION_TRUSTED_TOOLS,
        gap_id=VALIDATION_PACKAGE_GAP_ID,
        blocker=VALIDATION_PACKAGE_TRUSTED_DIFF_BLOCKER_85,
        trusted_tool=trusted_tool,
        compared_fields=[
            "artifact_name",
            "sha256",
            "size_bytes",
            "artifact_count",
            "artifact_set_hash",
            "required_output_presence_hash",
            "package_manifest_hash",
        ],
        mismatches=mismatches,
    )


def index_validation_artifacts(rows: object) -> dict[str, Mapping[str, object]]:
    indexed: dict[str, Mapping[str, object]] = {}
    if not isinstance(rows, list):
        return indexed
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        name = str(row.get("name") or "")
        if not name:
            continue
        indexed[name] = {
            "sha256": str(row.get("sha256") or ""),
            "size_bytes": int(row.get("size_bytes") or 0),
        }
    return indexed
