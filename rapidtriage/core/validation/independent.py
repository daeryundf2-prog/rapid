"""Independent validation report review, report-grade plan and trusted diff."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path

from ..audit import compute_sha256
from ..forensic_accuracy import build_accuracy_gate
from .constants import (
    FUNCTIONAL_VALIDATION_BATCH_ID,
    INDEPENDENT_VALIDATION_GAP_ID,
    INDEPENDENT_VALIDATION_MINIMUM_SECTIONS,
    INDEPENDENT_VALIDATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    INDEPENDENT_VALIDATION_REQUIRED_SIGNOFFS,
    INDEPENDENT_VALIDATION_TRUSTED_DIFF_BLOCKER_84,
    VALIDATION_TRUSTED_TOOLS,
    ValidationError,
    hashlib_json,
)
from .manifest_diff import (
    missing_validation_trusted_diff,
    normalize_manifest_value,
    validation_trusted_diff_result,
)


def build_independent_validation_report(
    report_path: Path | None = None,
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    missing_manifest = independent_validation_report_manifest(
        status="not-attached",
        report_path="",
        report_hash="",
        size_bytes=0,
        section_presence={section: False for section in INDEPENDENT_VALIDATION_MINIMUM_SECTIONS},
    )
    if report_path is None:
        package_manifest = independent_validation_package_manifest(
            report_manifest=missing_manifest,
            trusted_diff=trusted_diff,
        )
        report_grade_validation_plan = build_independent_validation_report_grade_validation_plan(
            report_manifest=missing_manifest,
            package_manifest=package_manifest,
            trusted_diff=trusted_diff,
        )
        satisfied = [
            "independent report status recorded",
            "required signoffs listed",
            "minimum report sections listed",
            "independent validation manifest emitted",
            "independent validation package manifest emitted",
            "independent validation report-grade validation plan emitted",
            "independent validation report-grade ready slots emitted",
            "not-attached blocker recorded",
        ]
        if trusted_diff and trusted_diff.get("status") == "pass":
            satisfied.append("trusted independent validation signoff diff pass")
        return {
            "status": "not-attached",
            "commercial_gap_ids": [INDEPENDENT_VALIDATION_GAP_ID],
            "functional_priority_profile": independent_validation_functional_profile(
                status="not-attached",
                report_attached=False,
                report_hash="",
                report_manifest=missing_manifest,
                package_manifest=package_manifest,
                report_grade_validation_plan=report_grade_validation_plan,
                trusted_diff=trusted_diff,
            ),
            "report_path": "",
            "sha256": "",
            "required_signoffs": INDEPENDENT_VALIDATION_REQUIRED_SIGNOFFS,
            "minimum_sections": INDEPENDENT_VALIDATION_MINIMUM_SECTIONS,
            "minimum_section_presence": missing_manifest["minimum_section_presence"],
            "signoff_slots": missing_manifest["signoff_slots"],
            "independent_validation_manifest": missing_manifest,
            "independent_validation_package_manifest": package_manifest,
            "independent_validation_package_manifest_hash": package_manifest["manifest_hash"],
            "independent_validation_report_grade_validation_plan": report_grade_validation_plan,
            "independent_validation_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_hash"],
            "report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
            "report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
            "ready_for_court_report": False,
            "trusted_independent_validation_diff": dict(trusted_diff) if trusted_diff else missing_validation_trusted_diff(
                INDEPENDENT_VALIDATION_GAP_ID,
                INDEPENDENT_VALIDATION_TRUSTED_DIFF_BLOCKER_84,
                trusted_tool="independent-validation-signoff",
            ),
            "blockers": list(report_grade_validation_plan["blockers"]),
            "core_accuracy_gates": [
                build_accuracy_gate(
                    84,
                    satisfied_checks=satisfied,
                    evidence_refs=[
                        "status:not-attached",
                        f"report_manifest_hash:{missing_manifest['report_manifest_hash']}",
                        f"package_manifest_hash:{package_manifest['manifest_hash']}",
                        f"independent_validation_report_grade_validation_plan_hash:{report_grade_validation_plan['validation_plan_hash']}",
                        f"report_grade_ready_slot_count:{report_grade_validation_plan['ready_slot_count']}",
                        f"report_grade_blocking_slot_count:{report_grade_validation_plan['blocking_slot_count']}",
                    ],
                )
            ],
        }
    resolved = report_path.expanduser().resolve()
    if not resolved.is_file():
        raise ValidationError(f"independent validation report not found: {resolved}")
    section_presence = independent_validation_section_presence(resolved)
    report_hash = compute_sha256(resolved)
    report_manifest = independent_validation_report_manifest(
        status="attached",
        report_path=str(resolved),
        report_hash=report_hash,
        size_bytes=resolved.stat().st_size,
        section_presence=section_presence,
    )
    package_manifest = independent_validation_package_manifest(
        report_manifest=report_manifest,
        trusted_diff=trusted_diff,
    )
    report_grade_validation_plan = build_independent_validation_report_grade_validation_plan(
        report_manifest=report_manifest,
        package_manifest=package_manifest,
        trusted_diff=trusted_diff,
    )
    satisfied = [
        "independent report status recorded",
        "report hash captured when attached",
        "required signoffs listed",
        "minimum report sections listed",
        "minimum report section presence checked",
        "independent validation manifest emitted",
        "independent validation package manifest emitted",
        "independent validation report-grade validation plan emitted",
        "independent validation report-grade ready slots emitted",
        "report manifest hash emitted",
        "not-attached blocker recorded",
    ]
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted independent validation signoff diff pass")
    return {
        "status": "attached",
        "commercial_gap_ids": [INDEPENDENT_VALIDATION_GAP_ID],
        "functional_priority_profile": independent_validation_functional_profile(
            status="attached",
            report_attached=True,
            report_hash=report_hash,
            report_manifest=report_manifest,
            package_manifest=package_manifest,
            report_grade_validation_plan=report_grade_validation_plan,
            trusted_diff=trusted_diff,
        ),
        "report_path": str(resolved),
        "sha256": report_hash,
        "size_bytes": resolved.stat().st_size,
        "required_signoffs": INDEPENDENT_VALIDATION_REQUIRED_SIGNOFFS,
        "minimum_sections": INDEPENDENT_VALIDATION_MINIMUM_SECTIONS,
        "minimum_section_presence": report_manifest["minimum_section_presence"],
        "signoff_slots": report_manifest["signoff_slots"],
        "independent_validation_manifest": report_manifest,
        "independent_validation_package_manifest": package_manifest,
        "independent_validation_package_manifest_hash": package_manifest["manifest_hash"],
        "independent_validation_report_grade_validation_plan": report_grade_validation_plan,
        "independent_validation_report_grade_validation_plan_hash": report_grade_validation_plan["validation_plan_hash"],
        "report_grade_ready_slot_count": report_grade_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": report_grade_validation_plan["blocking_slot_count"],
        "ready_for_court_report": bool(report_grade_validation_plan.get("ready_for_court_report")),
        "trusted_independent_validation_diff": dict(trusted_diff) if trusted_diff else missing_validation_trusted_diff(
            INDEPENDENT_VALIDATION_GAP_ID,
            INDEPENDENT_VALIDATION_TRUSTED_DIFF_BLOCKER_84,
            trusted_tool="independent-validation-signoff",
        ),
        "blockers": list(report_grade_validation_plan["blockers"]),
        "core_accuracy_gates": [
            build_accuracy_gate(
                84,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"report_path:{resolved}",
                    f"sha256:{report_hash}",
                    f"report_manifest_hash:{report_manifest['report_manifest_hash']}",
                    f"package_manifest_hash:{package_manifest['manifest_hash']}",
                    f"independent_validation_report_grade_validation_plan_hash:{report_grade_validation_plan['validation_plan_hash']}",
                    f"report_grade_ready_slot_count:{report_grade_validation_plan['ready_slot_count']}",
                    f"report_grade_blocking_slot_count:{report_grade_validation_plan['blocking_slot_count']}",
                ],
            )
        ],
    }


def independent_validation_section_presence(report_path: Path) -> dict[str, bool]:
    try:
        text = report_path.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        text = ""
    return {
        section: section.lower() in text
        for section in INDEPENDENT_VALIDATION_MINIMUM_SECTIONS
    }


def independent_validation_report_manifest(
    *,
    status: str,
    report_path: str,
    report_hash: str,
    size_bytes: int,
    section_presence: Mapping[str, bool],
) -> dict[str, object]:
    signoff_slots = [
        {
            "role": role,
            "required": True,
            "signed": False,
            "signature_hash": "",
            "external_signoff_required": True,
        }
        for role in INDEPENDENT_VALIDATION_REQUIRED_SIGNOFFS
    ]
    missing_sections = [section for section, present in section_presence.items() if not present]
    section_presence_hash = hashlib_json({"minimum_section_presence": dict(section_presence)})
    signoff_status_hash = hashlib_json({"signoff_slots": signoff_slots})
    manifest_core = {
        "profile_version": "independent-validation-report-manifest-v1",
        "item_number": 84,
        "status": status,
        "report_path": report_path,
        "sha256": report_hash,
        "size_bytes": size_bytes,
        "required_signoffs": INDEPENDENT_VALIDATION_REQUIRED_SIGNOFFS,
        "minimum_section_presence": dict(section_presence),
        "minimum_section_presence_hash": section_presence_hash,
        "missing_minimum_sections": missing_sections,
        "minimum_sections_present_count": sum(1 for present in section_presence.values() if present),
        "minimum_sections_required_count": len(INDEPENDENT_VALIDATION_MINIMUM_SECTIONS),
        "signoff_slots": signoff_slots,
        "signoff_status_hash": signoff_status_hash,
        "commercial_gap_ids": [INDEPENDENT_VALIDATION_GAP_ID],
        "commercial_claim_allowed": False,
    }
    return {**manifest_core, "report_manifest_hash": hashlib_json(manifest_core)}


def independent_validation_package_manifest(
    *,
    report_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    signoff_slots = report_manifest.get("signoff_slots") if isinstance(report_manifest.get("signoff_slots"), list) else []
    signed_roles = [
        str(slot.get("role") or "")
        for slot in signoff_slots
        if isinstance(slot, Mapping) and bool(slot.get("signed"))
    ]
    minimum_present_count = int(report_manifest.get("minimum_sections_present_count") or 0)
    minimum_required_count = int(report_manifest.get("minimum_sections_required_count") or 0)
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    manifest_core: dict[str, object] = {
        "profile_version": "independent-validation-package-manifest-v1",
        "item_number": 39,
        "batch_id": FUNCTIONAL_VALIDATION_BATCH_ID,
        "gap_id": "#39",
        "commercial_gap_ids": [INDEPENDENT_VALIDATION_GAP_ID],
        "report_status": str(report_manifest.get("status") or ""),
        "report_attached": str(report_manifest.get("status") or "") == "attached",
        "report_path": str(report_manifest.get("report_path") or ""),
        "report_sha256_present": bool(str(report_manifest.get("sha256") or "")),
        "report_manifest_hash": str(report_manifest.get("report_manifest_hash") or ""),
        "minimum_section_presence_hash": str(report_manifest.get("minimum_section_presence_hash") or ""),
        "signoff_status_hash": str(report_manifest.get("signoff_status_hash") or ""),
        "minimum_sections_present_count": minimum_present_count,
        "minimum_sections_required_count": minimum_required_count,
        "minimum_sections_complete": minimum_required_count > 0 and minimum_present_count >= minimum_required_count,
        "required_signoffs": INDEPENDENT_VALIDATION_REQUIRED_SIGNOFFS,
        "signed_signoff_count": len([role for role in signed_roles if role]),
        "missing_signoff_roles": [
            role for role in INDEPENDENT_VALIDATION_REQUIRED_SIGNOFFS
            if role not in signed_roles
        ],
        "trusted_diff_status": trusted_status,
        "trusted_diff_hash": hashlib_json(dict(trusted_diff)) if trusted_diff else "",
        "ready_for_court_report": (
            str(report_manifest.get("status") or "") == "attached"
            and trusted_status == "pass"
            and minimum_required_count > 0
            and minimum_present_count >= minimum_required_count
        ),
        "commercial_claim_allowed": (
            str(report_manifest.get("status") or "") == "attached"
            and trusted_status == "pass"
            and minimum_required_count > 0
            and minimum_present_count >= minimum_required_count
        ),
        "external_evidence_required": [
            "signed independent reviewer report",
            "reviewer identity and role trace",
            "forensic lead signoff",
            "release owner signoff",
            "trusted independent-validation-signoff diff",
        ],
    }
    return {**manifest_core, "manifest_hash": hashlib_json(manifest_core)}


def build_independent_validation_report_grade_validation_plan(
    *,
    report_manifest: Mapping[str, object],
    package_manifest: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    report_status = str(report_manifest.get("status") or "")
    report_attached = report_status == "attached"
    report_hash = str(report_manifest.get("sha256") or "")
    report_manifest_hash = str(report_manifest.get("report_manifest_hash") or "")
    package_manifest_hash = str(package_manifest.get("manifest_hash") or "")
    minimum_present_count = int(report_manifest.get("minimum_sections_present_count") or 0)
    minimum_required_count = int(report_manifest.get("minimum_sections_required_count") or 0)
    minimum_sections_complete = minimum_required_count > 0 and minimum_present_count >= minimum_required_count
    signoff_slots = report_manifest.get("signoff_slots") if isinstance(report_manifest.get("signoff_slots"), list) else []
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    ready_slots = [
        {
            "slot_id": "independent-report-status",
            "status": "ready",
            "evidence_ref": "independent_validation_report.status",
            "evidence_hash": hashlib_json({"status": report_status}),
            "description": "The validation package states whether an independent report was attached for this release.",
        },
        {
            "slot_id": "report-manifest-hash",
            "status": "ready",
            "evidence_ref": "independent_validation_report.independent_validation_manifest.report_manifest_hash",
            "evidence_hash": report_manifest_hash,
            "description": "Report manifest binds path, SHA256, size, section presence, and signoff-slot inventory.",
        },
        {
            "slot_id": "package-manifest-hash",
            "status": "ready",
            "evidence_ref": "independent_validation_report.independent_validation_package_manifest_hash",
            "evidence_hash": package_manifest_hash,
            "description": "Package manifest binds the #84 release-gate decision to trusted-diff and section completeness metadata.",
        },
        {
            "slot_id": "minimum-section-presence",
            "status": "ready",
            "evidence_ref": "independent_validation_report.minimum_section_presence",
            "evidence_hash": str(report_manifest.get("minimum_section_presence_hash") or ""),
            "description": "Required report sections are listed and checked without relying on free-form report prose at review time.",
        },
        {
            "slot_id": "signoff-slot-inventory",
            "status": "ready",
            "evidence_ref": "independent_validation_report.signoff_slots",
            "evidence_hash": str(report_manifest.get("signoff_status_hash") or ""),
            "description": "Required independent reviewer, forensic lead, and release owner signoff slots are enumerated.",
        },
        {
            "slot_id": "trusted-diff-disclosure",
            "status": "ready",
            "evidence_ref": "independent_validation_report.trusted_independent_validation_diff.status",
            "evidence_hash": hashlib_json({"trusted_diff_status": trusted_status}),
            "description": "Trusted signoff-diff status is emitted so commercial claims cannot hide missing external review.",
        },
    ]
    blocking_slots = []
    if not report_attached:
        blocking_slots.append(
            {
                "slot_id": "signed-independent-report",
                "status": "blocked",
                "blocker": "independent-validation-report-not-attached",
                "required_evidence": "signed independent validation report file attached with hash and size",
            }
        )
    if report_attached and not report_hash:
        blocking_slots.append(
            {
                "slot_id": "report-file-hash",
                "status": "blocked",
                "blocker": "independent-validation-report-hash-missing",
                "required_evidence": "SHA256 hash for the attached independent validation report",
            }
        )
    if not minimum_sections_complete:
        blocking_slots.append(
            {
                "slot_id": "minimum-report-sections",
                "status": "blocked",
                "blocker": "independent-validation-minimum-sections-incomplete",
                "required_evidence": "scope/datasets, tool version, known-answer table, FP/FN notes, and legal wording review sections",
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-independent-validation-signoff-diff",
                "status": "blocked",
                "blocker": INDEPENDENT_VALIDATION_TRUSTED_DIFF_BLOCKER_84,
                "required_evidence": "trusted independent-validation-signoff diff matching report hash, section hash, package hash, and signoff status",
            }
        )
        blocking_slots.append(
            {
                "slot_id": "signoff-role-attachment",
                "status": "blocked",
                "blocker": "independent-validation-signoff-roles-not-attached",
                "required_evidence": "independent reviewer, forensic lead, and release owner signoff evidence or trusted signoff manifest",
            }
        )
    manifest_core = {
        "profile_version": INDEPENDENT_VALIDATION_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 84,
        "gap_id": INDEPENDENT_VALIDATION_GAP_ID,
        "commercial_gap_ids": [INDEPENDENT_VALIDATION_GAP_ID],
        "report_status": report_status,
        "report_attached": report_attached,
        "report_sha256_present": bool(report_hash),
        "report_manifest_hash": report_manifest_hash,
        "package_manifest_hash": package_manifest_hash,
        "minimum_sections_complete": minimum_sections_complete,
        "minimum_sections_present_count": minimum_present_count,
        "minimum_sections_required_count": minimum_required_count,
        "required_signoff_roles": INDEPENDENT_VALIDATION_REQUIRED_SIGNOFFS,
        "signoff_slot_count": len(signoff_slots),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": [str(slot["blocker"]) for slot in blocking_slots],
        "commercial_claim_allowed": report_attached and minimum_sections_complete and trusted_status == "pass",
        "ready_for_court_report": report_attached and minimum_sections_complete and trusted_status == "pass",
        "report_use_warning": (
            "Use as #84 independent-validation intake evidence only; do not claim court/report-grade "
            "validation until the signed report, minimum sections, and trusted signoff diff are present."
        ),
    }
    return {**manifest_core, "validation_plan_hash": hashlib_json(manifest_core)}


def independent_validation_functional_profile(
    *,
    status: str,
    report_attached: bool,
    report_hash: str,
    report_manifest: Mapping[str, object],
    package_manifest: Mapping[str, object],
    report_grade_validation_plan: Mapping[str, object],
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    failed_checks = []
    if not report_attached:
        failed_checks.append("independent-validation-report-not-attached")
    if report_attached and not report_hash:
        failed_checks.append("independent-validation-report-hash-missing")
    if not report_manifest.get("report_manifest_hash"):
        failed_checks.append("independent-validation-report-manifest-hash-missing")
    if not package_manifest.get("manifest_hash"):
        failed_checks.append("independent-validation-package-manifest-hash-missing")
    if not report_grade_validation_plan.get("validation_plan_hash"):
        failed_checks.append("independent-validation-report-grade-validation-plan-hash-missing")
    if report_attached and int(report_manifest.get("minimum_sections_present_count") or 0) < int(
        report_manifest.get("minimum_sections_required_count") or 0
    ):
        failed_checks.append("independent-validation-minimum-sections-incomplete")
    if not trusted_diff or trusted_diff.get("status") != "pass":
        failed_checks.append(INDEPENDENT_VALIDATION_TRUSTED_DIFF_BLOCKER_84)
    return {
        "item_number": 39,
        "batch_id": FUNCTIONAL_VALIDATION_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "implemented_controls": {
            "report_status": status,
            "report_attached": report_attached,
            "report_sha256_present": bool(report_hash),
            "report_manifest_hash": str(report_manifest.get("report_manifest_hash") or ""),
            "minimum_section_presence_hash": str(report_manifest.get("minimum_section_presence_hash") or ""),
            "signoff_status_hash": str(report_manifest.get("signoff_status_hash") or ""),
            "package_manifest_hash": str(package_manifest.get("manifest_hash") or ""),
            "package_manifest_profile": str(package_manifest.get("profile_version") or ""),
            "report_grade_validation_plan_hash": str(report_grade_validation_plan.get("validation_plan_hash") or ""),
            "report_grade_ready_slot_count": int(report_grade_validation_plan.get("ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int(report_grade_validation_plan.get("blocking_slot_count") or 0),
            "minimum_sections_present_count": int(report_manifest.get("minimum_sections_present_count") or 0),
            "minimum_sections_required_count": int(report_manifest.get("minimum_sections_required_count") or 0),
            "required_signoffs": INDEPENDENT_VALIDATION_REQUIRED_SIGNOFFS,
            "missing_signoff_roles": list(package_manifest.get("missing_signoff_roles") or []),
            "trusted_diff_status": str(trusted_diff.get("status")) if trusted_diff else "missing",
        },
        "passed_validation_check_ids": [
            "independent-report-status-recorded",
            "independent-report-manifest-hash-emitted",
            "independent-validation-package-manifest-hash-emitted",
            "minimum-report-section-presence-checked",
            "required-signoffs-listed",
            "minimum-report-sections-listed",
            "independent-validation-report-grade-validation-plan-emitted",
        ],
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "independent-validation-package-index",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Commercial-grade validation requires an attached independent report and trusted signoff diff.",
        },
    }


def build_independent_validation_trusted_diff(
    rapid_report: Mapping[str, object],
    trusted_report: Mapping[str, object],
    *,
    trusted_tool: str = "independent-validation-signoff",
) -> dict[str, object]:
    compared_fields = [
        "status",
        "sha256",
        "size_bytes",
        "required_signoffs",
        "minimum_sections",
        "minimum_section_presence",
        "minimum_section_presence_hash",
        "signoff_status_hash",
        "report_manifest_hash",
    ]
    mismatches = [
        {
            "field": field,
            "rapid": independent_validation_diff_value(rapid_report, field),
            "trusted": independent_validation_diff_value(trusted_report, field),
        }
        for field in compared_fields
        if normalize_manifest_value(independent_validation_diff_value(rapid_report, field))
        != normalize_manifest_value(independent_validation_diff_value(trusted_report, field))
    ]
    status = "pass" if not mismatches and trusted_tool in VALIDATION_TRUSTED_TOOLS else "fail"
    return validation_trusted_diff_result(
        status=status,
        gap_id=INDEPENDENT_VALIDATION_GAP_ID,
        blocker=INDEPENDENT_VALIDATION_TRUSTED_DIFF_BLOCKER_84,
        trusted_tool=trusted_tool,
        compared_fields=compared_fields,
        mismatches=mismatches,
    )


def independent_validation_diff_value(report: Mapping[str, object], field: str) -> object:
    manifest = report.get("independent_validation_manifest")
    manifest_mapping = manifest if isinstance(manifest, Mapping) else {}
    if field == "minimum_section_presence":
        return manifest_mapping.get("minimum_section_presence") or report.get("minimum_section_presence")
    if field == "minimum_section_presence_hash":
        return manifest_mapping.get("minimum_section_presence_hash")
    if field == "signoff_status_hash":
        return manifest_mapping.get("signoff_status_hash")
    if field == "report_manifest_hash":
        return manifest_mapping.get("report_manifest_hash")
    return report.get(field)


def build_independent_validation_plan() -> list[dict[str, object]]:
    return [
        {
            "id": "parser-corpus",
            "owner": "independent-reviewer",
            "minimum_scope": "Windows EVTX/Registry/MFT/USN, browser history, mobile export, cloud export, memory import, and media/OCR fixtures.",
            "evidence": "Expected-result corpus, tool output, diff against RapidTriage JSON, and reviewed false-positive/false-negative notes.",
        },
        {
            "id": "large-case-performance",
            "owner": "release-engineer",
            "minimum_scope": "10k, 100k, and representative real exported case folders where legally available.",
            "evidence": "Benchmark JSON/Markdown, peak memory notes, elapsed time, skipped files, and resume behavior.",
        },
        {
            "id": "legal-report-review",
            "owner": "forensic-lead",
            "minimum_scope": "Report wording, limitations, source hashes, review decisions, and non-claims.",
            "evidence": "Signed review checklist attached to release notes.",
        },
    ]
