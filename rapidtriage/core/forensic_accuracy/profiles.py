"""Accuracy profiles, gates and known-answer templates built from the item table."""

from __future__ import annotations

from collections.abc import Mapping

from .items import CORE_FORENSIC_ACCURACY_ITEMS

CORE_FORENSIC_ACCURACY_VERSION = "core-forensics-accuracy-v1"


def build_accuracy_profile(item: Mapping[str, object]) -> dict[str, object]:
    number = int(item["number"])
    required_checks = list(item["required_checks"])
    return {
        "number": number,
        "gap_id": f"#{number}",
        "title": str(item["title"]),
        "surface": str(item["surface"]),
        "known_answer_corpus_requirement": str(item["corpus"]),
        "oracle": str(item["oracle"]),
        "required_checks": required_checks,
        "minimum_evidence": [
            "source file or export hash",
            "tool/parser version and command",
            "expected-answer manifest",
            "observed RapidTriage output",
            "record-level or row-level diff",
            "reviewer sign-off and limitation note",
        ],
        "accuracy_controls": {
            "source_provenance_required": True,
            "offset_or_record_id_required": number <= 25,
            "hash_required": True,
            "timezone_or_timestamp_semantics_required": number in {
                1, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 18, 20, 22, 23, 24, 26, 27, 29, 31, 32,
                33, 34, 35, 36, 37, 38, 39, 40, 43, 44, 45, 49, 51, 55, 57, 58, 59, 64, 65, 66, 67,
                86, 88, 89, 90, 91, 96, 97, 98, 101, 102, 103, 104, 105, 110, 111, 112, 113, 114,
            },
            "secret_redaction_required": number in {19, 26, 27, 28, 29, 30, 31, 32, 34, 35, 36, 40, 41, 42, 63, 105, 107},
            "legal_or_authority_gate_required": number in {19, 22, 25, 26, 27, 28, 29, 30, 31, 32, 34, 35, 36, 37, 38, 39, 40, 41, 42, 63, 64, 65, 81, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 96, 97, 98, 99, 100, 101, 102, 104, 105, 107, 108, 109, 110, 111, 114, 118, 119, 120},
            "cross_tool_diff_required": True,
            "known_answer_required": True,
        },
        "pass_fail_rules": [
            "pass only when every required_check has explicit observed evidence",
            "fail when parser output loses record order, source path/hash, record ID, offset/source index, or timestamp semantics required by the profile",
            "fail when a recovered/deleted/native-candidate artifact is reportable without secondary validation",
            "open when fixture evidence exists but broad corpus or cross-tool validation is not attached",
        ],
        "default_reportability": "validation-required",
        "commercial_grade_ready": False,
    }


def build_accuracy_gate(
    number: int,
    *,
    satisfied_checks: list[str] | tuple[str, ...] | None = None,
    evidence_refs: list[str] | tuple[str, ...] | None = None,
    status: str = "validation-required",
) -> dict[str, object]:
    profile = accuracy_profile_for_item(number)
    satisfied = [str(item) for item in (satisfied_checks or []) if str(item)]
    required = [str(item) for item in profile["required_checks"]]
    missing = [item for item in required if item not in satisfied]
    return {
        "profile_version": CORE_FORENSIC_ACCURACY_VERSION,
        "gap_id": profile["gap_id"],
        "title": profile["title"],
        "status": status,
        "required_checks": required,
        "satisfied_checks": satisfied,
        "missing_required_checks": missing,
        "minimum_evidence": list(profile["minimum_evidence"]),
        "accuracy_controls": dict(profile["accuracy_controls"]),
        "evidence_refs": [str(item) for item in (evidence_refs or []) if str(item)],
        "default_reportability": profile["default_reportability"],
        "commercial_grade_ready": False,
        "next_validation_step": (
            "Attach known-answer corpus output, cross-tool diff, and reviewer sign-off before report-grade claims."
        ),
    }


def accuracy_profile_for_item(number: int) -> dict[str, object]:
    for item in CORE_FORENSIC_ACCURACY_ITEMS:
        if int(item["number"]) == number:
            return build_accuracy_profile(item)
    raise KeyError(f"unknown #1-#120 forensic accuracy item: {number}")
