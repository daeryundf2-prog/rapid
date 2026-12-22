"""Parser false-positive and false-negative notes, risk register and trusted diff."""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from ..forensic_accuracy import build_accuracy_gate
from .constants import (
    FP_FN_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    FP_FN_TRUSTED_DIFF_BLOCKER_83,
    FUNCTIONAL_VALIDATION_BATCH_ID,
    PARSER_FP_FN_GAP_ID,
    VALIDATION_TRUSTED_TOOLS,
    hashlib_json,
    optional_int,
)
from .manifest_diff import (
    compare_indexed_manifests,
    missing_validation_trusted_diff,
    validation_trusted_diff_result,
)

PARSER_FALSE_POSITIVE_NOTES: tuple[dict[str, object], ...] = (
    {
        "parser": "EVTX/EventLog",
        "false_positive_risks": [
            "native slack/corrupt candidates can contain stale strings that are not complete events",
            "built-in message rendering can be less precise than provider DLL/resource-table rendering",
        ],
        "false_negative_risks": [
            "unsupported BinXML grammar branches may omit provider-specific fields",
            "deleted record recovery is corpus-limited and should not be treated as exhaustive",
        ],
        "validation_required": "Validate high-value events against a known-answer EVTX corpus or trusted parser export.",
    },
    {
        "parser": "Registry/SAM/SECURITY/SYSTEM/NTUSER",
        "false_positive_risks": [
            "nearest-key fallback can over-associate deleted values when allocator context is incomplete",
            "UTF-16 string pivots can identify candidate paths without proving value semantics",
        ],
        "false_negative_risks": [
            "transaction logs are not replayed, so recent/deleted changes can be missed",
            "OS-version-specific SAM/SECURITY binary structures are not fully decoded",
        ],
        "validation_required": "Attach hive hashes, source offsets, and external parser comparison for report-grade claims.",
    },
    {
        "parser": "MFT/USN/Prefetch/Execution",
        "false_positive_risks": [
            "execution artifacts often indicate presence or reference, not guaranteed user execution",
            "bounded path pivots can include unallocated or cached strings",
        ],
        "false_negative_risks": [
            "nonresident runlists, attribute lists, and full USN path reconstruction are not complete",
            "Prefetch version-specific sections remain partially decoded",
        ],
        "validation_required": "Use PEcmd/MFTECmd/USN known-answer outputs for critical execution timelines.",
    },
    {
        "parser": "Browser/AI services",
        "false_positive_risks": [
            "browser cache/session/storage strings can contain synced or prefetched content",
            "AI prompt/answer pairing can be incomplete when storage schemas change",
        ],
        "false_negative_risks": [
            "encrypted profiles, cleared histories, and unsupported service schemas can hide activity",
            "full cache/session restore decoding is not implemented",
        ],
        "validation_required": "Correlate browser DB rows, profile metadata, timestamps, and source hashes before reporting.",
    },
    {
        "parser": "Mobile/Cloud/Email/Media",
        "false_positive_risks": [
            "vendor exports can duplicate messages across products or conversations",
            "OCR/transcript sidecars can reflect post-acquisition processing, not source-native content",
        ],
        "false_negative_risks": [
            "encrypted app databases, protected keychains, deleted rows, and provider retention semantics are not bypassed",
            "PST/OST/MSG native mailbox decoding remains inventory-level",
        ],
        "validation_required": "Record export tool/version, schema version, authorization, and known-answer comparison where possible.",
    },
)


def build_parser_false_positive_false_negative_notes(
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    rows = []
    for item in PARSER_FALSE_POSITIVE_NOTES:
        row = dict(item)
        row["measurement_status"] = "qualitative-risk-register-not-quantified"
        row["minimum_quantification_fields"] = [
            "corpus_id",
            "parser_version",
            "sample_count",
            "false_positive_count",
            "false_negative_count",
            "reviewer",
        ]
        row["quantification_required"] = True
        row["review_required_before_report"] = True
        row["reportability_boundary"] = (
            "Do not treat this parser family as report-grade until the listed FP/FN risks are measured "
            "against a versioned corpus or trusted risk register."
        )
        row["risk_note_hash"] = parser_fp_fn_risk_note_hash(row)
        row["commercial_gap_ids"] = [PARSER_FP_FN_GAP_ID]
        report_grade_validation_plan = build_parser_fp_fn_report_grade_validation_plan(
            row,
            trusted_diff=trusted_diff,
        )
        row["fp_fn_report_grade_validation_plan"] = report_grade_validation_plan
        row["fp_fn_report_grade_validation_plan_hash"] = report_grade_validation_plan["validation_plan_hash"]
        row["report_grade_ready_slot_count"] = report_grade_validation_plan["ready_slot_count"]
        row["report_grade_blocking_slot_count"] = report_grade_validation_plan["blocking_slot_count"]
        row["functional_priority_profile"] = parser_fp_fn_functional_profile(
            row,
            trusted_diff=trusted_diff,
        )
        row["ready_for_court_report"] = False
        row["trusted_fp_fn_diff"] = dict(trusted_diff) if trusted_diff else missing_validation_trusted_diff(
            PARSER_FP_FN_GAP_ID,
            FP_FN_TRUSTED_DIFF_BLOCKER_83,
            trusted_tool="fp-fn-risk-register",
        )
        row["blockers"] = list(report_grade_validation_plan["blockers"])
        satisfied = [
            "false positive risks documented",
            "false negative risks documented",
            "validation-required guidance recorded",
            "parser family scope recorded",
            "quantification limitation warning",
            "risk note hash emitted",
            "minimum quantification fields listed",
            "reportability boundary recorded",
            "FP/FN report-grade validation plan emitted",
            "FP/FN report-grade ready slots emitted",
        ]
        if trusted_diff and trusted_diff.get("status") == "pass":
            satisfied.append("trusted FP/FN risk register diff pass")
        row["core_accuracy_gates"] = [
            build_accuracy_gate(
                83,
                satisfied_checks=satisfied,
                evidence_refs=[
                    f"parser:{row.get('parser', '')}",
                    f"risk_note_hash:{row.get('risk_note_hash', '')}",
                    f"fp_fn_report_grade_validation_plan_hash:{report_grade_validation_plan['validation_plan_hash']}",
                    f"report_grade_ready_slot_count:{report_grade_validation_plan['ready_slot_count']}",
                    f"report_grade_blocking_slot_count:{report_grade_validation_plan['blocking_slot_count']}",
                ],
            )
        ]
        rows.append(row)
    return rows


def build_parser_fp_fn_report_grade_validation_plan(
    row: Mapping[str, object],
    *,
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    false_positive_count = len(row.get("false_positive_risks") or [])
    false_negative_count = len(row.get("false_negative_risks") or [])
    minimum_quantification_fields = [str(value) for value in row.get("minimum_quantification_fields") or []]
    risk_inventory = {
        "parser": str(row.get("parser") or ""),
        "false_positive_risks": [str(value) for value in row.get("false_positive_risks") or []],
        "false_negative_risks": [str(value) for value in row.get("false_negative_risks") or []],
        "validation_required": str(row.get("validation_required") or ""),
        "measurement_status": str(row.get("measurement_status") or ""),
    }
    ready_slots: list[dict[str, object]] = [
        {
            "slot_id": "risk-note-hash",
            "status": "ready",
            "evidence_ref": "parser_false_positive_false_negative_notes[].risk_note_hash",
            "evidence_hash": str(row.get("risk_note_hash") or ""),
            "description": "Risk note hash binds parser scope, FP/FN risk lists, measurement status, and reportability wording.",
        },
        {
            "slot_id": "risk-inventory",
            "status": "ready",
            "evidence_ref": "parser_false_positive_false_negative_notes[].false_positive_risks/false_negative_risks",
            "evidence_hash": hashlib_json(risk_inventory),
            "description": "False-positive and false-negative risk inventories are explicitly preserved for review.",
        },
        {
            "slot_id": "minimum-quantification-fields",
            "status": "ready",
            "evidence_ref": "parser_false_positive_false_negative_notes[].minimum_quantification_fields",
            "evidence_hash": hashlib_json({"minimum_quantification_fields": minimum_quantification_fields}),
            "description": "Minimum measurement fields define what is required before report-grade FP/FN claims.",
        },
        {
            "slot_id": "reportability-boundary",
            "status": "ready",
            "evidence_ref": "parser_false_positive_false_negative_notes[].reportability_boundary",
            "evidence_hash": hashlib_json({"reportability_boundary": str(row.get("reportability_boundary") or "")}),
            "description": "Report wording boundary prevents qualitative risk notes from being treated as measured rates.",
        },
        {
            "slot_id": "measurement-status-disclosure",
            "status": "ready",
            "evidence_ref": "parser_false_positive_false_negative_notes[].measurement_status",
            "evidence_hash": hashlib_json(
                {
                    "measurement_status": str(row.get("measurement_status") or ""),
                    "false_positive_risk_count": false_positive_count,
                    "false_negative_risk_count": false_negative_count,
                }
            ),
            "description": "Measurement status discloses whether this parser family has qualitative notes or quantified rates.",
        },
        {
            "slot_id": "trusted-diff-disclosure",
            "status": "ready",
            "evidence_ref": "parser_false_positive_false_negative_notes[].trusted_fp_fn_diff.status",
            "evidence_hash": hashlib_json({"trusted_diff_status": str((trusted_diff or {}).get("status") or "missing")}),
            "description": "Trusted-diff status is recorded without implying commercial-grade readiness.",
        },
    ]
    blocking_slots: list[dict[str, object]] = [
        {
            "slot_id": "trusted-fp-fn-risk-register-diff",
            "status": "blocked",
            "blocker": FP_FN_TRUSTED_DIFF_BLOCKER_83
            if not trusted_diff or trusted_diff.get("status") != "pass"
            else "trusted-fp-fn-diff-present-but-commercial-retest-required",
            "required_evidence": "trusted FP/FN risk register diff covering parser, risks, quantification fields, and row hashes",
        },
        {
            "slot_id": "measured-corpus-rates",
            "status": "blocked",
            "blocker": "measured-fp-fn-corpus-rates-required",
            "required_evidence": "corpus_id, parser_version, sample_count, measured FP/FN counts, rates, and reviewer per parser family",
        },
        {
            "slot_id": "parser-version-risk-matrix",
            "status": "blocked",
            "blocker": "parser-version-risk-matrix-required",
            "required_evidence": "versioned matrix tying each parser/app/OS schema to measured FP/FN rates and unsupported cases",
        },
        {
            "slot_id": "independent-risk-register-review",
            "status": "blocked",
            "blocker": "independent-fp-fn-risk-register-review-required",
            "required_evidence": "independent or forensic-lead review of risk wording, measured rates, and accepted limitations",
        },
        {
            "slot_id": "regression-threshold-policy",
            "status": "blocked",
            "blocker": "fp-fn-regression-threshold-policy-required",
            "required_evidence": "release policy defining allowed FP/FN thresholds and parser regression failure conditions",
        },
        {
            "slot_id": "report-wording-signoff",
            "status": "blocked",
            "blocker": "fp-fn-report-wording-signoff-required",
            "required_evidence": "signoff that reports distinguish qualitative risks from measured accuracy claims",
        },
    ]
    plan_core = {
        "profile_version": FP_FN_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 83,
        "gap_id": PARSER_FP_FN_GAP_ID,
        "commercial_gap_ids": [PARSER_FP_FN_GAP_ID],
        "parser": str(row.get("parser") or ""),
        "risk_note_hash": str(row.get("risk_note_hash") or ""),
        "false_positive_risk_count": false_positive_count,
        "false_negative_risk_count": false_negative_count,
        "minimum_quantification_field_count": len(minimum_quantification_fields),
        "measurement_status": str(row.get("measurement_status") or ""),
        "trusted_diff_status": str((trusted_diff or {}).get("status") or "missing"),
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": [str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")],
        "commercial_claim_allowed": False,
        "ready_for_court_report": False,
        "report_use_warning": "Use as internal #83 FP/FN disclosure evidence only; do not claim measured parser accuracy until blocking slots are satisfied.",
    }
    return {**plan_core, "validation_plan_hash": hashlib_json(plan_core)}


def parser_fp_fn_risk_note_hash(row: Mapping[str, object]) -> str:
    risk_core = {
        "parser": str(row.get("parser") or ""),
        "false_positive_risks": [str(value) for value in row.get("false_positive_risks") or []],
        "false_negative_risks": [str(value) for value in row.get("false_negative_risks") or []],
        "validation_required": str(row.get("validation_required") or ""),
        "measurement_status": str(row.get("measurement_status") or ""),
        "minimum_quantification_fields": [str(value) for value in row.get("minimum_quantification_fields") or []],
        "quantification_required": bool(row.get("quantification_required")),
        "reportability_boundary": str(row.get("reportability_boundary") or ""),
    }
    return hashlib_json(risk_core)


def build_parser_fp_fn_risk_register_profile(
    rows: Sequence[Mapping[str, object]],
    *,
    manifest: Mapping[str, object] | None = None,
) -> dict[str, object]:
    manifest = manifest or build_parser_fp_fn_risk_register_manifest(rows)
    digest_rows = [
        {
            "parser": str(row.get("parser") or ""),
            "risk_note_hash": str(row.get("risk_note_hash") or ""),
            "false_positive_count": len(row.get("false_positive_risks") or []),
            "false_negative_count": len(row.get("false_negative_risks") or []),
            "quantification_required": bool(row.get("quantification_required")),
        }
        for row in rows
    ]
    register_digest = hashlib_json({"profile": "parser-fp-fn-risk-register-v1", "rows": digest_rows})
    risk_matrix = parser_fp_fn_risk_matrix(rows)
    return {
        "profile_version": "parser-fp-fn-risk-register-v1",
        "commercial_gap_ids": [PARSER_FP_FN_GAP_ID],
        "parser_count": len(rows),
        "risk_note_hashes": [str(row.get("risk_note_hash") or "") for row in rows],
        "register_digest": register_digest,
        "risk_matrix": risk_matrix,
        "risk_matrix_hash": risk_matrix["matrix_hash"],
        "risk_register_manifest_hash": str(manifest.get("manifest_hash") or ""),
        "quantified_parser_count": int(manifest.get("quantified_parser_count") or 0),
        "unquantified_parser_count": int(manifest.get("unquantified_parser_count") or 0),
        "quantified": False,
        "commercial_claim_allowed": False,
        "required_before_report": [
            "attach corpus_id and parser_version for every measured risk row",
            "record sample_count, false_positive_count, false_negative_count, and reviewer signoff",
            "diff the register against a trusted FP/FN risk-register manifest",
        ],
    }


def parser_fp_fn_risk_matrix(rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    matrix_rows = []
    for row in rows:
        matrix_row = {
            "parser": str(row.get("parser") or ""),
            "false_positive_risk_count": len(row.get("false_positive_risks") or []),
            "false_negative_risk_count": len(row.get("false_negative_risks") or []),
            "risk_note_hash": str(row.get("risk_note_hash") or ""),
            "measurement_status": str(row.get("measurement_status") or ""),
            "quantification_required": bool(row.get("quantification_required")),
            "minimum_quantification_field_count": len(row.get("minimum_quantification_fields") or []),
        }
        matrix_rows.append({**matrix_row, "row_hash": hashlib_json(matrix_row)})
    matrix_core = {
        "profile_version": "parser-fp-fn-risk-matrix-v1",
        "item_number": 83,
        "parser_count": len(matrix_rows),
        "rows": matrix_rows,
        "all_rows_quantified": bool(matrix_rows) and all(
            str(row.get("measurement_status") or "") == "quantified" for row in rows
        ),
    }
    return {**matrix_core, "matrix_hash": hashlib_json(matrix_core)}


def build_parser_fp_fn_risk_register_manifest(rows: Sequence[Mapping[str, object]]) -> dict[str, object]:
    manifest_rows: list[dict[str, object]] = []
    quantified_count = 0
    for row in rows:
        sample_count = optional_int(row.get("sample_count"))
        false_positive_count = optional_int(row.get("measured_false_positive_count"))
        false_negative_count = optional_int(row.get("measured_false_negative_count"))
        quantified_fields = {
            "corpus_id": bool(str(row.get("corpus_id") or "").strip()),
            "parser_version": bool(str(row.get("parser_version") or "").strip()),
            "sample_count": sample_count is not None,
            "false_positive_count": false_positive_count is not None,
            "false_negative_count": false_negative_count is not None,
            "reviewer": bool(str(row.get("reviewer") or "").strip()),
        }
        quantified = all(quantified_fields.values())
        if quantified:
            quantified_count += 1
        manifest_rows.append(
            {
                "parser": str(row.get("parser") or ""),
                "risk_note_hash": str(row.get("risk_note_hash") or ""),
                "measurement_status": str(row.get("measurement_status") or ""),
                "false_positive_risk_count": len(row.get("false_positive_risks") or []),
                "false_negative_risk_count": len(row.get("false_negative_risks") or []),
                "minimum_quantification_fields": [
                    str(value) for value in row.get("minimum_quantification_fields") or []
                ],
                "quantified_fields_present": quantified_fields,
                "quantified": quantified,
                "sample_count": sample_count,
                "measured_false_positive_count": false_positive_count,
                "measured_false_negative_count": false_negative_count,
                "false_positive_rate": round(false_positive_count / sample_count, 6)
                if sample_count and false_positive_count is not None
                else None,
                "false_negative_rate": round(false_negative_count / sample_count, 6)
                if sample_count and false_negative_count is not None
                else None,
                "reportability_boundary": str(row.get("reportability_boundary") or ""),
            }
        )
    manifest_core: dict[str, object] = {
        "profile_version": "parser-fp-fn-risk-register-manifest-v1",
        "item_number": 38,
        "batch_id": FUNCTIONAL_VALIDATION_BATCH_ID,
        "gap_id": "#38",
        "commercial_gap_ids": [PARSER_FP_FN_GAP_ID],
        "parser_count": len(rows),
        "quantified_parser_count": quantified_count,
        "unquantified_parser_count": max(len(rows) - quantified_count, 0),
        "quantified": bool(rows) and quantified_count == len(rows),
        "risk_row_count": sum(
            len(row.get("false_positive_risks") or []) + len(row.get("false_negative_risks") or [])
            for row in rows
        ),
        "minimum_quantification_fields": [
            "corpus_id",
            "parser_version",
            "sample_count",
            "false_positive_count",
            "false_negative_count",
            "reviewer",
        ],
        "missing_quantification_parsers": [
            str(row.get("parser") or "")
            for row in manifest_rows
            if not bool(row.get("quantified"))
        ],
        "rows": manifest_rows,
        "commercial_claim_allowed": bool(rows) and quantified_count == len(rows),
        "operator_warning": (
            "Qualitative FP/FN documentation is useful for review, but report-grade claims require "
            "measured rates from a versioned corpus or trusted risk register."
        ),
    }
    return {**manifest_core, "manifest_hash": hashlib_json(manifest_core)}


def parser_fp_fn_functional_profile(
    row: Mapping[str, object],
    *,
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    false_positive_count = len(row.get("false_positive_risks") or [])
    false_negative_count = len(row.get("false_negative_risks") or [])
    minimum_quantification_fields = row.get("minimum_quantification_fields") or []
    failed_checks = []
    if false_positive_count == 0:
        failed_checks.append("false-positive-risk-list-empty")
    if false_negative_count == 0:
        failed_checks.append("false-negative-risk-list-empty")
    if not row.get("risk_note_hash"):
        failed_checks.append("fp-fn-risk-note-hash-missing")
    if len(minimum_quantification_fields) < 6:
        failed_checks.append("fp-fn-minimum-quantification-fields-incomplete")
    if not trusted_diff or trusted_diff.get("status") != "pass":
        failed_checks.append(FP_FN_TRUSTED_DIFF_BLOCKER_83)
    return {
        "item_number": 38,
        "batch_id": FUNCTIONAL_VALIDATION_BATCH_ID,
        "status": "complete" if not failed_checks else "partial",
        "parser": str(row.get("parser") or ""),
        "implemented_controls": {
            "false_positive_risk_count": false_positive_count,
            "false_negative_risk_count": false_negative_count,
            "validation_required": True,
            "risk_note_hash": str(row.get("risk_note_hash") or ""),
            "minimum_quantification_field_count": len(minimum_quantification_fields),
            "quantification_required": bool(row.get("quantification_required")),
            "report_grade_validation_plan_hash": str(row.get("fp_fn_report_grade_validation_plan_hash") or ""),
            "report_grade_ready_slot_count": int(row.get("report_grade_ready_slot_count") or 0),
            "report_grade_blocking_slot_count": int(row.get("report_grade_blocking_slot_count") or 0),
            "trusted_diff_status": str(trusted_diff.get("status")) if trusted_diff else "missing",
        },
        "passed_validation_check_ids": [
            "parser-family-scope-recorded",
            "fp-fn-risk-register-emitted",
            "fp-fn-risk-note-hash-emitted",
            "fp-fn-minimum-quantification-fields-listed",
            "fp-fn-report-grade-validation-plan-emitted",
            "validation-required-guidance-recorded",
            "reportability-boundary-recorded",
        ],
        "failed_validation_check_ids": failed_checks,
        "reportability_decision": {
            "allowed_use": "parser-limitation-and-review-guidance",
            "commercial_claim_allowed": not failed_checks,
            "operator_warning": "Risk notes are not measured FP/FN rates until independently diffed against a corpus risk register.",
        },
    }


def build_fp_fn_trusted_diff(
    rapid_notes: Sequence[Mapping[str, object]],
    trusted_notes: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str = "fp-fn-risk-register",
) -> dict[str, object]:
    rapid_index = index_fp_fn_notes(rapid_notes)
    trusted_index = index_fp_fn_notes(trusted_notes)
    mismatches = compare_indexed_manifests(
        rapid_index,
        trusted_index,
        fields=(
            "false_positive_count",
            "false_negative_count",
            "validation_required",
            "risk_note_hash",
            "minimum_quantification_field_count",
            "quantification_required",
        ),
    )
    status = "pass" if not mismatches and trusted_tool in VALIDATION_TRUSTED_TOOLS else "fail"
    return validation_trusted_diff_result(
        status=status,
        gap_id=PARSER_FP_FN_GAP_ID,
        blocker=FP_FN_TRUSTED_DIFF_BLOCKER_83,
        trusted_tool=trusted_tool,
        compared_fields=[
            "parser",
            "false_positive_count",
            "false_negative_count",
            "validation_required",
            "risk_note_hash",
            "minimum_quantification_field_count",
            "quantification_required",
        ],
        mismatches=mismatches,
    )


def index_fp_fn_notes(rows: Sequence[Mapping[str, object]]) -> dict[str, Mapping[str, object]]:
    indexed: dict[str, Mapping[str, object]] = {}
    for row in rows:
        parser = str(row.get("parser") or "")
        if not parser:
            continue
        fp = row.get("false_positive_risks")
        fn = row.get("false_negative_risks")
        indexed[parser] = {
            "false_positive_count": len(fp) if isinstance(fp, list) else 0,
            "false_negative_count": len(fn) if isinstance(fn, list) else 0,
            "validation_required": str(row.get("validation_required") or ""),
            "risk_note_hash": str(row.get("risk_note_hash") or ""),
            "minimum_quantification_field_count": len(row.get("minimum_quantification_fields") or []),
            "quantification_required": bool(row.get("quantification_required")),
        }
    return indexed
