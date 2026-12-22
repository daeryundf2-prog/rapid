"""Report item provenance: rows, validation plan, gates and trusted diff."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence

from ...forensic_accuracy import build_accuracy_gate
from ..constants import (
    FORENSIC_INTEGRITY_TRUSTED_TOOLS,
    SOURCE_PROVENANCE_GAP_ID,
    SOURCE_PROVENANCE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
    SOURCE_PROVENANCE_TRUSTED_DIFF_BLOCKER_90,
)
from ..helpers import stable_payload_sha256
from .comparison import (
    integrity_trusted_diff_result,
    missing_integrity_trusted_diff,
    normalize_integrity_value,
)


def build_report_provenance_row_manifest(row: Mapping[str, object]) -> dict[str, object]:
    provenance_core = {
        "profile_version": "report-provenance-row-v1",
        "item_number": 90,
        "target_citation_id": str(row.get("target_citation_id") or ""),
        "review_citation_id": str(row.get("review_citation_id") or ""),
        "source_path": str(row.get("source_path") or ""),
        "hashes": row.get("hashes") if isinstance(row.get("hashes"), Mapping) else {},
        "record_hashes": row.get("record_hashes") if isinstance(row.get("record_hashes"), Mapping) else {},
        "parser": str(row.get("parser") or ""),
        "parser_version": str(row.get("parser_version") or ""),
        "parser_confidence": row.get("parser_confidence"),
        "record_offset": row.get("record_offset"),
        "source_index": row.get("source_index"),
        "review_status": str(row.get("review_status") or ""),
        "verification_status": str(row.get("verification_status") or ""),
        "reportability": str(row.get("reportability") or ""),
        "evidence_strength": str(row.get("evidence_strength") or ""),
    }
    provenance_row_hash = stable_payload_sha256(provenance_core)
    field_presence = {
        "source_path": bool(provenance_core["source_path"]),
        "hashes": bool(provenance_core["hashes"]),
        "record_hashes": bool(provenance_core["record_hashes"]),
        "parser": bool(provenance_core["parser"]),
        "parser_version": bool(provenance_core["parser_version"]),
        "parser_confidence": provenance_core["parser_confidence"] is not None,
        "record_offset": provenance_core["record_offset"] is not None,
        "source_index": provenance_core["source_index"] is not None,
        "review_status": bool(provenance_core["review_status"]),
        "reportability": bool(provenance_core["reportability"]),
    }
    required_fields = ["source_path", "hashes", "parser", "parser_version", "review_status", "reportability"]
    completeness_score = round(
        sum(1 for key in required_fields if field_presence.get(key)) / len(required_fields),
        4,
    )
    manifest_core = {
        "profile_version": "report-provenance-row-manifest-v1",
        "item_number": 90,
        "target_citation_id": provenance_core["target_citation_id"],
        "review_citation_id": provenance_core["review_citation_id"],
        "provenance_row_hash": provenance_row_hash,
        "field_presence": field_presence,
        "field_presence_hash": stable_payload_sha256(field_presence),
        "required_fields": required_fields,
        "missing_required_fields": [key for key in required_fields if not field_presence.get(key)],
        "completeness_score": completeness_score,
        "commercial_gap_ids": [SOURCE_PROVENANCE_GAP_ID],
        "commercial_claim_allowed": False,
    }
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_core, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {**manifest_core, "manifest_hash": manifest_hash}


def build_source_provenance_report_grade_validation_plan(
    provenance: Mapping[str, object],
    provenance_manifest: Mapping[str, object],
    *,
    trusted_diff: Mapping[str, object] | None,
) -> dict[str, object]:
    trusted_status = str(trusted_diff.get("status") or "missing") if trusted_diff else "missing"
    source_locator = provenance.get("source_locator") if isinstance(provenance.get("source_locator"), Mapping) else {}
    source_viewer_locator = (
        provenance.get("source_viewer_locator")
        if isinstance(provenance.get("source_viewer_locator"), Mapping)
        else {}
    )
    hashes = provenance.get("hashes") if isinstance(provenance.get("hashes"), Mapping) else {}
    record_hashes = provenance.get("record_hashes") if isinstance(provenance.get("record_hashes"), Mapping) else {}
    parser_manifest_hashes = (
        provenance.get("parser_manifest_hashes")
        if isinstance(provenance.get("parser_manifest_hashes"), Mapping)
        else {}
    )
    ready_slots = [
        {
            "slot_id": "source-path-and-locator",
            "status": "complete",
            "evidence": {
                "source_path": str(provenance.get("source_path") or ""),
                "source_locator_hash": str(provenance.get("source_locator_hash") or ""),
                "source_locator_present": bool(source_locator),
                "source_viewer_locator_present": bool(source_viewer_locator),
            },
        },
        {
            "slot_id": "source-and-record-hashes",
            "status": "complete",
            "evidence": {
                "source_hash_algorithms": sorted(str(key) for key in hashes.keys()),
                "record_hash_algorithms": sorted(str(key) for key in record_hashes.keys()),
                "row_citation_hash": str(provenance.get("row_citation_hash") or ""),
            },
        },
        {
            "slot_id": "parser-identity-and-confidence",
            "status": "complete",
            "evidence": {
                "parser": str(provenance.get("parser") or ""),
                "parser_version": str(provenance.get("parser_version") or ""),
                "parser_confidence": provenance.get("parser_confidence"),
                "parser_manifest_hash_count": len(parser_manifest_hashes),
            },
        },
        {
            "slot_id": "offset-source-index-and-citation",
            "status": "complete",
            "evidence": {
                "record_offset": provenance.get("record_offset"),
                "source_index": provenance.get("source_index"),
                "source_citation_package_hash": str(provenance.get("source_citation_package_hash") or ""),
                "source_read_citation_id": str(provenance.get("source_read_citation_id") or ""),
            },
        },
        {
            "slot_id": "review-and-reportability-state",
            "status": "complete",
            "evidence": {
                "review_status": str(provenance.get("review_status") or ""),
                "verification_status": str(provenance.get("verification_status") or ""),
                "reportability": str(provenance.get("reportability") or ""),
                "evidence_strength": str(provenance.get("evidence_strength") or ""),
            },
        },
        {
            "slot_id": "provenance-row-and-field-presence-manifest",
            "status": "complete",
            "evidence": {
                "provenance_row_hash": str(provenance_manifest.get("provenance_row_hash") or ""),
                "manifest_hash": str(provenance_manifest.get("manifest_hash") or ""),
                "field_presence_hash": str(provenance_manifest.get("field_presence_hash") or ""),
                "completeness_score": provenance_manifest.get("completeness_score"),
            },
        },
        {
            "slot_id": "trusted-provenance-diff-disclosure",
            "status": "complete",
            "evidence": {
                "trusted_diff_status": trusted_status,
                "trusted_tool": str((trusted_diff or {}).get("trusted_tool") or ""),
            },
        },
    ]
    blocking_slots: list[dict[str, object]] = []
    if not provenance.get("source_path") and not source_locator:
        blocking_slots.append(
            {
                "slot_id": "source-path-or-locator",
                "status": "blocked",
                "blocker": "source-path-or-locator-required",
                "required_evidence": "source path or structured source locator for every report item",
            }
        )
    if not hashes and not record_hashes:
        blocking_slots.append(
            {
                "slot_id": "source-or-record-hash",
                "status": "blocked",
                "blocker": "source-or-record-hash-required",
                "required_evidence": "source SHA-256 or record/content hash for every report item",
            }
        )
    if not provenance.get("parser") or not provenance.get("parser_version"):
        blocking_slots.append(
            {
                "slot_id": "parser-version",
                "status": "blocked",
                "blocker": "parser-version-required",
                "required_evidence": "parser name and parser version for every report item",
            }
        )
    if not provenance.get("review_status") or not provenance.get("reportability"):
        blocking_slots.append(
            {
                "slot_id": "review-reportability",
                "status": "blocked",
                "blocker": "review-reportability-required",
                "required_evidence": "review status and reportability decision for every report item",
            }
        )
    if not provenance_manifest.get("manifest_hash") or not provenance_manifest.get("provenance_row_hash"):
        blocking_slots.append(
            {
                "slot_id": "provenance-manifest-complete",
                "status": "blocked",
                "blocker": "provenance-manifest-completeness-required",
                "required_evidence": "provenance row hash, field-presence hash, and manifest hash",
            }
        )
    if float(provenance_manifest.get("completeness_score") or 0.0) < 1.0:
        blocking_slots.append(
            {
                "slot_id": "required-field-completeness",
                "status": "blocked",
                "blocker": "provenance-required-field-completeness-required",
                "required_evidence": "all required provenance fields present in each row manifest",
            }
        )
    if trusted_status != "pass":
        blocking_slots.append(
            {
                "slot_id": "trusted-report-provenance-manifest-diff",
                "status": "external-required",
                "blocker": SOURCE_PROVENANCE_TRUSTED_DIFF_BLOCKER_90,
                "required_evidence": "trusted provenance manifest diff over source path, hashes, parser, offset, review, and reportability fields",
            }
        )
    blocking_slots.extend(
        [
            {
                "slot_id": "all-parser-provenance-corpus",
                "status": "external-required",
                "blocker": "all-parser-provenance-corpus-required",
                "required_evidence": "fixture corpus proving provenance completeness across every parser family",
            },
            {
                "slot_id": "final-report-template-provenance-review",
                "status": "external-required",
                "blocker": "final-report-template-provenance-review-required",
                "required_evidence": "final report template review proving source provenance is visible for every cited item",
            },
            {
                "slot_id": "source-citation-viewer-roundtrip",
                "status": "external-required",
                "blocker": "source-citation-viewer-roundtrip-required",
                "required_evidence": "source viewer round-trip from report citation back to original source and hash",
            },
            {
                "slot_id": "offset-locator-trusted-diff",
                "status": "external-required",
                "blocker": "offset-locator-trusted-diff-required",
                "required_evidence": "trusted diff for parser offsets, source indexes, and viewer locators",
            },
            {
                "slot_id": "parser-version-release-lock",
                "status": "external-required",
                "blocker": "parser-version-release-lock-required",
                "required_evidence": "release-build parser/version inventory locked to the report export",
            },
        ]
    )
    plan_core: dict[str, object] = {
        "profile_version": SOURCE_PROVENANCE_REPORT_GRADE_VALIDATION_PLAN_VERSION,
        "item_number": 90,
        "commercial_gap_ids": [SOURCE_PROVENANCE_GAP_ID],
        "plan_context": "case-db-report-item-provenance",
        "target_citation_id": str(provenance.get("target_citation_id") or ""),
        "review_citation_id": str(provenance.get("review_citation_id") or ""),
        "provenance_manifest_hash": str(provenance_manifest.get("manifest_hash") or ""),
        "provenance_row_hash": str(provenance_manifest.get("provenance_row_hash") or ""),
        "field_presence_hash": str(provenance_manifest.get("field_presence_hash") or ""),
        "completeness_score": provenance_manifest.get("completeness_score"),
        "trusted_diff_status": trusted_status,
        "ready_slots": ready_slots,
        "blocking_slots": blocking_slots,
        "ready_slot_count": len(ready_slots),
        "blocking_slot_count": len(blocking_slots),
        "blockers": sorted({str(slot.get("blocker") or "") for slot in blocking_slots if slot.get("blocker")}),
        "commercial_claim_allowed": False,
        "reporting_boundary": "This plan makes one report item source-provenance-reviewable, but commercial completeness requires all-parser corpus coverage, final report template review, citation viewer round-trip evidence, offset trusted diffs, parser-version release locks, and trusted provenance manifests.",
    }
    return {**plan_core, "validation_plan_sha256": stable_payload_sha256(plan_core)}


def build_report_item_provenance(
    enriched: Mapping[str, object],
    review: Mapping[str, object],
    *,
    trusted_diff: Mapping[str, object] | None = None,
) -> dict[str, object]:
    source_reference = enriched.get("source_reference") if isinstance(enriched.get("source_reference"), Mapping) else {}
    metadata = enriched.get("metadata") if isinstance(enriched.get("metadata"), Mapping) else {}
    hashes = source_reference.get("source_hashes") if isinstance(source_reference.get("source_hashes"), Mapping) else {}
    record_hashes = source_reference.get("record_hashes") if isinstance(source_reference.get("record_hashes"), Mapping) else {}
    blockers = []
    if not trusted_diff or trusted_diff.get("status") != "pass":
        blockers.append(SOURCE_PROVENANCE_TRUSTED_DIFF_BLOCKER_90)
    provenance = {
        "commercial_gap_ids": [SOURCE_PROVENANCE_GAP_ID],
        "target_citation_id": str(enriched.get("citation_id") or ""),
        "review_citation_id": str(review.get("citation_id") or ""),
        "source_path": str(source_reference.get("path") or enriched.get("path") or ""),
        "source_citation_package_hash": str(source_reference.get("source_citation_package_hash") or ""),
        "source_read_citation_id": str(source_reference.get("source_read_citation_id") or ""),
        "source_read_citation_text": str(source_reference.get("source_read_citation_text") or ""),
        "source_locator": dict(source_reference.get("source_locator"))
        if isinstance(source_reference.get("source_locator"), Mapping)
        else {},
        "source_viewer_locator": dict(source_reference.get("source_viewer_locator"))
        if isinstance(source_reference.get("source_viewer_locator"), Mapping)
        else {},
        "source_locator_hash": str(source_reference.get("source_locator_hash") or ""),
        "row_citation_hash": str(source_reference.get("row_citation_hash") or ""),
        "parser_manifest_hashes": dict(source_reference.get("parser_manifest_hashes"))
        if isinstance(source_reference.get("parser_manifest_hashes"), Mapping)
        else {},
        "hashes": dict(hashes),
        "record_hashes": dict(record_hashes),
        "parser": str(source_reference.get("parser") or metadata.get("parser") or ""),
        "parser_version": str(source_reference.get("parser_version") or metadata.get("parser_version") or ""),
        "parser_confidence": source_reference.get("parser_confidence") or metadata.get("parser_confidence"),
        "record_offset": source_reference.get("record_offset"),
        "source_index": source_reference.get("source_index"),
        "review_status": str(review.get("status") or ""),
        "verification_status": str(review.get("verification_status") or ""),
        "reportability": str(source_reference.get("reportability") or metadata.get("reportability") or ""),
        "evidence_strength": str(source_reference.get("evidence_strength") or metadata.get("evidence_strength") or ""),
    }
    provenance_manifest = build_report_provenance_row_manifest(provenance)
    source_provenance_report_grade_validation_plan = build_source_provenance_report_grade_validation_plan(
        provenance,
        provenance_manifest,
        trusted_diff=trusted_diff,
    )
    blockers = sorted({*blockers, *source_provenance_report_grade_validation_plan["blockers"]})
    return {
        **provenance,
        "provenance_row_hash": provenance_manifest["provenance_row_hash"],
        "provenance_manifest": provenance_manifest,
        "provenance_manifest_hash": provenance_manifest["manifest_hash"],
        "source_provenance_report_grade_validation_plan": source_provenance_report_grade_validation_plan,
        "source_provenance_report_grade_validation_plan_hash": source_provenance_report_grade_validation_plan[
            "validation_plan_sha256"
        ],
        "report_grade_ready_slot_count": source_provenance_report_grade_validation_plan["ready_slot_count"],
        "report_grade_blocking_slot_count": source_provenance_report_grade_validation_plan["blocking_slot_count"],
        "trusted_provenance_diff": dict(trusted_diff) if trusted_diff else missing_integrity_trusted_diff(
            SOURCE_PROVENANCE_GAP_ID,
            SOURCE_PROVENANCE_TRUSTED_DIFF_BLOCKER_90,
            trusted_tool="report-provenance-manifest",
        ),
        "blockers": blockers,
        "core_accuracy_gates": report_item_provenance_core_accuracy_gates(
            source_path=str(source_reference.get("path") or enriched.get("path") or ""),
            hashes=hashes,
            record_hashes=record_hashes,
            parser=str(source_reference.get("parser") or metadata.get("parser") or ""),
            parser_version=str(source_reference.get("parser_version") or metadata.get("parser_version") or ""),
            parser_confidence=source_reference.get("parser_confidence") or metadata.get("parser_confidence"),
            record_offset=source_reference.get("record_offset"),
            source_index=source_reference.get("source_index"),
            review_status=str(review.get("status") or ""),
            reportability=str(source_reference.get("reportability") or metadata.get("reportability") or ""),
            provenance_manifest=provenance_manifest,
            trusted_diff=trusted_diff,
            report_grade_validation_plan=source_provenance_report_grade_validation_plan,
        ),
    }


def report_item_provenance_core_accuracy_gates(
    *,
    source_path: str,
    hashes: Mapping[str, object],
    record_hashes: Mapping[str, object],
    parser: str,
    parser_version: str,
    parser_confidence: object,
    record_offset: object,
    source_index: object,
    review_status: str,
    reportability: str,
    provenance_manifest: Mapping[str, object] | None = None,
    trusted_diff: Mapping[str, object] | None = None,
    report_grade_validation_plan: Mapping[str, object] | None = None,
) -> list[dict[str, object]]:
    satisfied = []
    if source_path:
        satisfied.append("source path preserved")
    if hashes or record_hashes:
        satisfied.append("source or record hashes preserved")
    if parser or parser_version or parser_confidence:
        satisfied.append("parser/version/confidence preserved")
    if record_offset is not None or source_index is not None:
        satisfied.append("offset or source index preserved when available")
    if review_status or reportability:
        satisfied.append("review/reportability fields preserved")
    if provenance_manifest and provenance_manifest.get("provenance_row_hash"):
        satisfied.append("provenance row hash emitted")
    if provenance_manifest and provenance_manifest.get("manifest_hash"):
        satisfied.append("provenance manifest hash emitted")
    if provenance_manifest and provenance_manifest.get("field_presence_hash"):
        satisfied.append("provenance field-presence hash emitted")
    if report_grade_validation_plan and report_grade_validation_plan.get("validation_plan_sha256"):
        satisfied.append("source provenance report-grade validation plan")
    if report_grade_validation_plan and int(report_grade_validation_plan.get("ready_slot_count") or 0) >= 7:
        satisfied.append("source provenance report-grade ready slots")
    if trusted_diff and trusted_diff.get("status") == "pass":
        satisfied.append("trusted report provenance manifest diff pass")
    return [
        build_accuracy_gate(
            90,
            satisfied_checks=satisfied,
            evidence_refs=[
                f"source_path:{source_path}",
                f"has_hashes:{bool(hashes or record_hashes)}",
                f"parser:{parser}",
                f"review_status:{review_status}",
                f"reportability:{reportability}",
                f"provenance_manifest_hash:{(provenance_manifest or {}).get('manifest_hash', '')}",
                f"source_provenance_report_grade_validation_plan_hash:{(report_grade_validation_plan or {}).get('validation_plan_sha256', '')}",
            ],
        )
    ]


def build_report_provenance_trusted_diff(
    rapid_rows: Sequence[Mapping[str, object]],
    trusted_rows: Sequence[Mapping[str, object]],
    *,
    trusted_tool: str = "report-provenance-manifest",
) -> dict[str, object]:
    mismatches = compare_indexed_integrity_rows(
        index_provenance_rows(rapid_rows),
        index_provenance_rows(trusted_rows),
        fields=(
            "source_path",
            "hashes",
            "record_hashes",
            "parser",
            "parser_version",
            "review_status",
            "reportability",
            "provenance_row_hash",
            "field_presence_hash",
            "completeness_score",
            "manifest_hash",
        ),
    )
    status = "pass" if not mismatches and trusted_tool in FORENSIC_INTEGRITY_TRUSTED_TOOLS else "fail"
    return integrity_trusted_diff_result(
        status=status,
        gap_id=SOURCE_PROVENANCE_GAP_ID,
        blocker=SOURCE_PROVENANCE_TRUSTED_DIFF_BLOCKER_90,
        trusted_tool=trusted_tool,
        compared_fields=[
            "target_citation_id",
            "source_path",
            "hashes",
            "parser",
            "review_status",
            "reportability",
            "provenance_row_hash",
            "field_presence_hash",
            "completeness_score",
            "manifest_hash",
        ],
        mismatches=mismatches,
    )


def compare_indexed_integrity_rows(
    rapid_index: Mapping[str, Mapping[str, object]],
    trusted_index: Mapping[str, Mapping[str, object]],
    *,
    fields: Sequence[str],
) -> list[dict[str, object]]:
    mismatches: list[dict[str, object]] = []
    for key, trusted_row in sorted(trusted_index.items()):
        rapid_row = rapid_index.get(key)
        if rapid_row is None:
            mismatches.append({"id": key, "field": "row", "rapid": None, "trusted": "present"})
            continue
        for field in fields:
            rapid_value = normalize_integrity_value(rapid_row.get(field))
            trusted_value = normalize_integrity_value(trusted_row.get(field))
            if rapid_value != trusted_value:
                mismatches.append({"id": key, "field": field, "rapid": rapid_value, "trusted": trusted_value})
    for key in sorted(set(rapid_index) - set(trusted_index)):
        mismatches.append({"id": key, "field": "row", "rapid": "present", "trusted": None})
    return mismatches


def index_provenance_rows(rows: Sequence[Mapping[str, object]]) -> dict[str, Mapping[str, object]]:
    indexed: dict[str, Mapping[str, object]] = {}
    for row in rows:
        key = str(row.get("target_citation_id") or row.get("review_citation_id") or row.get("source_path") or "")
        if not key:
            continue
        indexed[key] = {
            "source_path": row.get("source_path"),
            "hashes": row.get("hashes"),
            "record_hashes": row.get("record_hashes"),
            "parser": row.get("parser"),
            "parser_version": row.get("parser_version"),
            "review_status": row.get("review_status"),
            "reportability": row.get("reportability"),
            "provenance_row_hash": row.get("provenance_row_hash"),
            "field_presence_hash": (row.get("provenance_manifest") or {}).get("field_presence_hash")
            if isinstance(row.get("provenance_manifest"), Mapping)
            else "",
            "completeness_score": (row.get("provenance_manifest") or {}).get("completeness_score")
            if isinstance(row.get("provenance_manifest"), Mapping)
            else None,
            "manifest_hash": row.get("provenance_manifest_hash"),
        }
    return indexed
