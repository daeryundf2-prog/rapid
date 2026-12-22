"""Progress sections per backlog range."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from .constants import (
    ACQUISITION_QUALITY_PROGRESS_BATCH_ID,
    ACQUISITION_QUALITY_PROGRESS_END,
    ACQUISITION_QUALITY_PROGRESS_START,
    COMMERCIAL_UPLIFT_DEFAULT_BATCH_SIZE,
    ENTERPRISE_GOVERNANCE_PROGRESS_BATCH_ID,
    ENTERPRISE_GOVERNANCE_PROGRESS_END,
    ENTERPRISE_GOVERNANCE_PROGRESS_START,
    FINAL_DELIVERY_PROGRESS_BATCH_ID,
    FINAL_DELIVERY_PROGRESS_END,
    FINAL_DELIVERY_PROGRESS_START,
    FORENSIC_INTEGRITY_PROGRESS_BATCH_ID,
    FORENSIC_INTEGRITY_PROGRESS_END,
    FORENSIC_INTEGRITY_PROGRESS_START,
    FUNCTIONAL_DEFENSIBILITY_PROGRESS_BATCH_ID,
    FUNCTIONAL_DEFENSIBILITY_PROGRESS_END,
    FUNCTIONAL_DEFENSIBILITY_PROGRESS_START,
    MATURITY_GATE_ORDER,
    OPERATIONS_CONTINUITY_PROGRESS_BATCH_ID,
    OPERATIONS_CONTINUITY_PROGRESS_END,
    OPERATIONS_CONTINUITY_PROGRESS_START,
    RELEASE_OPERATIONS_PROGRESS_BATCH_ID,
    RELEASE_OPERATIONS_PROGRESS_END,
    RELEASE_OPERATIONS_PROGRESS_START,
    REPORT_QUALITY_PROGRESS_BATCH_ID,
    REPORT_QUALITY_PROGRESS_END,
    REPORT_QUALITY_PROGRESS_START,
    REVIEW_SCALE_PROGRESS_BATCH_ID,
    REVIEW_SCALE_PROGRESS_END,
    REVIEW_SCALE_PROGRESS_START,
    VALIDATION_SPINE_PROGRESS_BATCH_ID,
    VALIDATION_SPINE_PROGRESS_END,
    VALIDATION_SPINE_PROGRESS_START,
)
from .evidence_chains import (
    acquisition_quality_evidence_chain,
    enterprise_governance_evidence_chain,
    final_delivery_evidence_chain,
    forensic_integrity_evidence_chain,
    operations_continuity_evidence_chain,
    release_operations_evidence_chain,
    report_quality_evidence_chain,
    review_scale_surface_map,
    validation_spine_evidence_chain,
)
from .maturity import gate_remaining_text


def build_functional_defensibility_progress(
    items: Iterable[dict[str, object]],
    *,
    start: int = FUNCTIONAL_DEFENSIBILITY_PROGRESS_START,
    end: int = FUNCTIONAL_DEFENSIBILITY_PROGRESS_END,
    batch_size: int = COMMERCIAL_UPLIFT_DEFAULT_BATCH_SIZE,
) -> dict[str, object]:
    """Summarize the analyst-facing #42-#70 uplift without overstating commercial parity."""

    item_list = [
        item for item in sorted(items, key=lambda current: int(current.get("number") or 0))
        if start <= int(item.get("number") or 0) <= end
    ]
    safe_batch_size = max(1, batch_size)
    gate_counts = functional_progress_gate_counts(item_list)
    next_gate_counts: dict[str, int] = {}
    stage_counts: dict[str, int] = {}
    for item in item_list:
        next_gate = str(item.get("next_required_gate") or "complete")
        stage = str(item.get("highest_maturity_stage") or "none")
        next_gate_counts[next_gate] = next_gate_counts.get(next_gate, 0) + 1
        stage_counts[stage] = stage_counts.get(stage, 0) + 1

    batches: list[dict[str, object]] = []
    for index in range(0, len(item_list), safe_batch_size):
        batch_items = item_list[index : index + safe_batch_size]
        batch_gate_counts = functional_progress_gate_counts(batch_items)
        batches.append(
            {
                "batch_number": len(batches) + 1,
                "batch_id": (
                    f"{FUNCTIONAL_DEFENSIBILITY_PROGRESS_BATCH_ID}-"
                    f"{len(batches) + 1:02d}"
                ),
                "item_numbers": [int(item.get("number") or 0) for item in batch_items],
                "item_count": len(batch_items),
                "categories": sorted({str(item.get("category") or "unknown") for item in batch_items}),
                "status": functional_progress_status(batch_gate_counts, len(batch_items)),
                "gate_counts": batch_gate_counts,
                "next_gate_counts": functional_next_gate_counts(batch_items),
                "items": [functional_progress_item_digest(item) for item in batch_items],
                "required_outputs_before_commercial_claim": [
                    "known-answer-or-cross-tool-validation-evidence",
                    "false-positive-and-false-negative-limitations",
                    "source-hash-parser-version-provenance",
                    "operator-review-signoff",
                    "commercial-readiness-recalculation",
                ],
            }
        )

    next_validation_items = [
        functional_progress_item_digest(item)
        for item in item_list
        if item.get("next_required_gate") in {"validated", "commercial_grade"}
    ][:10]
    return {
        "version": "functional-defensibility-progress-v1",
        "batch_id": FUNCTIONAL_DEFENSIBILITY_PROGRESS_BATCH_ID,
        "target_range": {"start": start, "end": end},
        "item_count": len(item_list),
        "batch_size": safe_batch_size,
        "batch_count": len(batches),
        "status": functional_progress_status(gate_counts, len(item_list)),
        "commercial_claim_allowed": False,
        "commercial_claim_rule": (
            "This section tracks #42-#70 implementation/usability progress only; "
            "commercial-grade claims still require validated and commercial_grade gates for every item."
        ),
        "gate_counts": gate_counts,
        "next_gate_counts": next_gate_counts,
        "highest_maturity_stage_counts": stage_counts,
        "next_validation_items": next_validation_items,
        "batches": batches,
    }


def functional_progress_gate_counts(items: Iterable[dict[str, object]]) -> dict[str, int]:
    item_list = list(items)
    return {
        gate_name: sum(1 for item in item_list if maturity_gate_passed(item, gate_name))
        for gate_name in MATURITY_GATE_ORDER
    }


def maturity_gate_passed(item: dict[str, object], gate_name: str) -> bool:
    gates = item.get("maturity_gates")
    if not isinstance(gates, dict):
        return False
    gate = gates.get(gate_name)
    return bool(isinstance(gate, dict) and gate.get("passed"))


def functional_next_gate_counts(items: Iterable[dict[str, object]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        gate_name = str(item.get("next_required_gate") or "complete")
        counts[gate_name] = counts.get(gate_name, 0) + 1
    return counts


def functional_progress_status(gate_counts: dict[str, int], item_count: int) -> str:
    if item_count == 0:
        return "empty"
    if gate_counts.get("commercial_grade", 0) == item_count:
        return "commercial-grade"
    if gate_counts.get("validated", 0) == item_count:
        return "validated-not-commercial"
    if gate_counts.get("usable", 0) == item_count:
        return "usable-internal-validation-required"
    if gate_counts.get("implemented", 0) == item_count:
        return "implemented-usability-required"
    return "implementation-required"


def functional_progress_item_digest(item: dict[str, object]) -> dict[str, object]:
    next_gate = str(item.get("next_required_gate") or "")
    return {
        "number": int(item.get("number") or 0),
        "title": str(item.get("title") or ""),
        "category": str(item.get("category") or ""),
        "severity": str(item.get("severity") or ""),
        "status": str(item.get("status") or ""),
        "highest_maturity_stage": str(item.get("highest_maturity_stage") or "none"),
        "next_required_gate": next_gate,
        "next_required_action": gate_remaining_text(item, next_gate or "commercial_grade"),
        "commercial_grade_ready": bool(item.get("commercial_grade_ready")),
    }


def build_review_scale_resilience_progress(
    items: Iterable[dict[str, object]],
    *,
    start: int = REVIEW_SCALE_PROGRESS_START,
    end: int = REVIEW_SCALE_PROGRESS_END,
) -> dict[str, object]:
    """Track #76-#80 review-scale controls across file, API, UI, and job surfaces."""

    item_list = [
        item for item in sorted(items, key=lambda current: int(current.get("number") or 0))
        if start <= int(item.get("number") or 0) <= end
    ]
    gate_counts = functional_progress_gate_counts(item_list)
    return {
        "version": "review-scale-resilience-progress-v1",
        "batch_id": REVIEW_SCALE_PROGRESS_BATCH_ID,
        "target_range": {"start": start, "end": end},
        "item_count": len(item_list),
        "item_numbers": [int(item.get("number") or 0) for item in item_list],
        "status": functional_progress_status(gate_counts, len(item_list)),
        "commercial_claim_allowed": False,
        "gate_counts": gate_counts,
        "next_gate_counts": functional_next_gate_counts(item_list),
        "surface_map": review_scale_surface_map(),
        "items": [review_scale_item_digest(item) for item in item_list],
        "required_outputs_before_commercial_claim": [
            "trusted-hash-cache-manifest",
            "trusted-duplicate-file-manifest",
            "trusted-pagination-cursor-manifest",
            "trusted-ui-virtualization-browser-e2e-manifest",
            "trusted-cancellation-retry-transition-manifest",
            "large-case replay proving stable latency, bounded memory, and no hidden dropped rows",
        ],
        "reportability_rule": (
            "#76-#80 controls reduce review overload, but they must not be advertised as commercial-scale "
            "complete until trusted manifests and large-case replay evidence are attached."
        ),
    }


def review_scale_item_digest(item: dict[str, object]) -> dict[str, object]:
    digest = functional_progress_item_digest(item)
    surface = review_scale_surface_map().get(str(digest["number"]), {})
    digest["component"] = surface.get("component", "")
    digest["primary_outputs"] = surface.get("primary_outputs", [])
    digest["trusted_manifest_required"] = surface.get("trusted_manifest", "")
    return digest


def build_validation_spine_progress(
    items: Iterable[dict[str, object]],
    *,
    start: int = VALIDATION_SPINE_PROGRESS_START,
    end: int = VALIDATION_SPINE_PROGRESS_END,
    validation_evidence_summary: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Track the #81-#85 evidence spine that turns implemented parsers into defensible claims."""

    item_list = [
        item for item in sorted(items, key=lambda current: int(current.get("number") or 0))
        if start <= int(item.get("number") or 0) <= end
    ]
    validation_evidence_summary = validation_evidence_summary or {}
    mapped_numbers = validation_evidence_summary.get("mapped_item_numbers")
    mapped_set = {
        int(number)
        for number in mapped_numbers
        if isinstance(number, int) or (isinstance(number, str) and number.isdigit())
    } if isinstance(mapped_numbers, list) else set()
    gate_counts = functional_progress_gate_counts(item_list)
    return {
        "version": "validation-spine-progress-v1",
        "batch_id": VALIDATION_SPINE_PROGRESS_BATCH_ID,
        "target_range": {"start": start, "end": end},
        "item_count": len(item_list),
        "item_numbers": [int(item.get("number") or 0) for item in item_list],
        "status": functional_progress_status(gate_counts, len(item_list)),
        "commercial_claim_allowed": False,
        "gate_counts": gate_counts,
        "next_gate_counts": functional_next_gate_counts(item_list),
        "validation_package_attached": bool(validation_evidence_summary.get("validation_package_attached")),
        "mapped_item_numbers_in_range": sorted(number for number in mapped_set if start <= number <= end),
        "evidence_chain": validation_spine_evidence_chain(),
        "items": [validation_spine_item_digest(item) for item in item_list],
        "required_outputs_before_commercial_claim": [
            "known-answer-manifest-with-existing-evidence-paths",
            "fixture-corpus-manifest",
            "fp-fn-risk-register",
            "independent-validation-signoff",
            "validation-package-hash-manifest",
            "commercial-readiness-rerun-showing-commercial-grade-gates-with-no-blockers",
        ],
        "reportability_rule": (
            "#81-#85 are validation infrastructure controls. They can promote internal validated gates, "
            "but commercial-grade claims still require matching external/trusted evidence and no remaining item blockers."
        ),
    }


def validation_spine_item_digest(item: dict[str, object]) -> dict[str, object]:
    digest = functional_progress_item_digest(item)
    chain = {
        int(row["item_number"]): row
        for row in validation_spine_evidence_chain()
        if isinstance(row.get("item_number"), int)
    }
    row = chain.get(int(digest["number"]))
    if row:
        digest["component"] = row["component"]
        digest["produces"] = row["produces"]
        digest["primary_outputs"] = row.get("primary_outputs", [row["produces"]])
        digest["trusted_diff_required"] = row["trusted_diff"]
    return digest


def build_forensic_integrity_progress(
    items: Iterable[dict[str, object]],
    *,
    start: int = FORENSIC_INTEGRITY_PROGRESS_START,
    end: int = FORENSIC_INTEGRITY_PROGRESS_END,
    validation_evidence_summary: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Track #86-#90 custody, hash, audit, reproducibility, and provenance controls."""

    item_list = [
        item for item in sorted(items, key=lambda current: int(current.get("number") or 0))
        if start <= int(item.get("number") or 0) <= end
    ]
    validation_evidence_summary = validation_evidence_summary or {}
    mapped_numbers = validation_evidence_summary.get("mapped_item_numbers")
    mapped_set = {
        int(number)
        for number in mapped_numbers
        if isinstance(number, int) or (isinstance(number, str) and number.isdigit())
    } if isinstance(mapped_numbers, list) else set()
    gate_counts = functional_progress_gate_counts(item_list)
    return {
        "version": "forensic-integrity-progress-v1",
        "batch_id": FORENSIC_INTEGRITY_PROGRESS_BATCH_ID,
        "target_range": {"start": start, "end": end},
        "item_count": len(item_list),
        "item_numbers": [int(item.get("number") or 0) for item in item_list],
        "status": functional_progress_status(gate_counts, len(item_list)),
        "commercial_claim_allowed": False,
        "gate_counts": gate_counts,
        "next_gate_counts": functional_next_gate_counts(item_list),
        "validation_package_attached": bool(validation_evidence_summary.get("validation_package_attached")),
        "mapped_item_numbers_in_range": sorted(number for number in mapped_set if start <= number <= end),
        "evidence_chain": forensic_integrity_evidence_chain(),
        "items": [forensic_integrity_item_digest(item) for item in item_list],
        "required_outputs_before_commercial_claim": [
            "trusted-custody-event-manifest",
            "trusted-acquisition-hash-manifest",
            "trusted-audit-hash-chain-manifest",
            "trusted-report-replay-manifest",
            "trusted-report-provenance-manifest",
            "case-export-json-bundled-with-citation-index-and-source-hashes",
        ],
        "reportability_rule": (
            "#86-#90 make single-case review exports more defensible, but commercial/report-defensible claims "
            "still require trusted custody, acquisition hash, audit, replay, and provenance manifests."
        ),
    }


def forensic_integrity_item_digest(item: dict[str, object]) -> dict[str, object]:
    digest = functional_progress_item_digest(item)
    chain = {
        int(row["item_number"]): row
        for row in forensic_integrity_evidence_chain()
        if isinstance(row.get("item_number"), int)
    }
    row = chain.get(int(digest["number"]))
    if row:
        digest["component"] = row["component"]
        digest["produces"] = row["produces"]
        digest["primary_outputs"] = row.get("primary_outputs", [row["produces"]])
        digest["trusted_diff_required"] = row["trusted_diff"]
    return digest


def build_report_quality_progress(
    items: Iterable[dict[str, object]],
    *,
    start: int = REPORT_QUALITY_PROGRESS_START,
    end: int = REPORT_QUALITY_PROGRESS_END,
    validation_evidence_summary: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Track #91-#95 reportability, warning, legal, exhibit, and tool-version controls."""

    item_list = [
        item for item in sorted(items, key=lambda current: int(current.get("number") or 0))
        if start <= int(item.get("number") or 0) <= end
    ]
    validation_evidence_summary = validation_evidence_summary or {}
    mapped_numbers = validation_evidence_summary.get("mapped_item_numbers")
    mapped_set = {
        int(number)
        for number in mapped_numbers
        if isinstance(number, int) or (isinstance(number, str) and number.isdigit())
    } if isinstance(mapped_numbers, list) else set()
    gate_counts = functional_progress_gate_counts(item_list)
    return {
        "version": "report-quality-progress-v1",
        "batch_id": REPORT_QUALITY_PROGRESS_BATCH_ID,
        "target_range": {"start": start, "end": end},
        "item_count": len(item_list),
        "item_numbers": [int(item.get("number") or 0) for item in item_list],
        "status": functional_progress_status(gate_counts, len(item_list)),
        "commercial_claim_allowed": False,
        "gate_counts": gate_counts,
        "next_gate_counts": functional_next_gate_counts(item_list),
        "validation_package_attached": bool(validation_evidence_summary.get("validation_package_attached")),
        "mapped_item_numbers_in_range": sorted(number for number in mapped_set if start <= number <= end),
        "evidence_chain": report_quality_evidence_chain(),
        "items": [report_quality_item_digest(item) for item in item_list],
        "required_outputs_before_commercial_claim": [
            "trusted-parser-confidence-calibration-manifest",
            "trusted-validation-warning-checklist",
            "jurisdiction-approved-legal-limitation-wording",
            "signed-or-notarized-court-exhibit-manifest",
            "trusted-external-tool-transcripts-and-version-log",
        ],
        "reportability_rule": (
            "#91-#95 make report exports safer to review, cite, and package, but commercial/report-defensible "
            "claims still require trusted calibration, warning, legal, exhibit, and external-tool evidence."
        ),
    }


def report_quality_item_digest(item: dict[str, object]) -> dict[str, object]:
    digest = functional_progress_item_digest(item)
    chain = {
        int(row["item_number"]): row
        for row in report_quality_evidence_chain()
        if isinstance(row.get("item_number"), int)
    }
    row = chain.get(int(digest["number"]))
    if row:
        digest["component"] = row["component"]
        digest["produces"] = row["produces"]
        digest["primary_outputs"] = row.get("primary_outputs", [row["produces"]])
        digest["trusted_diff_required"] = row["trusted_diff"]
    return digest


def build_acquisition_quality_progress(
    items: Iterable[dict[str, object]],
    *,
    start: int = ACQUISITION_QUALITY_PROGRESS_START,
    end: int = ACQUISITION_QUALITY_PROGRESS_END,
    validation_evidence_summary: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Track #96-#100 acquisition metadata, time normalization, contamination, and tamper controls."""

    item_list = [
        item for item in sorted(items, key=lambda current: int(current.get("number") or 0))
        if start <= int(item.get("number") or 0) <= end
    ]
    validation_evidence_summary = validation_evidence_summary or {}
    mapped_numbers = validation_evidence_summary.get("mapped_item_numbers")
    mapped_set = {
        int(number)
        for number in mapped_numbers
        if isinstance(number, int) or (isinstance(number, str) and number.isdigit())
    } if isinstance(mapped_numbers, list) else set()
    gate_counts = functional_progress_gate_counts(item_list)
    return {
        "version": "acquisition-quality-progress-v1",
        "batch_id": ACQUISITION_QUALITY_PROGRESS_BATCH_ID,
        "target_range": {"start": start, "end": end},
        "item_count": len(item_list),
        "item_numbers": [int(item.get("number") or 0) for item in item_list],
        "status": functional_progress_status(gate_counts, len(item_list)),
        "commercial_claim_allowed": False,
        "gate_counts": gate_counts,
        "next_gate_counts": functional_next_gate_counts(item_list),
        "validation_package_attached": bool(validation_evidence_summary.get("validation_package_attached")),
        "mapped_item_numbers_in_range": sorted(number for number in mapped_set if start <= number <= end),
        "evidence_chain": acquisition_quality_evidence_chain(),
        "items": [acquisition_quality_item_digest(item) for item in item_list],
        "required_outputs_before_commercial_claim": [
            "signed-acquisition-handoff-with-write-blocker-metadata",
            "trusted-timezone-normalization-matrix",
            "trusted-clock-skew-baseline",
            "trusted-contamination-checklist",
            "external-signature-or-notarization-attestation",
        ],
        "reportability_rule": (
            "#96-#100 make evidence handling and export warnings visible, but commercial/report-defensible "
            "claims still require signed acquisition, trusted time/skew/contamination manifests, and external notarization."
        ),
    }


def acquisition_quality_item_digest(item: dict[str, object]) -> dict[str, object]:
    digest = functional_progress_item_digest(item)
    chain = {
        int(row["item_number"]): row
        for row in acquisition_quality_evidence_chain()
        if isinstance(row.get("item_number"), int)
    }
    row = chain.get(int(digest["number"]))
    if row:
        digest["component"] = row["component"]
        digest["produces"] = row["produces"]
        digest["primary_outputs"] = row.get("primary_outputs", [row["produces"]])
        digest["trusted_diff_required"] = row["trusted_diff"]
    return digest


def build_release_operations_progress(
    items: Iterable[dict[str, object]],
    *,
    start: int = RELEASE_OPERATIONS_PROGRESS_START,
    end: int = RELEASE_OPERATIONS_PROGRESS_END,
    validation_evidence_summary: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Track #101-#105 installer, package, update, and crash-reporting release controls."""

    item_list = [
        item for item in sorted(items, key=lambda current: int(current.get("number") or 0))
        if start <= int(item.get("number") or 0) <= end
    ]
    validation_evidence_summary = validation_evidence_summary or {}
    mapped_numbers = validation_evidence_summary.get("mapped_item_numbers")
    mapped_set = {
        int(number)
        for number in mapped_numbers
        if isinstance(number, int) or (isinstance(number, str) and number.isdigit())
    } if isinstance(mapped_numbers, list) else set()
    gate_counts = functional_progress_gate_counts(item_list)
    return {
        "version": "release-operations-progress-v1",
        "batch_id": RELEASE_OPERATIONS_PROGRESS_BATCH_ID,
        "target_range": {"start": start, "end": end},
        "item_count": len(item_list),
        "item_numbers": [int(item.get("number") or 0) for item in item_list],
        "status": functional_progress_status(gate_counts, len(item_list)),
        "commercial_claim_allowed": False,
        "gate_counts": gate_counts,
        "next_gate_counts": functional_next_gate_counts(item_list),
        "validation_package_attached": bool(validation_evidence_summary.get("validation_package_attached")),
        "mapped_item_numbers_in_range": sorted(number for number in mapped_set if start <= number <= end),
        "evidence_chain": release_operations_evidence_chain(),
        "items": [release_operations_item_digest(item) for item in item_list],
        "required_outputs_before_commercial_claim": [
            "signed-windows-msi-or-exe-with-authenticode-timestamp-log",
            "notarized-macos-pkg-or-dmg-with-gatekeeper-assessment",
            "linux-deb-rpm-appimage-with-clean-install-smoke-logs",
            "hosted-signed-update-channel-with-rollback-test-evidence",
            "trusted-local-crash-redaction-export-review",
        ],
        "reportability_rule": (
            "#101-#105 make local release artifacts and crash reports inspectable, but commercial deployment "
            "claims still require real platform signing, notarization, package smoke logs, hosted update evidence, and crash export review."
        ),
    }


def release_operations_item_digest(item: dict[str, object]) -> dict[str, object]:
    digest = functional_progress_item_digest(item)
    chain = {
        int(row["item_number"]): row
        for row in release_operations_evidence_chain()
        if isinstance(row.get("item_number"), int)
    }
    row = chain.get(int(digest["number"]))
    if row:
        digest["component"] = row["component"]
        digest["produces"] = row["produces"]
        digest["primary_outputs"] = row.get("primary_outputs", [row["produces"]])
        digest["trusted_diff_required"] = row["trusted_diff"]
    return digest


def build_enterprise_governance_progress(
    items: Iterable[dict[str, object]],
    *,
    start: int = ENTERPRISE_GOVERNANCE_PROGRESS_START,
    end: int = ENTERPRISE_GOVERNANCE_PROGRESS_END,
    validation_evidence_summary: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Track #106-#110 local-only, license, RBAC, multi-user, and collaboration audit controls."""

    item_list = [
        item for item in sorted(items, key=lambda current: int(current.get("number") or 0))
        if start <= int(item.get("number") or 0) <= end
    ]
    validation_evidence_summary = validation_evidence_summary or {}
    mapped_numbers = validation_evidence_summary.get("mapped_item_numbers")
    mapped_set = {
        int(number)
        for number in mapped_numbers
        if isinstance(number, int) or (isinstance(number, str) and number.isdigit())
    } if isinstance(mapped_numbers, list) else set()
    gate_counts = functional_progress_gate_counts(item_list)
    return {
        "version": "enterprise-governance-progress-v1",
        "batch_id": ENTERPRISE_GOVERNANCE_PROGRESS_BATCH_ID,
        "target_range": {"start": start, "end": end},
        "item_count": len(item_list),
        "item_numbers": [int(item.get("number") or 0) for item in item_list],
        "status": functional_progress_status(gate_counts, len(item_list)),
        "commercial_claim_allowed": False,
        "gate_counts": gate_counts,
        "next_gate_counts": functional_next_gate_counts(item_list),
        "validation_package_attached": bool(validation_evidence_summary.get("validation_package_attached")),
        "mapped_item_numbers_in_range": sorted(number for number in mapped_set if start <= number <= end),
        "evidence_chain": enterprise_governance_evidence_chain(),
        "items": [enterprise_governance_item_digest(item) for item in item_list],
        "required_outputs_before_commercial_claim": [
            "trusted-local-only-deployment-policy-and-network-egress-smoke",
            "trusted-license-authority-review-if-activation-is-enabled",
            "per-action-rbac-enforcement-test-log",
            "multi-user-case-server-security-architecture-review",
            "trusted-collaboration-audit-and-conflict-handling-review",
        ],
        "reportability_rule": (
            "#106-#110 document local-first enterprise guardrails and review/audit scope, but commercial "
            "multi-user or RBAC claims still require a real shared server, enforcement tests, identity handling, and trusted audit review."
        ),
    }


def enterprise_governance_item_digest(item: dict[str, object]) -> dict[str, object]:
    digest = functional_progress_item_digest(item)
    chain = {
        int(row["item_number"]): row
        for row in enterprise_governance_evidence_chain()
        if isinstance(row.get("item_number"), int)
    }
    row = chain.get(int(digest["number"]))
    if row:
        digest["component"] = row["component"]
        digest["produces"] = row["produces"]
        digest["primary_outputs"] = row.get("primary_outputs", [row["produces"]])
        digest["trusted_diff_required"] = row["trusted_diff"]
    return digest


def build_operations_continuity_progress(
    items: Iterable[dict[str, object]],
    *,
    start: int = OPERATIONS_CONTINUITY_PROGRESS_START,
    end: int = OPERATIONS_CONTINUITY_PROGRESS_END,
    validation_evidence_summary: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Track #111-#115 backup, release-note, LTS, support, and training controls."""

    item_list = [
        item for item in sorted(items, key=lambda current: int(current.get("number") or 0))
        if start <= int(item.get("number") or 0) <= end
    ]
    validation_evidence_summary = validation_evidence_summary or {}
    mapped_numbers = validation_evidence_summary.get("mapped_item_numbers")
    mapped_set = {
        int(number)
        for number in mapped_numbers
        if isinstance(number, int) or (isinstance(number, str) and number.isdigit())
    } if isinstance(mapped_numbers, list) else set()
    gate_counts = functional_progress_gate_counts(item_list)
    return {
        "version": "operations-continuity-progress-v1",
        "batch_id": OPERATIONS_CONTINUITY_PROGRESS_BATCH_ID,
        "target_range": {"start": start, "end": end},
        "item_count": len(item_list),
        "item_numbers": [int(item.get("number") or 0) for item in item_list],
        "status": functional_progress_status(gate_counts, len(item_list)),
        "commercial_claim_allowed": False,
        "gate_counts": gate_counts,
        "next_gate_counts": functional_next_gate_counts(item_list),
        "validation_package_attached": bool(validation_evidence_summary.get("validation_package_attached")),
        "mapped_item_numbers_in_range": sorted(number for number in mapped_set if start <= number <= end),
        "evidence_chain": operations_continuity_evidence_chain(),
        "items": [operations_continuity_item_digest(item) for item in item_list],
        "required_outputs_before_commercial_claim": [
            "trusted-backup-restore-rehearsal-log-and-migration-corpus",
            "release-notes-ci-gate-with-known-limits-validation-and-migration-notes",
            "operator-maintained-lts-branch-and-hotfix-backport-proof",
            "staffed-support-desk-sla-attestation",
            "training-delivery-log-with-scoring-rubric",
        ],
        "reportability_rule": (
            "#111-#115 provide local continuity commands and packaged operations documents, but commercial "
            "operations claims still require real restore drills, CI release-note gates, maintained LTS/hotfix process, staffed SLA, and training delivery evidence."
        ),
    }


def operations_continuity_item_digest(item: dict[str, object]) -> dict[str, object]:
    digest = functional_progress_item_digest(item)
    chain = {
        int(row["item_number"]): row
        for row in operations_continuity_evidence_chain()
        if isinstance(row.get("item_number"), int)
    }
    row = chain.get(int(digest["number"]))
    if row:
        digest["component"] = row["component"]
        digest["produces"] = row["produces"]
        digest["primary_outputs"] = row.get("primary_outputs", [row["produces"]])
        digest["trusted_diff_required"] = row["trusted_diff"]
    return digest


def build_final_delivery_progress(
    items: Iterable[dict[str, object]],
    *,
    start: int = FINAL_DELIVERY_PROGRESS_START,
    end: int = FINAL_DELIVERY_PROGRESS_END,
    validation_evidence_summary: Mapping[str, object] | None = None,
) -> dict[str, object]:
    """Track #116-#120 quickstart, admin, hardening, sandbox, and dependency release controls."""

    item_list = [
        item for item in sorted(items, key=lambda current: int(current.get("number") or 0))
        if start <= int(item.get("number") or 0) <= end
    ]
    validation_evidence_summary = validation_evidence_summary or {}
    mapped_numbers = validation_evidence_summary.get("mapped_item_numbers")
    mapped_set = {
        int(number)
        for number in mapped_numbers
        if isinstance(number, int) or (isinstance(number, str) and number.isdigit())
    } if isinstance(mapped_numbers, list) else set()
    gate_counts = functional_progress_gate_counts(item_list)
    return {
        "version": "final-delivery-progress-v1",
        "batch_id": FINAL_DELIVERY_PROGRESS_BATCH_ID,
        "target_range": {"start": start, "end": end},
        "item_count": len(item_list),
        "item_numbers": [int(item.get("number") or 0) for item in item_list],
        "status": functional_progress_status(gate_counts, len(item_list)),
        "commercial_claim_allowed": False,
        "gate_counts": gate_counts,
        "next_gate_counts": functional_next_gate_counts(item_list),
        "validation_package_attached": bool(validation_evidence_summary.get("validation_package_attached")),
        "mapped_item_numbers_in_range": sorted(number for number in mapped_set if start <= number <= end),
        "evidence_chain": final_delivery_evidence_chain(),
        "items": [final_delivery_item_digest(item) for item in item_list],
        "required_outputs_before_commercial_claim": [
            "trusted-quickstart-lab-run-log",
            "trusted-admin-deployment-proof",
            "independent-appsec-review",
            "trusted-malicious-evidence-sandbox-corpus",
            "scheduled-ci-advisory-scan-and-sbom-publication",
        ],
        "reportability_rule": (
            "#116-#120 package the final analyst/admin/security/dependency materials, but commercial release "
            "claims still require real lab runs, admin deployment proof, independent AppSec, OS/corpus sandbox evidence, and CI/SBOM monitoring."
        ),
    }


def final_delivery_item_digest(item: dict[str, object]) -> dict[str, object]:
    digest = functional_progress_item_digest(item)
    chain = {
        int(row["item_number"]): row
        for row in final_delivery_evidence_chain()
        if isinstance(row.get("item_number"), int)
    }
    row = chain.get(int(digest["number"]))
    if row:
        digest["component"] = row["component"]
        digest["produces"] = row["produces"]
        digest["primary_outputs"] = row.get("primary_outputs", [row["produces"]])
        digest["trusted_diff_required"] = row["trusted_diff"]
    return digest
