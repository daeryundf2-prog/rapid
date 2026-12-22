"""Commercial blocker lanes, separation, execution package and platform actionability."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping

from .constants import COMMERCIAL_UPLIFT_DEFAULT_BATCH_SIZE
from .maturity import gate_remaining_text, normalize_blocker_key, priority_sort_key
from .runner_hints import trusted_diff_runner_hint


def sha256_json(value: object) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


COMMERCIAL_BLOCKER_LANES = {
    "native-parser-depth": {
        "patterns": (
            "native",
            "parser",
            "binxml",
            "ese",
            "registry",
            "mft",
            "usn",
            "edb",
            "sqlite",
            "artifact",
            "schema",
        ),
        "internally_actionable": True,
        "next_action": "Implement or deepen parser logic, then lock row-level expected output with fixtures.",
    },
    "known-answer-validation": {
        "patterns": (
            "known-answer",
            "validation",
            "fixture",
            "corpus",
            "cross-tool",
            "false-positive",
            "false-negative",
            "trusted diff",
        ),
        "internally_actionable": True,
        "next_action": "Attach fixture/corpus manifests and pass/fail assertions that map directly to item numbers.",
    },
    "large-scale-performance": {
        "patterns": (
            "large",
            "1tb",
            "10tb",
            "10m",
            "memory",
            "latency",
            "benchmark",
            "stress",
            "pagination",
            "cursor",
            "virtualization",
        ),
        "internally_actionable": True,
        "next_action": "Run bounded synthetic benchmarks now and reserve real-device scale proof as external evidence.",
    },
    "security-legal-assurance": {
        "patterns": (
            "legal",
            "audit",
            "custody",
            "tamper",
            "signed",
            "signing",
            "signature",
            "appsec",
            "sandbox",
            "credential",
            "rbac",
        ),
        "internally_actionable": False,
        "next_action": "Produce internal controls first; commercial claim still needs independent/security signoff evidence.",
    },
    "platform-release-evidence": {
        "patterns": (
            "windows",
            "macos",
            "linux",
            "installer",
            "notarization",
            "authenticode",
            "linux package",
            "platform package",
            "release",
            "auto-update",
            "sbom",
            "ci advisory",
            "scheduled ci",
        ),
        "internally_actionable": False,
        "next_action": "Generate packaging manifests internally; final commercial gate needs signed platform smoke evidence.",
    },
    "external-operator-evidence": {
        "patterns": (
            "external",
            "independent",
            "operator",
            "staffed",
            "sla",
            "training",
            "lab-run",
            "deployment proof",
            "real hardware",
        ),
        "internally_actionable": False,
        "next_action": "Record the blocker explicitly and collect the external run/signoff artifact when available.",
    },
}
COMMERCIAL_BLOCKER_LANE_PRIORITY = (
    "external-operator-evidence",
    "platform-release-evidence",
    "security-legal-assurance",
    "large-scale-performance",
    "native-parser-depth",
    "known-answer-validation",
)


def build_commercial_blocker_matrix(items: Iterable[dict[str, object]]) -> dict[str, object]:
    item_list = [item for item in items if not bool(item.get("commercial_grade_ready"))]
    rows = [commercial_blocker_row(item) for item in sorted(item_list, key=priority_sort_key)]
    lane_counts: dict[str, int] = {}
    actionability_counts = {"internal": 0, "external_or_trusted_evidence": 0}
    next_gate_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    severity_counts: dict[str, int] = {}
    for row in rows:
        lanes = row.get("blocker_lanes") if isinstance(row.get("blocker_lanes"), list) else []
        for lane_value in lanes or [row.get("blocker_lane") or "unknown"]:
            lane = str(lane_value or "unknown")
            lane_counts[lane] = lane_counts.get(lane, 0) + 1
        if row.get("internally_actionable"):
            actionability_counts["internal"] += 1
        if row.get("external_or_trusted_evidence_required"):
            actionability_counts["external_or_trusted_evidence"] += 1
        next_gate = str(row.get("next_required_gate") or "complete")
        next_gate_counts[next_gate] = next_gate_counts.get(next_gate, 0) + 1
        category = str(row.get("category") or "unknown")
        category_counts[category] = category_counts.get(category, 0) + 1
        severity = str(row.get("severity") or "unknown")
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    return {
        "version": "commercial-blocker-matrix-v1",
        "item_count": len(rows),
        "commercial_claim_allowed": len(rows) == 0,
        "lane_counts": lane_counts,
        "actionability_counts": actionability_counts,
        "next_gate_counts": next_gate_counts,
        "category_counts": category_counts,
        "severity_counts": severity_counts,
        "internally_actionable_count": actionability_counts["internal"],
        "external_or_trusted_evidence_count": actionability_counts["external_or_trusted_evidence"],
        "top_internal_items": [row for row in rows if row.get("internally_actionable")][:10],
        "top_external_evidence_items": [row for row in rows if not row.get("internally_actionable")][:10],
        "rows": rows,
        "rule": (
            "Rows classify why commercial_grade is blocked; internally_actionable=true does not mean commercial-ready, "
            "only that the next narrowing step can be produced inside the repo before external evidence is collected."
        ),
    }


def build_blocker_separation_profile(blocker_matrix: Mapping[str, object]) -> dict[str, object]:
    rows = [row for row in blocker_matrix.get("rows", []) if isinstance(row, Mapping)]
    internal_only = [
        row for row in rows
        if bool(row.get("internally_actionable")) and not bool(row.get("external_or_trusted_evidence_required"))
    ]
    internal_then_external = [
        row for row in rows
        if bool(row.get("internally_actionable")) and bool(row.get("external_or_trusted_evidence_required"))
    ]
    external_only = [
        row for row in rows
        if not bool(row.get("internally_actionable")) and bool(row.get("external_or_trusted_evidence_required"))
    ]
    next_internal_batch = [
        blocker_separation_work_item(row, lane="internal-implementation")
        for row in (internal_only + internal_then_external)[:5]
    ]
    next_external_evidence_batch = [
        blocker_separation_work_item(row, lane="external-evidence")
        for row in (external_only + internal_then_external)[:5]
    ]
    lane_action_map = {
        lane: {
            "internally_actionable": bool(profile.get("internally_actionable")),
            "next_action": str(profile.get("next_action") or ""),
        }
        for lane, profile in COMMERCIAL_BLOCKER_LANES.items()
    }
    return {
        "version": "blocker-separation-profile-v1",
        "immediate_queue_item": 10,
        "status": "separated-internal-and-external-blockers",
        "internal_only_count": len(internal_only),
        "internal_then_external_count": len(internal_then_external),
        "external_only_count": len(external_only),
        "summary": {
            "internal_work_available": len(internal_only) + len(internal_then_external),
            "external_or_trusted_evidence_required": len(external_only) + len(internal_then_external),
            "commercial_claim_allowed": bool(blocker_matrix.get("commercial_claim_allowed")),
        },
        "lane_action_map": lane_action_map,
        "next_internal_batch": next_internal_batch,
        "next_external_evidence_batch": next_external_evidence_batch,
        "operator_rule": (
            "Do internal implementation/fixture/reporting work first, but keep commercial_grade=false until "
            "the paired trusted-tool, independent-review, signed-platform, large-hardware, or staffed-support evidence is attached."
        ),
    }


def build_blocker_execution_package(
    blocker_matrix: Mapping[str, object],
    blocker_separation_profile: Mapping[str, object],
    *,
    validation_evidence_summary: Mapping[str, object],
    mac_first_evidence_summary: Mapping[str, object],
    batch_size: int = COMMERCIAL_UPLIFT_DEFAULT_BATCH_SIZE,
) -> dict[str, object]:
    """Create an operator-friendly next-action package without satisfying gates."""

    rows = [row for row in blocker_matrix.get("rows", []) if isinstance(row, Mapping)]
    internal_rows = [
        blocker_execution_row(row, lane="internal")
        for row in rows
        if bool(row.get("internally_actionable"))
    ][: max(1, batch_size)]
    external_rows = [
        blocker_execution_row(row, lane="external")
        for row in rows
        if bool(row.get("external_or_trusted_evidence_required"))
    ][: max(1, batch_size)]
    internal_item_numbers = [int(row["number"]) for row in internal_rows if int(row.get("number") or 0)]
    external_item_numbers = [int(row["number"]) for row in external_rows if int(row.get("number") or 0)]
    mapped_validation_items = validation_evidence_summary.get("mapped_item_numbers")
    if not isinstance(mapped_validation_items, list):
        mapped_validation_items = []
    supported_mac_items = mac_first_evidence_summary.get("supports_backlog_items")
    if not isinstance(supported_mac_items, list):
        supported_mac_items = []
    package: dict[str, object] = {
        "profile_version": "commercial-blocker-execution-package-v1",
        "status": "commercial-claim-blocked" if rows else "commercial-ready",
        "commercial_claim_allowed": not bool(rows),
        "batch_size": max(1, batch_size),
        "internal_batch": internal_rows,
        "external_evidence_batch": external_rows,
        "internal_item_numbers": internal_item_numbers,
        "external_evidence_item_numbers": external_item_numbers,
        "validation_evidence_attached_item_count": len(mapped_validation_items),
        "mac_first_supported_item_count": len(supported_mac_items),
        "recommended_commands": blocker_execution_commands(internal_item_numbers),
        "operator_evidence_checklist": [
            "Attach known-answer or trusted-tool diff JSON before moving an item to validated.",
            "Attach provider/export/API diff evidence for cloud, mailbox, messenger, and AI service outputs.",
            "Attach signed platform smoke, notarization, and installer evidence before release claims.",
            "Attach large hardware benchmark logs before 1TB-10TB or million-record claims.",
            "Rerun commercial-readiness after each evidence batch and keep blocker rows non-destructive.",
        ],
        "separation_counts": blocker_separation_profile.get("summary", {}),
        "claim_rule": (
            "This package is an execution checklist. It does not pass validation or commercial_grade gates; "
            "only attached validation packages and cleared blockers can do that."
        ),
    }
    package["package_hash"] = sha256_json({key: value for key, value in package.items() if key != "package_hash"})
    return package


def blocker_execution_row(row: Mapping[str, object], *, lane: str) -> dict[str, object]:
    number = int(row.get("number") or 0)
    lanes = row.get("blocker_lanes") if isinstance(row.get("blocker_lanes"), list) else []
    output = {
        "number": number,
        "title": str(row.get("title") or ""),
        "lane": lane,
        "category": str(row.get("category") or ""),
        "severity": str(row.get("severity") or ""),
        "next_required_gate": str(row.get("next_required_gate") or ""),
        "blocker_lanes": [str(value) for value in lanes],
        "action": str(row.get("next_internal_or_evidence_action") or ""),
        "requires_external_or_trusted_evidence": bool(row.get("external_or_trusted_evidence_required")),
        "blocker_summary": str(row.get("blocker_summary") or ""),
        "acceptance_evidence": blocker_acceptance_evidence(row),
        "review_status": "todo",
    }
    runner_hint = trusted_diff_runner_hint(number)
    if runner_hint:
        output["trusted_diff_runner_hint"] = runner_hint
    return output


def blocker_acceptance_evidence(row: Mapping[str, object]) -> list[str]:
    raw_lanes = row.get("blocker_lanes", [])
    lanes = {str(value) for value in raw_lanes if value} if isinstance(raw_lanes, list) else set()
    evidence = [
        "RapidTriage output JSON with source path/hash/parser version",
        "commercial-readiness JSON after the change",
    ]
    if "known-answer-validation" in lanes:
        evidence.append("known-answer or trusted-tool diff manifest mapped to this item number")
    if "native-parser-depth" in lanes:
        evidence.append("parser fixture with expected rows, edge cases, and limitation text")
    if "large-scale-performance" in lanes:
        evidence.append("benchmark JSON with record count, p95 latency, memory profile, and hardware notes")
    if "security-legal-assurance" in lanes:
        evidence.append("audit/legal/security review artifact with reviewer and limitation signoff")
    if "platform-release-evidence" in lanes:
        evidence.append("signed/notarized/package smoke output with artifact SHA256")
    if "external-operator-evidence" in lanes:
        evidence.append("external lab/operator evidence file with provenance and reviewer signoff")
    return evidence


def blocker_execution_commands(item_numbers: list[int]) -> list[str]:
    commands = [
        "rapidtriage commercial-readiness --output-dir ./commercial-readiness --json",
        "rapidtriage validation-diff-runners --output ./qc/validation-diff-runners.json --json",
    ]
    if item_numbers:
        item_range = ",".join(str(number) for number in item_numbers)
        commands.append(
            "rapidtriage commercial-readiness "
            f"--template-items {item_range} "
            "--write-known-answer-template-dir ./known-answer-next-batch "
            "--output-dir ./commercial-readiness --json"
        )
    commands.append(
        "rapidtriage commercial-readiness "
        "--validation-package ./validation/rapidtriage-validation-package.json "
        "--mac-first-evidence ./qc "
        "--output-dir ./commercial-readiness --json"
    )
    return commands


def build_platform_uplift_actionability(
    items: Iterable[dict[str, object]],
    *,
    readiness_score: int,
    commercial_claim_allowed: bool,
) -> dict[str, object]:
    """Separate 90->100 work into Mac-local prep, Windows evidence, and external authority."""
    blocked_rows = [
        commercial_blocker_row(item)
        for item in sorted(items, key=priority_sort_key)
        if not bool(item.get("commercial_grade_ready"))
    ]
    windows_rows = [
        row for row in blocked_rows
        if row_requires_windows_or_windows_evidence(row)
    ]
    external_rows = [
        row for row in blocked_rows
        if bool(row.get("external_or_trusted_evidence_required"))
    ]
    mac_prep_rows = [
        row for row in blocked_rows
        if row_allows_mac_local_preparation(row)
    ]
    mac_commands = [
        {
            "id": "macos-live-smoke",
            "command": "rapidtriage macos-live-smoke --output-dir ./qc/macos-live --overwrite --json",
            "purpose": "Generate redacted local macOS smoke, small triage benchmark, SQLite FTS benchmark, and validation-tool availability evidence.",
            "commercial_grade_effect": "preparatory-evidence-only",
        },
        {
            "id": "validation-diff-runners",
            "command": "rapidtriage validation-diff-runners --output ./qc/runner-matrix.json --probe-versions --json",
            "purpose": "Record trusted-tool runner matrix and version probe readiness where tools are installed.",
            "commercial_grade_effect": "preparatory-evidence-only",
        },
        {
            "id": "sample-workflow",
            "command": "rapidtriage sample --output-dir ./qc/sample --run --overwrite --json",
            "purpose": "Exercise end-to-end ingest/search/artifact/report plumbing with a synthetic case.",
            "commercial_grade_effect": "internal-smoke-only",
        },
        {
            "id": "submission-bundle",
            "command": "rapidtriage bundle ./case.json --allowed-root ./qc/sample --output-dir ./qc/submission-bundle --include-all --json",
            "purpose": "Generate reviewer, report, court-exhibit, selected-evidence, and tamper-bundle artifacts from reviewed case bookmarks.",
            "commercial_grade_effect": "workflow-proof-only-unless-real-case-and-reviewer-signoff",
        },
        {
            "id": "final-qc-report",
            "command": "rapidtriage final-qc-report --validation-package ./validation.json --runner-matrix ./qc/runner-matrix.json --chain-of-custody ./custody.json --audit-bundle ./audit.json --exhibit-bundle ./exhibit.zip --performance-run ./benchmark.json --browser-trace ./trace.json --reviewer-signoff ./review.md --output ./qc/final-qc.json --json",
            "purpose": "Hash QC evidence into one wrapper and make missing operator-owned evidence explicit.",
            "commercial_grade_effect": "qc-wrapper-only",
        },
        {
            "id": "commercial-readiness",
            "command": "rapidtriage commercial-readiness --validation-package docs/validation/rapidtriage-core-forensics-001-120-known-answer.json --output-dir ./qc/commercial-readiness --json",
            "purpose": "Recalculate the readiness gate after every internal or external evidence batch.",
            "commercial_grade_effect": "score-report-only",
        },
    ]
    return {
        "profile_version": "platform-uplift-actionability-v1",
        "readiness_score": readiness_score,
        "target_score": 100,
        "remaining_score_points": max(100 - readiness_score, 0),
        "commercial_claim_allowed": commercial_claim_allowed,
        "can_reach_100_on_mac_alone": False,
        "mac_can_generate_preparatory_evidence": True,
        "reason_mac_alone_is_not_enough": (
            "The remaining score is the commercial-grade band. It requires real source evidence, "
            "trusted-tool diffs, large-corpus/hardware proof, independent reviewer signoff, and platform release evidence; "
            "Mac-local smoke outputs can prepare and verify workflow plumbing but cannot replace those operator-owned artifacts."
        ),
        "counts": {
            "blocked_item_count": len(blocked_rows),
            "mac_preparable_item_count": len(mac_prep_rows),
            "windows_or_windows_evidence_item_count": len(windows_rows),
            "external_or_trusted_evidence_item_count": len(external_rows),
        },
        "mac_executable_commands": mac_commands,
        "mac_preparable_samples": [platform_actionability_row(row) for row in mac_prep_rows[:10]],
        "windows_or_windows_evidence_samples": [platform_actionability_row(row) for row in windows_rows[:10]],
        "external_or_trusted_evidence_samples": [platform_actionability_row(row) for row in external_rows[:10]],
        "operator_rule": (
            "Run Mac-local QC whenever possible, but do not mark commercial_grade true until the Windows/E01/trusted-tool/large-case/"
            "independent-review evidence is attached and passes."
        ),
    }


def row_allows_mac_local_preparation(row: Mapping[str, object]) -> bool:
    lanes = {str(lane) for lane in row.get("blocker_lanes", []) if lane}
    category = str(row.get("category") or "")
    return bool(
        lanes.intersection(
            {
                "known-answer-validation",
                "large-scale-performance",
                "security-legal-assurance",
                "platform-release-evidence",
                "external-operator-evidence",
            }
        )
        or category in {"search-analysis-ux", "performance-large-scale", "validation-legal", "deployment-operations"}
    )


def row_requires_windows_or_windows_evidence(row: Mapping[str, object]) -> bool:
    number = int(row.get("number") or 0)
    title = str(row.get("title") or "").lower()
    category = str(row.get("category") or "")
    windows_terms = (
        "evtx",
        "registry",
        "sam/security/system",
        "amcache",
        "shimcache",
        "bam/dam",
        "srum",
        "windows.edb",
        "mft",
        "usn",
        "prefetch",
        "lnk",
        "wer/defender/firewall/task/wmi",
        "e01",
        "ex01",
        "windows installer",
    )
    return bool(
        (category == "core-forensics" and number <= 25)
        or number == 101
        or any(term in title for term in windows_terms)
    )


def platform_actionability_row(row: Mapping[str, object]) -> dict[str, object]:
    return {
        "number": int(row.get("number") or 0),
        "title": str(row.get("title") or ""),
        "category": str(row.get("category") or ""),
        "severity": str(row.get("severity") or ""),
        "blocker_lanes": list(row.get("blocker_lanes") or []),
        "next_action": str(row.get("next_internal_or_evidence_action") or ""),
        "commercial_claim_allowed_after_action": False,
    }


def blocker_separation_work_item(row: Mapping[str, object], *, lane: str) -> dict[str, object]:
    lanes = row.get("blocker_lanes") if isinstance(row.get("blocker_lanes"), list) else []
    primary_lane = str(row.get("blocker_lane") or (lanes[0] if lanes else "known-answer-validation"))
    profile = COMMERCIAL_BLOCKER_LANES.get(primary_lane, {})
    return {
        "number": int(row.get("number") or 0),
        "title": str(row.get("title") or ""),
        "category": str(row.get("category") or ""),
        "severity": str(row.get("severity") or ""),
        "work_lane": lane,
        "blocker_lane": primary_lane,
        "blocker_lanes": list(lanes),
        "next_required_gate": str(row.get("next_required_gate") or ""),
        "next_action": str(row.get("next_internal_or_evidence_action") or profile.get("next_action") or ""),
        "commercial_claim_allowed_after_this_action": False,
        "reason": (
            "This narrows or proves the blocker, but final commercial-grade status still depends on every maturity gate."
        ),
    }


def commercial_blocker_row(item: dict[str, object]) -> dict[str, object]:
    blocker_text = commercial_blocker_text(item)
    lanes = classify_commercial_blocker_lanes(blocker_text)
    primary_lane = lanes[0] if lanes else "known-answer-validation"
    lane_profile = COMMERCIAL_BLOCKER_LANES.get(primary_lane, {})
    internally_actionable = any(
        bool(COMMERCIAL_BLOCKER_LANES.get(lane, {}).get("internally_actionable"))
        for lane in lanes
    )
    external_required = any(
        not bool(COMMERCIAL_BLOCKER_LANES.get(lane, {}).get("internally_actionable"))
        for lane in lanes
    )
    return {
        "number": int(item.get("number") or 0),
        "title": str(item.get("title") or ""),
        "category": str(item.get("category") or ""),
        "severity": str(item.get("severity") or ""),
        "status": str(item.get("status") or ""),
        "highest_maturity_stage": str(item.get("highest_maturity_stage") or "none"),
        "next_required_gate": str(item.get("next_required_gate") or ""),
        "blocker_lane": primary_lane,
        "blocker_lanes": lanes,
        "internally_actionable": internally_actionable,
        "external_or_trusted_evidence_required": external_required,
        "blocker_summary": blocker_text[:360],
        "next_internal_or_evidence_action": str(lane_profile.get("next_action") or "Define measurable evidence and rerun commercial-readiness."),
        "release_gate": str(item.get("release_gate") or ""),
        "blocker_ids": [normalize_blocker_key(str(blocker)) for blocker in item.get("commercial_blockers", [])],
    }


def commercial_blocker_text(item: dict[str, object]) -> str:
    parts = [
        str(item.get("title") or ""),
        str(item.get("remaining_gap") or ""),
        str(item.get("release_gate") or ""),
        gate_remaining_text(item, str(item.get("next_required_gate") or "commercial_grade")),
        " ".join(str(blocker) for blocker in item.get("commercial_blockers", [])),
    ]
    return " | ".join(part for part in parts if part).strip()


def classify_commercial_blocker_lanes(text: str) -> list[str]:
    lowered = text.lower()
    lanes: list[str] = []
    for lane in COMMERCIAL_BLOCKER_LANE_PRIORITY:
        profile = COMMERCIAL_BLOCKER_LANES[lane]
        patterns = profile.get("patterns")
        if isinstance(patterns, tuple) and any(pattern in lowered for pattern in patterns):
            lanes.append(lane)
    return lanes or ["known-answer-validation"]
