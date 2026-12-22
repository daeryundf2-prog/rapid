"""Backlog parsing, maturity gates, item priority and the readiness score."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from .constants import (
    BACKLOG_ITEM_RE,
    CATEGORY_PRIORITY,
    MATURITY_GATE_ORDER,
    SEVERITY_PRIORITY,
)


def parse_backlog(backlog_path: Path) -> list[dict[str, object]]:
    items: list[dict[str, object]] = []
    current: dict[str, object] | None = None
    for raw_line in backlog_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        match = BACKLOG_ITEM_RE.match(line)
        if match:
            if current is not None:
                finalize_backlog_item(current)
                items.append(current)
            number = int(match.group("number"))
            body = match.group("body").strip()
            current = {
                "number": number,
                "title": match.group("title").strip(),
                "status": normalize_status(match.group("status")),
                "category": category_for_number(number),
                "severity": severity_for_number(number),
                "body": body,
                "remaining_gap": extract_remaining_gap(body),
            }
            continue
        if line.startswith("#"):
            continue
        if current is not None and line:
            current["body"] = f"{current.get('body', '')} {line}".strip()
    if current is not None:
        finalize_backlog_item(current)
        items.append(current)
    return items


def finalize_backlog_item(item: dict[str, object]) -> None:
    body = str(item.get("body") or "")
    if not item.get("remaining_gap"):
        item["remaining_gap"] = extract_remaining_gap(body)
    status = str(item.get("status") or "")
    blockers = extract_blockers(body)
    item["commercial_grade_ready"] = status == "Done" and not blockers and not item.get("remaining_gap")
    item["commercial_blockers"] = blockers or fallback_blockers(status, int(item.get("number", 0)))
    item["release_gate"] = release_gate_for_item(item)
    item["maturity_gates"] = build_maturity_gates(item)
    item["highest_maturity_stage"] = highest_maturity_stage(item["maturity_gates"])
    item["next_required_gate"] = next_required_gate(item["maturity_gates"])


def build_maturity_gates(item: dict[str, object]) -> dict[str, dict[str, object]]:
    body = str(item.get("body") or "")
    status = str(item.get("status") or "")
    remaining_gap = str(item.get("remaining_gap") or "")
    blockers = list(item.get("commercial_blockers") or [])
    commercial_ready = bool(item.get("commercial_grade_ready"))

    implemented_passed = status_indicates_implementation(status) or (
        status_can_use_current_evidence(status) and has_current_evidence(body)
    )
    usable_passed = implemented_passed and status_indicates_usability(status, body)
    validated_passed = commercial_ready or has_validation_evidence_without_open_validation_gap(body, remaining_gap, blockers)
    commercial_passed = commercial_ready

    return {
        "implemented": maturity_gate(
            implemented_passed,
            "implementation evidence present in backlog status/body" if implemented_passed else "no implementation evidence",
            "" if implemented_passed else "Add code or verified workflow evidence for this item.",
        ),
        "usable": maturity_gate(
            usable_passed,
            "analyst-facing workflow is documented or exposed" if usable_passed else "analyst-facing workflow not proven",
            "" if usable_passed else "Expose the feature through CLI/API/UI/docs and add smoke coverage.",
        ),
        "validated": maturity_gate(
            validated_passed,
            "validation evidence is sufficient for the current claim" if validated_passed else "validation evidence is incomplete",
            "" if validated_passed else validation_remaining_text(remaining_gap, blockers),
        ),
        "commercial_grade": maturity_gate(
            commercial_passed,
            "no commercial parity blockers remain" if commercial_passed else "commercial parity blockers remain",
            "" if commercial_passed else commercial_remaining_text(item),
        ),
    }


def maturity_gate(passed: bool, evidence: str, remaining: str) -> dict[str, object]:
    return {
        "passed": passed,
        "evidence": evidence,
        "remaining": remaining,
    }


def status_indicates_implementation(status: str) -> bool:
    return status.startswith("Done") or status.startswith("Partial")


def status_can_use_current_evidence(status: str) -> bool:
    return not (status.startswith("Planned") or status.startswith("External"))


def has_current_evidence(body: str) -> bool:
    lowered = body.lower()
    return "current:" in lowered or "current rows" in lowered or "current output" in lowered


def status_indicates_usability(status: str, body: str) -> bool:
    lowered = body.lower()
    if status.startswith("Planned") or status == "External":
        return False
    usable_markers = (
        "cli",
        "api",
        "ui",
        "web",
        "collector",
        "rows",
        "output",
        "imports",
        "emits",
        "records",
        "report",
        "package",
        "workflow",
        "current:",
    )
    return any(marker in lowered for marker in usable_markers)


def has_validation_evidence_without_open_validation_gap(
    body: str,
    remaining_gap: str,
    blockers: list[object],
) -> bool:
    lowered_body = body.lower()
    lowered_gap = remaining_gap.lower()
    blocker_text = " ".join(str(item).lower() for item in blockers)
    validation_markers = (
        "known-answer",
        "fixture-backed",
        "fixture",
        "validation package",
        "cross-tool",
        "independent validation",
        "smoke test",
        "release gate",
    )
    open_validation_terms = (
        "remaining",
        "validation required",
        "known-answer",
        "corpus",
        "broad",
        "independent",
        "external",
        "commercial gap",
    )
    has_marker = any(marker in lowered_body for marker in validation_markers)
    open_gap = any(term in lowered_gap for term in open_validation_terms) or "validation" in blocker_text
    return has_marker and not open_gap


def validation_remaining_text(remaining_gap: str, blockers: list[object]) -> str:
    if remaining_gap:
        return remaining_gap
    if blockers:
        return "Resolve validation blockers: " + ", ".join(str(item) for item in blockers)
    return "Attach fixture, known-answer, cross-tool, or independent validation evidence."


def commercial_remaining_text(item: dict[str, object]) -> str:
    gap = str(item.get("remaining_gap") or "").strip()
    if gap:
        return gap
    blockers = list(item.get("commercial_blockers") or [])
    if blockers:
        return "Resolve commercial blockers: " + ", ".join(str(item) for item in blockers)
    return str(item.get("release_gate") or "Commercial parity evidence is incomplete.")


def highest_maturity_stage(gates: object) -> str:
    if not isinstance(gates, dict):
        return "none"
    highest = "none"
    for gate_name in MATURITY_GATE_ORDER:
        gate = gates.get(gate_name)
        if isinstance(gate, dict) and gate.get("passed"):
            highest = gate_name
        else:
            break
    return highest


def next_required_gate(gates: object) -> str:
    if not isinstance(gates, dict):
        return MATURITY_GATE_ORDER[0]
    for gate_name in MATURITY_GATE_ORDER:
        gate = gates.get(gate_name)
        if not (isinstance(gate, dict) and gate.get("passed")):
            return gate_name
    return ""


def build_maturity_gate_summary(items: Iterable[dict[str, object]]) -> dict[str, object]:
    item_list = list(items)
    gate_counts = {
        gate_name: {
            "passed": sum(
                1
                for item in item_list
                if isinstance(item.get("maturity_gates"), dict)
                and isinstance(item["maturity_gates"].get(gate_name), dict)
                and item["maturity_gates"][gate_name].get("passed")
            ),
            "failed": 0,
        }
        for gate_name in MATURITY_GATE_ORDER
    }
    for gate_name, counts in gate_counts.items():
        counts["failed"] = len(item_list) - int(counts["passed"])

    next_gate_counts: dict[str, int] = {}
    for item in item_list:
        gate_name = str(item.get("next_required_gate") or "complete")
        next_gate_counts[gate_name] = next_gate_counts.get(gate_name, 0) + 1

    maturity_stage_counts: dict[str, int] = {}
    for item in item_list:
        stage_name = str(item.get("highest_maturity_stage") or "none")
        maturity_stage_counts[stage_name] = maturity_stage_counts.get(stage_name, 0) + 1

    next_gate_samples: dict[str, list[dict[str, object]]] = {}
    for gate_name in MATURITY_GATE_ORDER:
        gate_items = [item for item in item_list if item.get("next_required_gate") == gate_name]
        next_gate_samples[gate_name] = [
            {
                "number": item.get("number"),
                "title": item.get("title"),
                "category": item.get("category"),
                "severity": item.get("severity"),
                "remaining": gate_remaining_text(item, gate_name),
            }
            for item in sorted(gate_items, key=priority_sort_key)[:10]
        ]

    return {
        "item_count": len(item_list),
        "gate_counts": gate_counts,
        "next_gate_counts": next_gate_counts,
        "next_gate_samples": next_gate_samples,
        "next_gate_blocker_counts": build_next_gate_blocker_counts(item_list),
        "highest_maturity_stage_counts": maturity_stage_counts,
        "commercial_grade_count": gate_counts["commercial_grade"]["passed"],
        "commercial_grade_missing_count": gate_counts["commercial_grade"]["failed"],
        "rule": "implemented -> usable -> validated -> commercial_grade; do not claim a higher gate until every earlier gate passes.",
    }


def build_priority_work_plan(items: Iterable[dict[str, object]], *, limit: int = 25) -> list[dict[str, object]]:
    actionable = [item for item in items if item.get("next_required_gate")]
    plan: list[dict[str, object]] = []
    for item in sorted(actionable, key=priority_sort_key)[:limit]:
        next_gate = str(item.get("next_required_gate") or "")
        plan.append(
            {
                "number": item.get("number"),
                "title": item.get("title"),
                "category": item.get("category"),
                "severity": item.get("severity"),
                "current_stage": item.get("highest_maturity_stage") or "none",
                "next_gate": next_gate,
                "required_action": gate_remaining_text(item, next_gate),
                "release_gate": item.get("release_gate"),
            }
        )
    return plan


def priority_sort_key(item: dict[str, object]) -> tuple[int, int, int, int]:
    next_gate = str(item.get("next_required_gate") or "complete")
    gate_priority = MATURITY_GATE_ORDER.index(next_gate) if next_gate in MATURITY_GATE_ORDER else len(MATURITY_GATE_ORDER)
    severity_priority = SEVERITY_PRIORITY.get(str(item.get("severity") or "low"), 9)
    category_priority = CATEGORY_PRIORITY.get(str(item.get("category") or "unknown"), 9)
    return (gate_priority, severity_priority, category_priority, int(item.get("number") or 0))


def gate_remaining_text(item: dict[str, object], gate_name: str) -> str:
    gates = item.get("maturity_gates")
    if isinstance(gates, dict):
        gate = gates.get(gate_name)
        if isinstance(gate, dict):
            remaining = str(gate.get("remaining") or "").strip()
            if remaining:
                return remaining
    return str(item.get("remaining_gap") or item.get("release_gate") or "No remaining action recorded.")


def build_next_gate_blocker_counts(items: Iterable[dict[str, object]]) -> dict[str, dict[str, int]]:
    counts: dict[str, dict[str, int]] = {gate_name: {} for gate_name in MATURITY_GATE_ORDER}
    for item in items:
        gate_name = str(item.get("next_required_gate") or "")
        if gate_name not in counts:
            continue
        blocker_ids = list(item.get("commercial_blockers") or [])
        if not blocker_ids:
            blocker_ids = [gate_remaining_text(item, gate_name)]
        for blocker in blocker_ids:
            blocker_key = normalize_blocker_key(str(blocker))
            counts[gate_name][blocker_key] = counts[gate_name].get(blocker_key, 0) + 1
    return counts


def normalize_blocker_key(value: str) -> str:
    normalized = re.sub(r"[^a-z0-9가-힣]+", "-", value.strip().lower()).strip("-")
    return normalized[:96] or "unspecified"


def normalize_status(value: str) -> str:
    return " ".join(value.strip().split())


def extract_remaining_gap(body: str) -> str:
    markers = [
        "Remaining commercial gap:",
        "Remaining:",
        "Blockers:",
    ]
    for marker in markers:
        index = body.find(marker)
        if index >= 0:
            return body[index + len(marker) :].strip()
    return ""


def extract_blockers(body: str) -> list[str]:
    lowered = body.lower()
    blockers: list[str] = []
    keyword_map = {
        "commercial_grade_ready=false": "explicit-commercial-grade-ready-false",
        "remaining commercial gap": "remaining-commercial-gap",
        "external": "external-validation-or-infrastructure-required",
        "validation": "known-answer-or-independent-validation-required",
        "not implemented": "implementation-missing",
        "not-enabled": "feature-not-enabled",
        "planned": "planned-work-remaining",
        "native": "native-parser-depth-required",
        "signing": "platform-signing-required",
        "notarization": "platform-notarization-required",
    }
    for keyword, blocker in keyword_map.items():
        if keyword in lowered and blocker not in blockers:
            blockers.append(blocker)
    return blockers


def fallback_blockers(status: str, number: int) -> list[str]:
    if status.startswith("External"):
        return ["external-operator-evidence-required"]
    if status.startswith("Planned"):
        return ["implementation-not-enabled"]
    if status.startswith("Partial"):
        return ["partial-implementation-requires-validation"]
    if number:
        return ["commercial-readiness-not-proven"]
    return []


def category_for_number(number: int) -> str:
    if 1 <= number <= 25:
        return "core-forensics"
    if 26 <= number <= 45:
        return "mobile-cloud-apps"
    if 46 <= number <= 65:
        return "search-analysis-ux"
    if 66 <= number <= 80:
        return "performance-large-scale"
    if 81 <= number <= 100:
        return "validation-legal"
    if 101 <= number <= 120:
        return "deployment-operations"
    return "unknown"


def severity_for_number(number: int) -> str:
    if 1 <= number <= 25:
        return "critical"
    if 26 <= number <= 45:
        return "high"
    if 81 <= number <= 100:
        return "high"
    if 66 <= number <= 80 or 101 <= number <= 120:
        return "medium"
    if 46 <= number <= 65:
        return "medium"
    return "low"


def release_gate_for_item(item: dict[str, object]) -> str:
    number = int(item.get("number", 0))
    if item.get("commercial_grade_ready"):
        return "claim-allowed"
    if 1 <= number <= 45:
        return "must label as validation-required before report testimony"
    if 81 <= number <= 100:
        return "must attach legal/known-answer validation evidence"
    if 101 <= number <= 120:
        return "must attach platform/operations evidence before commercial distribution"
    return "must disclose partial implementation and UX/performance limits"


def calculate_readiness_score(items: Iterable[dict[str, object]]) -> int:
    total_weight = 0
    earned = 0.0
    severity_weight = {"critical": 3, "high": 2, "medium": 1, "low": 1}
    validated_weight = 0
    commercial_grade_weight = 0
    for item in items:
        weight = severity_weight.get(str(item.get("severity")), 1)
        total_weight += weight
        earned += weight * readiness_status_points(str(item.get("status")))
        gates = item.get("maturity_gates")
        if isinstance(gates, Mapping):
            validated = gates.get("validated")
            commercial = gates.get("commercial_grade")
            if isinstance(validated, Mapping) and validated.get("passed"):
                validated_weight += weight
            if isinstance(commercial, Mapping) and commercial.get("passed"):
                commercial_grade_weight += weight
    if total_weight == 0:
        return 0
    status_score = (earned / total_weight) * 100
    validation_bonus = 2.0 * (validated_weight / total_weight)
    score = int(round(status_score + validation_bonus))
    if commercial_grade_weight < total_weight:
        score = min(score, 90)
    return min(score, 100)


def readiness_status_points(status: str) -> float:
    base_status = status.split(" with ", 1)[0]
    if base_status == "Done":
        return 1.0
    if base_status.startswith("Partial"):
        plus_count = base_status.count("+")
        if plus_count <= 0:
            return 0.45
        if plus_count == 1:
            return 0.65
        return min(0.95, 0.84 + (0.02 * plus_count))
    if base_status == "External+":
        return 0.35
    if base_status == "Planned+":
        return 0.25
    if base_status == "External":
        return 0.2
    if base_status == "Planned":
        return 0.1
    return 0.3
