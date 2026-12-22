"""Markdown rendering of the commercial-readiness report."""

from __future__ import annotations

from .constants import MATURITY_GATE_ORDER

EVIDENCE_CHAIN_SECTIONS = (
    ("validation_spine_progress", "Validation Spine Progress", "Validation Evidence Chain"),
    ("forensic_integrity_progress", "Forensic Integrity Progress", "Forensic Integrity Evidence Chain"),
    ("report_quality_progress", "Report Quality Progress", "Report Quality Evidence Chain"),
    ("acquisition_quality_progress", "Acquisition Quality Progress", "Acquisition Quality Evidence Chain"),
    ("release_operations_progress", "Release Operations Progress", "Release Operations Evidence Chain"),
    ("enterprise_governance_progress", "Enterprise Governance Progress", "Enterprise Governance Evidence Chain"),
    ("operations_continuity_progress", "Operations Continuity Progress", "Operations Continuity Evidence Chain"),
    ("final_delivery_progress", "Final Delivery Progress", "Final Delivery Evidence Chain"),
)


def _dict_at(source: dict[str, object], key: str) -> dict[str, object]:
    value = source.get(key)
    return value if isinstance(value, dict) else {}


def _shortened(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _gate_count_lines(progress: dict[str, object]) -> list[str]:
    gate_counts = _dict_at(progress, "gate_counts")
    return [f"- `{gate_name}` in range: `{gate_counts.get(gate_name, 0)}`" for gate_name in MATURITY_GATE_ORDER]


def _header_lines(payload: dict[str, object]) -> list[str]:
    lines = [
        "# RapidTriage Commercial Readiness Gate",
        "",
        f"- Generated at: `{payload.get('generated_at', '')}`",
        f"- Backlog: `{payload.get('backlog_path', '')}`",
        f"- Status: `{payload.get('status', '')}`",
        f"- Commercial claim allowed: `{payload.get('commercial_claim_allowed', False)}`",
        f"- Readiness score: `{payload.get('readiness_score', 0)}/100`",
        f"- Non-commercial items: `{payload.get('non_commercial_count', 0)}`/`{payload.get('item_count', 0)}`",
        f"- Release claim: {payload.get('release_claim', '')}",
        "",
        "## Maturity Gate Summary",
        "",
    ]
    maturity_summary = _dict_at(payload, "maturity_gate_summary")
    gate_counts = _dict_at(maturity_summary, "gate_counts")
    for gate_name in MATURITY_GATE_ORDER:
        counts = _dict_at(gate_counts, gate_name)
        lines.append(
            f"- `{gate_name}`: `{counts.get('passed', 0)}` passed, `{counts.get('failed', 0)}` remaining"
        )
    return lines


def _blocker_matrix_lines(payload: dict[str, object]) -> list[str]:
    blocker_matrix = _dict_at(payload, "commercial_blocker_matrix")
    if not blocker_matrix:
        return []
    lane_counts = _dict_at(blocker_matrix, "lane_counts")
    actionability_counts = _dict_at(blocker_matrix, "actionability_counts")
    lines = [
        "",
        "## Commercial Blocker Matrix",
        "",
        f"- Matrix version: `{blocker_matrix.get('version', '')}`",
        f"- Blocked items: `{blocker_matrix.get('item_count', 0)}`",
        f"- Internally actionable next steps: `{actionability_counts.get('internal', 0)}`",
        f"- External/trusted evidence required: `{actionability_counts.get('external_or_trusted_evidence', 0)}`",
        f"- Lane counts: `{lane_counts}`",
        f"- Rule: {blocker_matrix.get('rule', '')}",
        "",
        "### Top Internal Blockers",
        "",
    ]
    for row in blocker_matrix.get("top_internal_items", []):
        if not isinstance(row, dict):
            continue
        lines.append(
            f"- `#{row.get('number')}` {row.get('title', '')}: lane `{row.get('blocker_lane', '')}`, "
            f"next `{row.get('next_required_gate', '')}`"
        )
    lines.extend(["", "### Top External Evidence Blockers", ""])
    for row in blocker_matrix.get("top_external_evidence_items", []):
        if not isinstance(row, dict):
            continue
        lines.append(
            f"- `#{row.get('number')}` {row.get('title', '')}: lane `{row.get('blocker_lane', '')}`, "
            f"next `{row.get('next_required_gate', '')}`"
        )
    return lines


def _blocker_separation_lines(payload: dict[str, object]) -> list[str]:
    separation_profile = _dict_at(payload, "blocker_separation_profile")
    if not separation_profile:
        return []
    summary = _dict_at(separation_profile, "summary")
    lines = [
        "",
        "## Internal vs External Blockers",
        "",
        f"- Profile: `{separation_profile.get('version', '')}`",
        f"- Immediate queue item: `#{separation_profile.get('immediate_queue_item', '')}`",
        f"- Internal-only blockers: `{separation_profile.get('internal_only_count', 0)}`",
        f"- Internal then external blockers: `{separation_profile.get('internal_then_external_count', 0)}`",
        f"- External-only blockers: `{separation_profile.get('external_only_count', 0)}`",
        f"- Internal work available: `{summary.get('internal_work_available', 0)}`",
        f"- External/trusted evidence required: `{summary.get('external_or_trusted_evidence_required', 0)}`",
        f"- Rule: {separation_profile.get('operator_rule', '')}",
        "",
        "### Next Internal Batch",
        "",
    ]
    for row in separation_profile.get("next_internal_batch", []):
        if isinstance(row, dict):
            lines.append(f"- `#{row.get('number')}` {row.get('title', '')}: {row.get('next_action', '')}")
    lines.extend(["", "### Next External Evidence Batch", ""])
    for row in separation_profile.get("next_external_evidence_batch", []):
        if isinstance(row, dict):
            lines.append(f"- `#{row.get('number')}` {row.get('title', '')}: {row.get('next_action', '')}")
    return lines


def _platform_actionability_lines(payload: dict[str, object]) -> list[str]:
    platform_actionability = _dict_at(payload, "platform_uplift_actionability")
    if not platform_actionability:
        return []
    counts = _dict_at(platform_actionability, "counts")
    lines = [
        "",
        "## Platform Uplift Actionability",
        "",
        f"- Profile: `{platform_actionability.get('profile_version', '')}`",
        f"- Can reach 100 on Mac alone: `{platform_actionability.get('can_reach_100_on_mac_alone', False)}`",
        f"- Mac preparatory evidence available: `{platform_actionability.get('mac_can_generate_preparatory_evidence', False)}`",
        f"- Remaining score points: `{platform_actionability.get('remaining_score_points', 0)}`",
        f"- Mac-preparable blocked items: `{counts.get('mac_preparable_item_count', 0)}`",
        f"- Windows/Windows-evidence blocked items: `{counts.get('windows_or_windows_evidence_item_count', 0)}`",
        f"- External/trusted-evidence blocked items: `{counts.get('external_or_trusted_evidence_item_count', 0)}`",
        f"- Rule: {platform_actionability.get('operator_rule', '')}",
        "",
        "### Mac-Executable Commands",
        "",
    ]
    for command in platform_actionability.get("mac_executable_commands", []):
        if isinstance(command, dict):
            lines.append(f"- `{command.get('id', '')}`: `{command.get('command', '')}`")
    lines.extend(["", "### Windows Or External Evidence Samples", ""])
    for row in platform_actionability.get("windows_or_windows_evidence_samples", [])[:5]:
        if isinstance(row, dict):
            lines.append(f"- `#{row.get('number')}` {row.get('title', '')}")
    return lines


def _mac_first_lines(payload: dict[str, object]) -> list[str]:
    mac_first = _dict_at(payload, "mac_first_evidence_summary")
    if not mac_first.get("attached"):
        return []
    lines = [
        "",
        "## Mac-First Evidence Attachments",
        "",
        f"- Profile: `{mac_first.get('profile_version', '')}`",
        f"- Evidence files: `{mac_first.get('evidence_count', 0)}`",
        f"- Supports backlog items: `{mac_first.get('supports_backlog_items', [])}`",
        f"- Claim effect: {mac_first.get('claim_effect', '')}",
        "",
        "### Attached Evidence",
        "",
    ]
    for row in mac_first.get("rows", []):
        if isinstance(row, dict):
            email_bits = ""
            if row.get("command") == "email-external-parse":
                email_bits = (
                    f", exports `{row.get('export_file_count', '')}`, "
                    f"trusted-diff-ready `{row.get('ready_for_trusted_diff', '')}`, "
                    f"manifest `{row.get('evidence_manifest_hash', '')}`"
                )
            lines.append(
                f"- `{row.get('command', '')}` `{row.get('status', '')}`: "
                f"score `{row.get('local_smoke_score', '')}`, "
                f"large-case `{row.get('large_case_status', '')}`, "
                f"sha256 `{row.get('path_sha256', '')}`"
                f"{email_bits}"
            )
    return lines


def _functional_progress_lines(payload: dict[str, object]) -> list[str]:
    functional_progress = _dict_at(payload, "functional_defensibility_progress")
    if not functional_progress:
        return []
    target_range = _dict_at(functional_progress, "target_range")
    lines = [
        "",
        "## Functional Defensibility Progress",
        "",
        f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
        f"- Status: `{functional_progress.get('status', '')}`",
        f"- Item count: `{functional_progress.get('item_count', 0)}`",
        f"- Batch count: `{functional_progress.get('batch_count', 0)}`",
        f"- Commercial claim allowed by this section: `{functional_progress.get('commercial_claim_allowed', False)}`",
        f"- Rule: {functional_progress.get('commercial_claim_rule', '')}",
    ]
    lines.extend(_gate_count_lines(functional_progress))
    lines.extend(["", "### Functional Batches", ""])
    for batch in functional_progress.get("batches", []):
        if not isinstance(batch, dict):
            continue
        item_numbers = ", ".join(f"#{number}" for number in batch.get("item_numbers", []))
        next_counts = _dict_at(batch, "next_gate_counts")
        lines.append(
            f"- Batch `{batch.get('batch_number')}` ({item_numbers}) status `{batch.get('status', '')}`, "
            f"next gates `{next_counts}`"
        )
    return lines


def _review_scale_lines(payload: dict[str, object]) -> list[str]:
    review_scale_progress = _dict_at(payload, "review_scale_resilience_progress")
    if not review_scale_progress:
        return []
    target_range = _dict_at(review_scale_progress, "target_range")
    lines = [
        "",
        "## Review Scale Resilience Progress",
        "",
        f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
        f"- Status: `{review_scale_progress.get('status', '')}`",
        f"- Item count: `{review_scale_progress.get('item_count', 0)}`",
        f"- Commercial claim allowed by this section: `{review_scale_progress.get('commercial_claim_allowed', False)}`",
        f"- Rule: {review_scale_progress.get('reportability_rule', '')}",
    ]
    lines.extend(_gate_count_lines(review_scale_progress))
    lines.extend(["", "### Review-Scale Items", ""])
    for item in review_scale_progress.get("items", []):
        if not isinstance(item, dict):
            continue
        outputs = ", ".join(str(output) for output in item.get("primary_outputs", []))
        lines.append(
            f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
            f"trusted manifest `{item.get('trusted_manifest_required', '')}`, outputs `{outputs}`"
        )
    return lines


def _evidence_chain_lines(payload: dict[str, object], key: str, title: str, chain_title: str) -> list[str]:
    progress = _dict_at(payload, key)
    if not progress:
        return []
    target_range = _dict_at(progress, "target_range")
    lines = [
        "",
        f"## {title}",
        "",
        f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
        f"- Status: `{progress.get('status', '')}`",
        f"- Item count: `{progress.get('item_count', 0)}`",
        f"- Validation package attached: `{progress.get('validation_package_attached', False)}`",
        f"- Mapped items in range: `{progress.get('mapped_item_numbers_in_range', [])}`",
        f"- Commercial claim allowed by this section: `{progress.get('commercial_claim_allowed', False)}`",
        f"- Rule: {progress.get('reportability_rule', '')}",
        *_gate_count_lines(progress),
        "",
        f"### {chain_title}",
        "",
    ]
    for item in progress.get("items", []):
        if not isinstance(item, dict):
            continue
        lines.append(
            f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
            f"produces `{item.get('produces', '')}`, trusted diff `{item.get('trusted_diff_required', '')}`"
        )
    return lines


def _validation_evidence_lines(payload: dict[str, object]) -> list[str]:
    validation_summary = _dict_at(payload, "validation_evidence_summary")
    if not validation_summary.get("validation_package_attached"):
        return []
    mapped = ", ".join(f"#{number}" for number in validation_summary.get("mapped_item_numbers", []))
    return [
        "",
        "## Attached Validation Evidence",
        "",
        f"- Items with passed evidence: `{validation_summary.get('items_with_passed_validation_evidence', 0)}`",
        f"- Mapped items: {mapped or '`none`'}",
        f"- Rule: {validation_summary.get('rule', '')}",
    ]


def _priority_work_plan_lines(payload: dict[str, object]) -> list[str]:
    lines = ["", "## Priority Work Plan", ""]
    for item in payload.get("priority_work_plan", []):
        if not isinstance(item, dict):
            continue
        action = _shortened(str(item.get("required_action") or "").strip(), 220)
        lines.append(
            f"- `#{item.get('number')}` {item.get('title', '')} "
            f"({item.get('category', '')}, {item.get('severity', '')}, next `{item.get('next_gate', '')}`): {action}"
        )
    return lines


def _uplift_plan_lines(payload: dict[str, object]) -> list[str]:
    uplift_plan = _dict_at(payload, "commercial_uplift_plan")
    if not uplift_plan:
        return []
    lines = [
        "",
        "## 70-Goal Commercial Uplift Plan",
        "",
        f"- Status: `{uplift_plan.get('status', '')}`",
        f"- Selected goals: `{uplift_plan.get('selected_goal_count', 0)}`/`{uplift_plan.get('target_goal_count', 0)}`",
        f"- Batch size: `{uplift_plan.get('batch_size', 0)}`",
        f"- Batch count: `{uplift_plan.get('batch_count', 0)}`",
        f"- Current readiness score: `{uplift_plan.get('current_readiness_score', 0)}/100`",
        "",
        "### Large Data Strategy",
        "",
    ]
    for key, value in _dict_at(uplift_plan, "large_data_strategy").items():
        lines.append(f"- `{key}`: {value}")
    lines.extend(["", "### Five-Item Batches", ""])
    for batch in uplift_plan.get("batches", []):
        if not isinstance(batch, dict):
            continue
        item_numbers = ", ".join(f"#{number}" for number in batch.get("item_numbers", []))
        categories = ", ".join(str(item) for item in batch.get("primary_categories", []))
        lines.append(
            f"- Batch `{batch.get('batch_number')}` ({item_numbers}) categories `{categories}`: "
            f"{batch.get('item_count', 0)} goals"
        )
    lines.extend(["", "### First Goals", ""])
    for goal in uplift_plan.get("goals", [])[:20]:
        if not isinstance(goal, dict):
            continue
        remaining = _shortened(str(goal.get("remaining_gap") or ""), 160)
        lines.append(
            f"- Rank `{goal.get('priority_rank')}` batch `{goal.get('batch_number')}` "
            f"`#{goal.get('number')}` {goal.get('title', '')}: {goal.get('objective', '')} "
            f"Remaining: {remaining}"
        )
    return lines


def _release_evidence_lines(payload: dict[str, object]) -> list[str]:
    lines = ["", "## Required Release Evidence", ""]
    for item in payload.get("required_release_evidence", []):
        if isinstance(item, dict):
            lines.append(f"- `{item.get('id', '')}`: {item.get('evidence', '')}")
    return lines


def _non_commercial_lines(payload: dict[str, object]) -> list[str]:
    lines = ["", "## Critical And High Non-Commercial Items", ""]
    for item in payload.get("critical_non_commercial_items", []):
        if not isinstance(item, dict):
            continue
        lines.append(
            f"- `#{item.get('number')}` {item.get('title', '')} "
            f"({item.get('status', '')}, {item.get('severity', '')}): {item.get('release_gate', '')}"
        )
    lines.extend(["", "## All Non-Commercial Items", ""])
    for item in payload.get("non_commercial_items", []):
        if not isinstance(item, dict):
            continue
        gap = _shortened(str(item.get("remaining_gap") or "").strip(), 220)
        highest_stage = str(item.get("highest_maturity_stage") or "none")
        next_gate = str(item.get("next_required_gate") or "")
        lines.append(
            f"- `#{item.get('number')}` {item.get('title', '')} "
            f"({item.get('status', '')}, {item.get('category', '')}, highest `{highest_stage}`, next `{next_gate}`): "
            f"{gap or item.get('release_gate', '')}"
        )
    return lines


def render_commercial_readiness_markdown(payload: dict[str, object]) -> str:
    lines = [
        *_header_lines(payload),
        *_blocker_matrix_lines(payload),
        *_blocker_separation_lines(payload),
        *_platform_actionability_lines(payload),
        *_mac_first_lines(payload),
        *_functional_progress_lines(payload),
        *_review_scale_lines(payload),
    ]
    for key, title, chain_title in EVIDENCE_CHAIN_SECTIONS:
        lines.extend(_evidence_chain_lines(payload, key, title, chain_title))
    lines.extend(_validation_evidence_lines(payload))
    lines.extend(_priority_work_plan_lines(payload))
    lines.extend(_uplift_plan_lines(payload))
    lines.extend(_release_evidence_lines(payload))
    lines.extend(_non_commercial_lines(payload))
    lines.extend(["", "## Operator Guidance", ""])
    for item in payload.get("operator_guidance", []):
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
