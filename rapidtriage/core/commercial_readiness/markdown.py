"""Markdown rendering of the commercial-readiness report."""

from __future__ import annotations

from .constants import MATURITY_GATE_ORDER


def render_commercial_readiness_markdown(payload: dict[str, object]) -> str:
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
    maturity_summary = payload.get("maturity_gate_summary") if isinstance(payload.get("maturity_gate_summary"), dict) else {}
    gate_counts = maturity_summary.get("gate_counts") if isinstance(maturity_summary.get("gate_counts"), dict) else {}
    for gate_name in MATURITY_GATE_ORDER:
        counts = gate_counts.get(gate_name) if isinstance(gate_counts.get(gate_name), dict) else {}
        lines.append(
            f"- `{gate_name}`: `{counts.get('passed', 0)}` passed, `{counts.get('failed', 0)}` remaining"
        )
    blocker_matrix = (
        payload.get("commercial_blocker_matrix")
        if isinstance(payload.get("commercial_blocker_matrix"), dict)
        else {}
    )
    if blocker_matrix:
        lane_counts = (
            blocker_matrix.get("lane_counts")
            if isinstance(blocker_matrix.get("lane_counts"), dict)
            else {}
        )
        actionability_counts = (
            blocker_matrix.get("actionability_counts")
            if isinstance(blocker_matrix.get("actionability_counts"), dict)
            else {}
        )
        lines.extend(
            [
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
        )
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
    separation_profile = (
        payload.get("blocker_separation_profile")
        if isinstance(payload.get("blocker_separation_profile"), dict)
        else {}
    )
    if separation_profile:
        summary = (
            separation_profile.get("summary")
            if isinstance(separation_profile.get("summary"), dict)
            else {}
        )
        lines.extend(
            [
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
        )
        for row in separation_profile.get("next_internal_batch", []):
            if isinstance(row, dict):
                lines.append(f"- `#{row.get('number')}` {row.get('title', '')}: {row.get('next_action', '')}")
        lines.extend(["", "### Next External Evidence Batch", ""])
        for row in separation_profile.get("next_external_evidence_batch", []):
            if isinstance(row, dict):
                lines.append(f"- `#{row.get('number')}` {row.get('title', '')}: {row.get('next_action', '')}")
    platform_actionability = (
        payload.get("platform_uplift_actionability")
        if isinstance(payload.get("platform_uplift_actionability"), dict)
        else {}
    )
    if platform_actionability:
        counts = (
            platform_actionability.get("counts")
            if isinstance(platform_actionability.get("counts"), dict)
            else {}
        )
        lines.extend(
            [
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
        )
        for command in platform_actionability.get("mac_executable_commands", []):
            if isinstance(command, dict):
                lines.append(f"- `{command.get('id', '')}`: `{command.get('command', '')}`")
        lines.extend(["", "### Windows Or External Evidence Samples", ""])
        for row in platform_actionability.get("windows_or_windows_evidence_samples", [])[:5]:
            if isinstance(row, dict):
                lines.append(f"- `#{row.get('number')}` {row.get('title', '')}")
    mac_first = (
        payload.get("mac_first_evidence_summary")
        if isinstance(payload.get("mac_first_evidence_summary"), dict)
        else {}
    )
    if mac_first and mac_first.get("attached"):
        lines.extend(
            [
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
        )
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
    functional_progress = (
        payload.get("functional_defensibility_progress")
        if isinstance(payload.get("functional_defensibility_progress"), dict)
        else {}
    )
    if functional_progress:
        target_range = (
            functional_progress.get("target_range")
            if isinstance(functional_progress.get("target_range"), dict)
            else {}
        )
        functional_gate_counts = (
            functional_progress.get("gate_counts")
            if isinstance(functional_progress.get("gate_counts"), dict)
            else {}
        )
        lines.extend(
            [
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
        )
        for gate_name in MATURITY_GATE_ORDER:
            lines.append(f"- `{gate_name}` in range: `{functional_gate_counts.get(gate_name, 0)}`")
        lines.extend(["", "### Functional Batches", ""])
        for batch in functional_progress.get("batches", []):
            if not isinstance(batch, dict):
                continue
            item_numbers = ", ".join(f"#{number}" for number in batch.get("item_numbers", []))
            next_counts = (
                batch.get("next_gate_counts") if isinstance(batch.get("next_gate_counts"), dict) else {}
            )
            lines.append(
                f"- Batch `{batch.get('batch_number')}` ({item_numbers}) status `{batch.get('status', '')}`, "
                f"next gates `{next_counts}`"
            )
    review_scale_progress = (
        payload.get("review_scale_resilience_progress")
        if isinstance(payload.get("review_scale_resilience_progress"), dict)
        else {}
    )
    if review_scale_progress:
        target_range = (
            review_scale_progress.get("target_range")
            if isinstance(review_scale_progress.get("target_range"), dict)
            else {}
        )
        review_gate_counts = (
            review_scale_progress.get("gate_counts")
            if isinstance(review_scale_progress.get("gate_counts"), dict)
            else {}
        )
        lines.extend(
            [
                "",
                "## Review Scale Resilience Progress",
                "",
                f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
                f"- Status: `{review_scale_progress.get('status', '')}`",
                f"- Item count: `{review_scale_progress.get('item_count', 0)}`",
                f"- Commercial claim allowed by this section: `{review_scale_progress.get('commercial_claim_allowed', False)}`",
                f"- Rule: {review_scale_progress.get('reportability_rule', '')}",
            ]
        )
        for gate_name in MATURITY_GATE_ORDER:
            lines.append(f"- `{gate_name}` in range: `{review_gate_counts.get(gate_name, 0)}`")
        lines.extend(["", "### Review-Scale Items", ""])
        for item in review_scale_progress.get("items", []):
            if not isinstance(item, dict):
                continue
            outputs = ", ".join(str(output) for output in item.get("primary_outputs", []))
            lines.append(
                f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
                f"trusted manifest `{item.get('trusted_manifest_required', '')}`, outputs `{outputs}`"
            )
    validation_spine = (
        payload.get("validation_spine_progress")
        if isinstance(payload.get("validation_spine_progress"), dict)
        else {}
    )
    if validation_spine:
        target_range = (
            validation_spine.get("target_range")
            if isinstance(validation_spine.get("target_range"), dict)
            else {}
        )
        spine_gate_counts = (
            validation_spine.get("gate_counts")
            if isinstance(validation_spine.get("gate_counts"), dict)
            else {}
        )
        lines.extend(
            [
                "",
                "## Validation Spine Progress",
                "",
                f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
                f"- Status: `{validation_spine.get('status', '')}`",
                f"- Item count: `{validation_spine.get('item_count', 0)}`",
                f"- Validation package attached: `{validation_spine.get('validation_package_attached', False)}`",
                f"- Mapped items in range: `{validation_spine.get('mapped_item_numbers_in_range', [])}`",
                f"- Commercial claim allowed by this section: `{validation_spine.get('commercial_claim_allowed', False)}`",
                f"- Rule: {validation_spine.get('reportability_rule', '')}",
            ]
        )
        for gate_name in MATURITY_GATE_ORDER:
            lines.append(f"- `{gate_name}` in range: `{spine_gate_counts.get(gate_name, 0)}`")
        lines.extend(["", "### Validation Evidence Chain", ""])
        for item in validation_spine.get("items", []):
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
                f"produces `{item.get('produces', '')}`, trusted diff `{item.get('trusted_diff_required', '')}`"
            )
    forensic_integrity = (
        payload.get("forensic_integrity_progress")
        if isinstance(payload.get("forensic_integrity_progress"), dict)
        else {}
    )
    if forensic_integrity:
        target_range = (
            forensic_integrity.get("target_range")
            if isinstance(forensic_integrity.get("target_range"), dict)
            else {}
        )
        integrity_gate_counts = (
            forensic_integrity.get("gate_counts")
            if isinstance(forensic_integrity.get("gate_counts"), dict)
            else {}
        )
        lines.extend(
            [
                "",
                "## Forensic Integrity Progress",
                "",
                f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
                f"- Status: `{forensic_integrity.get('status', '')}`",
                f"- Item count: `{forensic_integrity.get('item_count', 0)}`",
                f"- Validation package attached: `{forensic_integrity.get('validation_package_attached', False)}`",
                f"- Mapped items in range: `{forensic_integrity.get('mapped_item_numbers_in_range', [])}`",
                f"- Commercial claim allowed by this section: `{forensic_integrity.get('commercial_claim_allowed', False)}`",
                f"- Rule: {forensic_integrity.get('reportability_rule', '')}",
            ]
        )
        for gate_name in MATURITY_GATE_ORDER:
            lines.append(f"- `{gate_name}` in range: `{integrity_gate_counts.get(gate_name, 0)}`")
        lines.extend(["", "### Forensic Integrity Evidence Chain", ""])
        for item in forensic_integrity.get("items", []):
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
                f"produces `{item.get('produces', '')}`, trusted diff `{item.get('trusted_diff_required', '')}`"
            )
    report_quality = (
        payload.get("report_quality_progress")
        if isinstance(payload.get("report_quality_progress"), dict)
        else {}
    )
    if report_quality:
        target_range = (
            report_quality.get("target_range")
            if isinstance(report_quality.get("target_range"), dict)
            else {}
        )
        quality_gate_counts = (
            report_quality.get("gate_counts")
            if isinstance(report_quality.get("gate_counts"), dict)
            else {}
        )
        lines.extend(
            [
                "",
                "## Report Quality Progress",
                "",
                f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
                f"- Status: `{report_quality.get('status', '')}`",
                f"- Item count: `{report_quality.get('item_count', 0)}`",
                f"- Validation package attached: `{report_quality.get('validation_package_attached', False)}`",
                f"- Mapped items in range: `{report_quality.get('mapped_item_numbers_in_range', [])}`",
                f"- Commercial claim allowed by this section: `{report_quality.get('commercial_claim_allowed', False)}`",
                f"- Rule: {report_quality.get('reportability_rule', '')}",
            ]
        )
        for gate_name in MATURITY_GATE_ORDER:
            lines.append(f"- `{gate_name}` in range: `{quality_gate_counts.get(gate_name, 0)}`")
        lines.extend(["", "### Report Quality Evidence Chain", ""])
        for item in report_quality.get("items", []):
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
                f"produces `{item.get('produces', '')}`, trusted diff `{item.get('trusted_diff_required', '')}`"
            )
    acquisition_quality = (
        payload.get("acquisition_quality_progress")
        if isinstance(payload.get("acquisition_quality_progress"), dict)
        else {}
    )
    if acquisition_quality:
        target_range = (
            acquisition_quality.get("target_range")
            if isinstance(acquisition_quality.get("target_range"), dict)
            else {}
        )
        acquisition_gate_counts = (
            acquisition_quality.get("gate_counts")
            if isinstance(acquisition_quality.get("gate_counts"), dict)
            else {}
        )
        lines.extend(
            [
                "",
                "## Acquisition Quality Progress",
                "",
                f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
                f"- Status: `{acquisition_quality.get('status', '')}`",
                f"- Item count: `{acquisition_quality.get('item_count', 0)}`",
                f"- Validation package attached: `{acquisition_quality.get('validation_package_attached', False)}`",
                f"- Mapped items in range: `{acquisition_quality.get('mapped_item_numbers_in_range', [])}`",
                f"- Commercial claim allowed by this section: `{acquisition_quality.get('commercial_claim_allowed', False)}`",
                f"- Rule: {acquisition_quality.get('reportability_rule', '')}",
            ]
        )
        for gate_name in MATURITY_GATE_ORDER:
            lines.append(f"- `{gate_name}` in range: `{acquisition_gate_counts.get(gate_name, 0)}`")
        lines.extend(["", "### Acquisition Quality Evidence Chain", ""])
        for item in acquisition_quality.get("items", []):
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
                f"produces `{item.get('produces', '')}`, trusted diff `{item.get('trusted_diff_required', '')}`"
            )
    release_operations = (
        payload.get("release_operations_progress")
        if isinstance(payload.get("release_operations_progress"), dict)
        else {}
    )
    if release_operations:
        target_range = (
            release_operations.get("target_range")
            if isinstance(release_operations.get("target_range"), dict)
            else {}
        )
        release_gate_counts = (
            release_operations.get("gate_counts")
            if isinstance(release_operations.get("gate_counts"), dict)
            else {}
        )
        lines.extend(
            [
                "",
                "## Release Operations Progress",
                "",
                f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
                f"- Status: `{release_operations.get('status', '')}`",
                f"- Item count: `{release_operations.get('item_count', 0)}`",
                f"- Validation package attached: `{release_operations.get('validation_package_attached', False)}`",
                f"- Mapped items in range: `{release_operations.get('mapped_item_numbers_in_range', [])}`",
                f"- Commercial claim allowed by this section: `{release_operations.get('commercial_claim_allowed', False)}`",
                f"- Rule: {release_operations.get('reportability_rule', '')}",
            ]
        )
        for gate_name in MATURITY_GATE_ORDER:
            lines.append(f"- `{gate_name}` in range: `{release_gate_counts.get(gate_name, 0)}`")
        lines.extend(["", "### Release Operations Evidence Chain", ""])
        for item in release_operations.get("items", []):
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
                f"produces `{item.get('produces', '')}`, trusted diff `{item.get('trusted_diff_required', '')}`"
            )
    enterprise_governance = (
        payload.get("enterprise_governance_progress")
        if isinstance(payload.get("enterprise_governance_progress"), dict)
        else {}
    )
    if enterprise_governance:
        target_range = (
            enterprise_governance.get("target_range")
            if isinstance(enterprise_governance.get("target_range"), dict)
            else {}
        )
        enterprise_gate_counts = (
            enterprise_governance.get("gate_counts")
            if isinstance(enterprise_governance.get("gate_counts"), dict)
            else {}
        )
        lines.extend(
            [
                "",
                "## Enterprise Governance Progress",
                "",
                f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
                f"- Status: `{enterprise_governance.get('status', '')}`",
                f"- Item count: `{enterprise_governance.get('item_count', 0)}`",
                f"- Validation package attached: `{enterprise_governance.get('validation_package_attached', False)}`",
                f"- Mapped items in range: `{enterprise_governance.get('mapped_item_numbers_in_range', [])}`",
                f"- Commercial claim allowed by this section: `{enterprise_governance.get('commercial_claim_allowed', False)}`",
                f"- Rule: {enterprise_governance.get('reportability_rule', '')}",
            ]
        )
        for gate_name in MATURITY_GATE_ORDER:
            lines.append(f"- `{gate_name}` in range: `{enterprise_gate_counts.get(gate_name, 0)}`")
        lines.extend(["", "### Enterprise Governance Evidence Chain", ""])
        for item in enterprise_governance.get("items", []):
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
                f"produces `{item.get('produces', '')}`, trusted diff `{item.get('trusted_diff_required', '')}`"
            )
    operations_continuity = (
        payload.get("operations_continuity_progress")
        if isinstance(payload.get("operations_continuity_progress"), dict)
        else {}
    )
    if operations_continuity:
        target_range = (
            operations_continuity.get("target_range")
            if isinstance(operations_continuity.get("target_range"), dict)
            else {}
        )
        operations_gate_counts = (
            operations_continuity.get("gate_counts")
            if isinstance(operations_continuity.get("gate_counts"), dict)
            else {}
        )
        lines.extend(
            [
                "",
                "## Operations Continuity Progress",
                "",
                f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
                f"- Status: `{operations_continuity.get('status', '')}`",
                f"- Item count: `{operations_continuity.get('item_count', 0)}`",
                f"- Validation package attached: `{operations_continuity.get('validation_package_attached', False)}`",
                f"- Mapped items in range: `{operations_continuity.get('mapped_item_numbers_in_range', [])}`",
                f"- Commercial claim allowed by this section: `{operations_continuity.get('commercial_claim_allowed', False)}`",
                f"- Rule: {operations_continuity.get('reportability_rule', '')}",
            ]
        )
        for gate_name in MATURITY_GATE_ORDER:
            lines.append(f"- `{gate_name}` in range: `{operations_gate_counts.get(gate_name, 0)}`")
        lines.extend(["", "### Operations Continuity Evidence Chain", ""])
        for item in operations_continuity.get("items", []):
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
                f"produces `{item.get('produces', '')}`, trusted diff `{item.get('trusted_diff_required', '')}`"
            )
    final_delivery = (
        payload.get("final_delivery_progress")
        if isinstance(payload.get("final_delivery_progress"), dict)
        else {}
    )
    if final_delivery:
        target_range = (
            final_delivery.get("target_range")
            if isinstance(final_delivery.get("target_range"), dict)
            else {}
        )
        final_gate_counts = (
            final_delivery.get("gate_counts")
            if isinstance(final_delivery.get("gate_counts"), dict)
            else {}
        )
        lines.extend(
            [
                "",
                "## Final Delivery Progress",
                "",
                f"- Range: `#{target_range.get('start', '')}`-`#{target_range.get('end', '')}`",
                f"- Status: `{final_delivery.get('status', '')}`",
                f"- Item count: `{final_delivery.get('item_count', 0)}`",
                f"- Validation package attached: `{final_delivery.get('validation_package_attached', False)}`",
                f"- Mapped items in range: `{final_delivery.get('mapped_item_numbers_in_range', [])}`",
                f"- Commercial claim allowed by this section: `{final_delivery.get('commercial_claim_allowed', False)}`",
                f"- Rule: {final_delivery.get('reportability_rule', '')}",
            ]
        )
        for gate_name in MATURITY_GATE_ORDER:
            lines.append(f"- `{gate_name}` in range: `{final_gate_counts.get(gate_name, 0)}`")
        lines.extend(["", "### Final Delivery Evidence Chain", ""])
        for item in final_delivery.get("items", []):
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- `#{item.get('number')}` {item.get('component', '')}: next `{item.get('next_required_gate', '')}`, "
                f"produces `{item.get('produces', '')}`, trusted diff `{item.get('trusted_diff_required', '')}`"
            )
    validation_summary = (
        payload.get("validation_evidence_summary")
        if isinstance(payload.get("validation_evidence_summary"), dict)
        else {}
    )
    if validation_summary.get("validation_package_attached"):
        mapped = ", ".join(f"#{number}" for number in validation_summary.get("mapped_item_numbers", []))
        lines.extend(
            [
                "",
                "## Attached Validation Evidence",
                "",
                f"- Items with passed evidence: `{validation_summary.get('items_with_passed_validation_evidence', 0)}`",
                f"- Mapped items: {mapped or '`none`'}",
                f"- Rule: {validation_summary.get('rule', '')}",
            ]
        )
    lines.extend(["", "## Priority Work Plan", ""])
    for item in payload.get("priority_work_plan", []):
        if not isinstance(item, dict):
            continue
        action = str(item.get("required_action") or "").strip()
        if len(action) > 220:
            action = action[:217].rstrip() + "..."
        lines.append(
            f"- `#{item.get('number')}` {item.get('title', '')} "
            f"({item.get('category', '')}, {item.get('severity', '')}, next `{item.get('next_gate', '')}`): {action}"
        )
    uplift_plan = payload.get("commercial_uplift_plan") if isinstance(payload.get("commercial_uplift_plan"), dict) else {}
    if uplift_plan:
        lines.extend(
            [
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
        )
        large_strategy = uplift_plan.get("large_data_strategy")
        if isinstance(large_strategy, dict):
            for key, value in large_strategy.items():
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
            remaining = str(goal.get("remaining_gap") or "")
            if len(remaining) > 160:
                remaining = remaining[:157].rstrip() + "..."
            lines.append(
                f"- Rank `{goal.get('priority_rank')}` batch `{goal.get('batch_number')}` "
                f"`#{goal.get('number')}` {goal.get('title', '')}: {goal.get('objective', '')} "
                f"Remaining: {remaining}"
            )
    lines.extend([
        "",
        "## Required Release Evidence",
        "",
    ])
    for item in payload.get("required_release_evidence", []):
        if isinstance(item, dict):
            lines.append(f"- `{item.get('id', '')}`: {item.get('evidence', '')}")
    lines.extend(["", "## Critical And High Non-Commercial Items", ""])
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
        gap = str(item.get("remaining_gap") or "").strip()
        if len(gap) > 220:
            gap = gap[:217].rstrip() + "..."
        highest_stage = str(item.get("highest_maturity_stage") or "none")
        next_gate = str(item.get("next_required_gate") or "")
        lines.append(
            f"- `#{item.get('number')}` {item.get('title', '')} "
            f"({item.get('status', '')}, {item.get('category', '')}, highest `{highest_stage}`, next `{next_gate}`): "
            f"{gap or item.get('release_gate', '')}"
        )
    lines.extend(["", "## Operator Guidance", ""])
    for item in payload.get("operator_guidance", []):
        lines.append(f"- {item}")
    lines.append("")
    return "\n".join(lines)
