"""Executable evidence packs for a focused item range."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ..docs import write_result
from .constants import (
    DEFAULT_FORENSIC_VALIDATION_PACK_ITEMS,
    FORENSIC_VALIDATION_PACK_VERSION,
    stable_plan_hash,
)
from .item_profiles import (
    rapidtriage_command_hint_for_number,
    required_output_fields_for_number,
    trusted_reference_command_hint_for_number,
    trusted_reference_tools_for_number,
)
from .plan import build_forensic_validation_plan


def build_forensic_validation_pack(
    *,
    item_range: str = DEFAULT_FORENSIC_VALIDATION_PACK_ITEMS,
    output_dir: Path | None = None,
) -> dict[str, object]:
    """Build an executable evidence pack for a focused validation batch.

    The plan command says what remains. The pack command turns a small item
    range into concrete files an examiner can populate and rerun through
    trusted-diff validation without changing the contract by hand.
    """

    plan = build_forensic_validation_plan(item_range=item_range, output_dir=output_dir)
    rows = [row for row in plan.get("rows", []) if isinstance(row, Mapping)]
    if not rows:
        raise ValueError("forensic validation pack item range is empty")
    pack_core: dict[str, object] = {
        "command": "forensic-validation-pack",
        "profile_version": FORENSIC_VALIDATION_PACK_VERSION,
        "plan_profile_version": plan.get("profile_version"),
        "generated_at": plan.get("generated_at"),
        "item_range": item_range,
        "item_numbers": [int(row.get("number") or 0) for row in rows],
        "item_count": len(rows),
        "summary": build_forensic_validation_pack_summary(rows),
        "datasets": [build_validation_dataset_template(row) for row in rows],
        "reference_commands": [build_reference_command_template(row) for row in rows],
        "diff_contract": build_diff_contract(rows),
        "commercial_claim_allowed": False,
        "rule": (
            "This pack is an execution scaffold. Commercial-grade status requires populated "
            "source/reference/diff evidence, passing checks, and a rerun commercial-readiness report."
        ),
    }
    return {**pack_core, "pack_hash": stable_plan_hash(pack_core)}


def build_forensic_validation_pack_summary(rows: Iterable[Mapping[str, object]]) -> dict[str, object]:
    row_list = list(rows)
    item_numbers = [int(row.get("number") or 0) for row in row_list]
    tool_families: list[str] = []
    required_checks = 0
    for row in row_list:
        for tool in trusted_reference_tools_for_number(int(row.get("number") or 0)):
            if tool not in tool_families:
                tool_families.append(tool)
        required_checks += int(row.get("required_check_count") or 0)
    return {
        "item_numbers": item_numbers,
        "required_dataset_count": len(row_list),
        "required_check_count": required_checks,
        "required_tool_families": tool_families,
        "ready_to_claim_commercial": False,
        "next_action": "Populate every dataset path, run RapidTriage and trusted references, then attach row-level diffs.",
    }


def build_validation_dataset_template(row: Mapping[str, object]) -> dict[str, object]:
    number = int(row.get("number") or 0)
    dataset_core = {
        "dataset_id": f"forensic-item-{number:03d}",
        "item_number": number,
        "title": str(row.get("title") or f"Item {number}"),
        "status": "not-run",
        "lane": str(row.get("lane") or "unknown"),
        "surface": str(row.get("surface") or ""),
        "corpus_requirement": str(row.get("corpus") or ""),
        "trusted_oracle": str(row.get("oracle") or ""),
        "trusted_reference_tools": trusted_reference_tools_for_number(number),
        "trusted_reference_tool": "",
        "trusted_reference_tool_version": "",
        "required_checks": list(row.get("required_checks") or []),
        "evidence_paths": {
            "source_evidence": "",
            "rapid_output": "",
            "trusted_reference_output": "",
            "row_level_diff_output": "",
            "reviewer_signoff": "",
        },
        "hash_requirements": {
            "source_sha256": "",
            "source_evidence_sha256": "",
            "rapid_output_sha256": "",
            "trusted_reference_sha256": "",
            "trusted_reference_output_sha256": "",
            "diff_output_sha256": "",
            "row_level_diff_output_sha256": "",
            "reviewer_signoff_sha256": "",
        },
        "pass_fail_contract": [
            "source_evidence path exists and hash matches manifest",
            "rapid_output contains item-specific normalized rows",
            "trusted_reference_output is produced by an independent tool named with its version, and its SHA-256 is recorded",
            "row_level_diff_output has zero unexpected missing rows, extra rows, or field mismatches",
            "limitations and reportability blockers remain present when evidence is incomplete",
        ],
        "commercial_blockers": list(row.get("commercial_blockers") or []),
        "remaining_gap": str(row.get("remaining_gap") or ""),
    }
    return {**dataset_core, "dataset_hash": stable_plan_hash(dataset_core)}


def build_reference_command_template(row: Mapping[str, object]) -> dict[str, object]:
    number = int(row.get("number") or 0)
    command_core = {
        "item_number": number,
        "title": str(row.get("title") or f"Item {number}"),
        "rapidtriage_command": rapidtriage_command_hint_for_number(number),
        "trusted_reference_command": trusted_reference_command_hint_for_number(number),
        "diff_command": (
            "rapidtriage cross-tool-validate --rapid-output <rapid.json> "
            "--reference-output reference=<trusted-output> --output <diff.json> --json"
        ),
        "required_output_fields": required_output_fields_for_number(number),
    }
    return {**command_core, "command_hash": stable_plan_hash(command_core)}


def build_diff_contract(rows: Iterable[Mapping[str, object]]) -> dict[str, object]:
    row_list = list(rows)
    contract_core = {
        "version": "row-level-diff-contract-v1",
        "item_numbers": [int(row.get("number") or 0) for row in row_list],
        "minimum_result": {
            "missing_rows": 0,
            "unexpected_rows": 0,
            "field_mismatches": 0,
            "unparsed_source_records": 0,
        },
        "required_diff_fields": sorted(
            {
                field
                for row in row_list
                for field in required_output_fields_for_number(int(row.get("number") or 0))
            }
        ),
        "failure_policy": (
            "Any missing/extra/mismatched row keeps the item at validation-required unless the discrepancy "
            "is documented as a trusted-tool limitation and independently reviewed."
        ),
    }
    return {**contract_core, "contract_hash": stable_plan_hash(contract_core)}


def write_forensic_validation_pack(pack: dict[str, object], output_dir: Path) -> dict[str, str]:
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    json_path = output_dir / "rapidtriage-forensic-validation-pack.json"
    md_path = output_dir / "rapidtriage-forensic-validation-pack.md"
    dataset_path = output_dir / "known-answer-datasets.template.json"
    commands_path = output_dir / "trusted-reference-commands.md"
    write_result(pack, json_path)
    md_path.write_text(render_forensic_validation_pack_markdown(pack), encoding="utf-8")
    write_result(
        {
            "profile_version": pack.get("profile_version"),
            "item_numbers": pack.get("item_numbers"),
            "datasets": pack.get("datasets", []),
            "diff_contract": pack.get("diff_contract", {}),
        },
        dataset_path,
    )
    commands_path.write_text(render_reference_commands_markdown(pack), encoding="utf-8")
    return {
        "json": str(json_path),
        "markdown": str(md_path),
        "dataset_template": str(dataset_path),
        "reference_commands": str(commands_path),
    }


def render_forensic_validation_pack_markdown(pack: Mapping[str, object]) -> str:
    summary = pack.get("summary") if isinstance(pack.get("summary"), Mapping) else {}
    lines = [
        "# RapidTriage Forensic Validation Pack",
        "",
        f"- Profile: `{pack.get('profile_version')}`",
        f"- Items: `{pack.get('item_range')}`",
        f"- Required datasets: {summary.get('required_dataset_count', 0)}",
        f"- Required checks: {summary.get('required_check_count', 0)}",
        f"- Pack hash: `{pack.get('pack_hash', '')}`",
        "",
        "## Required Tool Families",
        "",
    ]
    for tool in summary.get("required_tool_families", []) if isinstance(summary.get("required_tool_families"), list) else []:
        lines.append(f"- {tool}")
    lines.extend(["", "## Dataset Checklist", ""])
    for dataset in pack.get("datasets", []) if isinstance(pack.get("datasets"), list) else []:
        if not isinstance(dataset, Mapping):
            continue
        lines.extend(
            [
                f"### #{dataset.get('item_number')} {dataset.get('title')}",
                "",
                f"- Status: `{dataset.get('status')}`",
                f"- Source evidence: `{dataset.get('evidence_paths', {}).get('source_evidence', '') if isinstance(dataset.get('evidence_paths'), Mapping) else ''}`",
                f"- Trusted oracle: {dataset.get('trusted_oracle')}",
                f"- Remaining gap: {dataset.get('remaining_gap')}",
                "",
            ]
        )
    lines.extend(["## Diff Contract", ""])
    diff = pack.get("diff_contract") if isinstance(pack.get("diff_contract"), Mapping) else {}
    lines.append(f"- Failure policy: {diff.get('failure_policy', '')}")
    return "\n".join(lines).rstrip() + "\n"


def render_reference_commands_markdown(pack: Mapping[str, object]) -> str:
    lines = ["# Trusted Reference Commands", ""]
    for command in pack.get("reference_commands", []) if isinstance(pack.get("reference_commands"), list) else []:
        if not isinstance(command, Mapping):
            continue
        lines.extend(
            [
                f"## #{command.get('item_number')} {command.get('title')}",
                "",
                "```bash",
                str(command.get("rapidtriage_command") or ""),
                str(command.get("trusted_reference_command") or ""),
                str(command.get("diff_command") or ""),
                "```",
                "",
                "Required fields: "
                + ", ".join(str(field) for field in command.get("required_output_fields", []) if str(field)),
                "",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"
