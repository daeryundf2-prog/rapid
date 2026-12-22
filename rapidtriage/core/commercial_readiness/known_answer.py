"""Known-answer manifest templates, their batches and files."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable
from pathlib import Path

from ..docs import write_result
from .constants import (
    KNOWN_ANSWER_TEMPLATE_MARKDOWN_SUFFIX,
    MATURITY_GATE_ORDER,
    CommercialReadinessError,
)
from .maturity import gate_remaining_text, priority_sort_key


def build_known_answer_manifest_template(
    items: Iterable[dict[str, object]],
    *,
    next_gate: str = "validated",
    limit: int = 5,
    item_numbers: Iterable[int] | None = None,
) -> dict[str, object]:
    if next_gate not in MATURITY_GATE_ORDER:
        raise CommercialReadinessError(f"unknown maturity gate for known-answer template: {next_gate}")
    item_list = list(items)
    selected_numbers = list(dict.fromkeys(int(number) for number in (item_numbers or []) if 1 <= int(number) <= 120))
    if selected_numbers:
        items_by_number = {int(item.get("number") or 0): item for item in item_list}
        selected = [items_by_number[number] for number in selected_numbers if number in items_by_number]
    else:
        selected = [
            item for item in sorted(item_list, key=priority_sort_key)
            if item.get("next_required_gate") == next_gate
        ][: max(limit, 0)]
    datasets = [known_answer_dataset_template(item) for item in selected]
    return {
        "command": "commercial-readiness-known-answer-template",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": "template-not-run",
        "next_gate": next_gate,
        "item_numbers": [int(item.get("number") or 0) for item in selected],
        "item_count": len(datasets),
        "instructions": [
            "Fill source, evidence_paths, expected assertions, and status after running real known-answer or cross-tool validation.",
            "Keep status as not-run/open/fail until every required assertion is independently verified.",
            "Only status=pass rows with present evidence paths and an independent reference can satisfy the commercial-readiness validated gate.",
        ],
        "datasets": datasets,
    }


def build_known_answer_template_batches(
    items: Iterable[dict[str, object]],
    *,
    item_numbers: Iterable[int],
    batch_size: int = 5,
    next_gate: str = "validated",
) -> dict[str, object]:
    if batch_size <= 0:
        raise CommercialReadinessError("known-answer template batch size must be greater than zero")
    numbers = [number for number in dict.fromkeys(int(value) for value in item_numbers) if 1 <= number <= 120]
    batches: list[dict[str, object]] = []
    for index in range(0, len(numbers), batch_size):
        batch_numbers = numbers[index : index + batch_size]
        template = build_known_answer_manifest_template(
            items,
            next_gate=next_gate,
            limit=batch_size,
            item_numbers=batch_numbers,
        )
        batches.append(
            {
                "batch_number": len(batches) + 1,
                "item_numbers": batch_numbers,
                "item_count": len(batch_numbers),
                "template": template,
            }
        )
    return {
        "command": "commercial-readiness-known-answer-template-batches",
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "status": "templates-not-run",
        "next_gate": next_gate,
        "batch_size": batch_size,
        "batch_count": len(batches),
        "item_count": len(numbers),
        "item_numbers": numbers,
        "batches": batches,
        "rule": "Each batch starts as not-run. Fill evidence and change dataset status to pass only after real validation.",
    }


def known_answer_dataset_template(item: dict[str, object]) -> dict[str, object]:
    number = int(item.get("number") or 0)
    title = str(item.get("title") or f"Backlog item {number}")
    return {
        "id": f"commercial-item-{number:03d}-{slugify(title)}",
        "name": title,
        "source": "",
        "corpus_family": str(item.get("category") or ""),
        "status": "not-run",
        "backlog_items": [number],
        "evidence_paths": [],
        "rapid_output_sha256": "",
        "independent_references": [{"tool": "", "version": "", "path": "", "sha256": ""}],
        "expected": {
            "backlog_items": [number],
            "required_assertions": required_assertions_for_item(item),
            "reference_tools": reference_tools_for_item(number),
            "minimum_evidence": [
                "source evidence hash and acquisition notes",
                "RapidTriage output JSON/Markdown",
                "trusted reference tool output or known-answer expected-result file",
                "record-level or assertion-level diff",
                "reviewer sign-off with limitations",
            ],
        },
        "notes": gate_remaining_text(item, str(item.get("next_required_gate") or "validated")),
    }


def required_assertions_for_item(item: dict[str, object]) -> list[str]:
    number = int(item.get("number") or 0)
    title = str(item.get("title") or "")
    gap = gate_remaining_text(item, str(item.get("next_required_gate") or "validated"))
    assertions = [
        f"Backlog item #{number} ({title}) has passing known-answer or cross-tool evidence.",
        "RapidTriage output preserves source path, source hash, parser version, and relevant offsets where available.",
        "False-positive and false-negative limitations are documented for this item.",
    ]
    if gap:
        assertions.append(f"Remaining validation gap is specifically addressed: {gap}")
    if 1 <= number <= 3:
        assertions.extend(
            [
                "EVTX record counts, record IDs, timestamps, provider/channel/EventID fields, and recovered/corrupt candidates match expected results within documented tolerance.",
                "Message rendering/template fallback differences are explicitly diffed against the reference output.",
            ]
        )
    elif 4 <= number <= 6:
        assertions.extend(
            [
                "Registry/SAM/SECURITY/SYSTEM key, value, timestamp, deleted-cell, account, group, privilege, and transaction-log claims match expected results within documented tolerance.",
                "Any secret or protected value handling is authorized, redacted where required, and separately audited.",
            ]
        )
    elif 7 <= number <= 18:
        assertions.append(
            "Execution, filesystem, ESE, or system-artifact timestamps and semantic caveats are validated against a trusted parser export."
        )
    return assertions


def reference_tools_for_item(number: int) -> list[str]:
    if 1 <= number <= 3:
        return ["EvtxECmd", "Hayabusa", "Windows Event Viewer/wevtutil export where applicable"]
    if 4 <= number <= 6 or number == 15:
        return ["Registry Explorer/rla", "RegRipper", "Eric Zimmerman RECmd where applicable"]
    if number in {7, 8, 9, 16, 17}:
        return ["AmcacheParser", "AppCompatCacheParser", "PECmd", "LECmd/JLECmd where applicable"]
    if number in {10, 11}:
        return ["SrumECmd", "ESEDatabaseView/esedbexport", "Windows Search parser reference export"]
    if number in {12, 13}:
        return ["MFTECmd", "usn.py/USN Journal parser reference export", "Sleuth Kit where applicable"]
    return ["trusted commercial tool export", "known-answer expected-result manifest"]


def slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug[:72] or "validation"


def write_known_answer_manifest_template(template: dict[str, object], output: Path) -> dict[str, str]:
    output = output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    write_result(template, output)
    markdown_path = output.with_suffix(KNOWN_ANSWER_TEMPLATE_MARKDOWN_SUFFIX)
    markdown_path.write_text(render_known_answer_template_markdown(template), encoding="utf-8")
    return {"json": str(output), "markdown": str(markdown_path)}


def write_known_answer_template_batches(batch_payload: dict[str, object], output_dir: Path) -> dict[str, object]:
    output_dir = output_dir.expanduser().resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    written_batches: list[dict[str, object]] = []
    for batch in batch_payload.get("batches", []):
        if not isinstance(batch, dict) or not isinstance(batch.get("template"), dict):
            continue
        item_numbers = [int(number) for number in batch.get("item_numbers", [])]
        if item_numbers:
            stem = f"known-answer-batch-{item_numbers[0]:03d}-{item_numbers[-1]:03d}.template.json"
        else:
            stem = f"known-answer-batch-{int(batch.get('batch_number') or 0):03d}.template.json"
        outputs = write_known_answer_manifest_template(batch["template"], output_dir / stem)
        written_batches.append(
            {
                "batch_number": batch.get("batch_number"),
                "item_numbers": item_numbers,
                "outputs": outputs,
            }
        )
    index_payload = {
        "command": batch_payload.get("command"),
        "generated_at": batch_payload.get("generated_at"),
        "status": batch_payload.get("status"),
        "next_gate": batch_payload.get("next_gate"),
        "batch_size": batch_payload.get("batch_size"),
        "batch_count": len(written_batches),
        "item_count": batch_payload.get("item_count"),
        "item_numbers": batch_payload.get("item_numbers"),
        "batches": written_batches,
        "rule": batch_payload.get("rule"),
    }
    index_json = output_dir / "known-answer-template-batches.index.json"
    index_md = output_dir / "known-answer-template-batches.index.md"
    write_result(index_payload, index_json)
    index_md.write_text(render_known_answer_batch_index_markdown(index_payload), encoding="utf-8")
    return {
        "directory": str(output_dir),
        "index_json": str(index_json),
        "index_markdown": str(index_md),
        "batch_count": len(written_batches),
        "batches": written_batches,
    }


def parse_item_range(value: str) -> list[int]:
    numbers: list[int] = []
    for raw_part in value.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if "-" in part:
            start_text, end_text = part.split("-", 1)
            try:
                start = int(start_text.strip().lstrip("#"))
                end = int(end_text.strip().lstrip("#"))
            except ValueError as exc:
                raise CommercialReadinessError(f"invalid item range: {part}") from exc
            if end < start:
                start, end = end, start
            candidate_numbers = range(start, end + 1)
        else:
            try:
                candidate_numbers = [int(part.lstrip("#"))]
            except ValueError as exc:
                raise CommercialReadinessError(f"invalid item number: {part}") from exc
        for number in candidate_numbers:
            if not 1 <= number <= 120:
                raise CommercialReadinessError(f"item number out of supported range 1-120: {number}")
            if number not in numbers:
                numbers.append(number)
    return numbers


def render_known_answer_template_markdown(template: dict[str, object]) -> str:
    lines = [
        "# RapidTriage Known-Answer Manifest Template",
        "",
        f"- Generated at: `{template.get('generated_at', '')}`",
        f"- Status: `{template.get('status', '')}`",
        f"- Next gate: `{template.get('next_gate', '')}`",
        f"- Dataset templates: `{template.get('item_count', 0)}`",
        "",
        "## Instructions",
        "",
    ]
    for item in template.get("instructions", []):
        lines.append(f"- {item}")
    lines.extend(["", "## Dataset Templates", ""])
    for dataset in template.get("datasets", []):
        if not isinstance(dataset, dict):
            continue
        expected = dataset.get("expected") if isinstance(dataset.get("expected"), dict) else {}
        reference_tools = expected.get("reference_tools") if isinstance(expected.get("reference_tools"), list) else []
        lines.append(f"- `{dataset.get('id', '')}`: {dataset.get('name', '')}")
        if reference_tools:
            lines.append(f"  Reference tools: {', '.join(str(tool) for tool in reference_tools)}")
        notes = str(dataset.get("notes") or "").strip()
        if notes:
            lines.append(f"  Validation focus: {notes}")
    lines.append("")
    return "\n".join(lines)


def render_known_answer_batch_index_markdown(payload: dict[str, object]) -> str:
    lines = [
        "# RapidTriage Known-Answer Template Batch Index",
        "",
        f"- Generated at: `{payload.get('generated_at', '')}`",
        f"- Status: `{payload.get('status', '')}`",
        f"- Next gate: `{payload.get('next_gate', '')}`",
        f"- Batch size: `{payload.get('batch_size', '')}`",
        f"- Batch count: `{payload.get('batch_count', 0)}`",
        f"- Item count: `{payload.get('item_count', 0)}`",
        f"- Rule: {payload.get('rule', '')}",
        "",
        "## Batches",
        "",
    ]
    for batch in payload.get("batches", []):
        if not isinstance(batch, dict):
            continue
        outputs = batch.get("outputs") if isinstance(batch.get("outputs"), dict) else {}
        item_numbers = ", ".join(f"#{number}" for number in batch.get("item_numbers", []))
        lines.append(
            f"- Batch `{batch.get('batch_number')}` ({item_numbers}): `{outputs.get('json', '')}`"
        )
    lines.append("")
    return "\n".join(lines)
