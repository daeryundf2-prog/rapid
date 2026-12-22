from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from .filetime import LOCAL_TIMEZONE_LABELS
from .report_grade import as_list
from .report_markdown import markdown_code, markdown_line
from .timeline import activity_count_lines


def build_run_report_context(
    summary_payload: Mapping[str, object],
    *,
    docs_payload: Mapping[str, object] | None = None,
    files_payload: Mapping[str, object] | None = None,
    docs_extract_payload: Mapping[str, object] | None = None,
    files_extract_payload: Mapping[str, object] | None = None,
    artifact_payloads: Mapping[str, Mapping[str, object]] | None = None,
    timeline_payload: Mapping[str, object] | None = None,
    indicators_payload: Mapping[str, object] | None = None,
) -> dict[str, object]:
    profile = summary_payload["profile"]
    outputs = summary_payload["outputs"]
    summary = summary_payload["summary"]
    steps = summary_payload["steps"]
    processing = summary_payload.get("processing", {})
    highlights = summary_payload["highlights"]
    docs_payload = docs_payload or {}
    files_payload = files_payload or {}
    docs_extract_payload = docs_extract_payload or {}
    files_extract_payload = files_extract_payload or {}
    artifact_payloads = artifact_payloads or {}
    timeline_payload = timeline_payload or {}
    indicators_payload = indicators_payload or {}
    ordered_artifact_payloads = order_artifact_payloads(artifact_payloads, summary_payload)

    windows_counts = summary.get("windows_provider_artifact_counts", {})
    artifact_outputs = summary.get("artifacts", {})
    keyword_counts = summary.get("matched_keyword_counts", {})
    file_category_counts = summary.get("file_category_counts", {})
    silent_failure = summary_payload.get("silent_failure_detection", {})

    return {
        "overview": {
            "mode": summary_payload["mode"],
            "root": summary_payload["root"],
            "scan_scope_root": summary_payload["scan_scope_root"],
            "generated_at": summary_payload["generated_at"],
            "output_dir": summary_payload["output_dir"],
            "document_match_count": summary["document_match_count"],
            "file_candidate_count": summary["file_candidate_count"],
            "timeline_event_count": summary.get("timeline_event_count", 0),
        },
        "profile": {
            "description": profile["description"],
            "keywords": list(profile["keywords"]),
            "docs_extract_kinds": list(profile["docs_extract_kinds"]),
            "file_extract_categories": list(profile["file_extract_categories"]),
            "file_scan_categories": list(profile["file_scan_categories"]),
        },
        "steps": [
            {
                "name": step["name"],
                "status": step["status"],
                "output": step["output"],
                "details": {key: value for key, value in step.items() if key not in {"name", "status", "output"}},
            }
            for step in steps
        ],
        "processing": build_processing_context(steps, processing if isinstance(processing, Mapping) else {}),
        "workflow": build_workflow_report_context(summary_payload.get("workflow", {})),
        "silent_failure_detection": build_silent_failure_context(
            silent_failure if isinstance(silent_failure, Mapping) else {}
        ),
        "summary": {
            "document_candidate_count": summary["document_candidate_count"],
            "document_match_count": summary["document_match_count"],
            "scanned_file_count": summary["scanned_file_count"],
            "file_candidate_count": summary["file_candidate_count"],
            "docs_extracted_count": summary["docs_extracted_count"],
            "files_extracted_count": summary["files_extracted_count"],
            "preferred_location_candidate_count": summary["preferred_location_candidate_count"],
            "timeline_event_count": summary.get("timeline_event_count", 0),
            "windows_provider_artifact_counts": [
                {"name": name, "count": count}
                for name, count in sorted(windows_counts.items())
            ],
            "artifact_outputs": [
                {
                    "kind": kind,
                    "artifact_count": details["artifact_count"],
                    "output": details["output"],
                }
                for kind, details in artifact_outputs.items()
            ],
            "matched_keyword_counts": [
                {"keyword": keyword, "count": count}
                for keyword, count in keyword_counts.items()
            ],
            "file_category_counts": [
                {"category": category, "count": count}
                for category, count in file_category_counts.items()
            ],
        },
        "key_hits": build_key_hit_rows(
            summary_payload,
            docs_payload=docs_payload,
            files_payload=files_payload,
            artifact_payloads=ordered_artifact_payloads,
            timeline_payload=timeline_payload,
        ),
        "matched_rules": [str(item) for item in summary_payload.get("matched_rules", [])],
        "ioc_hits": [
            {
                "type": hit.get("type"),
                "value": hit.get("value"),
                "rule_id": hit.get("rule_id"),
                "count": hit.get("count", 1),
            }
            for hit in summary_payload.get("ioc_hits", [])
            if isinstance(hit, dict)
        ],
        "indicator_summary": build_indicator_summary_rows(indicators_payload),
        "indicator_count": len(indicators_payload["indicators"]) if isinstance(indicators_payload.get("indicators"), list) else 0,
        "related_documents": summarize_document_hits(docs_payload.get("results", []), limit=10),
        "recent_file_candidates": list(highlights.get("recent_file_candidates", [])),
        "large_file_candidates": list(highlights.get("large_file_candidates", [])),
        "preferred_location_candidates": list(highlights.get("preferred_location_candidates", [])),
        "artifact_summary": build_artifact_summary_rows(ordered_artifact_payloads),
        "timeline": build_timeline_rows(timeline_payload),
        "artifact_total": sum(
            max(len(as_list(payload.get("artifacts"))), int(payload.get("summary", {}).get("artifact_count", 0)))
            for payload in ordered_artifact_payloads.values()
        ),
        "activity_counts": build_activity_count_lines(timeline_payload),
        "extracts": [
            build_extract_context("### Docs extract", docs_extract_payload),
            build_extract_context("### Files extract", files_extract_payload),
        ],
        "compare_results": build_compare_rows(summary_payload.get("compare_results")),
        "outputs": [{"name": name, "path": path} for name, path in outputs.items()],
    }


def build_processing_context(steps: object, processing: Mapping[str, object]) -> dict[str, object]:
    reused_outputs = processing.get("reused_outputs", [])
    warnings = processing.get("warnings", [])
    return {
        "profile_label": processing.get("profile_label", "unknown"),
        "dry_run": processing.get("dry_run", False),
        "read_only": processing.get("read_only", False),
        "overwrite": processing.get("overwrite", False),
        "resume": processing.get("resume", False),
        "reused_output_count": processing.get("reused_output_count", 0),
        "reused_outputs": list(reused_outputs) if isinstance(reused_outputs, list) else [],
        "caps": processing.get("caps", {}),
        "warning_count": processing.get("warning_count", 0),
        "highest_warning_level": processing.get("highest_warning_level", "none"),
        "warnings": list(warnings) if isinstance(warnings, list) else [],
        "decisions": build_processing_decision_rows(steps, processing),
    }


def order_artifact_payloads(
    artifact_payloads: Mapping[str, Mapping[str, object]],
    summary_payload: Mapping[str, object],
) -> dict[str, Mapping[str, object]]:
    profile = summary_payload.get("profile", {})
    preferred: list[str] = []
    if isinstance(profile, Mapping):
        preferred = [str(kind) for kind in profile.get("artifacts_kinds", [])]
    ordered: dict[str, Mapping[str, object]] = {}
    for kind in preferred:
        if kind in artifact_payloads:
            ordered[kind] = artifact_payloads[kind]
    for kind in sorted(str(kind) for kind in artifact_payloads):
        if kind not in ordered:
            ordered[kind] = artifact_payloads[kind]
    return ordered


def build_indicator_summary_rows(payload: Mapping[str, object], *, limit: int = 15) -> list[dict[str, object]]:
    indicators = payload.get("indicators")
    if not isinstance(indicators, list):
        return []
    rows: list[dict[str, object]] = []
    for item in indicators[:limit]:
        if not isinstance(item, Mapping):
            continue
        risk_flags = item.get("risk_flags")
        matched_rules = item.get("matched_rules")
        rows.append(
            {
                "type": str(item.get("type") or ""),
                "value": str(item.get("value") or ""),
                "count": int(item.get("count") or 0),
                "classification": str(item.get("classification") or ""),
                "risk_flags": [str(flag) for flag in risk_flags] if isinstance(risk_flags, list) else [],
                "matched_rules": [str(rule) for rule in matched_rules] if isinstance(matched_rules, list) else [],
            }
        )
    return rows


def build_silent_failure_context(payload: Mapping[str, object]) -> dict[str, object]:
    checks = payload.get("checks", [])
    risk_checks = []
    if isinstance(checks, list):
        risk_checks = [
            dict(item)
            for item in checks
            if isinstance(item, Mapping) and str(item.get("level")) in {"warning", "failed"}
        ]
    return {
        "status": str(payload.get("status") or "unknown"),
        "silent_failure_risk": bool(payload.get("silent_failure_risk")),
        "check_count": int(payload.get("check_count") or 0),
        "risk_check_count": int(payload.get("risk_check_count") or 0),
        "risk_checks": risk_checks,
    }


def build_workflow_report_context(payload: object) -> dict[str, object]:
    if not isinstance(payload, Mapping):
        return {"available": False, "stages": [], "summary": {}}

    summary = payload.get("analyst_checklist_summary", {})
    if not isinstance(summary, Mapping):
        summary = {}

    stages: list[dict[str, object]] = []
    raw_stages = payload.get("stages", [])
    if isinstance(raw_stages, list):
        for stage in raw_stages:
            if not isinstance(stage, Mapping):
                continue
            raw_checklist = stage.get("analyst_checklist", [])
            checklist: list[dict[str, object]] = []
            if isinstance(raw_checklist, list):
                for item in raw_checklist:
                    if not isinstance(item, Mapping):
                        continue
                    checklist.append(
                        {
                            "id": str(item.get("id") or ""),
                            "label": str(item.get("label") or ""),
                            "status": str(item.get("status") or "pending"),
                            "severity": str(item.get("severity") or "unknown"),
                            "matched_outputs": [
                                str(name)
                                for name in item.get("matched_outputs", [])
                            ]
                            if isinstance(item.get("matched_outputs", []), list)
                            else [],
                            "action": str(item.get("action") or ""),
                        }
                    )
            stages.append(
                {
                    "id": str(stage.get("id") or ""),
                    "label": str(stage.get("label") or stage.get("id") or ""),
                    "status": str(stage.get("status") or "pending"),
                    "warning_count": int(stage.get("warning_count") or 0),
                    "output_keys": [
                        str(name)
                        for name in stage.get("output_keys", [])
                    ]
                    if isinstance(stage.get("output_keys", []), list)
                    else [],
                    "checklist": checklist,
                }
            )

    return {
        "available": True,
        "profile_version": str(payload.get("profile_version") or ""),
        "source_type": str(payload.get("source_type") or ""),
        "source_path": str(payload.get("source_path") or ""),
        "stage_count": int(payload.get("stage_count") or len(stages)),
        "completed_stage_count": int(payload.get("completed_stage_count") or 0),
        "summary": {
            "item_count": int(summary.get("item_count") or 0),
            "ready_count": int(summary.get("ready_count") or 0),
            "warning_count": int(summary.get("warning_count") or 0),
            "blocked_count": int(summary.get("blocked_count") or 0),
            "pending_count": int(summary.get("pending_count") or 0),
        },
        "stages": stages,
    }


def render_run_markdown_report(report_context: Mapping[str, object]) -> str:
    overview = report_context["overview"]
    profile = report_context["profile"]
    steps = report_context["steps"]
    processing = report_context["processing"]
    silent_failure = report_context.get("silent_failure_detection", {})
    summary = report_context["summary"]

    lines = [
        "# rapidtriage run report",
        "",
        "> Draft generated from rapidtriage run results. Review it against the source evidence before submission.",
        "",
        "## 사건 개요 / Case overview",
        "",
        f"- Mode: `{overview['mode']}`",
        f"- Root: `{overview['root']}`",
        f"- Scan scope root: `{overview['scan_scope_root']}`",
        f"- Generated at: `{overview['generated_at']}`",
        f"- Output directory: `{overview['output_dir']}`",
        f"- Document matches: {overview['document_match_count']}",
        f"- File candidates: {overview['file_candidate_count']}",
        f"- Timeline events: {overview['timeline_event_count']}",
        "",
        *report_context.get("activity_counts", []),
        "",
        "## Mode profile",
        "",
        f"- Description: {profile['description']}",
        f"- Keywords: {', '.join(profile['keywords'])}",
        f"- Docs extract kinds: {', '.join(profile['docs_extract_kinds'])}",
        f"- File extract categories: {', '.join(profile['file_extract_categories'])}",
        f"- File scan categories: {', '.join(profile['file_scan_categories'])}",
        "",
        "## Processing transparency",
        "",
        f"- Profile: {processing['profile_label']}",
        f"- Read-only setting (no extracted copies saved; not a write blocker): {processing['read_only']}",
        f"- Dry run: {processing['dry_run']}",
        f"- Overwrite extracts: {processing['overwrite']}",
        f"- Resume/reuse outputs: {processing['resume']} ({processing['reused_output_count']} reused)",
        f"- Max extract bytes: {processing['caps'].get('max_extract_size_bytes', 0)}",
        f"- Max files: {processing['caps'].get('max_file_count', 0)}",
        f"- Warning level: {processing['highest_warning_level']} ({processing['warning_count']} warning/notice item(s))",
        f"- Reused outputs: {', '.join(str(item) for item in processing['reused_outputs']) or 'none'}",
    ]
    append_processing_sections(lines, processing, silent_failure)
    append_workflow_checklist_section(lines, report_context.get("workflow", {}))

    lines.extend(
        [
            "",
            "## Step outputs",
            "",
        ]
    )
    for step in steps:
        detail_parts = [f"{key}={value}" for key, value in step["details"].items()]
        detail_text = ", ".join(detail_parts) if detail_parts else "no metrics"
        lines.append(f"- `{step['name']}` ({step['status']}): `{step['output']}` — {detail_text}")

    append_summary_sections(lines, summary)
    append_hit_sections(lines, report_context)

    lines.extend(["", "## 관련 문서 / Related documents", ""])
    append_related_document_rows(lines, report_context["related_documents"])
    append_omitted_line(lines, shown=len(report_context["related_documents"]), total=overview["document_match_count"], source="문서 출력 파일")

    lines.extend(["", "## Recent file candidates", ""])
    append_candidate_rows(lines, report_context["recent_file_candidates"])

    lines.extend(["", "## Largest file candidates", ""])
    append_candidate_rows(lines, report_context["large_file_candidates"])

    lines.extend(["", "## Preferred location candidates", ""])
    append_candidate_rows(lines, report_context["preferred_location_candidates"])

    lines.extend(["", "## Artifact summary", ""])
    append_artifact_rows(lines, report_context["artifact_summary"])
    append_omitted_line(lines, shown=len(report_context["artifact_summary"]), total=report_context["artifact_total"], source="종류별 아티팩트 출력 파일")

    lines.extend(["", "## Timeline", ""])
    append_timeline_section_rows(lines, report_context["timeline"])
    append_omitted_line(lines, shown=len(report_context["timeline"]), total=overview["timeline_event_count"], source="타임라인 출력 파일")

    lines.extend(["", "## Extract results", ""])
    for extract in report_context["extracts"]:
        append_extract_section(lines, extract)

    lines.extend(["", "## Compare results", ""])
    if report_context["compare_results"]:
        for item in report_context["compare_results"][:10]:
            lines.append(
                f"- `{item.get('timestamp')}` `{item.get('status')}` {markdown_code(item.get('path'))} — {markdown_line(item.get('summary'))}"
            )
        compare_count = len(report_context["compare_results"])
        append_omitted_line(lines, shown=min(compare_count, 10), total=compare_count, source="비교 출력 파일")
    else:
        lines.append("- none provided (attach compare JSON findings here when available).")

    lines.extend(["", "## Output paths", ""])
    for item in report_context["outputs"]:
        lines.append(f"- `{item['name']}`: `{item['path']}`")
    return "\n".join(lines) + "\n"


def append_omitted_line(lines: list[str], *, shown: int, total: object, source: str, indent: str = "") -> None:
    """Say how many rows a bounded list leaves out and which output holds them all."""
    left = int(total or 0) - shown  # type: ignore[call-overload]
    if shown and left > 0:
        lines.append(f"{indent}- … 외 {left}건(전체 {total}건은 {source})")


def append_processing_sections(lines: list[str], processing: Mapping[str, object], silent_failure: object) -> None:
    lines.extend(["", "### Processing warnings", ""])
    if processing["warnings"]:
        for item in processing["warnings"][:20]:
            if not isinstance(item, dict):
                continue
            lines.append(f"- `{item.get('step')}` [{item.get('level')}]: {markdown_line(item.get('message'))}")
        append_omitted_line(lines, shown=min(len(processing["warnings"]), 20), total=len(processing["warnings"]), source="실행 요약의 `processing.warnings`")
    else:
        lines.append("- none")

    if isinstance(silent_failure, Mapping):
        lines.extend(
            [
                "",
                "### Silent failure detector",
                "",
                f"- Status: `{silent_failure.get('status', 'unknown')}`",
                f"- Risk detected: `{silent_failure.get('silent_failure_risk', False)}`",
                f"- Risk checks: `{silent_failure.get('risk_check_count', 0)}` / `{silent_failure.get('check_count', 0)}`",
            ]
        )
        risk_checks = silent_failure.get("risk_checks", [])
        if isinstance(risk_checks, list) and risk_checks:
            for item in risk_checks[:10]:
                if isinstance(item, Mapping):
                    lines.append(
                        f"- `{item.get('id', '')}` [{item.get('level', '')}]: {item.get('message', '')} ({item.get('detail', '')})"
                    )
            append_omitted_line(lines, shown=min(len(risk_checks), 10), total=len(risk_checks), source="실행 요약의 `silent_failure_detection.checks`")
        elif silent_failure.get("check_count"):
            lines.append("- No high-risk silent-failure checks were detected.")
        else:
            lines.append("- The run recorded no silent-failure checks.")

    lines.extend(["", "### Processing decisions / skipped, capped, reused", ""])
    if processing.get("decisions"):
        lines.extend(report_decision_lines(processing["decisions"]))
    else:
        lines.append("- No skipped, capped, or reused processing decisions were recorded.")


def append_rows_or_none(lines: list[str], rows: Iterable[object], render: Callable[[Any], str]) -> None:
    if rows:
        lines.extend(render(row) for row in rows)
    else:
        lines.append("- none")


def append_summary_sections(lines: list[str], summary: Mapping[str, object]) -> None:
    lines.extend(
        [
            "",
            "## Summary",
            "",
            f"- Document candidates: {summary['document_candidate_count']}",
            f"- Document matches: {summary['document_match_count']}",
            f"- Scanned files: {summary['scanned_file_count']}",
            f"- File candidates: {summary['file_candidate_count']}",
            f"- Docs extracted: {summary['docs_extracted_count']}",
            f"- Files extracted: {summary['files_extracted_count']}",
            f"- Preferred-location candidates: {summary['preferred_location_candidate_count']}",
            f"- Timeline events: {summary['timeline_event_count']}",
            "",
            "### Windows provider artifact counts",
            "",
        ]
    )
    append_rows_or_none(
        lines, summary["windows_provider_artifact_counts"], lambda row: f"- `{row['name']}`: {row['count']}"
    )
    lines.extend(["", "### Dedicated artifact outputs", ""])
    append_rows_or_none(
        lines,
        summary["artifact_outputs"],
        lambda row: f"- `{row['kind']}`: count={row['artifact_count']} output=`{row['output']}`",
    )
    lines.extend(["", "### Matched keyword counts", ""])
    append_rows_or_none(lines, summary["matched_keyword_counts"], lambda row: f"- {markdown_code(row['keyword'])}: {row['count']}")
    lines.extend(["", "### File category counts", ""])
    append_rows_or_none(lines, summary["file_category_counts"], lambda row: f"- `{row['category']}`: {row['count']}")


def append_hit_sections(lines: list[str], report_context: Mapping[str, object]) -> None:
    lines.extend(["", "## 핵심 hit / Key hits", ""])
    append_rows_or_none(lines, report_context["key_hits"], lambda row: f"- {row}")
    lines.extend(["", "## Matched rules", ""])
    append_rows_or_none(lines, report_context["matched_rules"], lambda rule_id: f"- `{rule_id}`")
    lines.extend(["", "## IOC hits", ""])
    append_rows_or_none(
        lines,
        report_context["ioc_hits"][:10],
        lambda hit: (
            f"- `{hit.get('type')}` {markdown_code(hit.get('value'))}"
            f" (rule=`{hit.get('rule_id')}`, count={hit.get('count', 1)})"
        ),
    )
    ioc_hit_count = len(report_context["ioc_hits"])
    append_omitted_line(lines, shown=min(ioc_hit_count, 10), total=ioc_hit_count, source="실행 요약의 `ioc_hits`")
    lines.extend(["", "## Indicator pivots", ""])
    append_rows_or_none(
        lines,
        report_context["indicator_summary"],
        lambda item: (
            f"- `{item.get('type')}` {markdown_code(item.get('value'))}"
            f" count={item.get('count', 0)} classification=`{item.get('classification', '')}`"
            f" flags={', '.join(str(flag) for flag in item.get('risk_flags', [])) or 'none'}"
            f" rules={', '.join(str(rule) for rule in item.get('matched_rules', [])) or 'none'}"
        ),
    )
    append_omitted_line(
        lines, shown=len(report_context["indicator_summary"]), total=report_context.get("indicator_count"), source="지표 출력 파일"
    )


def append_workflow_checklist_section(lines: list[str], workflow: object) -> None:
    if not isinstance(workflow, Mapping) or not workflow.get("available"):
        return

    summary = workflow.get("summary", {})
    if not isinstance(summary, Mapping):
        summary = {}

    lines.extend(
        [
            "",
            "## Workflow analyst checklist",
            "",
            f"- Profile: `{workflow.get('profile_version', '')}`",
            f"- Source type: `{workflow.get('source_type', '')}`",
            f"- Stages ready: {workflow.get('completed_stage_count', 0)} / {workflow.get('stage_count', 0)}",
            (
                "- Checklist status: "
                f"ready={summary.get('ready_count', 0)}, "
                f"warning={summary.get('warning_count', 0)}, "
                f"blocked={summary.get('blocked_count', 0)}, "
                f"pending={summary.get('pending_count', 0)}"
            ),
            "",
            "### Stage verification items",
            "",
        ]
    )

    stages = workflow.get("stages", [])
    if not isinstance(stages, list) or not stages:
        lines.append("- No workflow stage checklist was recorded.")
        return

    for stage in stages:
        if not isinstance(stage, Mapping):
            continue
        outputs = format_bounded_names(stage.get("output_keys", []), limit=8)
        lines.append(
            f"- `{stage.get('label') or stage.get('id')}` status=`{stage.get('status')}`"
            f" warnings={stage.get('warning_count', 0)} outputs={outputs}"
        )
        checklist = stage.get("checklist", [])
        if not isinstance(checklist, list) or not checklist:
            lines.append("  - no checklist items")
            continue
        for item in checklist:
            if not isinstance(item, Mapping):
                continue
            linked = format_bounded_names(item.get("matched_outputs", []), limit=6)
            lines.append(
                f"  - `{item.get('id')}` [{item.get('status')}/{item.get('severity')}] {item.get('label')}"
                f" — {item.get('action')} linked={linked}"
            )


def format_bounded_names(value: object, *, limit: int) -> str:
    if not isinstance(value, list) or not value:
        return "none"
    names = [str(item) for item in value if str(item)]
    visible = names[:limit]
    suffix = f", +{len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(visible) + suffix if visible else "none"


REPORT_DECISION_LIMIT = 30


def report_decision_lines(decisions: object, limit: int = REPORT_DECISION_LIMIT) -> list[str]:
    """Markdown bullets for at most ``limit`` processing decisions.

    Informational ``notice`` rows (e.g. "no rows collected") are listed after skips, failures,
    caps and loss warnings, so a growing number of notices cannot push those out of the report;
    omitted rows are counted, never dropped silently.
    """
    rows = [str(item) for item in decisions] if isinstance(decisions, list) else []
    shown = sorted(rows, key=lambda item: "` notice: " in item)[:limit]
    lines = [f"- {item}" for item in shown]
    if len(rows) > len(shown):
        lines.append(f"- … {len(rows) - len(shown)} more decision(s) not shown; see `steps` in rapidtriage-run-summary.json.")
    return lines


def build_processing_decision_rows(steps: object, processing: Mapping[str, object]) -> list[str]:
    rows: list[str] = []
    caps = processing.get("caps", {}) if isinstance(processing.get("caps"), Mapping) else {}
    if processing.get("read_only"):
        rows.append("Read-only mode was enabled, so extraction steps may be intentionally skipped.")
    if processing.get("dry_run"):
        rows.append("Dry-run mode was enabled, so selected actions were previewed without writing extracted evidence.")
    max_extract = int(caps.get("max_extract_size_bytes") or 0)
    max_files = int(caps.get("max_file_count") or 0)
    if max_extract:
        rows.append(f"Extraction was capped at {max_extract} bytes per configured processing profile.")
    if max_files:
        rows.append(f"Extraction file count was capped at {max_files} selected files.")
    if processing.get("reused_outputs"):
        reused = ", ".join(str(item) for item in processing.get("reused_outputs", []))
        rows.append(f"Resume reused existing outputs: {reused}. Verify timestamps when comparing repeated runs.")

    if not isinstance(steps, list):
        return rows
    for step in steps:
        if not isinstance(step, Mapping):
            continue
        name = str(step.get("name") or "step")
        status = str(step.get("status") or "")
        if status in {"skipped", "reused"}:
            rows.append(f"`{name}` status=`{status}` output=`{step.get('output', '')}`.")
        skip_reasons = step.get("skip_reasons")
        if isinstance(skip_reasons, Mapping) and skip_reasons:
            reasons = ", ".join(f"{key}={value}" for key, value in skip_reasons.items())
            rows.append(f"`{name}` skip reasons: {reasons}.")
        warning_messages = step.get("warning_messages")
        if isinstance(warning_messages, list):
            # The step's own level word (notice/warning/failed), not "warning" for all.
            level = str(step.get("warning_level") or "none")
            level = "notice" if level == "none" else level
            for message in warning_messages[:3]:
                rows.append(f"`{name}` {level}: {message}")
    return list(dict.fromkeys(rows))


def summarize_document_hits(results: object, *, limit: int) -> list[dict[str, object]]:
    if not isinstance(results, list):
        return []
    items: list[dict[str, object]] = []
    for row in results[:limit]:
        if not isinstance(row, dict):
            continue
        items.append(
            {
                "path": row.get("path"),
                "kind": row.get("kind"),
                "matched_keywords": list(row.get("matched_keywords", [])),
                "preview": row.get("preview"),
            }
        )
    return items


def build_key_hit_rows(
    summary_payload: Mapping[str, object],
    *,
    docs_payload: Mapping[str, object],
    files_payload: Mapping[str, object],
    artifact_payloads: Mapping[str, Mapping[str, object]],
    timeline_payload: Mapping[str, object],
) -> list[str]:
    rows: list[str] = []
    matched_rules = summary_payload.get("matched_rules", [])
    if isinstance(matched_rules, list) and matched_rules:
        rows.append(f"Matched rules: {', '.join(str(item) for item in matched_rules[:5])}")

    ioc_hits = summary_payload.get("ioc_hits", [])
    if isinstance(ioc_hits, list):
        for hit in ioc_hits[:3]:
            if not isinstance(hit, dict):
                continue
            rows.append(
                f"IOC {markdown_code(hit.get('value'))} detected via `{hit.get('type')}`"
                f" (rule `{hit.get('rule_id')}`)"
            )

    for item in docs_payload.get("results", [])[:3]:
        if not isinstance(item, dict):
            continue
        keywords = ", ".join(str(keyword) for keyword in item.get("matched_keywords", []))
        rows.append(f"Document hit {markdown_code(item.get('path'))} keywords={markdown_line(keywords or 'none')}")

    for item in files_payload.get("candidates", [])[:2]:
        if not isinstance(item, dict):
            continue
        rows.append(
            f"File candidate {markdown_code(item.get('path'))} categories={', '.join(str(value) for value in item.get('categories', []))}"
        )

    for kind, payload in artifact_payloads.items():
        artifact_count = int(payload.get("summary", {}).get("artifact_count", 0))
        rows.append(f"Artifact collector `{kind}` found {artifact_count} artifacts")

    events = timeline_payload.get("events", [])
    if isinstance(events, list):
        for event in events[:2]:
            if not isinstance(event, dict):
                continue
            rows.append(
                f"Timeline event `{event.get('timestamp')}` `{event.get('event_type')}` at {markdown_code(event.get('path'))}"
            )
    return rows[:12]


def build_artifact_summary_rows(artifact_payloads: Mapping[str, Mapping[str, object]]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for kind, payload in artifact_payloads.items():
        for item in payload.get("artifacts", [])[:10]:
            if not isinstance(item, dict):
                continue
            rows.append(
                {
                    "kind": kind,
                    "artifact_type": item.get("artifact_type"),
                    "path": item.get("path"),
                    "provider": item.get("provider"),
                    "supported": item.get("supported"),
                    "reading": artifact_reading_label(item.get("details")),
                }
            )
    return rows


RECYCLE_BODY_LABELS = {"present": "대응 $R 본문 있음", "missing": "대응 본문 없음"}


def artifact_reading_label(details: object) -> str:
    """Record state a reader must not miss: live vs recovered EventLog record, $R body present or missing."""
    if not isinstance(details, Mapping):
        return ""
    bits: list[str] = []
    state = str(details.get("evtx_record_state") or "")
    if state:
        bits.append(f"레코드 상태: {'활성' if state == 'live' else f'복원 후보({state})'}")
        if details.get("timestamp"):
            bits.append(f"시각: {details.get('timestamp')}")
    body = str(details.get("recycle_body_status") or "")
    if body:
        label = RECYCLE_BODY_LABELS.get(body, body)
        payload = str(details.get("paired_payload_path") or "")
        bits.append(f"{label}: {Path(payload).name}" if body == "present" and payload else label)
    return ", ".join(bits)


def build_activity_count_lines(timeline_payload: Mapping[str, object]) -> list[str]:
    events = timeline_payload.get("events")
    return activity_count_lines([event for event in events if isinstance(event, Mapping)] if isinstance(events, list) else [])


def build_timeline_rows(timeline_payload: Mapping[str, object]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for item in timeline_payload.get("events", [])[:20]:
        if not isinstance(item, dict):
            continue
        rows.append(
            {
                "timestamp": item.get("timestamp"),
                "timezone": item.get("timezone"),
                "source": item.get("source"),
                "event_type": item.get("event_type"),
                "path": item.get("path"),
                "summary": item.get("summary"),
            }
        )
    return rows


def build_extract_context(title: str, payload: Mapping[str, object]) -> dict[str, object]:
    summary = payload.get("summary", {}) if isinstance(payload, Mapping) else {}
    return {
        "title": title,
        "source_command": payload.get("source_command"),
        "output_dir": payload.get("output_dir"),
        "selected_count": summary.get("selected_count", 0),
        "extracted_count": summary.get("extracted_count", 0),
        "skipped_count": summary.get("skipped_count", 0),
        "entries": list(payload.get("entries", [])) if isinstance(payload, Mapping) else [],
        "skipped": list(payload.get("skipped", [])) if isinstance(payload, Mapping) else [],
    }


def build_compare_rows(compare_results: object) -> list[dict[str, object]]:
    if not isinstance(compare_results, list):
        return []
    return [item for item in compare_results if isinstance(item, dict)]


def append_related_document_rows(lines: list[str], rows: object) -> None:
    if isinstance(rows, list) and rows:
        for item in rows:
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- {markdown_code(item['path'])} kind={item['kind']} keywords={markdown_line(', '.join(item['matched_keywords']) or 'none')}"
            )
            lines.append(f"  - preview: {markdown_line(item['preview'])}")
    else:
        lines.append("- none")


def candidate_modified_text(item: Mapping[str, object]) -> str:
    """Filesystem (evidence) modification time only; an acquisition-copy host
    mtime is never printed as "modified"."""
    fs_modified = item.get("fs_modified_at")
    if fs_modified:
        return f"modified={fs_modified}"
    origin = str(item.get("modified_at_origin") or "")
    if origin == "acquisition-copy" or "fs_modified_at" in item:
        return "수정 시각: 취득 사본(원본 아님)"
    return f"modified={item.get('modified_at')}"


def append_candidate_rows(lines: list[str], rows: object) -> None:
    if isinstance(rows, list) and rows:
        for item in rows:
            if not isinstance(item, dict):
                continue
            lines.append(
                f"- {markdown_code(item['path'])} categories={', '.join(item['categories'])} size={item['size']} {candidate_modified_text(item)}"
            )
    else:
        lines.append("- none")


def append_artifact_rows(lines: list[str], rows: object) -> None:
    if isinstance(rows, list) and rows:
        for item in rows:
            if not isinstance(item, dict):
                continue
            reading = f" — {markdown_line(item['reading'])}" if item.get("reading") else ""
            lines.append(
                f"- [{item['kind']}] `{item['artifact_type']}` {markdown_code(item['path'])}"
                f" provider=`{item['provider']}` supported={item['supported']}{reading}"
            )
    else:
        lines.append("- none")


def append_timeline_section_rows(lines: list[str], rows: object) -> None:
    if isinstance(rows, list) and rows:
        for item in rows:
            if not isinstance(item, dict):
                continue
            zone = " (시간대 미확정: 오프셋 없는 현지 시각 원문)" if item.get("timezone") in LOCAL_TIMEZONE_LABELS else ""
            lines.append(
                f"- `{item['timestamp']}`{zone} `{item['source']}` `{item['event_type']}` {markdown_code(item['path'])} — {markdown_line(item['summary'])}"
            )
    else:
        lines.append("- none")


def append_extract_section(lines: list[str], section: Mapping[str, object]) -> None:
    lines.extend(
        [
            section["title"],
            "",
            f"- Source command: `{section['source_command']}`",
            f"- Output dir: `{section['output_dir']}`",
            f"- Selected: {section['selected_count']}",
            f"- Extracted: {section['extracted_count']}",
            f"- Skipped: {section['skipped_count']}",
        ]
    )

    entries = section.get("entries", [])
    if isinstance(entries, list) and entries:
        lines.append("- Entries:")
        for item in entries[:10]:
            if not isinstance(item, dict):
                continue
            lines.append(
                f"  - {markdown_code(item.get('original_path'))} -> {markdown_code(item.get('extracted_path'))} sha256=`{item.get('sha256')}`"
            )
        append_omitted_line(lines, shown=min(len(entries), 10), total=len(entries), indent="  ", source="추출 매니페스트")
    else:
        lines.append("- Entries: none")

    skipped = section.get("skipped", [])
    if isinstance(skipped, list) and skipped:
        lines.append("- Skipped:")
        for item in skipped[:10]:
            if not isinstance(item, dict):
                continue
            lines.append(f"  - {markdown_code(item.get('original_path'))} reason={markdown_line(item.get('reason'))}")
        append_omitted_line(lines, shown=min(len(skipped), 10), total=len(skipped), indent="  ", source="추출 매니페스트")
    lines.append("")
