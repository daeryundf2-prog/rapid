"""Markdown rendering of a validation package."""

from __future__ import annotations

from collections.abc import Mapping


def render_validation_markdown(payload: Mapping[str, object]) -> str:
    lines = [
        "# RapidTriage Release Validation Package",
        "",
        f"- Generated at: `{payload.get('generated_at', '')}`",
        f"- Platform: `{payload.get('platform', '')}`",
        f"- Internal roadmap score: `{payload.get('internal_roadmap_score', payload.get('score_target', ''))}/100`",
        f"- Commercial readiness score: `{payload.get('commercial_readiness_score', '')}/100`",
        f"- Status: `{payload.get('status', '')}`",
        "",
        "## Required Checks",
        "",
        *_check_lines(_list(payload, "checks")),
        *_known_answer_lines(_mapping(payload, "known_answer_validation")),
        *_accuracy_profile_lines(_mapping(payload, "core_forensics_accuracy_profiles"), _mapping(payload, "core_forensics_known_answer_template")),
        *_fixture_corpus_lines(_mapping(payload, "parser_fixture_corpus")),
        *_fp_fn_note_lines(_list(payload, "parser_false_positive_false_negative_notes")),
        *_independent_report_lines(_mapping(payload, "independent_validation_report")),
        *_legal_matrix_lines(_mapping(payload, "validation_legal_defensibility_matrix")),
        *_external_tool_lines(_list(payload, "external_tool_versions")),
        *_command_lines(_list(payload, "recommended_commands")),
        *_document_lines(_list(payload, "required_documents")),
        *_release_requirement_lines(_list(payload, "release_artifact_requirements")),
        *_independent_plan_lines(_list(payload, "independent_validation_plan")),
        *_support_sla_lines(_mapping(payload, "support_sla_template")),
        *_known_limit_lines(_list(payload, "known_limits")),
        *_commercial_gate_lines(_mapping(payload, "commercial_readiness_gate")),
        *_commercial_gap_lines(_list(payload, "commercial_gap_assessment")),
        "",
        "## Release Decision",
        "",
        "The internal 100-point target means the repository can generate a repeatable validation package.",
        "The commercial readiness score is intentionally lower and reflects gaps versus full forensic suites such as AXIOM/WISDOM.",
        "It does not replace independent legal validation, signed installer infrastructure, or a maintained support program.",
        "",
    ]
    return "\n".join(lines)


def _list(payload: Mapping[str, object], key: str) -> list[object]:
    value = payload.get(key)
    return value if isinstance(value, list) else []


def _mapping(payload: Mapping[str, object], key: str) -> Mapping[str, object]:
    value = payload.get(key)
    return value if isinstance(value, Mapping) else {}


def _check_lines(checks: list[object]) -> list[str]:
    lines = []
    for item in checks:
        if not isinstance(item, Mapping):
            continue
        required = "required" if item.get("required_for_release") else "operator-owned"
        lines.append(f"- `{item.get('id', '')}` ({item.get('category', '')}, {required}): {item.get('evidence', '')}")
    return lines


def _known_answer_lines(known_answer: Mapping[str, object]) -> list[str]:
    lines = ["", "## Known-Answer Validation", ""]
    if known_answer:
        lines.append(f"- Status: `{known_answer.get('status', '')}`")
        lines.append(f"- Dataset count: `{known_answer.get('dataset_count', 0)}`")
        lines.append(f"- Release gate: {known_answer.get('release_gate', '')}")
        datasets = known_answer.get("datasets", [])
        if isinstance(datasets, list):
            for item in datasets[:20]:
                if isinstance(item, Mapping):
                    lines.append(f"- `{item.get('id', '')}` ({item.get('source', '')}): status `{item.get('status', '')}`")
    return lines


def _accuracy_profile_lines(accuracy_profiles: Mapping[str, object], accuracy_template: Mapping[str, object]) -> list[str]:
    lines = ["", "## #1-#120 Core Forensics Accuracy Profiles", ""]
    if accuracy_profiles:
        lines.append(f"- Version: `{accuracy_profiles.get('version', '')}`")
        lines.append(f"- Profile count: `{accuracy_profiles.get('profile_count', 0)}`")
        lines.append(f"- Release gate: {accuracy_profiles.get('release_gate', '')}")
        profiles = accuracy_profiles.get("profiles", [])
        if isinstance(profiles, list):
            for item in profiles[:30]:
                if isinstance(item, Mapping):
                    checks = item.get("required_checks", [])
                    check_count = len(checks) if isinstance(checks, list) else 0
                    lines.append(
                        f"- `#{item.get('number', '')}` {item.get('title', '')}: "
                        f"{check_count} required checks; oracle `{item.get('oracle', '')}`"
                    )
    if accuracy_template:
        lines.append(
            f"- Known-answer template datasets: `{accuracy_template.get('item_count', 0)}`; "
            f"status `{accuracy_template.get('status', '')}`"
        )
    return lines


def _fixture_corpus_lines(fixture_corpus: Mapping[str, object]) -> list[str]:
    lines = ["", "## Parser Fixture Corpus", ""]
    if fixture_corpus:
        lines.append(f"- Fixture root: `{fixture_corpus.get('fixture_root', '')}`")
        lines.append(
            f"- Coverage: `{fixture_corpus.get('fixture_backed_count', 0)}`/"
            f"`{fixture_corpus.get('parser_area_count', 0)}` parser areas; status `{fixture_corpus.get('coverage_status', '')}`"
        )
        areas = fixture_corpus.get("areas", [])
        if isinstance(areas, list):
            for item in areas:
                if isinstance(item, Mapping):
                    lines.append(
                        f"- `{item.get('id', '')}`: fixtures `{item.get('fixture_count', 0)}`, "
                        f"tests `{item.get('test_file_count', 0)}`, backed `{item.get('fixture_backed', False)}`"
                    )
    return lines


def _fp_fn_note_lines(fpfn_notes: list[object]) -> list[str]:
    lines = ["", "## Parser FP/FN Notes", ""]
    for item in fpfn_notes:
        if not isinstance(item, Mapping):
            continue
        lines.append(f"- `{item.get('parser', '')}`: {item.get('validation_required', '')}")
    return lines


def _independent_report_lines(independent_report: Mapping[str, object]) -> list[str]:
    lines = ["", "## Independent Validation Report", ""]
    if independent_report:
        lines.append(f"- Status: `{independent_report.get('status', '')}`")
        if independent_report.get("report_path"):
            lines.append(f"- Report: `{independent_report.get('report_path', '')}`")
            lines.append(f"- SHA256: `{independent_report.get('sha256', '')}`")
    return lines


def _legal_matrix_lines(legal_matrix: Mapping[str, object]) -> list[str]:
    lines = ["", "## Legal Defensibility Matrix", ""]
    if legal_matrix:
        lines.append(f"- Items: `{legal_matrix.get('item_numbers', [])}`")
        lines.append(
            f"- Implemented/usable/validated: `{legal_matrix.get('implemented_count', 0)}`/"
            f"`{legal_matrix.get('usable_count', 0)}`/`{legal_matrix.get('validated_count', 0)}`"
        )
        lines.append(f"- External evidence required rows: `{legal_matrix.get('external_evidence_required_count', 0)}`")
        lines.append(f"- Matrix hash: `{legal_matrix.get('matrix_hash', '')}`")
        rows = legal_matrix.get("rows")
        if isinstance(rows, list):
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                lines.append(
                    f"- `#{row.get('item_number', '')}` {row.get('component', '')}: "
                    f"status `{row.get('status', '')}`, validated `{row.get('validated', False)}`, "
                    f"scope `{row.get('evidence_scope', '')}`"
                )
    return lines


def _external_tool_lines(external_tools: list[object]) -> list[str]:
    lines = ["", "## External Tool Versions", ""]
    for item in external_tools:
        if isinstance(item, Mapping):
            available = "available" if item.get("available") else "missing"
            lines.append(f"- `{item.get('name', '')}`: {available}; `{item.get('version_output', item.get('capture_error', ''))}`")
    return lines


def _command_lines(commands: list[object]) -> list[str]:
    lines = ["", "## Recommended Commands", ""]
    for item in commands:
        if isinstance(item, Mapping):
            lines.append(f"- `{item.get('name', '')}`: `{item.get('command', '')}`")
    return lines


def _document_lines(documents: list[object]) -> list[str]:
    lines = ["", "## Required Documents", ""]
    for item in documents:
        if isinstance(item, Mapping):
            lines.append(f"- `{item.get('path', '')}`: {item.get('purpose', '')}")
    return lines


def _release_requirement_lines(release_requirements: list[object]) -> list[str]:
    lines = ["", "## Release Artifact Requirements", ""]
    for item in release_requirements:
        if not isinstance(item, Mapping):
            continue
        evidence = ", ".join(str(value) for value in item.get("required_evidence", []) if value)
        lines.append(f"- `{item.get('id', '')}` ({item.get('platform', '')}): {item.get('release_gate', '')}; evidence: {evidence}")
    return lines


def _independent_plan_lines(independent_plan: list[object]) -> list[str]:
    lines = ["", "## Independent Validation Plan", ""]
    for item in independent_plan:
        if isinstance(item, Mapping):
            lines.append(f"- `{item.get('id', '')}` ({item.get('owner', '')}): {item.get('minimum_scope', '')} Evidence: {item.get('evidence', '')}")
    return lines


def _support_sla_lines(sla_template: Mapping[str, object]) -> list[str]:
    lines = ["", "## Support SLA Template", ""]
    severity_levels = sla_template.get("severity_levels", [])
    if not isinstance(severity_levels, list):
        severity_levels = []
    for item in severity_levels:
        if isinstance(item, Mapping):
            lines.append(f"- `{item.get('level', '')}`: {item.get('example', '')}; target response: {item.get('target_response', '')}")
    if sla_template:
        lines.append(f"- Emergency patch policy: {sla_template.get('emergency_patch_policy', '')}")
    return lines


def _known_limit_lines(limits: list[object]) -> list[str]:
    lines = ["", "## Known Limits To Disclose", ""]
    for item in limits:
        lines.append(f"- {item}")
    return lines


def _commercial_gate_lines(commercial_gate: Mapping[str, object]) -> list[str]:
    lines = ["", "## Commercial Readiness Gate", ""]
    if commercial_gate:
        lines.append(f"- Status: `{commercial_gate.get('status', '')}`")
        lines.append(f"- Commercial claim allowed: `{commercial_gate.get('commercial_claim_allowed', False)}`")
        lines.append(f"- Readiness score: `{commercial_gate.get('readiness_score', '')}/100`")
        lines.append(
            f"- Non-commercial items: `{commercial_gate.get('non_commercial_count', 0)}`/"
            f"`{commercial_gate.get('item_count', 0)}`"
        )
        lines.append(f"- Release claim: {commercial_gate.get('release_claim', '')}")
        critical_items = commercial_gate.get("critical_non_commercial_items", [])
        if isinstance(critical_items, list):
            for item in critical_items[:25]:
                if isinstance(item, Mapping):
                    lines.append(
                        f"- `#{item.get('number', '')}` {item.get('title', '')}: "
                        f"{item.get('status', '')}; {item.get('release_gate', '')}"
                    )
    return lines


def _commercial_gap_lines(commercial_gaps: list[object]) -> list[str]:
    lines = ["", "## Commercial Gap Assessment", ""]
    for item in commercial_gaps:
        if not isinstance(item, Mapping):
            continue
        lines.extend(
            [
                f"### {item.get('area', '')}",
                "",
                f"- Severity: `{item.get('severity', '')}`",
                f"- Current status: {item.get('current_status', '')}",
                f"- Needed for commercial parity: {item.get('needed_for_commercial_parity', '')}",
                f"- Operator workaround: {item.get('operator_workaround', '')}",
                "",
            ]
        )
    return lines
