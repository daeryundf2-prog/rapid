"""Markdown rendering of a validation package."""

from __future__ import annotations

from collections.abc import Mapping


def render_validation_markdown(payload: Mapping[str, object]) -> str:
    checks = payload.get("checks") if isinstance(payload.get("checks"), list) else []
    commands = payload.get("recommended_commands") if isinstance(payload.get("recommended_commands"), list) else []
    documents = payload.get("required_documents") if isinstance(payload.get("required_documents"), list) else []
    limits = payload.get("known_limits") if isinstance(payload.get("known_limits"), list) else []
    release_requirements = (
        payload.get("release_artifact_requirements")
        if isinstance(payload.get("release_artifact_requirements"), list)
        else []
    )
    independent_plan = (
        payload.get("independent_validation_plan")
        if isinstance(payload.get("independent_validation_plan"), list)
        else []
    )
    sla_template = payload.get("support_sla_template") if isinstance(payload.get("support_sla_template"), Mapping) else {}
    commercial_gaps = (
        payload.get("commercial_gap_assessment")
        if isinstance(payload.get("commercial_gap_assessment"), list)
        else []
    )
    commercial_gate = (
        payload.get("commercial_readiness_gate")
        if isinstance(payload.get("commercial_readiness_gate"), Mapping)
        else {}
    )
    known_answer = payload.get("known_answer_validation") if isinstance(payload.get("known_answer_validation"), Mapping) else {}
    accuracy_profiles = (
        payload.get("core_forensics_accuracy_profiles")
        if isinstance(payload.get("core_forensics_accuracy_profiles"), Mapping)
        else {}
    )
    accuracy_template = (
        payload.get("core_forensics_known_answer_template")
        if isinstance(payload.get("core_forensics_known_answer_template"), Mapping)
        else {}
    )
    fixture_corpus = payload.get("parser_fixture_corpus") if isinstance(payload.get("parser_fixture_corpus"), Mapping) else {}
    fpfn_notes = (
        payload.get("parser_false_positive_false_negative_notes")
        if isinstance(payload.get("parser_false_positive_false_negative_notes"), list)
        else []
    )
    independent_report = (
        payload.get("independent_validation_report")
        if isinstance(payload.get("independent_validation_report"), Mapping)
        else {}
    )
    legal_matrix = (
        payload.get("validation_legal_defensibility_matrix")
        if isinstance(payload.get("validation_legal_defensibility_matrix"), Mapping)
        else {}
    )
    external_tools = payload.get("external_tool_versions") if isinstance(payload.get("external_tool_versions"), list) else []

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
    ]
    for item in checks:
        if not isinstance(item, Mapping):
            continue
        required = "required" if item.get("required_for_release") else "operator-owned"
        lines.append(f"- `{item.get('id', '')}` ({item.get('category', '')}, {required}): {item.get('evidence', '')}")

    lines.extend(["", "## Known-Answer Validation", ""])
    if known_answer:
        lines.append(f"- Status: `{known_answer.get('status', '')}`")
        lines.append(f"- Dataset count: `{known_answer.get('dataset_count', 0)}`")
        lines.append(f"- Release gate: {known_answer.get('release_gate', '')}")
        datasets = known_answer.get("datasets", [])
        if isinstance(datasets, list):
            for item in datasets[:20]:
                if isinstance(item, Mapping):
                    lines.append(f"- `{item.get('id', '')}` ({item.get('source', '')}): status `{item.get('status', '')}`")

    lines.extend(["", "## #1-#120 Core Forensics Accuracy Profiles", ""])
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

    lines.extend(["", "## Parser Fixture Corpus", ""])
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

    lines.extend(["", "## Parser FP/FN Notes", ""])
    for item in fpfn_notes:
        if not isinstance(item, Mapping):
            continue
        lines.append(f"- `{item.get('parser', '')}`: {item.get('validation_required', '')}")

    lines.extend(["", "## Independent Validation Report", ""])
    if independent_report:
        lines.append(f"- Status: `{independent_report.get('status', '')}`")
        if independent_report.get("report_path"):
            lines.append(f"- Report: `{independent_report.get('report_path', '')}`")
            lines.append(f"- SHA256: `{independent_report.get('sha256', '')}`")

    lines.extend(["", "## Legal Defensibility Matrix", ""])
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

    lines.extend(["", "## External Tool Versions", ""])
    for item in external_tools:
        if isinstance(item, Mapping):
            available = "available" if item.get("available") else "missing"
            lines.append(f"- `{item.get('name', '')}`: {available}; `{item.get('version_output', item.get('capture_error', ''))}`")

    lines.extend(["", "## Recommended Commands", ""])
    for item in commands:
        if isinstance(item, Mapping):
            lines.append(f"- `{item.get('name', '')}`: `{item.get('command', '')}`")

    lines.extend(["", "## Required Documents", ""])
    for item in documents:
        if isinstance(item, Mapping):
            lines.append(f"- `{item.get('path', '')}`: {item.get('purpose', '')}")

    lines.extend(["", "## Release Artifact Requirements", ""])
    for item in release_requirements:
        if not isinstance(item, Mapping):
            continue
        evidence = ", ".join(str(value) for value in item.get("required_evidence", []) if value)
        lines.append(f"- `{item.get('id', '')}` ({item.get('platform', '')}): {item.get('release_gate', '')}; evidence: {evidence}")

    lines.extend(["", "## Independent Validation Plan", ""])
    for item in independent_plan:
        if isinstance(item, Mapping):
            lines.append(f"- `{item.get('id', '')}` ({item.get('owner', '')}): {item.get('minimum_scope', '')} Evidence: {item.get('evidence', '')}")

    lines.extend(["", "## Support SLA Template", ""])
    severity_levels = sla_template.get("severity_levels", [])
    if not isinstance(severity_levels, list):
        severity_levels = []
    for item in severity_levels:
        if isinstance(item, Mapping):
            lines.append(f"- `{item.get('level', '')}`: {item.get('example', '')}; target response: {item.get('target_response', '')}")
    if sla_template:
        lines.append(f"- Emergency patch policy: {sla_template.get('emergency_patch_policy', '')}")

    lines.extend(["", "## Known Limits To Disclose", ""])
    for item in limits:
        lines.append(f"- {item}")

    lines.extend(["", "## Commercial Readiness Gate", ""])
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

    lines.extend(["", "## Commercial Gap Assessment", ""])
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

    lines.extend(
        [
            "",
            "## Release Decision",
            "",
            "The internal 100-point target means the repository can generate a repeatable validation package.",
            "The commercial readiness score is intentionally lower and reflects gaps versus full forensic suites such as AXIOM/WISDOM.",
            "It does not replace independent legal validation, signed installer infrastructure, or a maintained support program.",
            "",
        ]
    )
    return "\n".join(lines)
