from rapidtriage.core.case_report import build_case_report_markdown


def test_appendix_follows_manifest_not_review_history():
    marker = {"reference": {"command": "indicators"}, "review": {"include_in_report": False}, "note": "private note"}
    for template in ("legal-handoff", "technical-appendix", "korean-expert", "executive-summary", "hash-only"):
        report = build_case_report_markdown(
            run_summary={}, case_payload={"bookmarks": [marker]}, submission_manifest={"items": []},
            metadata={"template": template},
        )
        assert "private note" not in report


def test_template_typo_never_enables_a_more_detailed_report():
    import pytest

    from rapidtriage.api.app.models import CaseReportCreateRequest

    with pytest.raises(ValueError):
        CaseReportCreateRequest(template="hash_only")
    with pytest.raises(ValueError):
        build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest={}, metadata={"template": ""})
