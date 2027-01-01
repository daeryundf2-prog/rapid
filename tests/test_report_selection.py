from rapidtriage.core.case_report import build_case_report_markdown


def test_template_typo_never_enables_a_more_detailed_report():
    import pytest

    from rapidtriage.api.app.models import CaseReportCreateRequest

    with pytest.raises(ValueError):
        CaseReportCreateRequest(template="hash_only")
    with pytest.raises(ValueError):
        build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest={}, metadata={"template": ""})
