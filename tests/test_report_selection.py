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


def _report(*identities, template="legal-handoff"):
    items = [
        {
            "bookmark_id": f"b{number}", "source_path": f"/case/{number}.txt",
            "reference": {"command": "files", "pointer": f"/candidates/{number}", "file_verification": {
                "status": "changed" if identity == "changed" else "unknown", "modified_differs": identity == "time-changed",
            }},
            "evidence": {"hashes": {"sha256": str(number) * 64}},
        }
        for number, identity in enumerate(identities)
    ]
    return build_case_report_markdown(
        run_summary={}, case_payload={"bookmarks": []}, submission_manifest={"items": items}, metadata={"template": template},
    )


def test_report_says_once_that_scan_time_content_is_unconfirmed():
    doubt = "파일 3건은 처리하거나 검토할 때 계산한 해시가 없어 현재 해시와 비교하지 못했습니다"
    for template in ("legal-handoff", "korean-expert"):
        assert _report("unverified", "unverified", "unverified", template=template).count(doubt) == 1


def test_report_separates_another_file_time_from_changed_content():
    time_only = _report("time-changed", "unverified")
    assert "파일의 수정 시각이 달라졌습니다" in time_only and "파일이 바뀌었습니다" not in time_only
    changed = _report("changed", "unverified")
    assert "파일이 바뀌었습니다" in changed and "파일의 수정 시각이 달라졌습니다" not in changed
