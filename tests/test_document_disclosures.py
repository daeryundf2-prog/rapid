from rapidtriage.api.app.unanalyzed import build_unanalyzed_summary
from rapidtriage.cli.runops import format_scan_scope_line
from rapidtriage.core.doc_text import CUT_SHORT_NOTE
from rapidtriage.core.run.plan.status import read_in_part
from rapidtriage.core.run.summary.disclosures import build_run_disclosures
from rapidtriage.core.run_report import build_run_report


def summary(*candidates, files=None, **counts):
    disclosures = build_run_disclosures(
        files_payload={"summary": files or {}}, docs_payload={"summary": {"candidate_count": len(candidates), **counts}, "candidates": list(candidates)},
        timeline_payload={}, indicators_payload={}, artifact_payloads={}, steps=[],
    )
    return {"disclosures": disclosures}


def test_encryption_and_possible_loss_are_not_open_failures():
    encrypted = {"path": "자료.hwpx", "text_status": "encrypted", "encrypted": True}
    preview = {"path": "미리보기.pdf", "text_status": "ok", "encrypted": True, "text_length": 20}
    possible = {"path": "회의.pdf", "text_status": "ok", "text_length": 10, "text_reason": CUT_SHORT_NOTE}
    run = summary(encrypted, encrypted_count=1)
    assert build_unanalyzed_summary([], run_summary=run)["total"] == 1
    assert not read_in_part(run)
    run = summary(possible, indexed_with_text_count=1)
    group, = build_unanalyzed_summary([], run_summary=run)["groups"]
    assert group["detail_ko"] == ["회의.pdf"]
    assert "본문 일부가 빠졌을 수" in group["label_ko"]
    assert not read_in_part(run)
    assert "본문 일부가 빠졌을 수" in format_scan_scope_line(run)
    assert "본문 일부가 빠졌을 수" in build_run_report(run)
    run = summary(encrypted, preview, possible, {"path": "손상.pdf", "text_status": "error"}, encrypted_count=2)
    groups = {g["reason_id"]: g for g in build_unanalyzed_summary([], run_summary=run)["groups"]}
    assert groups["doc-encrypted"]["count"] == 2
    assert groups["path-unreadable"]["detail_ko"] == ["손상.pdf"]
    assert read_in_part(run)


def test_possible_loss_is_not_listed_as_a_failed_file():
    from rapidtriage.core.case_report import build_case_report_markdown

    run = summary({"path": "회의.pdf", "text_status": "ok", "text_length": 10, "text_reason": CUT_SHORT_NOTE}, indexed_with_text_count=1)
    report = build_case_report_markdown(run_summary=run, case_payload={}, submission_manifest={})
    assert "### 원문 확인이 필요한 파일" in report
    assert "### 읽지 못한 파일" not in report


def test_an_unnamed_file_is_not_promised_in_document_search():
    refused = {"count": 21, "listed": [{"path": f"{i}.jpg", "reason": "거부"} for i in range(20)]}
    report = build_run_report(summary(files={"unread_files": refused}))
    assert "경로는 처음 20개만 기록했습니다" in report
    assert "전체 목록은 처리 결과 폴더의" not in report


def test_files_already_read_as_messages_are_not_said_to_be_documents_only():
    paths = ["KakaoTalk_가.csv", "KakaoTalk_나.csv"]
    idle = {"name": "artifacts-kakaotalk-windows", "status": "completed", "record_count": 0}

    def report(read: list[str]) -> str:
        run = build_run_disclosures(
            files_payload={}, docs_payload={"candidates": [{"path": path} for path in paths]},
            timeline_payload={}, indicators_payload={}, steps=[],
            artifact_payloads={"mobile-export": {"artifacts": [{"artifact_type": "mobile-message", "path": path} for path in read]}},
        )
        return build_run_report({"disclosures": run, "steps": [idle]})

    assert "대화로 보이는 파일 1개" in report(paths[:1])
    whole = report(paths)
    assert "대화로 보이는 파일" not in whole
    assert "해당 기록을 찾지 못했습니다" not in whole


def test_cancellation_is_not_an_extraction_error():
    from rapidtriage.core.report_items import _unread_note

    document = {"path": "회의.pdf", "text_status": "cancelled", "text_length": 0}
    run = summary(document)
    for text in (format_scan_scope_line(run), build_run_report(run), _unread_note({}, document, "")):
        assert "작업 취소로 본문 추출 안 함" in text


def test_retry_is_not_a_guarantee():
    folders = {"count": 1, "listed": [{"path": "폴더", "reason": "권한 없음"}]}
    report = build_run_report(summary(files={"unopened_folders": folders}))
    assert "접근 권한을 확인" in report
    assert "분석하면 볼 수 있습니다" not in report
