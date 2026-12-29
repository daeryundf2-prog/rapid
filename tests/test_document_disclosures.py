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
