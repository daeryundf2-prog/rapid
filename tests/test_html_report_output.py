import unittest

from rapidtriage.core.case import build_case_summary
from rapidtriage.core.case_report import build_case_report_markdown
from rapidtriage.core.report_html import render_report_html


def _expert_html(bookmarks: list[dict]) -> str:
    markdown = build_case_report_markdown(
        run_summary={},
        case_payload={"bookmarks": bookmarks, "summary": build_case_summary(bookmarks)},
        submission_manifest={"generated_at": "2026-12-01T00:00:00Z"},
        metadata={"template": "korean-expert"},
    )
    return render_report_html(markdown)


class ExpertReportHtmlTests(unittest.TestCase):
    def test_pending_bookmarks_are_not_reported_as_completed(self) -> None:
        html = _expert_html([
            {"review": {"status": "unreviewed"}},
            {"review": {"status": "needs-review"}},
        ])
        self.assertNotIn("검토 완료 항목 수: 2", html)
        self.assertRegex(html, r"표시한 항목 수\(북마크·판정·보고서 포함\)</th><td[^>]*>2건</td>")

    def test_all_selected_items_appear_after_fifty(self) -> None:
        items = [{"bookmark_id": f"B{i}", "evidence": {"name": f"선택 항목 {i}.txt", "path": f"/e/{i}.txt"}} for i in range(1, 52)]
        html = render_report_html(build_case_report_markdown(run_summary={}, case_payload={}, submission_manifest={"items": items}))
        self.assertEqual(html.count(".txt</h3>"), 51)
        self.assertIn("선택 항목 51.txt</h3>", html)
