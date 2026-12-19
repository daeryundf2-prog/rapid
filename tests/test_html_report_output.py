import unittest

from rapidtriage.core.case import build_case_summary
from rapidtriage.core.case_report import (
    build_case_report_markdown,
    render_case_report_html,
)


def _expert_html(bookmarks: list[dict]) -> str:
    markdown = build_case_report_markdown(
        run_summary={},
        case_payload={"bookmarks": bookmarks, "summary": build_case_summary(bookmarks)},
        submission_manifest={"generated_at": "2026-12-01T00:00:00Z"},
        metadata={"template": "korean-expert"},
    )
    return render_case_report_html(markdown)


class ExpertReportHtmlTests(unittest.TestCase):
    def test_pending_bookmarks_are_not_reported_as_completed(self) -> None:
        html = _expert_html([
            {"review": {"status": "unreviewed"}},
            {"review": {"status": "needs-review"}},
        ])
        self.assertNotIn("검토 완료 항목 수: 2", html)
        self.assertIn("검토 항목 수: 2", html)

    def test_all_selected_bookmarks_appear_after_fifty(self) -> None:
        bookmarks = [
            {"summary": f"선택 항목 {i}", "review": {"status": "relevant", "include_in_report": True}}
            for i in range(1, 52)
        ]
        bookmarks.append({"summary": "제외 항목", "review": {"include_in_report": False}})
        html = _expert_html(bookmarks)
        self.assertIn("보고서 포함 항목 수: 51", html)
        self.assertEqual(html.count("선택 항목 "), 51)
        self.assertIn("선택 항목 51", html)
        self.assertNotIn("제외 항목", html)
