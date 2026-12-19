import unittest

from rapidtriage.core.case_db.reporting import (
    build_case_db_report_generation_package,
    build_report_citation_index,
)
from rapidtriage.core.case_report import (
    build_case_report_markdown,
    docx_document_xml,
    markdown_to_pdf_lines,
    render_case_report_html,
)


class CaseReportOutputTests(unittest.TestCase):
    def test_package_flags_truncation_when_only_the_citation_index_is_cut(self) -> None:
        items = [{"review_citation_id": "REV-1", "target_citation_id": "FILE-1"}]
        citations = build_report_citation_index(items)
        for limit, truncated in ((1, True), (2, False)):
            with self.subTest(limit=limit):
                package = build_case_db_report_generation_package(
                    case_id="synthetic",
                    items=items,
                    citation_index=citations,
                    status_counts={},
                    verification_counts={},
                    item_preview_limit=limit,
                )
                self.assertEqual(len(package["hash_bundle"]["citation_row_hashes"]), 2)
                self.assertEqual("truncated after" in package["markdown_document"], truncated)
                self.assertEqual(package["markdown_truncated"], truncated)
                self.assertEqual(package["manifest"]["markdown_truncated"], truncated)

    def test_unicode_line_separator_in_a_file_name_stays_inside_report_fields(self) -> None:
        name = "메모\u2028# 초안.txt"
        markdown = build_case_report_markdown(
            run_summary={},
            case_payload={},
            submission_manifest={"items": [{"evidence": {"name": name, "path": f"/docs/{name}"}}]},
        )
        for newline in ("\n", "\r\n", "\r"):
            with self.subTest(newline=newline):
                document = markdown.replace("\n", newline)
                html = render_case_report_html(document)
                self.assertEqual(html.count("<h1>"), 1)
                self.assertIn(f"<li>파일명: <code>{name}</code></li>", html)
                self.assertIn(f"<li>경로: <code>/docs/{name}</code></li>", html)
                self.assertIn(f"파일명: {name}", docx_document_xml(document))
                self.assertIn(f"- 파일명: {name}", [line for line, _ in markdown_to_pdf_lines(document)])
