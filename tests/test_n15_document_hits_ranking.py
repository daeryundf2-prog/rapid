"""N15: the run summary's ``highlights.document_hits`` must not let generic Windows/profile
boilerplate (desktop.ini, default-profile layout XML, keyword-only hits on words like
"desktop") outrank real evidence hits just because it was scanned first. Synthetic rows only.
"""

from __future__ import annotations

import unittest

from rapidtriage.core.run.summary import summarize_document_hits


def match(path: str, keywords: list[str], preview: str = "") -> dict[str, object]:
    return {"path": path, "kind": "document", "matched_keywords": keywords, "preview": preview}


class SummarizeDocumentHitsTests(unittest.TestCase):
    def test_generic_system_file_is_demoted_below_a_real_hit(self) -> None:
        results = [
            match(r"C:\Users\synth-user\Desktop\desktop.ini", ["desktop"]),
            match(r"C:\Users\synth-user\Documents\synth-report.docx", ["synth-secret-project"]),
        ]
        hits = summarize_document_hits(results, limit=5)
        self.assertEqual(hits[0]["path"], r"C:\Users\synth-user\Documents\synth-report.docx")
        self.assertFalse(hits[0]["generic_match"])
        self.assertEqual(hits[1]["path"], r"C:\Users\synth-user\Desktop\desktop.ini")
        self.assertTrue(hits[1]["generic_match"])

    def test_generic_keyword_only_match_is_demoted(self) -> None:
        results = [
            match(r"C:\synth\profiles\default\layout.txt", ["profile", "default"]),
            match(r"C:\synth\case-notes\synth-evidence.txt", ["synth-evidence"]),
        ]
        hits = summarize_document_hits(results, limit=5)
        self.assertEqual([hit["path"] for hit in hits], [r"C:\synth\case-notes\synth-evidence.txt", r"C:\synth\profiles\default\layout.txt"])

    def test_a_match_with_both_a_generic_and_a_real_keyword_is_not_demoted(self) -> None:
        results = [match(r"C:\synth\Desktop\notes.txt", ["desktop", "synth-wallet-seed"])]
        hits = summarize_document_hits(results, limit=5)
        self.assertFalse(hits[0]["generic_match"])

    def test_generic_hits_stay_in_the_full_list_not_removed(self) -> None:
        results = [match("thumbs.db", ["thumbnail"]), match("synth-report.docx", ["synth-secret"])]
        hits = summarize_document_hits(results, limit=5)
        self.assertEqual(len(hits), 2)
        paths = {hit["path"] for hit in hits}
        self.assertIn("thumbs.db", paths)

    def test_relative_order_within_each_group_is_preserved(self) -> None:
        results = [
            match("synth-report-a.docx", ["synth-alpha"]),
            match("synth-report-b.docx", ["synth-beta"]),
            match("iconcache.db", ["windows"]),
            match("layoutmodification.xml", ["default"]),
        ]
        hits = summarize_document_hits(results, limit=10)
        self.assertEqual(
            [hit["path"] for hit in hits],
            ["synth-report-a.docx", "synth-report-b.docx", "iconcache.db", "layoutmodification.xml"],
        )

    def test_non_dict_and_non_list_input_is_tolerated(self) -> None:
        self.assertEqual(summarize_document_hits("not-a-list", limit=5), [])
        self.assertEqual(summarize_document_hits([match("a.txt", ["x"]), "junk", 123], limit=5), [{"path": "a.txt", "kind": "document", "matched_keywords": ["x"], "preview": "", "generic_match": False}])


if __name__ == "__main__":
    unittest.main()
