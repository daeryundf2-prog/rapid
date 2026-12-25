"""Search index regressions: the FTS vocabulary cap, case-sensitive snippets and the fields_json cap."""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.core.run.persist import CASE_DB_FILE_NAME
from rapidtriage.core.search import run_unified_search
from rapidtriage.core.search_index.engine.rows import _row_payload
from rapidtriage.core.search_index.row_values import FIELDS_MAX_CHARS, BuildContext, Doc
from rapidtriage.core.search_index.writer import DOC_COLUMNS, IndexWriter


class VocabularyCapIrregularTermTests(unittest.TestCase):
    """A vocabulary past the size cap still finds rows the scan folds differently than unicode61."""

    def test_needle_after_a_separator_finds_a_sharp_s_row_past_the_cap(self) -> None:
        from rapidtriage.core.case_db import open_case_database

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            artifact = root / "rows.json"
            rows = [
                {"artifact_type": "note", "path": "street.txt", "details": {"message": "C:/Data/Straße/report"}},
                {"artifact_type": "note", "path": "other.txt", "details": {"message": "aaaa bbbb unrelated row"}},
            ]
            artifact.write_text(json.dumps({"artifacts": rows}, ensure_ascii=False), encoding="utf-8")
            summary = {
                "root": str(root),
                "output_dir": str(root),
                "outputs": {"artifacts_synthetic": str(artifact), "case_db": str(root / CASE_DB_FILE_NAME)},
            }
            open_case_database(root / CASE_DB_FILE_NAME).import_run_output(summary, case_id="cap-case", hash_files=False)
            # WHY: fts5vocab lists terms in byte order, so a cap of 8 characters is passed at "note", before "straße".
            with mock.patch("rapidtriage.core.search_fts.MAX_CACHED_VOCABULARY_CHARS", 8):
                found = {}
                for use_case_db in (False, True):
                    out = run_unified_search(
                        summary, ["/strasse"], sources=["artifacts"], include_analysis=False,
                        include_ocr=False, use_case_db=use_case_db,
                    )
                    found[out["backend"]] = [match["path"] for match in out["matches"]]
        self.assertEqual(found, {"scan": ["street.txt"], "fts": ["street.txt"]})


class CaseSensitiveSnippetTests(unittest.TestCase):
    """The snippet and the matched attachment point at an occurrence the SQL predicate accepts."""

    TEXT = "Quarterly mail\nInvoice summary for Éclair\n[첨부: invoice.pdf]\nthe invoice total for éclair"

    def payload(self, literal: str, *, cased: bool) -> dict[str, object]:
        row = {
            "ptext": self.TEXT,
            "pfields": json.dumps({"item_kind": "mail", "attachments_indexed": ["invoice.pdf"]}),
            "path": "mail.eml",
            **{name: None for name in ("doc_id", "group_id", "ts", "ts_wall", "ts_kind", "md5", "sha1", "sha256", "path2")},
            **{name: 0 for name in ("deleted", "sig_mismatch", "in_archive", "truncated")},
        }
        row["doc_id"] = row["group_id"] = 1
        for name in ("collection", "kind", "locator", "analysis_id", "domain", "artifact_type", "title", "size", "actor", "computer"):
            row[name] = ""
        return _row_payload(
            row, tz=dt.timezone.utc, terms=[("kw", literal)], regexes=[], highlight=True, ts_kinds=None, case_sensitive=cased
        )

    def test_snippet_and_attachment_follow_the_matching_case(self) -> None:
        # WHY: SQLite matches case-sensitive search with instr() and folds only A-Z (LIKE, lower()) otherwise.
        for literal, cased, hit in (("invoice total", True, "invoice total"), ("invoice", True, "invoice"), ("éclair", False, "éclair")):
            with self.subTest(literal=literal, cased=cased):
                payload = self.payload(literal, cased=cased)
                self.assertEqual(payload["matched_attachment"], "invoice.pdf")
                snippet = payload["snippet"]
                marked = [snippet["text"][start:end] for start, end in snippet["marks"]]
                self.assertTrue(marked)
                self.assertTrue(all(text == hit for text in marked), marked)


class FieldsJsonCapTests(unittest.TestCase):
    """Fields past ``FIELDS_MAX_CHARS`` drop whole entries, so the stored JSON still parses."""

    def test_oversized_attachment_list_keeps_the_other_fields_parseable(self) -> None:
        ctx = BuildContext(output_dir=Path("."), roots=[], domain_of=lambda *_: "", timeline={})
        writer = IndexWriter(sqlite3.connect(":memory:"), ctx)
        names = [f"attachment-{number:05d}.pdf" for number in range(2000)]
        doc = Doc(
            collection="documents",
            locator="docs:1",
            path="C:/mail/box.mbox",
            fields={"kind": "mbox", "item_kind": "mailbox", "attachments_indexed": names, "text_status": "ok"},
        )
        writer.add(doc)
        stored = writer.docs[0][[name.strip() for name in DOC_COLUMNS.split(",")].index("fields_json")]
        self.assertLessEqual(len(stored), FIELDS_MAX_CHARS)
        self.assertEqual(json.loads(stored), {"kind": "mbox", "item_kind": "mailbox", "text_status": "ok"})


if __name__ == "__main__":
    unittest.main()
