"""The smaller indexes of a run (columnar sidecar, docs index, media groups) against the rows they were built from."""

from __future__ import annotations

import tempfile
import unicodedata
import unittest
from collections.abc import Iterator
from importlib.util import find_spec
from pathlib import Path

from rapidtriage.api.app.media_similar import MediaEntry, MediaIndex, media_groups
from rapidtriage.core.artifact_store import ARTIFACT_RECORD_SCHEMA
from rapidtriage.core.columnar_store import (
    query_columnar_artifact_records,
    write_parquet_artifacts,
)
from rapidtriage.core.docs.inverted_index import (
    DocsIndexBuilder,
    search_docs_index_payload,
)
from rapidtriage.core.models import DocumentCandidate


@unittest.skipUnless(find_spec("pyarrow") and find_spec("duckdb"), "needs the columnar extra")
class ColumnarSidecarTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Path(temp.name) / "rows.parquet"

    def records(self, count: int) -> Iterator[dict[str, object]]:
        for index in range(count):
            yield {
                "schema": ARTIFACT_RECORD_SCHEMA, "artifact_id": f"C:S:eventlog:{index:012d}", "artifact_family": "windows-eventlog",
                "artifact_type": "eventlog-event", "parser": "test", "parser_version": "1",
                "source": {"case_id": "C", "source_id": "S", "source_path": "a.evtx", "offset": None if index < count // 2 else index, "length": 128, "hashes": {}},
                "confidence": 0.5, "validation_required": True, "commercial_grade_ready": False,
                "commercial_grade_blockers": ["b"], "legal_limitations": ["l"], "fields": {"record_id": index},
            }

    def test_offsets_that_start_in_a_later_row_group_are_kept(self) -> None:
        self.assertEqual(write_parquet_artifacts(self.records(6), output_path=self.store, row_group_size=3).record_count, 6)
        rows = query_columnar_artifact_records(parquet_path=self.store)["records"]
        self.assertEqual([row["offset"] for row in rows], [None, None, None, 3, 4, 5])

    def test_the_pages_hold_every_row_once_when_ids_repeat(self) -> None:
        records = [{**record, "artifact_id": f"same-{index % 2}", "fields": {"n": index}} for index, record in enumerate(self.records(60))]
        write_parquet_artifacts(records, output_path=self.store, row_group_size=7)
        seen: list[int] = []
        offset: int | None = 0
        while offset is not None:
            page = query_columnar_artifact_records(parquet_path=self.store, offset=offset, limit=7)
            seen.extend(row["fields"]["n"] for row in page["records"])
            offset = page["next_offset"]
        self.assertEqual(sorted(seen), list(range(60)))

    def test_a_decomposed_korean_name_is_found(self) -> None:
        names = ("급여대장.xlsx", unicodedata.normalize("NFD", "급여대장.xlsx"))
        write_parquet_artifacts(({**record, "fields": {"name": name}} for name, record in zip(names, self.records(2), strict=True)), output_path=self.store)
        for keyword in ("급여대장", unicodedata.normalize("NFD", "급여대장")):
            self.assertEqual(query_columnar_artifact_records(parquet_path=self.store, keyword=keyword)["total_count"], 2)


class DocsIndexTests(unittest.TestCase):
    def search(self, texts: dict[str, str], *keywords: str, limit: int = 500) -> dict[str, object]:
        builder = DocsIndexBuilder()
        for path, text in texts.items():
            builder.add(DocumentCandidate(path=path, kind="txt", size=1, modified_at=""), text)
        index = builder.payload(Path.cwd())
        index["terms"] = {term: list(postings) for term, postings in builder.terms.items()}
        return search_docs_index_payload(index, keywords, limit=limit)["summary"]

    def test_a_term_outside_the_returned_rows_is_not_missing(self) -> None:
        summary = self.search({"a.txt": "alpha alpha", "b.txt": "beta"}, "alpha", "beta", "gamma", limit=1)
        self.assertEqual((summary["matched_document_count"], summary["missing_terms"]), (2, ["gamma"]))

    def test_a_one_letter_word_is_disclosed_as_not_indexed(self) -> None:
        texts = {"a.txt": "돈 받음", "b.txt": "돈을 받음"}
        summary = self.search(texts, "돈")
        self.assertEqual(summary["matched_document_count"], 1)
        self.assertIn("한 글자 단어", summary["recall_note"])
        self.assertNotIn("한 글자 단어", self.search(texts, "받음")["recall_note"])


class MediaGroupTests(unittest.TestCase):
    def test_an_unknown_capture_time_is_no_day(self) -> None:
        times = ("2024:05:01 10:00:00", "2024-05-01T11:00:00+00:00", "0000:00:00 00:00:00", ":  :     :  :", "")
        entries = [MediaEntry(number, f"/{number}.jpg", "media-image", None, "", "", text) for number, text in enumerate(times)]
        groups = media_groups(MediaIndex(key=(), entries=entries), "date", None)["groups"]
        self.assertEqual([(group["key"], group["count"]) for group in groups], [("2024-05-01", 2), ("", 3)])


if __name__ == "__main__":
    unittest.main()
