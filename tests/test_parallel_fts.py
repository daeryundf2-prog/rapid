"""Documents tokenized on several connections are found exactly like documents indexed in place."""

from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.core.case_db import parallel_fts
from rapidtriage.core.docs import write_result
from rapidtriage.core.run import persist

TABLES = ("indexed_document_fts", "indexed_document_trigram")
QUERIES = {
    "indexed_document_fts": ("계약서를", "invoice", "계약*", '"총액 1200"', "title:메일1", "invoice NOT 계약서"),
    "indexed_document_trigram": ('"약서를"', '"voic"', '"1200"'),
}


class ParallelDocumentIndexTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def build(self, name: str, *, workers: int, documents: int = 9) -> Path:
        output = self.root / name
        output.mkdir()
        texts = [
            ("계약서를 검토 " * (index + 1)) + ("invoice 총액 1200\n" if index % 2 else "가\x00끝") + (f"번호{index} " * 400 * index)
            for index in range(documents)
        ]
        paths = [f"C:\\mail\\메일{index}.eml" for index in range(documents)]
        write_result(
            {"command": "docs", "candidates": [{"path": path, "kind": "email"} for path in paths], "results": []}, output / "docs.json"
        )
        spool = output / persist.DOCS_TEXT_SPOOL_NAME
        with persist.DocumentTextSpool(spool) as writer:
            for path, text in zip(paths, texts, strict=True):
                writer.write(path, text, "")
        with mock.patch.object(persist, "parallel_index_workers", return_value=workers):
            record = persist.build_run_case_db(output, {"docs": output / "docs.json"}, root="C:\\mail", docs_text_spool=spool)
        self.assertEqual(record["status"], "completed", record.get("error"))
        self.assertEqual(sorted(path.name for path in output.iterdir()), ["docs.json", persist.CASE_DB_FILE_NAME])
        return output / persist.CASE_DB_FILE_NAME

    def assert_same_search(self, reference: Path, database: Path) -> None:
        with closing(sqlite3.connect(reference)) as expected, closing(sqlite3.connect(database)) as actual:
            for table in TABLES:
                # Compares every token of the index with the stored documents.
                actual.execute(f"INSERT INTO {table}({table}, rank) VALUES('integrity-check', 1)")
                for query in QUERIES[table]:
                    with self.subTest(table=table, query=query):
                        search = f"SELECT rowid, round(rank, 9) FROM {table} WHERE {table} MATCH ? ORDER BY rowid"
                        found = expected.execute(search, (query,)).fetchall()
                        self.assertTrue(found)
                        self.assertEqual(actual.execute(search, (query,)).fetchall(), found)

    def test_matches_and_ranks_equal_the_index_built_in_place(self) -> None:
        reference = self.build("serial", workers=1)
        self.assert_same_search(reference, self.build("parallel", workers=3))

    def test_a_worker_without_documents_adds_nothing(self) -> None:
        reference = self.build("serial", workers=1, documents=2)
        with closing(sqlite3.connect(reference)) as expected, closing(sqlite3.connect(self.build("parallel", workers=4, documents=2))) as actual:
            for table in TABLES:
                actual.execute(f"INSERT INTO {table}({table}, rank) VALUES('integrity-check', 1)")
                search = f"SELECT rowid FROM {table} WHERE {table} MATCH '계약서'"
                self.assertEqual(actual.execute(search).fetchall(), expected.execute(search).fetchall())

    def test_documents_added_later_join_the_copied_index(self) -> None:
        database = self.build("parallel", workers=3)
        with closing(sqlite3.connect(database)) as connection:
            connection.execute(
                "INSERT INTO indexed_document(citation_id, case_id, source_type, title, body, indexed_at)"
                " SELECT 'later', case_id, source_type, title, '나중 계약서', indexed_at FROM indexed_document LIMIT 1"
            )
            rowid = connection.execute("SELECT max(id) FROM indexed_document").fetchone()[0]
            for table in TABLES:
                connection.execute(f"INSERT INTO {table}(rowid, title, body) SELECT id, title, body FROM indexed_document WHERE id = ?", (rowid,))
                connection.execute(f"INSERT INTO {table}({table}) VALUES('optimize')")
                connection.execute(f"INSERT INTO {table}({table}, rank) VALUES('integrity-check', 1)")
                self.assertEqual(connection.execute(f"SELECT count(*) FROM {table} WHERE {table} MATCH '계약서'").fetchone()[0],
                                 10 if table == "indexed_document_trigram" else 1)

    def test_an_unknown_index_layout_is_indexed_by_sqlite_itself(self) -> None:
        reference = self.build("serial", workers=1)
        with mock.patch.object(parallel_fts, "FTS5_FORMAT_VERSION", 99):
            self.assert_same_search(reference, self.build("rebuilt", workers=3))


if __name__ == "__main__":
    unittest.main()
