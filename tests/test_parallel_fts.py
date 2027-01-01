"""Documents tokenized on several connections are found exactly like documents indexed in place."""

from __future__ import annotations

import json
import queue
import sqlite3
import tempfile
import threading
import unicodedata
import unittest
from contextlib import closing
from functools import partial
from pathlib import Path
from unittest import mock

from rapidtriage.core.case_db import CaseDatabase, parallel_fts
from rapidtriage.core.case_db.database import run_import
from rapidtriage.core.case_db.schema import register_case_db_functions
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

    def test_a_drive_that_is_full_when_the_workers_end_is_told(self) -> None:
        class FullDrive(sqlite3.Connection):
            def execute(self, statement: str, *parameters: object) -> sqlite3.Cursor:
                if statement == "COMMIT":
                    raise sqlite3.OperationalError("database or disk is full")
                return super().execute(statement, *parameters)

        connect = partial(sqlite3.connect, factory=FullDrive)
        told: list[str] = []

        def index() -> None:
            with closing(sqlite3.connect(":memory:")) as connection:
                connection.execute("CREATE VIRTUAL TABLE found USING fts5(body)")
                try:
                    with parallel_fts.ParallelTextIndex(connection, ["found"], scratch=self.root / "index", workers=3) as rows:
                        rows.add([(1, "invoice")])
                        rows.finish()
                except sqlite3.OperationalError as exc:
                    told.append(str(exc))

        thread = threading.Thread(target=index, daemon=True)
        with mock.patch.object(parallel_fts, "sqlite3", mock.Mock(connect=connect)):
            thread.start()
            thread.join(30)
        self.assertEqual(told, ["database or disk is full"])
        self.assertEqual(list(self.root.iterdir()), [])

    def test_an_unknown_index_layout_is_indexed_by_sqlite_itself(self) -> None:
        reference = self.build("serial", workers=1)
        with mock.patch.object(parallel_fts, "FTS5_FORMAT_VERSION", 99):
            self.assert_same_search(reference, self.build("rebuilt", workers=3))

    def assert_worker_error(self, operation: str) -> None:
        failure = sqlite3.OperationalError("database or disk is full")

        def execute(sql: str) -> None:
            if operation in sql:
                raise failure

        worker = mock.Mock()
        worker.execute.side_effect = execute
        if operation == "executemany":
            worker.executemany.side_effect = failure
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.execute("CREATE VIRTUAL TABLE docs USING fts5(body)")
            index = parallel_fts.ParallelTextIndex(connection, ["docs"], scratch=self.root / "index", workers=1)
            # WHY: both sides of the queue of evidence rows are bounded so a missing consumer or a second wait for None fails the test.
            get = index._rows.get
            timed_out = False

            def bounded_get():
                nonlocal timed_out
                try:
                    return get(timeout=2)
                except queue.Empty:
                    timed_out = True
                    return None

            with (
                mock.patch.object(parallel_fts.sqlite3, "connect", return_value=worker),
                mock.patch.object(index._rows, "get", bounded_get),
                mock.patch.object(index._rows, "put", partial(index._rows.put, timeout=2)),
                index,
            ):
                for rowid in range(1, 5):
                    index.add([(rowid, "text")])
                with self.assertRaises(sqlite3.OperationalError) as raised:
                    index.finish()
            self.assertFalse(timed_out, "worker waited for a second sentinel")
            self.assertIs(raised.exception, failure)
            worker.close.assert_called_once()

    def test_finalize_disk_error_does_not_wait_for_second_sentinel(self) -> None:
        for operation in ("optimize", "COMMIT"):
            with self.subTest(operation=operation):
                self.assert_worker_error(operation)


class RunRowIndexTests(unittest.TestCase):
    """Rows whose search text is written together are found like rows indexed one by one."""

    NAME = unicodedata.normalize("NFD", "계약서")

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        path = f"C:/e/{self.NAME}.lnk"
        rows = [
            {"artifact_type": "lnk", "path": path, "details": {"source_path": path, "target": f"invoice{n % 7}", "note": self.NAME}}
            for n in range(50)
        ]
        payloads = {
            "files": {"candidates": [{"path": path, "extension": ".lnk", "size": 3, "hashes": {"sha256": "ab" * 32}}]},
            "artifacts_recent_files": {"command": "artifacts", "artifacts": rows},
            "indicators": {"indicators": [{"type": "domain", "value": f"host{n}.example", "source": self.NAME} for n in range(5)]},
            "timeline": {
                "events": [{"timestamp": "2015-03-22T00:00:00Z", "event_type": "opened", "path": path, "summary": self.NAME, "source": "lnk"}]
            },
        }
        self.outputs = {name: self.root / f"{name}.json" for name in payloads}
        for name, payload in payloads.items():
            self.outputs[name].write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    def build(self, name: str, *, workers: int) -> Path:
        output = self.root / name
        output.mkdir()
        with mock.patch.object(run_import, "parallel_index_workers", return_value=workers):
            record = persist.build_run_case_db(output, self.outputs, root="C:/e")
        self.assertEqual(record["status"], "completed", record.get("error"))
        self.assertEqual([path.name for path in output.iterdir()], [persist.CASE_DB_FILE_NAME])
        return output / persist.CASE_DB_FILE_NAME

    def test_every_table_is_searchable_and_keeps_its_insert_trigger(self) -> None:
        expected_rows = {"artifact": 55, "event": 1, "file_record": 1}
        for workers in (1, 3):
            with self.subTest(workers=workers), closing(sqlite3.connect(self.build(f"w{workers}", workers=workers))) as connection:
                register_case_db_functions(connection)
                for table, count in expected_rows.items():
                    connection.execute(f"INSERT INTO {table}_fts({table}_fts, rank) VALUES('integrity-check', 1)")
                    found = f"SELECT count(*) FROM {table}_fts WHERE {table}_fts MATCH '계약서'"
                    self.assertEqual(connection.execute(found).fetchone()[0], count)
                    self.assertEqual(
                        connection.execute("SELECT count(*) FROM sqlite_master WHERE name = ?", (f"{table}_fts_ai",)).fetchone()[0], 1
                    )
                found = "SELECT count(*) FROM artifact_fts WHERE artifact_fts MATCH 'invoice3'"
                self.assertEqual(connection.execute(found).fetchone()[0], 7)
                connection.execute(
                    "INSERT INTO artifact(citation_id, case_id, artifact_type, parser_name, title, summary, data_json, created_at)"
                    " SELECT 'later', case_id, artifact_type, parser_name, 'invoice3', summary, '{}', created_at FROM artifact LIMIT 1"
                )
                self.assertEqual(connection.execute(found).fetchone()[0], 8)

    def test_an_import_that_stops_after_the_index_was_copied_leaves_it_empty_for_the_next_one(self) -> None:
        database = CaseDatabase(self.root / "case.db", bulk_load=True)
        database.initialize()
        summary = {"root": "C:/e", "outputs": {name: str(path) for name, path in self.outputs.items()}}
        state = "SELECT (SELECT count(*) FROM artifact), (SELECT count(*) FROM artifact_fts WHERE artifact_fts MATCH '계약서')"
        trigger = "SELECT count(*) FROM sqlite_master WHERE name IN ('artifact_fts_ai', 'file_record_fts_ai', 'event_fts_ai')"
        with mock.patch.object(run_import, "parallel_index_workers", return_value=3):
            with mock.patch.object(CaseDatabase, "_import_timeline", side_effect=OSError("stopped")), self.assertRaises(OSError):
                database.import_run_output(summary, case_id="c", hash_files=False)
            with database.connect() as connection:
                self.assertEqual(tuple(connection.execute(state).fetchone()), (0, 0))
                self.assertEqual(connection.execute(trigger).fetchone()[0], 3)
            self.assertEqual(list(self.root.glob("case.db.*")), [])
            database.import_run_output(summary, case_id="c", hash_files=False)
        with database.connect() as connection:
            self.assertEqual(tuple(connection.execute(state).fetchone()), (55, 55))
            connection.execute("INSERT INTO artifact_fts(artifact_fts, rank) VALUES('integrity-check', 1)")


if __name__ == "__main__":
    unittest.main()
