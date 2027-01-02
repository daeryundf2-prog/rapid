from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.mobile.collector import collect_chat_app_database_inventory
from rapidtriage.artifacts.mobile.constants import MAX_SQLITE_TABLES
from rapidtriage.core.sqlite_salvage import source_damage_sink


class MobileChatDatabaseTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "msgstore.db"

    def test_large_schema_keeps_message_table_and_reports_only_actual_omissions(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("BEGIN")
            connection.execute("CREATE TABLE message (_id INTEGER, chat_row_id INTEGER, text_data TEXT)")
            connection.execute("INSERT INTO message VALUES (1, 2, '생략할 본문')")
            for index in range(MAX_SQLITE_TABLES - 1):
                connection.execute(f"CREATE TABLE aux{index} (id INTEGER)")
            connection.commit()
            for skipped in (0, 1):
                if skipped:
                    connection.execute("CREATE TABLE extra (id INTEGER)")
                details = collect_chat_app_database_inventory(self.path).details
                profile = details["whatsapp_database_review_profile"]
                self.assertEqual(profile["table_count"], MAX_SQLITE_TABLES + skipped)
                self.assertEqual(details.get("tables_skipped", 0), skipped)
                self.assertEqual(profile["message_table_candidates"], ["message"])
                self.assertTrue(profile["msgstore_shape_present"])
                rows = {table["table"]: table["row_count"] for table in details["table_summaries"]}
                self.assertEqual(len(rows), MAX_SQLITE_TABLES)
                self.assertEqual(rows["message"], 1)
                for key in ("whatsapp_parser_manifest", "messenger_export_framework_manifest"):
                    self.assertEqual(details[key]["large_data_controls"]["table_inventory_capped"], bool(skipped))

    def test_priority_by_name_does_not_displace_a_message_table_identified_by_columns(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("BEGIN")
            for index in range(MAX_SQLITE_TABLES - 1):
                connection.execute(f"CREATE TABLE aux{index} (id INTEGER)")
            connection.execute("CREATE TABLE history (chat_id, body)")
            connection.execute("INSERT INTO history VALUES (1, '대화')")
            connection.execute("CREATE TABLE message (id INTEGER)")
        details = collect_chat_app_database_inventory(self.path).details
        rows = {t["table"]: t["row_count"] for t in details["table_summaries"] if t["message_table_candidate"]}
        self.assertEqual(rows, {"history": 1, "message": 0})
        self.assertEqual(len(details["table_summaries"]), MAX_SQLITE_TABLES)

    def test_late_table_identified_only_by_columns_precedes_auxiliary_tables(self) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN")
            for i in range(MAX_SQLITE_TABLES):
                db.execute(f"CREATE TABLE aux{i:03d} (id)")
            db.execute("CREATE TABLE history (chat_id, body)")
            db.execute("INSERT INTO history VALUES (1, 'a')")
        details = collect_chat_app_database_inventory(self.path).details
        candidates = [(t["table"], t["row_count"]) for t in details["table_summaries"] if t["message_table_candidate"]]
        self.assertEqual(candidates, [("history", 1)])
        self.assertEqual(details["tables_skipped"], 1)

    def test_large_schema_checks_real_columns_before_selecting_a_table(self) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN")
            for i in range(MAX_SQLITE_TABLES):
                db.execute(f"CREATE TABLE aux{i:03d} (id)")
            db.execute("CREATE TABLE extra (body, label DEFAULT 'thread_id')")
            db.execute('CREATE TABLE history ("THREAD_ID", Body)')
        details = collect_chat_app_database_inventory(self.path).details
        self.assertEqual([t["table"] for t in details["table_summaries"] if t["message_table_candidate"]], ["history"])
        self.assertEqual(details["tables_skipped"], 2)

    def test_exact_name_leads_even_when_all_tables_have_message_columns(self) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN")
            for i in range(MAX_SQLITE_TABLES + 2):
                db.execute(f"CREATE TABLE aux{i:03d} (chat_id, body)")
            db.execute("CREATE TABLE message (chat_id, body)")
        details = collect_chat_app_database_inventory(self.path).details
        names = [t["table"] for t in details["table_summaries"]]
        self.assertEqual(names, ["message", *(f"aux{i:03d}" for i in range(MAX_SQLITE_TABLES - 1))])
        self.assertEqual(details["tables_skipped"], 3)

    def test_exact_message_name_stays_ahead_of_similar_table_names(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("BEGIN")
            for index in range(MAX_SQLITE_TABLES):
                connection.execute(f"CREATE TABLE aux_message{index} (id INTEGER)")
            connection.execute("CREATE TABLE message (chat_id, body)")
        details = collect_chat_app_database_inventory(self.path).details
        self.assertIn("message", details["whatsapp_database_review_profile"]["message_table_candidates"])

    def test_wide_message_table_counts_all_columns_and_finds_late_jid(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            columns = ", ".join(f"field{i}" for i in range(50))
            connection.execute(f"CREATE TABLE messages ({columns}, remote_jid TEXT)")
        details = collect_chat_app_database_inventory(self.path).details
        citation = details["messenger_export_framework_manifest"]["table_citations"][0]
        self.assertEqual(citation["column_count"], 51)
        self.assertEqual(len(details["table_summaries"][0]["columns"]), 50)
        self.assertEqual(len(citation["columns_sample"]), 20)
        review = details["whatsapp_parser_manifest"]["database_review"]
        self.assertEqual(review["jid_table_candidates"], ["messages"])
        self.assertEqual(review["table_inventory"][0]["jid_column_candidates"], ["remote_jid"])

    def test_inventory_quotes_table_names_and_keeps_committed_wal_changes(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(
                'CREATE TABLE "대화 ""백업""" (chat_id, body);'
                'INSERT INTO "대화 ""백업""" VALUES (1, 1), (2, 2);'
                'PRAGMA wal_checkpoint(TRUNCATE);'
                'DELETE FROM "대화 ""백업""" WHERE chat_id=1;'
            )
            wal = self.path.with_name(self.path.name + "-wal")
            original = self.path.read_bytes(), wal.read_bytes()
            details = collect_chat_app_database_inventory(self.path).details
            self.assertEqual(original, (self.path.read_bytes(), wal.read_bytes()))
        table, = details["table_summaries"]
        self.assertEqual((table["table"], table["row_count"], table["columns"]), ('대화 "백업"', 1, ["chat_id", "body"]))
        self.assertTrue(table["message_table_candidate"])

    def test_unreadable_schema_is_not_an_empty_database(self) -> None:
        from rapidtriage.core.artifacts import run_artifact_collection

        root = self.path.parent
        path = root / "data/data/com.whatsapp/databases/msgstore.db"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"SQLite format 3\x00" + bytes(120))
        payload = run_artifact_collection(root, kind="mobile-export", use_cache=False)
        self.assertEqual(payload["summary"]["collection_status"], "unreadable-partial")
        self.assertEqual(payload["summary"]["parser_error_count"], 1)
        details = next(row["details"] for row in payload["artifacts"] if row["artifact_type"] == "mobile-chat-database")
        self.assertTrue(details["validation_checks"]["sqlite_error"])
        self.assertIsNone(details["validation_checks"]["message_table_candidate_count"])
        self.assertFalse(details["whatsapp_parser_manifest"]["database_review"]["present"])

    def test_damaged_table_does_not_hide_the_next_count(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            connection.executescript(
                "PRAGMA page_size=4096;"
                "CREATE TABLE message (chat_id, text_data);"
                "CREATE TABLE messages (chat_id, body);"
                "INSERT INTO messages VALUES (1, 2);"
            )
            page = connection.execute("SELECT rootpage FROM sqlite_master WHERE name='message'").fetchone()[0]
        with self.path.open("r+b") as source:
            source.seek((page - 1) * 4096)
            source.write(bytes(4096))
        details = collect_chat_app_database_inventory(self.path).details
        self.assertTrue(details["parser_error"])
        first, second = details["table_summaries"]
        self.assertTrue(first["sqlite_error"])
        self.assertIsNone(first["row_count"])
        self.assertEqual(second["row_count"], 1)

        with source_damage_sink(lambda *_: None):
            recovered = collect_chat_app_database_inventory(self.path).details
        self.assertEqual(recovered["coverage_status"], "partial")
        self.assertIn("읽을 수 있는 행", recovered["count_scope_note"])
        self.assertEqual(recovered["table_summaries"][1]["row_count"], 1)
