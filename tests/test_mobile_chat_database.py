from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from rapidtriage.artifacts.mobile.collector import collect_chat_app_database_inventory
from rapidtriage.artifacts.mobile.constants import MAX_SQLITE_TABLES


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

    def test_wide_message_table_counts_all_columns_and_finds_late_jid(self) -> None:
        with closing(sqlite3.connect(self.path)) as connection:
            columns = ", ".join(f"field{i}" for i in range(50))
            connection.execute(f"CREATE TABLE messages ({columns}, remote_jid TEXT)")
        details = collect_chat_app_database_inventory(self.path).details
        citation = details["messenger_export_framework_manifest"]["table_citations"][0]
        self.assertEqual(citation["column_count"], 51)
        self.assertEqual(len(citation["columns_sample"]), 20)
        review = details["whatsapp_parser_manifest"]["database_review"]
        self.assertEqual(review["jid_table_candidates"], ["messages"])
        self.assertEqual(review["table_inventory"][0]["jid_column_candidates"], ["remote_jid"])
