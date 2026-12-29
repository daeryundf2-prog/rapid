import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.kakaotalk_messages import DatabaseResult, message_details, read_chat_messages


class ChatTableTests(unittest.TestCase):
    def read(self, sql):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "plain.db"
            conn = sqlite3.connect(path)
            conn.executescript(sql)
            conn.close()
            rows, truncated = read_chat_messages(path, remaining_rows=100)
            self.assertFalse(truncated)
            return [message_details(row, result=DatabaseResult(path, "decrypted"), source_sha256="") for row in rows]

    def test_shards(self):
        for first in ("chat_logs", "chat_logs_2023"):
            rows = self.read("CREATE TABLE draft(text,timestamp);INSERT INTO draft VALUES('draft',1);" + "".join(
                f"CREATE TABLE {table}(log_id INTEGER PRIMARY KEY,chat_id,author_id,message,send_at,type);"
                f"INSERT INTO {table} VALUES(NULL,'group','a','{table}',1700000000,1);"
                for table in (first, "chat_logs_2024")))
            self.assertEqual([r["message_text"] for r in rows], [first, "chat_logs_2024"])
