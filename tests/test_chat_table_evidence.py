import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.kakaotalk_messages import (
    DatabaseResult,
    message_details,
    read_chat_messages,
)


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

    def test_only_other_tables(self):
        for name, columns in (("talk", "message,send_at"), ("chat_logs_backup", "id,chat_id,author_id,message,send_at")):
            with self.subTest(name=name):
                empty = "CREATE TABLE chat_logs(message,send_at);"
                values = "'last',1" if name == "talk" else "1,2,3,'last',1"
                rows = self.read(f"{empty}CREATE TABLE {name}({columns});INSERT INTO {name} VALUES({values});")
                self.assertEqual([r["message_text"] for r in rows], ["last"])

    def test_without_rowid(self):
        rows = self.read("CREATE TABLE chat_logs(message,timestamp);INSERT INTO chat_logs VALUES('one',1);"
                         "CREATE TABLE messages(id INT PRIMARY KEY,text,timestamp) WITHOUT ROWID;INSERT INTO messages VALUES(1,'two',2);")
        self.assertEqual([r["message_text"] for r in rows], ["one", "two"])
        self.assertIsNone(rows[1]["source_rowid"])
        self.assertEqual(rows[1]["message_id"], "1")

    def test_shadow(self):
        rows = self.read("CREATE TABLE chat_logs(rowid TEXT,message,send_at);INSERT INTO chat_logs VALUES('same','a',1),('same','b',2);")
        self.assertEqual([r["source_rowid"] for r in rows], [1, 2])

    def test_room_shards_and_auxiliary_copies(self):
        schema = "CREATE TABLE {}(logId INTEGER PRIMARY KEY,chatId,authorId,sendAt,message,type,deleted_at);"
        insert = "INSERT INTO {} VALUES({},'room','A',1700000000,'{}',1,NULL);"
        tables = ("pinned_messages", "starred_messages", "bookmarks", "chatLogs_backup")
        sql = "".join(schema.format(t) + insert.format(t, 1, "body") for t in tables)
        sql += schema.format("room_messages") + insert.format("room_messages", 1, "body")
        sql += schema.format("history") + insert.format("history", 2, "body")
        sql += insert.format("pinned_messages", 3, "different") + insert.format("bookmarks", 2, "edited")
        rows = self.read(sql)
        self.assertEqual([(r["message_id"], r["message_text"]) for r in rows],
                         [("1", "body"), ("2", "body"), ("3", "different"), ("2", "edited")])
        self.assertEqual([s["source_table"] for s in rows[0]["copy_sources"]], list(tables))

    def test_copies_with_other_types_or_their_own_numbers(self):
        log = ("CREATE TABLE chatLogs(logId INTEGER PRIMARY KEY,chatId,authorId,sendAt,message);"
               "INSERT INTO chatLogs VALUES(41,77,8,1700000000,'body'),(42,77,8,1700000001,'twice'),(43,77,8,1700000002,'twice');")
        rows = self.read(log + "CREATE TABLE pinned_messages(log_id TEXT,chat_id TEXT,author_id TEXT,send_at TEXT,message);"
                         "INSERT INTO pinned_messages VALUES('41','77','8','1700000000','body');")
        self.assertEqual((len(rows), len(rows[0]["copy_sources"])), (3, 1))
        rows = self.read(log + "CREATE TABLE bookmarks(id INTEGER PRIMARY KEY,chat_id,user_id,created_at,message);"
                         "INSERT INTO bookmarks VALUES(1,77,8,1700500000,'body'),(2,77,8,1700500000,'twice'),(3,77,8,1700500000,'lost');")
        self.assertEqual([r["message_text"] for r in rows], ["body", "twice", "twice", "twice", "lost"])
        self.assertEqual(len(rows[0]["copy_sources"]), 1)
