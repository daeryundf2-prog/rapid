"""Two messages stay two rows however alike they read; one record found twice is one row with ``duplicate_count``."""

from __future__ import annotations

import json
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.messenger.app_run import AppRun
from rapidtriage.artifacts.windows.messenger.apps import APPS, MessengerLimits
from rapidtriage.artifacts.windows.messenger.classify import classify_object
from rapidtriage.artifacts.windows.messenger.provider import WindowsMessengerProvider
from tests.messenger_fixtures import (
    leveldb_log,
    leveldb_table,
    v8_serialize,
    write_batch,
)
from tests.r5_l1_fixtures import viber


class MessengerMessageIdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.skype = self.root / "Users/kim/AppData/Roaming/Skype"

    def messages(self) -> list[dict[str, object]]:
        return [row.details for row in WindowsMessengerProvider().collect(self.root) if row.artifact_type == "chat-message"]

    def store(self, columns: str, rows: list[tuple[object, ...]], account: str = "kim.id") -> Path:
        path = self.skype / account / "main.db"
        path.parent.mkdir(parents=True)
        connection = sqlite3.connect(path)
        with connection:
            connection.execute(f"CREATE TABLE Messages ({columns})")
            connection.executemany(f"INSERT INTO Messages VALUES ({', '.join('?' * len(rows[0]))})", rows)
        connection.close()
        return path

    def test_equal_messages_of_one_second_are_two(self) -> None:
        columns = "id INTEGER PRIMARY KEY, convo_id INTEGER, author TEXT, timestamp INTEGER, body_xml TEXT"
        path = self.store(columns, [(number, 5, "lee.id", 1705282200, "네") for number in (1, 2)])
        self.assertEqual([(row["message_id"], row.get("duplicate_count")) for row in self.messages()], [("1", None), ("2", None)])
        # WHY: evidence identity: a backup copy of the database holds the same two records.
        copy = self.skype / "kim.id.backup"
        copy.mkdir()
        shutil.copy(path, copy / "main.db")
        self.assertEqual([(row["message_id"], row.get("duplicate_count")) for row in self.messages()], [("1", 1), ("2", 1)])

    def test_identical_incoming_records_in_distinct_accounts(self) -> None:
        for account in ("A", "B"):
            path = self.store("id INTEGER, convo_id INTEGER, author TEXT, timestamp INTEGER, body_xml TEXT",
                              [(1, 5, "peer", 1705282200, "확인")], account=account)
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE Accounts (skypename TEXT, fullname TEXT)")
                db.execute("INSERT INTO Accounts VALUES (?, ?)", (account, account))
            db.close()
        self.assertCountEqual([(r["recipient"], r["account_owner"]) for r in self.messages()], [("A", "A"), ("B", "B")])

    def test_viber_missing_and_repeated_ids_leave_the_two_tables_unlinked(self) -> None:
        path = viber(self.root / "Users/kim")
        db = sqlite3.connect(path)
        with db:
            for key, body in ((None, "A"), (None, "B"), (200, "C"), (200, "D")):
                db.execute("INSERT INTO Messages VALUES (?, 1, ?, NULL)", (key, body))
                db.execute("INSERT INTO Events VALUES (?, 1705282200000, 0, 1, 1, 20)", (key,))
        db.close()
        rows = list(WindowsMessengerProvider().collect(self.root))
        messages = {r.details["message_text"]: r.details for r in rows if r.artifact_type == "chat-message"}
        self.assertEqual(messages["hello from viber"]["sender"], "Bob Example")
        for body in "ABCD":
            row = messages[body]
            self.assertEqual((row["source_table"], row["sender"], row["conversation_id"], row["timestamp"]), ("Messages", "", "", ""))
        events = [r.details for r in rows if r.artifact_type == "chat-unlinked-row"]
        self.assertEqual([(e["source_table"], e["source_row"]) for e in events], [("Events", i) for i in range(4, 8)])

    def test_viber_missing_or_duplicate_foreign_keys_do_not_name_a_person_or_chat(self) -> None:
        path = viber(self.root / "Users/kim")
        db = sqlite3.connect(path)
        self.addCleanup(db.close)
        with db:
            db.execute("INSERT INTO Contact VALUES (NULL, 'Other', '', ''), (1, 'Another', '', '')")
            db.execute("INSERT INTO ChatInfo VALUES (NULL, 'Other room'), (50, 'Another room')")
            db.execute("UPDATE Events SET ContactID = NULL, ChatID = NULL WHERE EventID = 100")
        rows = self.messages()
        self.assertEqual([(r["sender"], r["recipient"], r["conversation_title"]) for r in rows],
                         [("", path.parent.name, ""), (path.parent.name, "", "")])
        self.assertEqual({r["message_text"] for r in rows}, {"hello from viber", "reply from owner"})

    def test_viber_identical_orphans_belong_to_distinct_accounts(self) -> None:
        for account in ("100", "200"):
            db = sqlite3.connect(viber(self.root / "Users/kim", number=account))
            self.addCleanup(db.close)
            with db:
                db.execute("DELETE FROM Events")
        self.assertCountEqual([(m["account_owner"], m["message_text"]) for m in self.messages()],
                              [(account, body) for account in ("100", "200") for body in ("hello from viber", "reply from owner")])

    def test_viber_event_without_a_direction_names_no_sender(self) -> None:
        path = viber(self.root / "Users/kim")
        db = sqlite3.connect(path)
        with db:
            db.execute("UPDATE Events SET Direction = NULL WHERE EventID = 100")
        db.close()
        row, = [row for row in self.messages() if row["message_text"] == "hello from viber"]
        self.assertEqual((row["direction"], row["sender"], row["recipient"]), ("unknown", "", ""))
        self.assertEqual(row["viber_counterpart"], "Bob Example")

    def slack(self, value: bytes) -> None:
        store = self.root / "Users/kim/AppData/Roaming/Slack/IndexedDB/https_app.slack.com_0.indexeddb.leveldb"
        store.mkdir(parents=True, exist_ok=True)
        (store / "000001.log").write_bytes(leveldb_log([write_batch(1, [(b"k", value)])]))

    def test_json_that_a_user_wrote_is_no_message_of_another_user(self) -> None:
        inner = {"user": "U2", "channel": "C2", "text": "cancel"}
        sent = {"user": "U1", "channel": "C1", "text": json.dumps(inner)}
        for name, value in {"json": json.dumps(sent).encode(), "v8": v8_serialize(sent)}.items():
            with self.subTest(name):
                self.slack(value)
                self.assertEqual([(row["sender"], row["message_text"]) for row in self.messages()], [("U1", sent["text"])])
        for name, envelope in {"payload": {"payload": sent["text"]}, "content": {"content": sent["text"], "ts": "1705282200"}}.items():
            with self.subTest(name):
                self.slack(json.dumps(envelope).encode())
                self.assertIn("U2", [row["sender"] for row in self.messages()])

    def test_a_brace_as_a_message_hides_no_other_message_of_the_blob(self) -> None:
        """A table without its footer is carved as one blob; only the bytes of a sent message are its text."""
        others = [json.dumps({"user": "U2", "channel": "C1", "ts": f"170528230{n}.000100", "text": f"비밀 {n}"}, ensure_ascii=False).encode() for n in range(3)]
        for text in ("ok", "{", '{"', '{"user": "U9", "channel": "C1", "ts": "1705282200.000200", "text": "no message"}'):
            sent = v8_serialize({"user": "U1", "channel": "C1", "ts": "1705282200.000100", "text": text})
            table = leveldb_table([(b"a", 1, others[0]), (b"b", 2, sent), (b"c", 3, others[1]), (b"d", 4, others[2])], compress=False)
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                store = Path(tmp).resolve() / "Users/kim/AppData/Roaming/Slack/IndexedDB/https_app.slack.com_0.indexeddb.leveldb"
                store.mkdir(parents=True)
                (store / "000005.ldb").write_bytes(table[:-20])
                rows = [row.details for row in WindowsMessengerProvider().collect(Path(tmp)) if row.artifact_type == "chat-message"]
                self.assertEqual({(row["sender"], row["message_text"]) for row in rows}, {("U1", text), *(("U2", f"비밀 {n}") for n in range(3))})

    def test_message_table_at_and_after_the_schema_limit(self) -> None:
        path = self.store("id INTEGER PRIMARY KEY, author TEXT, body_xml TEXT", [(1, "peer", "last table")])
        db = sqlite3.connect(path)
        self.addCleanup(db.close)
        for index in range(199):
            db.execute(f"CREATE TABLE A{index:03d}(x)")
        for skipped in (0, 1):
            if skipped:
                db.execute("CREATE TABLE A199(x)")
            db.commit()
            rows = list(WindowsMessengerProvider().collect(self.root))
            inventory, = [r.details for r in rows if r.artifact_type == "chat-app-inventory"]
            self.assertEqual([r.details["message_text"] for r in rows if r.artifact_type == "chat-message"], ["last table"])
            self.assertEqual(inventory["stores"][0].get("tables_skipped", 0), skipped)
            self.assertEqual("sqlite-table-cap" in inventory["caps_hit"], bool(skipped))

    def test_rows_without_an_id_are_counted_by_row(self) -> None:
        self.store("chat_id TEXT, author TEXT, timestamp INTEGER, body TEXT", [("r1", "lee", 1705282200, "네")] * 3)
        self.assertEqual(len(self.messages()), 3)

    def test_a_time_without_a_zone_is_kept_and_tells_messages_apart(self) -> None:
        self.store("chat_id TEXT, author TEXT, created_at TEXT, body TEXT", [("r1", "lee", f"2024-01-{day:02d} 10:30:00", "네") for day in range(1, 11)])
        rows = self.messages()
        self.assertEqual([row["local_timestamp"] for row in rows], [f"2024-01-{day:02d}T10:30:00" for day in range(1, 11)])
        self.assertEqual({(row["timestamp"], row["timezone"], row["timestamp_source"]) for row in rows}, {("", "local-unknown", "field:created_at")})
        self.assertEqual(rows[0]["timestamp_raw"], "2024-01-01 10:30:00")

    def carved(self, *found: tuple[dict[str, object], str, int, int]) -> list[object]:
        """``(object, LevelDB key, sequence, offset in the value)`` of each find, in the order the store gives them."""
        run = AppRun(next(spec for spec in APPS if spec.app_id == "slack"), "kim", self.root, MessengerLimits())
        for record, key, sequence, offset in found:
            for candidate in classify_object(record, max_text_chars=100):
                run.emit(candidate, self.root / "1.ldb", "leveldb-table", recovery_method="carved", offset=0, extra={"leveldb_key_preview": key, "leveldb_sequence": sequence, "carve_value_offset": offset})
        return [row.details.get("duplicate_count", 0) for row in run.rows]

    def test_untimed_objects_in_one_value_keep_their_positions(self) -> None:
        store = self.root / "Users/kim/AppData/Roaming/Slack/IndexedDB/test.indexeddb.leveldb"
        store.mkdir(parents=True)
        value = [{"user": "U", "text": "안내", "to": recipient} for recipient in ("A", "B", "A")]
        log = leveldb_log([write_batch(1, [(b"k", json.dumps(value).encode())])])
        for name in ("000001.log", "000002.log"):
            (store / name).write_bytes(log)
        self.assertEqual([(m["recipient"], m.get("duplicate_count")) for m in self.messages()],
                         [("A", 1), ("B", 1), ("A", 1)])

    def test_timestamp_cannot_merge_distinct_recipients(self) -> None:
        self.slack(json.dumps([{"user": "U", "text": "안내", "to": to, "ts": "1705282200"} for to in ("A", "B")]).encode())
        self.assertCountEqual([m["recipient"] for m in self.messages()], ["A", "B"])

    def test_every_rewrite_between_deletions_survives_compaction(self) -> None:
        store = self.root / "Users/kim/AppData/Roaming/Slack/IndexedDB/test.indexeddb.leveldb"
        store.mkdir(parents=True)
        msg = b'{"id":"m","text":"ok","user":"U","channel":"C"}'
        changes = [(b"k", value) for value in (msg, None, msg, None, msg)]
        (store / "1.log").write_bytes(leveldb_log([write_batch(1, changes)]))
        (store / "2.ldb").write_bytes(leveldb_table([(b"k", 3, msg)]))
        self.assertEqual([(m["leveldb_sequence"], m["deleted_state"], m.get("duplicate_count", 0)) for m in self.messages()],
                         [(1, "deleted", 0), (3, "deleted", 1), (5, "unknown", 0)])

    def test_carved_records(self) -> None:
        message = {"channel": "C1", "user": "U1", "text": "ok"}
        timed = {**message, "ts": "1705282200.000100"}
        self.assertEqual(self.carved((timed, "a", 1, 0), (timed, "b", 2, 9)), [1])
        self.assertEqual(self.carved(({**timed, "client_msg_id": "x"}, "a", 1, 0), ({**timed, "client_msg_id": "y"}, "a", 1, 9)), [0, 0])
        self.assertEqual(self.carved(({**timed, "client_msg_id": "x"}, "a", 1, 0), (timed, "a", 1, 9)), [1])
        self.assertEqual(self.carved((timed, "a", 1, 0), ({**timed, "client_msg_id": "x"}, "a", 1, 5), ({**timed, "client_msg_id": "y"}, "a", 1, 9)), [1, 0])
        self.assertEqual(self.carved((timed, "a", 1, 0), ({**timed, "client_msg_id": "x"}, "a", 1, 5), ({**timed, "client_msg_id": "y"}, "a", 1, 9), (timed, "b", 2, 0)), [2, 0])
        # WHY: evidence identity: with neither id nor time, only the same place of the same record is the same message.
        self.assertEqual(self.carved((message, "a", 1, 0), (message, "a", 1, 50), (message, "b", 2, 0), (message, "a", 1, 0)), [1, 0, 0])


    def test_a_message_of_the_table_and_of_the_leveldb_is_one(self) -> None:
        run = AppRun(next(spec for spec in APPS if spec.app_id == "slack"), "kim", self.root, MessengerLimits())
        message = {"channel": "C1", "user": "U1", "text": "ok", "ts": "1705282200.000100"}

        def find(message_id: str, table: str | None) -> None:
            extra = {"source_table": table} if table else {"leveldb_key_preview": "a", "leveldb_sequence": 1}
            for candidate in classify_object({**message, "client_msg_id": message_id}, max_text_chars=100):
                run.emit(candidate, self.root / (table or "1.ldb"), "sqlite" if table else "leveldb-table",
                         recovery_method="parsed" if table else "carved", offset=0, extra=extra)

        for message_id, table in (("x", "messages"), ("y", "messages"), ("y", "messages"), ("x", None), ("y", None), ("z", None)):
            find(message_id, table)
        # WHY: evidence identity: x and y are found again by id; the second y row of the table and the unknown z stay apart.
        self.assertEqual(
            [(row.details["message_id"], row.details.get("duplicate_count", 0)) for row in run.rows],
            [("x", 1), ("y", 1), ("y", 0), ("z", 0)],
        )

    def test_many_equal_messages_are_told_apart_without_scanning_them(self) -> None:
        class Looked(dict):
            """A lookup table that counts the entries an iteration visits."""

            visited = 0

            def __iter__(self):
                for key in super().__iter__():
                    Looked.visited += 1
                    yield key

        run = AppRun(next(spec for spec in APPS if spec.app_id == "slack"), "kim", self.root, MessengerLimits())
        candidate, = classify_object({"channel": "C1", "user": "U1", "text": "ok"}, max_text_chars=100)
        run.message_ids.setdefault("same", Looked())
        prints = {run._message_fingerprint("same", candidate, self.root / "a.db", {"source_table": "m"}) for _ in range(3000)}
        self.assertEqual((len(prints), Looked.visited), (3000, 0))


if __name__ == "__main__":
    unittest.main()
