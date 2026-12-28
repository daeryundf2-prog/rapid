"""Synthetic controls for native Windows Search file and mail records."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.search_index import WindowsSearchIndexProvider
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events
from tests.test_search_index_files import INDEX, SYSTEM, indexed, presence
from tests.test_search_index_mail import RECEIVED, SENT, collect, index_image, mail


class IndexedEvidenceTests(unittest.TestCase):
    def test_presence_requires_selection_of_the_volume(self) -> None:
        names = [f"Users/kim/Desktop/계획 {i}.txt" for i in range(10)]
        items = [indexed(f"file:C:/{name}") for name in names]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in (*SYSTEM, *names):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).touch()
            index = root / INDEX
            index.parent.mkdir(parents=True)
            index.write_bytes(index_image("SystemIndex_0A", "", "big", items))
            paths = [f"C:/{name}".replace("/", "\\") for name in names]
            for selected, state in ((root, True), (root / "ProgramData", None), (index.parent, None)):
                with self.subTest(selected=selected):
                    rows = list(WindowsSearchIndexProvider(verified_volumes={root: "C:"}).collect(selected))
                    self.assertEqual(presence(rows), dict.fromkeys(paths, state))

    def test_known_names_and_both_clocks_survive_each_index_layout(self) -> None:
        for number in range(10):
            name = f"자료 {number}.pdf"
            props = mail(str(number), "Inbox", System_Message_DateSent=SENT, System_Message_DateReceived=RECEIVED,
                         System_Message_AttachmentNames=name)
            for table, prefix, endian in (("SystemIndex_0A", "", "big"), ("SystemIndex_PropertyStore", "74-", "little")):
                with self.subTest(table=table, name=name):
                    rows, summary, _ = collect("Windows.edb", index_image(table, prefix, endian, [props]))
                    self.assertEqual(summary["unreadable_values"], {})
                    message, attachment = rows
                    self.assertEqual(attachment.details["filename"], name)
                    events = iter_artifact_detail_events("email-message", message.details)
                    self.assertCountEqual(
                        [(e["timestamp_kind"], e["timestamp"]) for e in events],
                        [("sent", SENT.isoformat()), ("received", RECEIVED.isoformat())],
                    )

    def test_unrelated_binary_metadata_does_not_hide_sqlite_rows(self) -> None:
        subjects = [f"자료 요청 {i}" for i in range(10)]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Windows.db"
            with sqlite3.connect(path) as db:
                db.executescript("""
                    CREATE TABLE SystemIndex_1_PropertyStore_Metadata(Id INTEGER PRIMARY KEY, Name TEXT);
                    CREATE TABLE SystemIndex_1_PropertyStore(WorkId INTEGER, ColumnId INTEGER, Value TEXT);
                    INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES(1,'System.Kind'),(2,'System.Subject'),(3,X'FF');
                """)
                for i, subject in enumerate(subjects):
                    db.executemany("INSERT INTO SystemIndex_1_PropertyStore VALUES(?,?,?)", [(i, 1, "email"), (i, 2, subject)])
            db.close()
            rows, summary, _ = collect("Windows.db", path.read_bytes())
            self.assertEqual(summary["status"], "partial")
            self.assertEqual([row.details["subject"] for row in rows], subjects)
