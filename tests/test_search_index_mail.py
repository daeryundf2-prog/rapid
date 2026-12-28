"""Mail copies in the Windows Search index: Windows.edb of both layouts and Windows.db (synthetic databases)."""

from __future__ import annotations

import sqlite3
import struct
import tempfile
import unittest
from contextlib import nullcontext
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.search_index import WindowsSearchIndexProvider
from rapidtriage.artifacts.windows.search_index.mail_items import mail_index_rows
from rapidtriage.artifacts.windows.search_index.property_store import (
    IndexItem,
    IndexReadStatus,
    PackedTextError,
    decode_packed_text,
)
from rapidtriage.core.filetime import datetime_to_filetime
from tests.test_ese_default_and_record_containment import (
    ODD_MULTI_VALUE,
    PAGE_ROOT_LEAF_NEW_RECORD,
    TAGFLD_MULTI_VALUES,
    catalog_with_tagged,
    image,
    page,
    record,
)
from tests.xpress_huffman_encoder import compress

STORE = "mapi15://{S-1-5-21-1-2-3-1001}/kim@example.com($1a2b3c4d)/0"
SENT = datetime(2024, 5, 2, 1, 30, 5, 250_000, tzinfo=timezone.utc)
RECEIVED = datetime(2024, 5, 2, 1, 30, 9, tzinfo=timezone.utc)
MODIFIED = datetime(2024, 5, 1, 8, 0, tzinfo=timezone.utc)
LONG_TEXT, LONG_BINARY, BINARY, LONG, BIT = 12, 11, 9, 4, 1
FIXED = {"System_DateModified": (2, BINARY, 8)}
TAGGED = {
    name: (256 + index, coltyp)
    for index, (name, coltyp) in enumerate(
        {
            "System_ItemUrl": LONG_TEXT, "System_Kind": LONG_TEXT, "System_MIMEType": LONG_TEXT,
            "System_ItemFolderPathDisplay": LONG_TEXT, "System_Subject": LONG_TEXT, "System_FileName": LONG_TEXT,
            "System_Message_FromName": LONG_TEXT, "System_Message_FromAddress": LONG_TEXT,
            "System_Message_ToName": LONG_TEXT, "System_Message_ToAddress": LONG_TEXT,
            "System_Message_DateSent": BINARY, "System_Message_DateReceived": BINARY, "System_Size": BINARY,
            "System_Message_AttachmentNames": LONG_TEXT, "System_Message_ConversationID": LONG_TEXT,
            "System_Message_Flags": LONG, "System_Search_AutoSummary": LONG_BINARY,
            "System_Link_TargetUrl": LONG_TEXT, "System_Link_DateVisited": BINARY,
        }.items()
    )
}  # fmt: skip


def packed(method: int, body: bytes) -> bytes:
    """Windows 7 text: compression method, body, then the obfuscation (its own inverse)."""
    plain = bytes([method]) + body
    mask = (0x05000113 ^ len(plain)).to_bytes(4, "little")
    return bytes(value ^ mask[index % 4] ^ (index % 256) for index, value in enumerate(plain))


def runs(text: str) -> bytes:
    """One run per character: count 1, high byte, low byte."""
    return b"".join(bytes([1, *char.encode("utf-16-be")]) for char in text)


def mail(name: str, folder: str, **values: object) -> dict[str, object]:
    return {
        "System_ItemUrl": f"{STORE}/{folder}/{name}", "System_Kind": "email", "System_MIMEType": "MAPI/IPM.Note.Read",
        "System_ItemFolderPathDisplay": f"/kim@example.com/{folder}", **values,
    }  # fmt: skip


def index_image(table: str, prefix: str, order: str, items: list[dict[str, object]], *, broken: bool = False) -> bytes:
    id_column = "DocID" if order == "big" else "WorkID"
    columns = [(1, id_column, LONG, 4)]
    columns += [(identifier, f"{prefix}{name}", coltyp, size) for name, (identifier, coltyp, size) in FIXED.items()]
    columns += [(identifier, f"{prefix}{name}", coltyp, 0) for name, (identifier, coltyp) in TAGGED.items()]
    catalog = [catalog_with_tagged({2: 1, 3: 2, 4: 5}, table)]
    for identifier, name, coltyp, size in columns:
        catalog.append(catalog_with_tagged({1: 2, 2: 2, 3: identifier, 4: coltyp, 5: size, 7: 1200}, name))

    def stored(value: object) -> bytes:
        if isinstance(value, datetime):
            return datetime_to_filetime(value).to_bytes(8, order)
        if isinstance(value, int):
            return value.to_bytes(4, "little")
        return value if isinstance(value, bytes) else str(value).encode("utf-16-le")

    rows = []
    for number, item in enumerate(items, start=1):
        fixed = number.to_bytes(4, "little") + datetime_to_filetime(MODIFIED).to_bytes(8, order)
        tagged = sorted((TAGGED[name][0], 0, stored(value)) for name, value in item.items())
        rows.append(record(2, fixed, [], tagged))
    if broken:
        rows.append(record(2, bytes(12), [], ODD_MULTI_VALUE))
    return image(catalog, [page(PAGE_ROOT_LEAF_NEW_RECORD, rows)])


def collect(name: str, data: bytes) -> tuple[list, dict[str, object], list[str]]:
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / name).write_bytes(data)
        provider = WindowsSearchIndexProvider()
        rows = list(provider.collect(Path(tmp)))
    inventory = next(row for row in rows if "index_read" in row.details)
    found = [row for row in rows if row.artifact_type in ("email-message", "email-attachment")]
    return found, inventory.details["index_read"], provider.collection_notes


class PackedTextTests(unittest.TestCase):
    def test_every_compression_method_gives_the_text(self) -> None:
        latin = "Quarterly numbers, quarterly numbers, quarterly numbers"
        korean = "견적서 초안입니다. 견적서 초안입니다."
        for method, text, body in ((1, latin, latin.encode("latin-1")), (0, korean, runs(korean))):
            with self.subTest(method=method):
                self.assertEqual(decode_packed_text(packed(method, body)), text)
                squeezed = len(body).to_bytes(2, "little") + compress(body)
                self.assertEqual(decode_packed_text(packed(method | 2, squeezed)), text)

    def test_damage_and_unknown_methods_are_refused(self) -> None:
        self.assertEqual(decode_packed_text(b""), "")
        for method, body in ((4, b"abc"), (0, b"\x05\x00ab"), (0, b"\x01"), (2, b"\x01"), (3, b"\x05\x00abc")):
            with self.subTest(method=method, body=body), self.assertRaises(ValueError):
                decode_packed_text(packed(method, body))
        self.assertTrue(issubclass(PackedTextError, ValueError))


class SearchIndexMailTests(unittest.TestCase):
    def test_missing_slots_in_author_and_delegate_lists_never_join_other_people(self) -> None:
        for role in ("From", "Sender"):
            for names, addresses in (
                (["가", None, "다"], [None, "b@example.invalid", "c@example.invalid"]),
                ("가\0\0다", "\0b@example.invalid\0c@example.invalid"),
                ("가\0\0다".encode("utf-16-le"), "\0b@example.invalid\0c@example.invalid".encode("utf-16-le")),
            ):
                with self.subTest(role=role, names=names):
                    props = {f"System_Message_{role}Name": names, f"System_Message_{role}Address": addresses}
                    item = IndexItem(1, props, IndexReadStatus(), False, {"table": "mail"})
                    rows, _ = mail_index_rows([item], {"source_path": "Windows.db"})
                    self.assertEqual(rows[0].details[role.lower()], "가, b@example.invalid, 다 <c@example.invalid>")

    def test_outlook_items_keep_their_own_source_even_when_the_url_repeats(self) -> None:
        kinds = ["contact", "task", "note", "calendar", "Contact"] * 2
        items = [
            IndexItem(i, {"System_ItemUrl": f"{STORE}/A", "System_ItemName": f"entry {i}", "System_Kind": kind},
                      IndexReadStatus(), False, {"table": "outlook", "work_id": i})
            for i, kind in enumerate(kinds)
        ]
        rows, counts = mail_index_rows(items, {"source_path": "Windows.db"})
        self.assertEqual(counts, {"mail_rows": 0, "attachment_rows": 0, "other_outlook_items": 10})
        self.assertEqual([r.artifact_type for r in rows], ["windows-search-index-entry"] * 10)
        for i, row in enumerate(rows):
            self.assertEqual(row.details["title"], f"entry {i}")
            self.assertEqual(row.details["source_locator"], {"table": "outlook", "work_id": i})

    def test_indexed_attachment_keeps_its_own_fields_even_with_a_known_parent(self) -> None:
        for n in range(10):
            filename = f"계획 {n}.txt"
            author = f"author{n}@example.invalid"
            delegate = f"agent{n}@example.invalid"
            values = mail(str(n), "Inbox", System_Message_FromAddress=author, System_Message_SenderAddress=delegate,
                          System_Subject="parent", System_Message_AttachmentNames=f"{filename}\0{filename}\0")
            part = mail(f"{n}/at=1:{filename}", "Inbox", System_Subject="part", System_Message_CcName="참조")
            items = [IndexItem(i, props, IndexReadStatus(), False, {"table": "mail"}) for i, props in enumerate([values, part])]
            with self.subTest(filename=filename):
                rows, counts = mail_index_rows(items, {"source_path": "Windows.db"})
                self.assertEqual(counts["attachment_rows"], 2)
                message, stored, named = (r.details for r in rows)
                self.assertEqual((message["from"], message["sender"]), (author, delegate))
                self.assertEqual((stored["filename"], named["filename"]), (filename, filename))
                self.assertEqual((stored["message_subject"], stored["attachment_subject"]), ("parent", "part"))
                self.assertEqual(stored["attachment_cc"], "참조")
                self.assertNotIn("attachment_subject", named)

    def test_attachment_names_cancel_independent_rows_one_for_one(self) -> None:
        for names, stored in [(0, 0), (1, 0), (0, 1), (1, 1), (2, 0), (2, 1), (1, 2)]:
            with self.subTest(names=names, stored=stored):
                url = f"{STORE}/Inbox/A"
                props = {"System_ItemUrl": url, "System_Message_AttachmentNames": "\0".join(["t.txt"] * names).encode("utf-16-le")}
                items = [IndexItem(1, props, IndexReadStatus(), False, {"table": "PropertyStore"})] + [
                    IndexItem(i + 2, {"System_ItemUrl": f"{url}/at={i}:t.txt", "System_FileName": "t.txt", "System_Size": 41}, IndexReadStatus(), False, {"table": "PropertyStore"})
                    for i in range(stored)
                ]
                records, counts = mail_index_rows(items, {"source_path": "Windows.db"})
                self.assertEqual(counts["attachment_rows"], max(names, stored))
                self.assertEqual([r.details["size"] for r in records[1:]], [41] * stored + [None] * max(0, names - stored))

    def test_kind_identifies_a_contact_without_a_mapi_class(self) -> None:
        cases = [("email", ""), ("communication", ""), ("", ""), ("email", "IPM.Note"), ("calendar", "IPM.Schedule.Meeting.Request"), ("contact", "")]
        items = [IndexItem(n, {"System_ItemUrl": f"{STORE}/{n}", "System_Subject": str(n),
                              "System_Kind": kind, "System_Message_MessageClass": cls}, IndexReadStatus(), False, {"table": "PropertyStore"})
                 for n, (kind, cls) in enumerate(cases)]
        rows, counts = mail_index_rows(items, {"source_path": "Windows.db"})
        self.assertEqual([r.details["subject"] for r in rows if r.artifact_type == "email-message"], [str(n) for n in range(5)])
        self.assertEqual(counts["other_outlook_items"], 1)

    def test_only_a_matched_parent_supplies_attachment_message_fields(self) -> None:
        items = [mail(str(n), "Inbox", System_Subject=str(n), System_Message_DateSent=SENT) for n in range(5)]
        items.extend(mail(f"{n}/at=1:{n}.txt", "Inbox", System_Subject="own subject", System_Message_DateReceived=RECEIVED) for n in range(6))
        rows, _, _ = collect("Windows.edb", index_image("SystemIndex_0A", "", "big", items))
        attached = [r.details for r in rows if r.artifact_type == "email-attachment"]
        self.assertEqual([(a["message_subject"], a["message_date"]) for a in attached[:5]], [(str(n), SENT.isoformat()) for n in range(5)])
        self.assertEqual([a["attachment_subject"] for a in attached], ["own subject"] * 6)
        orphan = attached[5]
        self.assertEqual((orphan["message_subject"], orphan["message_date"]), ("", ""))
        self.assertEqual((orphan["attachment_subject"], orphan["attachment_delivery_time"]), ("own subject", RECEIVED.isoformat()))

    def test_received_only_index_time_is_not_a_send_event(self) -> None:
        from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events

        items = [mail(str(n), "Inbox", System_Message_DateSent=SENT) for n in range(5)]
        items.append(mail("received", "Inbox", System_Message_DateReceived=RECEIVED))
        rows, _, _ = collect("Windows.edb", index_image("SystemIndex_0A", "", "big", items))
        for row, kind in zip(rows, ["sent"] * 5 + ["received"], strict=True):
            events = list(iter_artifact_detail_events("email-message", row.details))
            self.assertEqual([(e["timestamp_kind"], e["timestamp"]) for e in events], [(kind, row.details["date"])])
            if kind == "received":
                self.assertFalse(row.details["sent_at"])

    def test_address_slots_survive_missing_and_nul_terminated_ese_values(self) -> None:
        values = {}
        for role in ("From", "Sender", "To", "Cc", "Bcc"):
            values[f"System_Message_{role}Name"] = ["Kim\0".encode("utf-16-le"), None, "Lee"]
            values[f"System_Message_{role}Address"] = [None, "b@example.invalid", "l@example.invalid"]
        item = IndexItem(1, values, IndexReadStatus(), False, {"table": "PropertyStore"})
        records, _ = mail_index_rows([item], {"source_path": "Windows.edb"})
        details = records[0].details
        for key in ("from", "sender", "to", "cc", "bcc"):
            with self.subTest(role=key):
                self.assertEqual(details[key], "Kim, b@example.invalid, Lee <l@example.invalid>")
        self.assertEqual(details["sender_smtp_address"], "b@example.invalid")
        self.assertEqual(details["missing_property_positions"]["System_Message_ToName"], [2])

    def test_from_and_sending_delegate_keep_their_own_addresses(self) -> None:
        for props, expected in (
            ({"FromName": "A"}, "A"),
            ({"FromAddress": "a@example.invalid"}, "a@example.invalid"),
            ({"FromName": "A", "FromAddress": "a@example.invalid"}, "A <a@example.invalid>"),
            ({"SenderName": "B"}, "B"),
            ({"SenderAddress": "b@example.invalid"}, "b@example.invalid"),
            ({"FromName": "A", "SenderName": "B", "SenderAddress": "b@example.invalid"}, "A"),
        ):
            with self.subTest(props=props):
                item = IndexItem(1, {f"System_Message_{k}": v for k, v in props.items()}, IndexReadStatus(), False, {"table": "PropertyStore"})
                records, _ = mail_index_rows([item], {"source_path": "Windows.db"})
                self.assertEqual(records[0].details["from"], expected)
                if "FromName" in props and "SenderName" in props:
                    self.assertEqual(records[0].details["sender"], "B <b@example.invalid>")

    def test_windows_7_index_gives_mails_attachments_and_says_what_it_left_out(self) -> None:
        inbox = mail(
            "A1", "받은 편지함", System_Subject="견적서 송부", System_Message_FromName="이영희",
            System_Message_FromAddress="0123ABCD-LEE", System_Message_ToName="김철수",
            System_Message_ToAddress="kim@example.com", System_Message_DateSent=SENT,
            System_Message_DateReceived=RECEIVED, System_Message_Flags=0,
            System_Message_ConversationID="00112233445566778899AABBCCDDEEFF",
            System_Search_AutoSummary=packed(0, runs("내일까지 보내 주세요")),
        )  # fmt: skip
        sent = mail(
            "B2", "지운 편지함", System_Subject="RE: 도면", System_Message_DateSent=SENT, System_Message_Flags=1,
            System_Message_AttachmentNames="drawing.zip", System_Search_AutoSummary=packed(9, b"?"),
        )  # fmt: skip
        attachment = mail(
            "B2/at=1:drawing.zip", "지운 편지함", System_Kind="compressed", System_MIMEType="application/zip",
            System_FileName="drawing.zip", System_Size=(4096).to_bytes(8, "big"),
            System_Search_AutoSummary=packed(1, b"plan.dwg"),
        )  # fmt: skip
        orphan = mail(
            "GONE/at=1:list.xlsx", "받은 편지함", System_Kind="document", System_FileName="list.xlsx",
            System_Subject="list.xlsx (명단)", System_Message_DateSent=SENT,
        )  # fmt: skip
        folder = mail("", "받은 편지함", System_Kind="folder", System_MIMEType="MAPI/IPM.Folder")
        event = mail("C3", "일정", System_Kind="calendar", System_MIMEType="MAPI/IPM.Appointment")
        file_item = {"System_ItemUrl": "file:C:/Users/kim/mail.txt", "System_Kind": "document"}
        data = index_image(
            "SystemIndex_0A", "", "big", [inbox, sent, attachment, orphan, folder, event, file_item], broken=True
        )

        rows, summary, notes = collect("Windows.edb", data)

        self.assertEqual([row.artifact_type for row in rows], ["email-message", "email-message", "email-attachment", "email-attachment"])
        self.assertEqual({row.provider for row in rows}, {"windows-search-index"})
        first, second, stored, left_over = (row.details for row in rows)
        self.assertEqual(first["subject"], "견적서 송부")
        self.assertEqual((first["from"], first["to"]), ("이영희", "김철수 <kim@example.com>"))
        self.assertEqual(first["sender_x500_address"], "0123ABCD-LEE")
        self.assertEqual(first["sent_at"], "2024-05-02T01:30:05.250000+00:00")
        self.assertEqual(first["delivery_time"], "2024-05-02T01:30:09+00:00")
        self.assertEqual(first["body_excerpt"], "내일까지 보내 주세요")
        self.assertEqual((first["folder"], first["read_state"]), ("/kim@example.com/받은 편지함", "읽지 않음"))
        self.assertEqual((first["account"], first["user_sid"]), ("kim@example.com", "S-1-5-21-1-2-3-1001"))
        self.assertEqual((first["recovery_method"], first["deleted_state"]), ("search-index", "index-copy"))
        self.assertEqual(first["index_item_id"], 1)
        self.assertIn("메일함", first["index_note_ko"])

        self.assertEqual((second["deleted_state"], second["attachment_count"], second["body_excerpt"]), ("deleted-folder", 1, ""))
        self.assertEqual((stored["filename"], stored["size"], stored["message_subject"]), ("drawing.zip", 4096, "RE: 도면"))
        self.assertEqual((stored["body_excerpt"], stored["modified_at"]), ("plan.dwg", "2024-05-01T08:00:00+00:00"))
        self.assertTrue(stored["not_stored"])
        self.assertEqual((left_over["filename"], left_over["parent_message_missing"]), ("list.xlsx", True))

        self.assertEqual((summary["status"], summary["indexed_items"]), ("partial", 8))
        self.assertEqual((summary["mail_rows"], summary["attachment_rows"], summary["other_outlook_items"]), (2, 2, 1))
        self.assertEqual((summary["unreadable_items"], summary["unreadable_values"]), (1, {"System_Search_AutoSummary": 1}))
        self.assertTrue(any("읽지 못한 색인 항목 1개, 값 1개" in note for note in notes), notes)

    def test_later_property_store_uses_numbered_columns_and_little_endian_values(self) -> None:
        item = mail(
            "A1", "Inbox", System_Kind="communication\0email".encode("utf-16-le"), System_Subject="Plan",
            System_Message_DateSent=SENT, System_Search_AutoSummary="본문 앞부분".encode("utf-16-le"),
        )  # fmt: skip
        rows, summary, _notes = collect("Windows.edb", index_image("SystemIndex_PropertyStore", "4447-", "little", [item]))
        self.assertEqual([(row.details["subject"], row.details["body_excerpt"]) for row in rows], [("Plan", "본문 앞부분")])
        self.assertEqual(rows[0].details["sent_at"], "2024-05-02T01:30:05.250000+00:00")
        self.assertEqual((summary["status"], summary["table"]), ("read", "SystemIndex_PropertyStore"))

    def test_windows_11_database_with_the_indexers_own_collation(self) -> None:
        values: dict[str, object] = {
            "System.ItemUrl": f"{STORE}/Inbox/A1", "System.Kind": "email\0communication".encode("utf-16-le"),
            "System.Subject": "회의 자료", "System.Message.FromName": "박민수".encode("utf-16-le"),
            "System.Message.FromAddress": "park@example.net".encode("utf-16-le"),
            "System.Message.ToName": "김철수\0이영희".encode("utf-16-le"),
            "System.Message.ToAddress": "kim@example.com\0lee@example.com".encode("utf-16-le"),
            "System.Message.CcName": "가\0\0다".encode("utf-16-le"),
            "System.Message.CcAddress": "\0b@example.invalid\0c@example.invalid".encode("utf-16-le"),
            "System.Message.DateSent": datetime_to_filetime(SENT).to_bytes(8, "little"),
            "System.Message.DateReceived": datetime_to_filetime(RECEIVED),
            "System.Search.AutoSummary": "첨부를 확인해 주세요",
            "System.ItemFolderPathDisplay": "/kim@example.com/Inbox",
        }  # fmt: skip
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "Windows.db"
            connection = sqlite3.connect(path)
            connection.create_collation("UNICODE_en-US", lambda left, right: (left > right) - (left < right))
            connection.execute(
                'CREATE TABLE SystemIndex_1_PropertyStore_Metadata (Id INTEGER PRIMARY KEY, Name TEXT COLLATE "UNICODE_en-US")'
            )
            connection.execute(
                "CREATE TABLE SystemIndex_1_PropertyStore (WorkId INTEGER, ColumnId INTEGER, "
                'Value BLOB COLLATE "UNICODE_en-US", PRIMARY KEY (WorkId, ColumnId)) WITHOUT ROWID'
            )
            for number, (name, value) in enumerate(values.items(), start=1):
                connection.execute("INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES (?, ?)", (number, name))
                connection.execute("INSERT INTO SystemIndex_1_PropertyStore VALUES (7, ?, ?)", (number, value))
            connection.execute("INSERT INTO SystemIndex_1_PropertyStore VALUES (8, 1, 'file:C:/Users/kim/a.txt')")
            connection.commit()
            connection.close()
            data = path.read_bytes()

        rows, summary, _notes = collect("Windows.db", data)

        self.assertEqual(len(rows), 1)
        details = rows[0].details
        self.assertEqual((details["subject"], details["from"]), ("회의 자료", "박민수 <park@example.net>"))
        self.assertEqual(details["to"], "김철수 <kim@example.com>, 이영희 <lee@example.com>")
        self.assertEqual(details["cc"], "가, b@example.invalid, 다 <c@example.invalid>")
        self.assertEqual((details["submit_time"], details["delivery_time"]), ("2024-05-02T01:30:05.250000+00:00", "2024-05-02T01:30:09+00:00"))
        self.assertEqual((details["body_excerpt"], details["index_item_id"]), ("첨부를 확인해 주세요", 7))
        self.assertEqual((summary["status"], summary["indexed_items"]), ("read", 2))

    def test_attachment_parent_must_be_unique_in_its_own_table(self) -> None:
        url = f"{STORE}/Inbox/A"
        def item(table, number, address, deleted=False, **fields):
            return IndexItem(number, {"System_ItemUrl": address, **fields}, IndexReadStatus(), False,
                             {"table": table, "work_id": number}, record_deleted=deleted)

        old = item("one", 1, url, System_Subject="old")
        new = item("two", 1, url, System_Subject="new")
        attachment = item("two", 2, url + "/at=1:plan.txt", System_Size=37)
        def attached(items):
            rows, _ = mail_index_rows(items, {"source_path": "Windows.db"})
            return next(row.details for row in rows if row.artifact_type == "email-attachment")

        linked = attached([old, new, attachment])
        self.assertEqual((linked["message_subject"], linked["size"]), ("new", 37))
        updated = attached([item("two", 1, url, deleted=True, System_Subject="before the update"), new, attachment])
        self.assertEqual(updated["message_subject"], "new")
        unresolved = attached([old, new, attachment, item("two", 3, url, System_Subject="other")])
        self.assertEqual((unresolved["message_subject"], unresolved["source_locator"]), ("", attachment.locator))
        self.assertEqual(unresolved["parent_candidates"], [new.locator, {"table": "two", "work_id": 3}])

    def test_missing_multivalue_instance_keeps_readable_attachment_names(self) -> None:
        name = "System_Message_AttachmentNames"
        make_record = record
        for n in range(1, 7):
            filename = f"plan{n}.txt"
            text = filename.encode("utf-16-le")
            raw = struct.pack("<HH", 4, (4 + len(text)) | 0x8000) + text + struct.pack("<I", 77)

            def tagged_record(last, fixed, var, tagged, raw=raw):
                return make_record(last, fixed, var, [(c, TAGFLD_MULTI_VALUES, raw) if c == TAGGED[name][0] else (c, f, v) for c, f, v in tagged])

            with self.subTest(n=n), mock.patch(__name__ + ".record", tagged_record) if n == 6 else nullcontext():
                data = index_image("SystemIndex_0A", "", "big", [mail("A", "Inbox", System_Message_AttachmentNames=filename)])
                rows, summary, _ = collect("Windows.edb", data)
                self.assertEqual([r.details["filename"] for r in rows if r.artifact_type == "email-attachment"], [filename])
                if n == 6:
                    self.assertEqual(rows[0].details["missing_property_positions"][name], [2])
                    self.assertEqual(summary["unreadable_values"][name], 1)

    def test_invalid_property_name_keeps_other_indexed_messages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, sqlite3.connect(Path(tmp) / "Windows.db") as db:
            db.executescript("""
                CREATE TABLE SystemIndex_1_PropertyStore_Metadata(Id INTEGER, Name TEXT);
                CREATE TABLE SystemIndex_1_PropertyStore(WorkId INTEGER, ColumnId INTEGER, Value TEXT);
                INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES(1,'System.Kind'),(2,'System.Subject');
            """)
            names = [f"message {n}" for n in range(5)]
            for i, subject in enumerate(names):
                db.executemany("INSERT INTO SystemIndex_1_PropertyStore VALUES(?,?,?)", [(i, 1, "email"), (i, 2, subject)])
            for damaged in (False, True):
                if damaged:
                    db.execute("INSERT INTO SystemIndex_1_PropertyStore_Metadata VALUES(3,NULL)")
                db.commit()
                rows, summary, _ = collect("Windows.db", (Path(tmp) / "Windows.db").read_bytes())
                self.assertEqual([r.details["subject"] for r in rows], names)
                if damaged:
                    self.assertIn("3", str(summary["unreadable_values"]))

    def test_the_inventory_claims_decoded_rows_only_when_the_items_were_read(self) -> None:
        item = mail("A1", "받은 편지함", System_Subject="견적서", System_Message_DateSent=SENT)
        for table, decoded in (("SystemIndex_PropertyStore", True), ("SystemIndex_Gthr", False)):
            with self.subTest(table), tempfile.TemporaryDirectory() as tmp:
                (Path(tmp) / "Windows.edb").write_bytes(index_image(table, "4447-", "little", [item]))
                rows = WindowsSearchIndexProvider().collect(Path(tmp))
                inventory = next(row.details for row in rows if row.artifact_type == "windows-search-edb-file")
                claims = [inventory[part]["row_level_decoding_available"] for part in ("native_validation", "validation_checks")]
                strengths = inventory["search_index_report_grade_assessment"]["validated_strengths"]
                self.assertEqual((claims, "row-level-decoding-available" in strengths), ([decoded, decoded], decoded))

    def test_an_index_that_cannot_be_read_is_named_not_silent(self) -> None:
        for name, data in (("Windows.edb", b"\x00" * 9000), ("Windows.edb", b""), ("Windows.db", b"SQLite format 3\x00" + b"\xff" * 4096)):
            with self.subTest(name=name, size=len(data)):
                rows, summary, notes = collect(name, data)
                self.assertEqual((rows, summary["status"]), ([], "error"))
                self.assertTrue(any("읽지 못함" in note for note in notes), notes)


if __name__ == "__main__":
    unittest.main()
