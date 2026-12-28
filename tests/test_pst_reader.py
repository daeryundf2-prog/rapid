"""The built-in PST/OST reader on synthetic mailboxes: rows, damage, text index, preview and run output."""

from __future__ import annotations

import hashlib
import io
import json
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.email import EmailArtifactsProvider
from rapidtriage.artifacts.email_pst import (
    collect_outlook_container,
    containers,
    inventory,
    native,
)
from rapidtriage.cli import main
from rapidtriage.core.docs import run_docs_search
from rapidtriage.core.pst.encoding import crc32, decode, encode
from rapidtriage.core.pst.errors import ProblemLog
from rapidtriage.core.pst.ndb import NodeDatabase
from rapidtriage.core.pst.rtf import decompress, rtf_content
from rapidtriage.core.search import run_unified_search
from rapidtriage.core.search_index.build import build_search_index, index_meta
from rapidtriage.core.search_index.engine import Budget, QueryRequest, run_query
from rapidtriage.core.search_index.schema import INDEX_FILE_NAME
from rapidtriage.core.source_reader import run_source_read
from tests.pst_builder import (
    ADDRESS,
    ANSI,
    APPOINTMENT,
    BINARY,
    BOOL,
    CYCLIC,
    INT32,
    INT64,
    MV_BINARY,
    OST_4K,
    PERMUTE,
    PLAIN,
    STRING,
    STRING8,
    TIME,
    UNICODE,
    Item,
    PstBuilder,
    attached,
    attached_mail,
    compress_rtf,
    filetime,
    mail,
)

TOP, INBOX = "Outlook 데이터 파일", "받은 편지함"
LEE = {0x0C15: 1, 0x3001: "이영희", 0x3003: "lee@example.test", 0x39FE: "lee@example.test"}


def docx(text: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            "word/document.xml",
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r>'
            f"<w:t>{text}</w:t></w:r></w:p></w:body></w:document>",
        )
    return buffer.getvalue()


class PstCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "evidence"
        self.root.mkdir()

    def write(self, data: bytes, name: str = "a.pst") -> Path:
        path = self.root / name
        path.write_bytes(data)
        return path

    def rows(self, data: bytes, name: str = "a.pst") -> list:
        return list(collect_outlook_container(self.write(data, name), environ={}))

    @staticmethod
    def of(rows: list, artifact_type: str) -> list[dict]:
        return [row.details for row in rows if row.artifact_type == artifact_type]


class FormatTests(PstCase):
    def test_every_format_and_encoding_gives_the_same_rows(self) -> None:
        big = bytes(range(256)) * 300
        expected = None
        for layout, name in ((UNICODE, "Unicode"), (ANSI, "ANSI"), (OST_4K, "Unicode 4K")):
            for crypt in (PLAIN, PERMUTE, CYCLIC):
                builder = PstBuilder(layout, crypt)
                inbox = builder.folder(INBOX, builder.folder(TOP))
                builder.message(
                    inbox,
                    mail(
                        "\x01\x05RE: 견적서",
                        "본문 가나다 " * 900,
                        recipients=[LEE, {0x0C15: 2, 0x3001: "박참조", 0x3003: "park@example.test"}],
                        attachments=[attached("계약.bin", big), attached("빈.txt", b"")],
                    ),
                )
                for number in range(300):
                    builder.message(inbox, mail(f"메일 {number}"))
                rows = self.rows(builder.build())
                message, state = rows[0].details, rows[-1].details
                with self.subTest(layout=name, crypt=crypt):
                    self.assertEqual(state["damage_counts"], {})
                    self.assertIn(f" {name} (wVer {layout.version}", state["format_version"])
                    self.assertEqual((state["status"], state["message_count"], state["folder_count"]), ("normalized", 301, 3))
                    self.assertEqual(message["subject"], "RE: 견적서")
                    self.assertEqual(message["from"], "김철수 <kim@example.test>")
                    self.assertEqual(message["to"], "이영희 <lee@example.test>")
                    self.assertEqual(message["cc"], "박참조 <park@example.test>")
                    self.assertEqual(message["folder"], f"{TOP}/{INBOX}")
                    self.assertEqual(message["submit_time"], "2026-01-05T00:30:00Z")
                    first, empty = message["attachments"]
                    self.assertEqual((first["size"], first["sha256"]), (len(big), hashlib.sha256(big).hexdigest()))
                    self.assertEqual(empty["size"], 0)
                    subjects = [row["subject"] for row in self.of(rows, "email-message")]
                    expected = expected or subjects
                    self.assertEqual(subjects, expected)

    def test_a_long_attachment_uses_two_levels_of_block_lists(self) -> None:
        data = b"0123456789abcdef" * (1100 * 8176 // 16)
        builder = PstBuilder()
        builder.message(builder.folder(INBOX), mail("큰 첨부", attachments=[attached("큰.bin", data)]))
        attachment = self.of(self.rows(builder.build()), "email-attachment")[0]
        self.assertEqual((attachment["size"], attachment["sha256"]), (len(data), hashlib.sha256(data).hexdigest()))

    def test_a_mailbox_password_is_named_only_where_one_is_set(self) -> None:
        for layout, crc, expected in ((UNICODE, 0, False), (UNICODE, 0x11A89DA7, True), (OST_4K, 0xFFFFFFFF, False)):
            builder = PstBuilder(layout)
            builder.password_crc = crc
            builder.message(builder.folder(INBOX), mail("열림"))
            rows = self.rows(builder.build())
            self.assertEqual((len(rows), rows[-1].details["password_set"]), (2, expected))
            self.assertEqual("암호가 걸려" in rows[-1].details["reason"], expected)

    def test_encodings_are_reversible_and_the_crc_has_no_inversion(self) -> None:
        data = bytes(range(256)) * 9 + b"tail"
        for method in (PLAIN, PERMUTE, CYCLIC):
            self.assertEqual(decode(encode(data, method, 0x1234_5678), method, 0x1234_5678), data)
        self.assertEqual(crc32(b"\0" * 8), 0)

    def test_korean_ansi_strings_use_the_declared_code_page_or_say_it_was_guessed(self) -> None:
        def ansi_mail(**props: object) -> Item:
            texts = {(0x001A, STRING8): "IPM.Note", (0x0037, STRING8): "똠방각하 견적", (0x1000, STRING8): "펩시 콜라"}
            return Item({**texts, **props.get("props", {})})

        builder = PstBuilder(ANSI)
        inbox = builder.folder(INBOX)
        builder.message(inbox, ansi_mail(props={(0x3FFD, INT32): 949}))
        builder.message(inbox, ansi_mail())
        declared, guessed = self.of(self.rows(builder.build()), "email-message")
        for row in (declared, guessed):
            self.assertEqual((row["subject"], row["body_preview"]), ("똠방각하 견적", "펩시 콜라"))
        self.assertEqual((declared["text_codecs"], declared["code_page_source"]), (["cp949"], "message"))
        self.assertEqual((guessed["text_codecs"], guessed["code_page_source"]), (["cp949-guessed"], "none"))


class ItemTests(PstCase):
    def one(self, item: Item, artifact_type: str = "email-message") -> dict:
        builder = PstBuilder()
        builder.message(builder.folder(INBOX), item)
        return self.of(self.rows(builder.build()), artifact_type)[0]

    def test_an_item_is_cited_by_container_folder_and_node(self) -> None:
        builder = PstBuilder()
        inbox = builder.folder("A/B", builder.folder(TOP))
        nid = builder.message(inbox, mail("인용", props={(0x0E07, INT32): 0x8}))
        record = self.rows(builder.build())[0]
        details = record.details
        self.assertEqual(record.path, f"{self.root / 'a.pst'}::{TOP}/A\uff0fB/0x{nid:X}")
        self.assertEqual(details["source_path"], str(self.root / "a.pst"))
        self.assertEqual((details["node_id"], details["folder_node_id"]), (f"0x{nid:X}", f"0x{inbox:X}"))
        self.assertEqual((details["read_state"], details["unsent_draft"]), ("읽지 않음", True))
        self.assertEqual(details["recovery_method"], "native-pst-reader")

    def test_transport_headers_and_delegates(self) -> None:
        headers = (
            "From: =?euc-kr?B?sejDtrz2?= <real@example.test>\r\nTo: <team@example.test>\r\nReply-To: reply@example.test\r\n"
            "Received: from a by b\r\nReceived: from c by d\r\n\r\n"
        )
        row = self.one(mail("헤더", props={(0x007D, STRING): headers}))
        self.assertEqual((row["from"], row["to"]), ("김철수 <real@example.test>", "team@example.test"))
        self.assertEqual((row["reply_to"], row["received"].count("from")), ("reply@example.test", 2))
        self.assertEqual(row["transport_headers_length"], len(headers))
        boss = {(0x0042, STRING): "대표", (0x0065, STRING): "/O=ORG/CN=BOSS", (0x5D01, STRING): "kim@example.test"}
        row = self.one(mail("대리", props=boss))
        self.assertEqual((row["from"], row["sent_by"]), ("대표 </O=ORG/CN=BOSS>", "김철수 <kim@example.test>"))
        self.assertEqual((row["sender_smtp_address"], row["address_type"]), ("", "EX"))

    def test_bodies_fall_back_from_text_to_html_to_rtf(self) -> None:
        page = "<html><style>p{}</style><body><p>첫 줄&nbsp;&amp;</p><p>둘째</p></body></html>"
        row = self.one(mail("html", props={(0x1013, BINARY): page.encode("cp949"), (0x3FDE, INT32): 949}))
        self.assertEqual((row["body_preview"], row["body_source"]), ("첫 줄 & 둘째", "html"))
        rtf = (
            rb"{\rtf1\ansi\ansicpg949\deff0{\fonttbl{\f0\fcharset129 \'b1\'bc;}}\f0 " + "한글 본문".encode("cp949").replace(b"\\", b"\\\\")
            + rb"\par \u44032?\u45208? {\*\generator x}end}"
        )
        row = self.one(mail("rtf", props={(0x1009, BINARY): compress_rtf(rtf)}))
        self.assertEqual((row["body_preview"], row["body_source"]), ("한글 본문 가나 end", "rtf"))
        html_rtf = (
            rb"{\rtf1\ansi\ansicpg1252\fromhtml1 {\*\htmltag64 <p>}\htmlrtf {\b hidden\htmlrtf0 Shown{\*\htmltag72 </p>}"
            rb"{\*\htmltag84 <br>}\htmlrtf }\htmlrtf0 again}"
        )
        self.assertEqual(rtf_content(html_rtf), ("<p>Shown</p><br>again", True))

    def test_compressed_rtf_of_the_specification(self) -> None:
        # WHY: the bytes of the two examples in [MS-OXRTFCP] 4.1 and 4.2: a plain run and an overlapping reference.
        simple = bytes.fromhex("2d0000002b0000004c5a4675f1c5c7a703000a00726370673132354232 0af32068656c090020627705b06c647d0a800fa0".replace(" ", ""))
        crossing = bytes.fromhex("1a0000001c0000004c5a4675e2d44b5141000420 5758595a0d6e7d010eb0".replace(" ", ""))
        self.assertEqual(decompress(simple), (b"{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n", True))
        self.assertEqual(decompress(crossing), (b"{\\rtf1 WXYZWXYZWXYZWXYZWXYZ}", True))

    def test_an_embedded_mail_brings_its_own_attachments(self) -> None:
        inner = mail("안쪽", "안쪽 본문", attachments=[attached("안.txt", b"abc")])
        rows_of = mail("바깥", attachments=[attached_mail("전달", inner), attached("logo.png", b"\x89PNG", content_type="image/png")])
        builder = PstBuilder()
        builder.message(builder.folder(INBOX), rows_of)
        rows = self.rows(builder.build())
        message = self.of(rows, "email-message")[0]
        enclosed = message["attachments"][0]["enclosed_message"]
        self.assertEqual((enclosed["subject"], enclosed["body_preview"], enclosed["attachment_count"]), ("안쪽", "안쪽 본문", 1))
        attachments = {row["filename"]: row for row in self.of(rows, "email-attachment")}
        self.assertEqual(set(attachments), {"전달", "logo.png", "안.txt"})
        self.assertEqual((attachments["안.txt"]["enclosed_in"], attachments["안.txt"]["sha256"]), ("전달", hashlib.sha256(b"abc").hexdigest()))
        self.assertEqual(message["attachment_count"], 2)

    def test_a_reference_attachment_is_not_shown_as_a_file(self) -> None:
        item = Item({(0x3705, INT32): 7, (0x3707, STRING): "공유.xlsx", (0x370D, STRING): "https://files.example.test/x"})
        attachment = self.one(mail("링크", attachments=[item]), "email-attachment")
        self.assertEqual((attachment["attach_method"], attachment["not_stored"]), ("web-reference", True))
        self.assertEqual((attachment["reference_path"], attachment["sha256"]), ("https://files.example.test/x", ""))

    def test_appointments_contacts_and_lists(self) -> None:
        zone = "Korea Standard Time"
        definition = b"\x02\x01" + struct.pack("<HHH", 0, 2, len(zone)) + zone.encode("utf-16-le")
        start = filetime("2026-01-05T15:00:00")
        midnight = (dt_minutes("2026-01-06"), dt_minutes("2026-01-20"))
        weekly = struct.pack("<5HIII", 0x3004, 0x3004, 0x200B, 1, 0, 0, 2, 0) + struct.pack(
            "<I4I2II2I", 0b0100100, 0x2021, 3, 0, 2, *midnight, 0, midnight[0], dt_minutes("2026-03-31")
        )
        event = Item(
            {
                (0x001A, STRING): "IPM.Appointment",
                (0x0037, STRING): "워크숍",
                ((APPOINTMENT, 0x820D), TIME): start,
                ((APPOINTMENT, 0x820E), TIME): filetime("2026-01-06T15:00:00"),
                ((APPOINTMENT, 0x8215), BOOL): True,
                ((APPOINTMENT, 0x8208), STRING): "대회의실",
                ((APPOINTMENT, 0x825E), BINARY): definition,
                ((APPOINTMENT, 0x8216), BINARY): weekly,
            },
            recipients=[LEE],
        )
        row = self.one(event, "calendar-event")
        self.assertEqual((row["title"], row["start"], row["end"]), ("워크숍", "2026-01-06", "2026-01-07"))
        self.assertEqual((row["location"], row["timezone"], row["all_day"]), ("대회의실", zone, True))
        self.assertEqual(row["recurrence_rule"], "FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,FR;UNTIL=20260331")
        self.assertEqual([item["time"] for item in row["recurrence_exception_dates"]], ["2026-01-06", "2026-01-20"])
        self.assertEqual(row["attendees"], ["이영희 <lee@example.test>"])
        contact = Item(
            {
                (0x001A, STRING): "IPM.Contact",
                (0x3001, STRING): "이영희",
                (0x3A16, STRING): "예시상사",
                (0x3A1C, STRING): "010-0000-0000",
                ((ADDRESS, 0x8083), STRING): "lee@example.test",
            }
        )
        row = self.one(contact, "contact")
        self.assertEqual((row["display_name"], row["email"], row["phone"]), ("이영희", "lee@example.test", "010-0000-0000"))
        member = b"\0" * 22 + b"\x01\x80" + "박참조\0SMTP\0park@example.test\0".encode("utf-16-le")
        listed = Item({(0x001A, STRING): "IPM.DistList", (0x3001, STRING): "전체", ((ADDRESS, 0x8054), MV_BINARY): [member]})
        self.assertEqual(self.one(listed, "contact")["emails"], ["박참조 <park@example.test>"])


def dt_minutes(day: str) -> int:
    return filetime(f"{day}T00:00:00") // 600_000_000


class DamageTests(PstCase):
    """A damaged part loses only itself, is counted and is named."""

    def mailbox(self, layout=UNICODE) -> tuple[PstBuilder, int, list[int]]:
        builder = PstBuilder(layout)
        inbox = builder.folder(INBOX, builder.folder(TOP))
        nids = [builder.message(inbox, mail(f"메일 {n}", f"본문 {n}", recipients=[LEE])) for n in range(40)]
        return builder, inbox, nids

    @staticmethod
    def block_of(data: bytes, nid: int) -> tuple[int, int]:
        """``(offset, size with trailer and padding)`` of the data block of node ``nid``."""
        ndb = NodeDatabase(io.BytesIO(data), len(data), ProblemLog())
        entry = ndb._lookup(ndb._bbt, 0x80, ndb.node(nid).data_bid)
        return entry[1], -(-(entry[2] + 16) // 64) * 64

    def test_conflicting_contents_row_does_not_claim_or_delete_the_message(self) -> None:
        for listed in (True, False):
            with self.subTest(listed=listed):
                builder = PstBuilder()
                trash, inbox = builder.folder("Trash"), builder.folder("Inbox")
                nid = builder.message(inbox, mail("KEEP", "body"))
                builder._folders[trash][2].append(nid)
                if not listed:
                    builder._folders[inbox][2].remove(nid)
                rows = self.rows(builder.build())
                message, = self.of(rows, "email-message")
                self.assertEqual((message["subject"], message["deleted_state"]), ("KEEP", ""))
                if listed:
                    self.assertEqual(message["folder"], "Inbox")
                else:
                    self.assertNotIn(message["folder"], ("Trash", "Inbox"))
                self.assertEqual(rows[-1].details["damage_counts"], {"folder-parent-mismatch": 1})
                self.assertNotIn("folder_table_damaged", message)
                self.assertEqual(message.get("folder_parent_conflict"), None if listed else {
                    "listed_in_node_id": f"0x{trash:X}", "index_parent_node_id": f"0x{inbox:X}"})

    def test_contents_index_pointing_at_another_row_cannot_supply_item_properties(self) -> None:
        builder = PstBuilder()
        inbox = builder.folder("Inbox")
        first, second = [builder.message(inbox, mail(title, "needle", props={(0x0E08, INT32): size}))
                         for title, size in (("AAA", 111), ("BBB", 222))]
        build_index = builder._btree

        def swap(items, header, key_size, value_size, records):
            if records == [struct.pack("<II", first, 0), struct.pack("<II", second, 1)]:
                records = [struct.pack("<II", first, 1), records[1]]
            return build_index(items, header, key_size, value_size, records)

        with mock.patch.object(builder, "_btree", swap):
            self.write(builder.build())
        result = run_docs_search(self.root, ["needle"])
        self.assertEqual([(c["title"], c["size"]) for c in result["candidates"] if "::" in c["path"]],
                         [("AAA", 111), ("BBB", 222)])
        self.assertEqual(result["summary"]["mailboxes"]["damaged"][0]["counts"]["value-unreadable"], 1)

    def test_invalid_row_id_column_cannot_supply_metadata_for_a_readable_item(self) -> None:
        builder = PstBuilder()
        builder.listed_columns = [(0x67F2, INT64)]  # The table now describes the ID twice, with incompatible widths.
        nid = builder.message(builder.folder("Inbox"), mail("Keep", "needle", props={(0x0E08, INT32): 123}))
        builder._subjects[nid][0x0E08, INT32] = 999
        data = builder.build()
        rows = self.rows(data)
        [message] = self.of(rows, "email-message")
        self.assertEqual(message["subject"], "Keep")
        self.assertIn("value-unreadable", rows[-1].details["damage_counts"])
        [result] = run_docs_search(self.root, ["needle"])["results"]
        self.assertEqual((result["title"], result["size"]), ("Keep", 123))

    def test_listing_without_id_column_cannot_override_message_size(self) -> None:
        builder = PstBuilder()
        nid = builder.message(builder.folder("Inbox"), mail("Keep", "needle", props={(0x0E08, INT32): 123}))
        builder._subjects[nid][0x0E08, INT32] = 999
        heap = builder._heap

        def omit_id(client, items, root):
            if client == 0x7C and items[-1].startswith(struct.pack("<I", nid)):
                # Leave the ID bytes and the other columns intact but remove
                # the ID descriptor from this folder's contents table.
                header = bytearray(items[0])
                header[1] -= 1
                del header[22:30]
                items[0] = bytes(header)
            return heap(client, items, root)

        with mock.patch.object(builder, "_heap", omit_id):
            self.write(builder.build())
        result = run_docs_search(self.root, ["needle"])
        self.assertEqual([(r["title"], r["size"]) for r in result["results"]], [("Keep", 123)])
        self.assertEqual(result["summary"]["mailboxes"]["damaged"][0]["counts"]["value-unreadable"], 1)

    def test_missing_id_bit_cannot_hide_another_messages_matrix_row(self) -> None:
        builder = PstBuilder()
        folder = builder.folder("Inbox")
        first, second = [builder.message(folder, mail(title, "needle", props={(0x0E08, INT32): size}))
                         for title, size in (("first", 111), ("second", 222))]
        heap = builder._heap

        def overwrite(client, items, root):
            if client == 0x7C and items[-1].startswith(struct.pack("<I", first)):
                # Replace the first row with the second and clear its row ID presence bit.
                bits, size = struct.unpack_from("<HH", items[0], 6)
                matrix = bytearray(items[-1])
                self.assertEqual(struct.unpack_from("<I", matrix, size)[0], second)
                matrix[:size] = matrix[size:]
                matrix[bits] &= 0x7F
                items[-1] = bytes(matrix)
            return heap(client, items, root)

        with mock.patch.object(builder, "_heap", overwrite):
            self.write(builder.build())
        result = run_docs_search(self.root, ["needle"])
        self.assertEqual({c["title"]: c["size"] for c in result["candidates"] if "::" in c["path"]},
                         {"first": 111, "second": 222})
        self.assertEqual(result["summary"]["mailboxes"]["damaged"][0]["counts"]["value-unreadable"], 1)

    def test_unreadable_folder_uses_its_verified_hierarchy_name(self) -> None:
        builder, _, _ = self.mailbox()
        trash = builder.folder("Trash")
        builder.message(trash, mail("Discarded"))
        data = bytearray(builder.build())
        start, size = self.block_of(bytes(data), trash)
        data[start:start + size] = bytes(size)
        rows = self.of(self.rows(bytes(data)), "email-message")
        self.assertEqual(sum(r["folder"] == f"{TOP}/{INBOX}" for r in rows), 40)
        [discarded] = [r for r in rows if r["subject"] == "Discarded"]
        self.assertEqual((discarded["folder"], discarded["deleted_state"]), ("Trash", "deleted-folder"))
        self.assertEqual(discarded["folder_name_source"], "parent-hierarchy-table")

    def test_the_source_of_a_folder_name_is_kept_below_that_folder(self) -> None:
        builder, _, _ = self.mailbox()
        trash = builder.folder("Trash")
        builder.message(builder.folder("Child", trash), mail("InChild"))
        data = bytearray(builder.build())
        start, size = self.block_of(bytes(data), trash)
        data[start:start + size] = bytes(size)
        messages = self.of(self.rows(bytes(data)), "email-message")
        [child] = [r for r in messages if r["subject"] == "InChild"]
        self.assertEqual((child["folder"], child["deleted_state"], child["folder_name_source"]),
                         ("Trash/Child", "deleted-folder", "parent-hierarchy-table"))
        self.assertFalse([r for r in messages if r["folder"] == f"{TOP}/{INBOX}" and "folder_name_source" in r])

    def test_an_unreadable_item_of_a_deleted_folder_keeps_its_deleted_state(self) -> None:
        builder = PstBuilder()
        builder.listed_columns = [(0x001A, STRING)]
        trash = builder.folder("Trash")
        gone = builder.message(trash, mail("Gone"))
        data = bytearray(builder.build())
        start, size = self.block_of(bytes(data), gone)
        data[start:start + size] = b"\xaa" * size
        [listed] = self.of(self.rows(bytes(data)), "outlook-contents-table-entry")
        self.assertEqual((listed["subject"], listed["deleted_state"]), ("Gone", "deleted-folder"))
        self.assertEqual(listed["message_class"], "IPM.Note")

    def test_recovered_child_created_before_parent_keeps_folder_path(self) -> None:
        builder, inbox, nids = self.mailbox()
        child, trash = builder.folder("Child"), builder.folder("Trash")
        name, root, items = builder._folders[child]
        builder._children[root].remove(child)
        builder._children[root].remove(trash)
        builder._children[trash].append(child)
        builder._folders[child] = (name, trash, items)
        builder.message(child, mail("Recovered"))
        rows = self.of(self.rows(builder.build()), "email-message")
        self.assertEqual([r["folder"] for r in rows if r["node_id"] in {f"0x{n:X}" for n in nids}], [f"{TOP}/{INBOX}"] * len(nids))
        self.assertEqual([(r["folder"], r["deleted_state"]) for r in rows if r["subject"] == "Recovered"], [("Trash/Child", "deleted-folder")])

    def test_a_stale_hierarchy_row_cannot_move_a_child_to_trash(self) -> None:
        for linked in (True, False):
            with self.subTest(linked=linked):
                builder = PstBuilder()
                trash, inbox = builder.folder("Trash"), builder.folder("Inbox")
                child = builder.folder("Child", inbox)
                builder._children[trash].append(child)
                if not linked:
                    builder._children[inbox].remove(child)
                builder.message(child, mail("Keep"))
                rows = self.rows(builder.build())
                [message] = self.of(rows, "email-message")
                self.assertEqual((message["folder"], message["deleted_state"]), ("Inbox/Child", ""))
                self.assertEqual(rows[-1].details["damage_counts"], {"folder-parent-mismatch": 1})

    def test_orphan_requires_a_complete_listing_of_the_index_parent(self) -> None:
        builder = PstBuilder()
        folder = builder.folder("Incomplete")
        missing = builder.message(folder, mail("Unknown parent"), listed=False)
        data, subnodes, _ = builder._nodes[missing]
        builder._nodes[missing] = data, subnodes, 0x19002
        wrong = builder.folder("Not a message", folder)
        builder._subjects[wrong] = {}
        builder._folders[folder][2].append(wrong)
        builder.message(folder, mail("Bad index"), listed=False)
        builder.message(builder.folder("Intact"), mail("Unlisted"), listed=False)
        rows = self.rows(builder.build())
        messages = self.of(rows, "email-message")
        self.assertEqual({m["subject"] for m in messages if m.get("folder_table_damaged")}, {"Unknown parent", "Bad index"})
        self.assertEqual([m["subject"] for m in messages if m["deleted_state"]], ["Unlisted"])
        self.assertEqual(rows[-1].details["orphan_item_count"], 1)

    def test_a_folder_in_the_contents_table_does_not_make_a_message(self) -> None:
        builder, inbox, nids = self.mailbox()
        misplaced = builder.folder("subfolder", inbox)
        builder._subjects[misplaced] = {}
        builder._folders[inbox][2].append(misplaced)
        rows = self.rows(builder.build())
        messages = self.of(rows, "email-message")
        self.assertEqual({r["node_id"] for r in messages}, {f"0x{nid:X}" for nid in nids})
        self.assertIn(f"0x{misplaced:X}", str(rows[-1].details["damage_samples"]))

    def test_an_overwritten_block_loses_one_item(self) -> None:
        builder, _inbox, nids = self.mailbox()
        data = bytearray(builder.build())
        offset, size = self.block_of(bytes(data), nids[7])
        data[offset : offset + size] = b"\xaa" * size
        rows = self.rows(bytes(data))
        state = rows[-1].details
        self.assertEqual(len(self.of(rows, "email-message")), 39)
        self.assertEqual((state["status"], state["item_error_count"]), ("normalized", 1))
        self.assertEqual(state["damage_counts"], {"item-unreadable": 1})
        self.assertIn(f"{TOP}/{INBOX}/0x{nids[7]:X}", state["damage_samples"][0]["where"])
        self.assertIn("읽지 못한 항목 1", state["reason"])
        self.assertEqual({r["subject"] for r in self.of(rows, "email-message")}, {f"메일 {n}" for n in range(40) if n != 7})
        [listed] = self.of(rows, "outlook-contents-table-entry")
        self.assertEqual((listed["subject"], listed["node_id"], listed["folder"]), ("메일 7", f"0x{nids[7]:X}", f"{TOP}/{INBOX}"))
        self.assertNotIn("body_preview", listed)
        self.assertNotIn("attachments", listed)

    def test_a_changed_byte_is_reported_and_the_item_kept(self) -> None:
        builder, _inbox, nids = self.mailbox()
        data = bytearray(builder.build())
        offset, _size = self.block_of(bytes(data), nids[7])
        position = data.find(encode("메일 7".encode("utf-16-le"), PERMUTE, 0), offset)
        data[position] ^= 1
        rows = self.rows(bytes(data))
        self.assertEqual(len(self.of(rows, "email-message")), 40)
        changed = [row for row in self.of(rows, "email-message") if "read_problems" in row]
        self.assertEqual([row["node_id"] for row in changed], [f"0x{nids[7]:X}"])
        self.assertIn("체크섬 불일치", changed[0]["read_problems"][0])
        self.assertEqual(rows[-1].details["damage_counts"], {"block-crc": 1})

    def test_absent_contents_table_is_not_an_intact_empty_table(self) -> None:
        builder = PstBuilder()
        missing = builder.folder("missing")
        builder.message(missing, mail("unverified"))
        for n in range(5):
            folder = builder.folder(f"intact {n}")
            builder.message(folder, mail(f"orphan {n}"), listed=False)
        write_table = builder._folder_table
        with mock.patch.object(builder, "_folder_table", side_effect=lambda f, k, c, r: None if (f, k) == (missing, 0x0E) else write_table(f, k, c, r)):
            rows = self.rows(builder.build())
        messages = self.of(rows, "email-message")
        self.assertEqual({r["subject"] for r in messages if r["deleted_state"] == "orphan"}, {f"orphan {n}" for n in range(5)})
        self.assertEqual([r["subject"] for r in messages if r.get("folder_table_damaged")], ["unverified"])

    def test_items_of_a_damaged_folder_table_are_kept_and_not_called_orphans(self) -> None:
        builder, inbox, _nids = self.mailbox()
        builder.message(builder.folder("다른 폴더"), mail("숨은 메일"), listed=False)
        data = bytearray(builder.build())
        offset, size = self.block_of(bytes(data), inbox & ~0x1F | 0x0E)
        data[offset : offset + size] = b"\0" * size
        rows = self.rows(bytes(data))
        messages = self.of(rows, "email-message")
        self.assertEqual(len(messages), 41)
        self.assertEqual([row["subject"] for row in messages if row["deleted_state"] == "orphan"], ["숨은 메일"])
        self.assertEqual(sum(bool(row.get("folder_table_damaged")) for row in messages), 40)
        self.assertEqual(messages[0]["folder"], f"{TOP}/{INBOX}")
        state = rows[-1].details
        self.assertEqual((state["orphan_item_count"], state["damage_counts"]), (1, {"folder-unreadable": 1}))

    def test_a_damaged_index_page_loses_its_nodes_only(self) -> None:
        for layout in (UNICODE, OST_4K):
            builder, _inbox, _nids = self.mailbox(layout)
            data = bytearray(builder.build())
            ndb = NodeDatabase(io.BytesIO(bytes(data)), len(data), ProblemLog())
            level, _keys, entries = ndb._page(*ndb._nbt, 0x81)
            offset = entries[-1][2] if level else ndb._nbt[1]
            data[offset : offset + layout.page] = b"\0" * layout.page
            rows = self.rows(bytes(data))
            state = rows[-1].details
            with self.subTest(layout=layout.version):
                if level:
                    self.assertGreater(len(self.of(rows, "email-message")), 20)
                    self.assertGreater(state["item_error_count"], 0)
                self.assertGreaterEqual(state["damage_counts"]["page-unreadable"], 1)

    def test_loops_end(self) -> None:
        builder = PstBuilder(crypt=PLAIN)
        top = builder.folder(TOP)
        builder.folder("아래", top)
        builder._children[top].append(top)
        looped = builder.message(top, mail("고리", attachments=[attached("a.bin", b"x" * 20000)]))
        builder.message(top, mail("정상"))
        data = bytearray(builder.build())
        ndb = NodeDatabase(io.BytesIO(bytes(data)), len(data), ProblemLog())
        attachment = next(node for node in ndb.subnodes(ndb.node(looped).subnode_bid) if node.nid & 0x1F == 5)
        array = next(node.data_bid for node in ndb.subnodes(attachment.subnode_bid))
        offset = builder.block_offsets[array]
        struct.pack_into("<Q", data, offset + 8, array)
        rows = self.rows(bytes(data))
        self.assertEqual([row["subject"] for row in self.of(rows, "email-message")], ["고리", "정상"])
        broken = self.of(rows, "email-attachment")[0]
        self.assertTrue(broken["read_error"])
        self.assertEqual(broken["sha256"], "")
        counts = rows[-1].details["damage_counts"]
        self.assertEqual((counts["folder-unreadable"], counts["attachment-unreadable"]), (1, 1))

    def test_a_file_that_is_no_pst_keeps_its_string_inventory(self) -> None:
        self.write(b"!BDN" + b"\0" * 600 + b"Subject: remains\n")
        provider = EmailArtifactsProvider()
        rows = list(provider.collect(self.root))
        self.assertEqual([row.artifact_type for row in rows], ["email-container-inventory", "email-mailbox"])
        self.assertEqual(rows[0].details["status"], "blocked")
        self.assertIn("PST/OST 서명이 없음", provider.collection_notes[0])

    def test_a_cut_file_says_so(self) -> None:
        builder, _inbox, _nids = self.mailbox()
        data = builder.build()
        rows = self.rows(data[: len(data) // 2])
        state = rows[-1].details
        self.assertEqual(state["message_count"], 0)
        self.assertGreater(sum(state["damage_counts"].values()), 0)

    def test_the_item_limit_is_disclosed(self) -> None:
        builder, _inbox, _nids = self.mailbox()
        limits = [mock.patch.object(module, "EXPORT_ITEM_LIMIT", 10) for module in (native, containers, inventory)]
        with limits[0], limits[1], limits[2]:
            rows = self.rows(builder.build())
        self.assertEqual(len(self.of(rows, "email-message")), 10)
        self.assertEqual(self.of(rows, "collection-error")[0]["rows_read"], 10)
        self.assertTrue(rows[-1].details["export_truncated"])


class IntegrationTests(PstCase):
    def build(self) -> bytes:
        builder = PstBuilder()
        top = builder.folder(TOP)
        inner = mail("안쪽 메일", "겨울바다", attachments=[attached("안쪽.docx", docx("가을하늘"))])
        builder.message(
            builder.folder("보낸 편지함", top),
            mail(
                "견적 송부",
                "본문입니다",
                recipients=[LEE],
                attachments=[attached("계약.docx", docx("비밀유지 조항")), attached_mail("전달", inner), attached("a.png", b"\x89PNG")],
            ),
        )
        self.contact = builder.message(
            builder.folder("연락처", top), Item({(0x001A, STRING): "IPM.Contact", (0x3001, STRING): "이영희", (0x3A1C, STRING): "010-9999-0000"})
        )
        return builder.build()

    def test_document_size_and_time_of_messages_missing_from_the_folder_listing(self) -> None:
        builder = PstBuilder()
        folder = builder.folder("Inbox")
        cases = [(str(i), i, True) for i in range(1, 6)] + [("unlisted", 1234, False), ("zero", 0, False), ("unknown", None, False)]
        for subject, size, listed in cases:
            builder.message(folder, mail(subject, "needle", props={} if size is None else {(0x0E08, INT32): size}), listed=listed)
        self.write(builder.build())
        rows = {r["title"]: r for r in run_docs_search(self.root, ["needle"])["candidates"] if "::" in r["path"]}
        for subject, size, _ in cases:
            with self.subTest(subject=subject):
                self.assertEqual(rows[subject]["size"], size)
                self.assertTrue(rows[subject]["modified_at"].startswith("2026-01-05"))

    def test_partial_listing_preserves_item_size_and_modification_before_delivery(self) -> None:
        builder = PstBuilder()
        folder = builder.folder("Inbox")
        for number in range(10):
            item = mail(f"Item {number}", "needle", props={(0x0E08, INT32): number, (0x3008, TIME): "2026-02-01T00:00:00"})
            nid = builder.message(folder, item)
            del builder._subjects[nid][0x0E08, INT32]
            del builder._subjects[nid][0x3008, TIME]
        self.write(builder.build())
        result = run_docs_search(self.root, ["needle"])
        expected = {f"Item {n}": n for n in range(10)}
        self.assertEqual({row["title"]: row["size"] for row in result["results"]}, expected)
        self.assertEqual({row["modified_at"] for row in result["candidates"]}, {"2026-02-01T00:00:00+00:00"})

    def test_delivery_survives_when_neither_source_has_a_modification_time(self) -> None:
        builder = PstBuilder()
        item = mail("Only delivery", submitted="2026-02-05T10:00:00")
        del item.props[0x3008, TIME]
        builder.message(builder.folder("Inbox"), item, listed=False)
        self.write(builder.build())
        [candidate] = run_docs_search(self.root, ["delivery"])["candidates"]
        self.assertEqual(candidate["modified_at"], "2026-02-05T10:00:00+00:00")

    def test_text_of_items_and_attachments_is_searchable(self) -> None:
        self.write(self.build())
        payload = run_docs_search(self.root, ["비밀유지", "가을하늘", "010-9999", "겨울바다"])
        names = {row["path"].split("::")[1].rsplit("/", 1)[0]: row["matched_keywords"] for row in payload["results"]}
        self.assertEqual(names, {f"{TOP}/보낸 편지함": ["비밀유지", "가을하늘", "겨울바다"], f"{TOP}/연락처": ["010-9999"]})
        summary = payload["summary"]
        self.assertEqual((summary["mailboxes"]["mailbox_count"], summary["mailboxes"]["item_count"]), (1, 2))
        self.assertEqual((summary["attachments"]["count"], summary["attachments"]["indexed_count"]), (4, 3))
        self.assertEqual(payload["candidates"][0]["modified_at"], "2026-01-05T00:30:00+00:00")

    def test_a_mailbox_in_a_zip_is_read_like_a_file(self) -> None:
        data = self.build()
        with zipfile.ZipFile(self.root / "백업.zip", "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("메일/a.pst", data)
        rows = list(EmailArtifactsProvider().collect(self.root))
        alone = self.rows(data, "../a.pst")
        self.assertEqual([row.artifact_type for row in rows], [row.artifact_type for row in alone])
        message = rows[0]
        self.assertEqual(message.details["archive_entry_name"], "메일/a.pst")
        self.assertEqual(message.details["source_sha256"], hashlib.sha256(data).hexdigest())
        payload = run_docs_search(self.root, ["가을하늘"])
        self.assertEqual([row["path"] for row in payload["results"]], [message.path])
        self.assertTrue(message.path.endswith(f"a.pst::{message.details['export_item']}"))
        self.assertEqual(payload["summary"]["mailboxes"]["item_count"], 2)

    def test_search_hits_are_named_by_subject_and_attachment(self) -> None:
        body = "아래 파일을 봐 주세요\n[첨부: 계약.docx]\n단가표 문의"
        builder = PstBuilder()
        builder.message(builder.folder(TOP), mail("견적 송부", body, attachments=[attached("계약.docx", docx("비밀유지 조항"))]))
        self.write(builder.build())
        run_dir = self.root.parent / "out"
        self.assertEqual(main(["run", str(self.root), "--mode", "fraud", "--output-dir", str(run_dir)]), 0)
        summary = json.loads((run_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))
        build_search_index(run_dir, summary, run_id="r")
        index = run_dir / INDEX_FILE_NAME

        def document_hits(keyword: str) -> list[tuple[str, str | None]]:
            """The first document of the output scan, of the case database and of the search index."""
            stored = [
                run_unified_search(summary, [keyword], sources=["documents"], use_case_db=use_case_db)["matches"][0]
                for use_case_db in (False, True)
            ]
            query = QueryRequest(q=keyword)
            rows = run_query(index, index_meta(index) or {}, query, budget=Budget(15))["rows"]
            row = next(row for row in rows if row["collection"] == "docs")
            return [*((hit["title"], hit["metadata"].get("matched_attachment")) for hit in stored), (row["title"], row["matched_attachment"])]

        for keyword, attachment in (("비밀유지", "계약.docx"), ("단가표", None)):
            self.assertEqual(document_hits(keyword), [("견적 송부", attachment)] * 3)

    def test_an_unreadable_mailbox_is_still_a_document_and_a_warning(self) -> None:
        self.write(b"!BDN" + b"\0" * 600 + b"leftover words")
        payload = run_docs_search(self.root, ["leftover"])
        self.assertEqual([Path(row["path"]).name for row in payload["results"]], ["a.pst"])
        self.assertEqual(payload["summary"]["mailboxes"]["unreadable_count"], 1)

    def test_run_shows_the_mail_everywhere_without_an_external_tool(self) -> None:
        path = self.write(self.build())
        output = self.root.parent / "out"
        self.assertEqual(main(["run", str(self.root), "--mode", "fraud", "--output-dir", str(output)]), 0)
        rows = [json.loads(line) for line in (output / "artifacts" / "rapidtriage-artifacts-email.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual([row["artifact_type"] for row in rows].count("email-attachment"), 4)
        timeline = json.loads((output / "rapidtriage-timeline.json").read_text(encoding="utf-8"))
        sent = [event for event in timeline["events"] if event["event_type"] == "artifact-email-message-sent"]
        self.assertEqual([event["timestamp"] for event in sent], ["2026-01-05T00:30:00+00:00"])
        self.assertTrue(sent[0]["path"].startswith(f"{path}::"))
        report = (output / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        self.assertIn("Outlook 메일함(PST·OST) 1개에서 메일·일정·연락처 2개를 읽어 문서 후보에 넣었습니다.", report)

    def test_file_routes_serve_a_mailbox_item(self) -> None:
        from fastapi.testclient import TestClient

        from rapidtriage.api.app import create_app
        from rapidtriage.core.jobs import RunJobStore

        self.write(self.build())
        with zipfile.ZipFile(self.root / "백업.zip", "w") as archive:
            archive.write(self.root / "a.pst", "메일/a.pst")
        run_dir = self.root.parent / "run"
        run_dir.mkdir()
        summary = run_dir / "rapidtriage-run-summary.json"
        source = {"type": "folder", "source_path": str(self.root), "analysis_root": str(self.root)}
        fields = {"profile_version": "rapidtriage-run-summary-v1", "mode": "fraud", "root": str(self.root), "output_dir": str(run_dir)}
        summary.write_text(json.dumps({**fields, "source": source, "outputs": {"summary": str(summary)}}), encoding="utf-8")
        store = RunJobStore()
        run = store.import_completed_run(run_dir).run_id
        client = TestClient(create_app(store, auth_token="t"), headers={"X-RapidTriage-Token": "t"})
        rows = self.of(list(collect_outlook_container(self.root / "a.pst", environ={})), "email-message")

        def get(route: str, item: str, **params: object):
            return client.get(f"/api/runs/{run}/{route}", params={"path": item, **params})

        for mailbox in ("a.pst", "백업.zip::메일/a.pst"):
            path = f"{mailbox}::{rows[0]['export_item']}"
            with self.subTest(mailbox=mailbox):
                preview = get("source-preview", path).json()
                self.assertEqual((preview["preview_type"], preview["email"]["messages"][0]["subject"]), ("email", "견적 송부"))
                self.assertEqual(Path(preview["container_path"]).name, mailbox.partition("::")[0])
                served = get("source-file", path)
                self.assertEqual((served.status_code, served.headers["content-type"]), (200, "message/rfc822"))
                package = get("source-email-attachment", path, message_index=1, attachment_index=1).json()
                self.assertEqual(package["hashes"]["sha256"], rows[0]["attachments"][0]["sha256"])
                self.assertTrue(get("source-search", path, keyword="본문입니다").json()["matches"])
                read = run_source_read(summary, path)
                self.assertIn("비밀유지", read["preview"]["text"])
        self.assertEqual(get("source-preview", "a.pst::x/0x99").status_code, 422)

    def test_the_console_opens_one_item_as_a_mail(self) -> None:
        from fastapi import HTTPException

        from rapidtriage.api.app import mailbox_items
        from rapidtriage.api.app.runops import build_source_preview

        path = self.write(self.build())
        message = self.of(list(collect_outlook_container(path, environ={})), "email-message")[0]
        with mock.patch.object(mailbox_items, "SHOWN_ATTACHMENT_BYTES", 100):
            held = mailbox_items.mailbox_item_file(path, message["export_item"])
        payload = mailbox_items.describe_mailbox_item(build_source_preview("run-1", held), held)
        self.assertEqual((payload["preview_type"], payload["container_path"]), ("email", str(path)))
        shown = payload["email"]["messages"][0]
        self.assertEqual((shown["subject"], shown["to"]), ("견적 송부", "이영희 <lee@example.test>"))
        contract = message["attachments"][0]
        self.assertEqual((shown["attachments"][0]["size"], shown["attachments"][0]["sha256"]), (contract["size"], contract["sha256"]))
        with mock.patch.object(mailbox_items, "SHOWN_ATTACHMENT_BYTES", 100):
            self.assertEqual(mailbox_items.citable_attachment(held, 1)["sha256"], contract["sha256"])
        self.assertIsNone(mailbox_items.citable_attachment(held, 3))
        card = build_source_preview("run-1", mailbox_items.mailbox_item_file(path, f"x/0x{self.contact:X}"))
        self.assertIn("010-9999-0000", card["email"]["messages"][0]["body_preview"])
        with self.assertRaises(HTTPException):
            mailbox_items.mailbox_item_file(path, "x/0x99")


if __name__ == "__main__":
    unittest.main()
