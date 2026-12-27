"""Mail parser defects from the hunt6 review: Thunderbird folder failures, bounded mbox reads, PST appointment
attachments and conversation threads.

[MS-OXOMSG] 2.2.1.3: PidTagConversationIndex is a 22-byte header block shared by a conversation plus a 5-byte child
block per reply; Outlook writes the same bytes, base64, as the ``Thread-Index`` header.
"""

from __future__ import annotations

import base64
import sqlite3
import tempfile
import tracemalloc
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.email_clients import provider as clients
from rapidtriage.artifacts.email_clients.mail_stores import iter_mbox_messages
from rapidtriage.artifacts.email_clients.provider import EmailClientsProvider
from rapidtriage.artifacts.email_pst import collect_outlook_container
from rapidtriage.artifacts.email_pst.pffexport import pffexport_message
from rapidtriage.artifacts.email_pst.readpst import normalize_readpst_tree
from tests.pst_builder import (
    APPOINTMENT,
    BINARY,
    STRING,
    TIME,
    Item,
    PstBuilder,
    attached,
    filetime,
    mail,
)

HEADER = bytes([1]) + bytes.fromhex("01dc7e1a2b") + bytes(range(16))
REPLY = HEADER + bytes.fromhex("0000a1b2c3")


def tb_message(subject: str, message_id: str) -> bytes:
    return (f"From - Mon Jan 15 10:30:00 2024\nX-Mozilla-Status: 0001\nMessage-ID: <{message_id}>\nFrom: a@a.com\n"
            f"Subject: {subject}\nDate: Mon, 15 Jan 2024 10:30:00 +0000\n\nbody\n\n").encode()


class MailParserHunt6Tests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()

    def test_a_thunderbird_folder_failure_keeps_rows_so_far_and_gloda_shows_the_rest(self) -> None:
        profile = self.root / "Users/kim/AppData/Roaming/Thunderbird/Profiles/x.default"
        store = profile / "Mail" / "Local Folders"
        store.mkdir(parents=True)
        (store / "Inbox").write_bytes(b"".join(tb_message(subject, f"{subject}@a") for subject in ("one", "bad", "three", "four")))
        (store / "Inbox.msf").touch()
        with sqlite3.connect(profile / "global-messages-db.sqlite") as connection:
            connection.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, headerMessageID, date, deleted)")
            connection.executemany("INSERT INTO messages VALUES (?, ?, 0, 0)",
                                   [(number, f"{subject}@a") for number, subject in enumerate(("one", "bad", "three", "four"), 1)])
        connection.close()
        real_reader, real_message = clients.iter_mbox_messages, clients.mbox_message

        def failing_reader(path: Path, **options: object):
            for number, item in enumerate(real_reader(path, **options)):
                if number == 3:
                    raise OSError(5, "Input/output error")
                yield item

        def picky_message(parsed, **options):  # type: ignore[no-untyped-def]
            if str(parsed["Subject"]) == "bad":
                raise ValueError("damaged Content-Type")
            return real_message(parsed, **options)

        with patch.object(clients, "iter_mbox_messages", failing_reader), patch.object(clients, "mbox_message", picky_message):
            rows = list(EmailClientsProvider().collect(self.root))
        parsed = [row.details for row in rows if row.artifact_type == "email-message" and row.details["source_format"] == "thunderbird-mbox"]
        self.assertEqual([(row["subject"], row["source_sha256_status"]) for row in parsed],
                         [("one", "not-computed-partial-read"), ("three", "not-computed-partial-read")])
        errors = [row.details for row in rows if row.artifact_type == "email-client-parse-error"]
        self.assertEqual([(row["error_type"], row.get("source_index")) for row in errors], [("ValueError", 1), ("OSError", None)])
        index_only = [row.details["message_id"] for row in rows if row.details.get("source_format") == "thunderbird-gloda"]
        self.assertEqual(index_only, ["bad@a", "four@a"])

    def test_a_newline_free_run_in_a_thunderbird_mbox_is_read_in_bounded_pieces(self) -> None:
        path = self.root / "Inbox"
        path.write_bytes(b"From - x\nSubject: a\n\n" + b"\0" * (16 * 1024 * 1024) + b"\nFrom - y\nSubject: b\n\nz\n")
        tracemalloc.start()
        try:
            messages = list(iter_mbox_messages(path, read_limit=1024))
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertEqual([(offset, truncated) for offset, _, truncated in messages], [(0, True)])
        self.assertLess(peak, 2 * 1024 * 1024)

    def test_an_appointment_attachment_has_the_start_and_the_deleted_folder_state(self) -> None:
        builder = PstBuilder()
        event = Item(
            {
                (0x001A, STRING): "IPM.Appointment",
                (0x0037, STRING): "워크숍",
                ((APPOINTMENT, 0x820D), TIME): filetime("2026-01-05T01:00:00"),
                ((APPOINTMENT, 0x820E), TIME): filetime("2026-01-05T02:00:00"),
            },
            attachments=[attached("안건.txt", b"agenda")],
        )
        builder.message(builder.folder("Deleted Items"), event)
        path = self.root / "a.pst"
        path.write_bytes(builder.build())
        rows = list(collect_outlook_container(path, environ={}))
        (calendar,) = (row.details for row in rows if row.artifact_type == "calendar-event")
        (attachment,) = (row.details for row in rows if row.artifact_type == "email-attachment")
        self.assertEqual((calendar["start"], calendar["deleted_state"]), ("2026-01-05T01:00:00Z", "deleted-folder"))
        self.assertEqual((attachment["message_date"], attachment["deleted_state"]), ("2026-01-05T01:00:00Z", "deleted-folder"))

    def test_messages_of_one_conversation_share_the_thread_id_in_every_reader(self) -> None:
        builder = PstBuilder()
        inbox = builder.folder("Inbox")
        for subject, index in (("원본", HEADER), ("RE: 원본", REPLY)):
            builder.message(inbox, mail(subject, props={(0x0071, BINARY): index}))
        path = self.root / "a.pst"
        path.write_bytes(builder.build())
        native = [row.details for row in collect_outlook_container(path, environ={}) if row.artifact_type == "email-message"]
        export = self.root / "readpst"
        export.mkdir()
        (export / "mbox").write_bytes(b"".join(
            f"From x\nSubject: {subject}\nThread-Index: {base64.b64encode(index).decode()}\n\nbody\n\n".encode()
            for subject, index in (("one", HEADER), ("two", REPLY))
        ))
        readpst = [row.details for row in normalize_readpst_tree(export, base={"source_path": str(export)})[0]]
        expected = [(HEADER.hex(), HEADER.hex()), (HEADER.hex(), REPLY.hex())]
        self.assertEqual([(row["thread_id"], row["conversation_index"]) for row in native], expected)
        self.assertEqual([(row["thread_id"], row["conversation_index"]) for row in readpst], expected)
        pff = []
        for number, children in enumerate(("", "\nChild block: 1\n\tFiletime:\tJan 05, 2026 01:00:00 UTC\n")):
            item_dir = self.root / f"Message{number:05d}"
            item_dir.mkdir()
            (item_dir / "ConversationIndex.txt").write_text(
                "Conversation index:\nHeader block:\n\tFiletime:\tJan 05, 2026 00:30:00 UTC\n\tGUID:\t\t00010203-0405\n" + children,
                encoding="utf-8")
            pff.append(pffexport_message(item_dir, folder="", deleted=""))
        self.assertEqual(pff[0]["thread_id"], pff[1]["thread_id"])
        self.assertNotEqual(pff[0]["conversation_index"], pff[1]["conversation_index"])


if __name__ == "__main__":
    unittest.main()
