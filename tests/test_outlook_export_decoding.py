"""Rows read from pffexport and readpst output folders: people, times, read state, attachments and folders.

pffexport labels follow libyal/libpff ``pfftools/export_handle.c`` (``Recipients.txt``: "Display name",
"Recipient display name", "Email address", "Address type", "Recipient type", one blank line per recipient)."""

from __future__ import annotations

import hashlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.email_pst import (
    collect_outlook_container,
    normalize_pffexport_tree,
    normalize_readpst_tree,
    pffexport,
)
from tests.email_pst_fixtures import PST_HEADER, write_item

BASE = {"source_path": "mailbox.pst"}
TOOLS_ON = {"RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS": "1"}


def recipient(name: str, address: str, kind: str) -> str:
    return f"Display name:\t\t{name}\nRecipient display name:\t{name}\nEmail address:\t\t{address}\nAddress type:\t\tSMTP\nRecipient type:\t\t{kind}\n\n"


class Rows:
    def __init__(self, records: list) -> None:
        self.records = records

    def of(self, kind: str) -> list[dict]:
        return [record.details for record in self.records if record.artifact_type == kind]


class PffexportTests(unittest.TestCase):
    def normalise(self, items: dict[str, tuple[dict, dict]]) -> tuple[Rows, dict[str, int]]:
        with tempfile.TemporaryDirectory() as tmp:
            for name, (files, attachments) in items.items():
                write_item(Path(tmp) / name, files, attachments)
            records, counts = normalize_pffexport_tree(Path(tmp), base=BASE)
        return Rows(records), counts

    def message(self, headers: str, **files: str | bytes) -> dict:
        rows, _counts = self.normalise({"m.export/Inbox/Message00001": ({"OutlookHeaders.txt": headers, **{f"{name}.txt": body for name, body in files.items()}}, {})})
        return rows.of("email-message")[0]

    def test_recipients_keep_their_own_address_and_kind(self) -> None:
        """Recipient type words of pffexport; numbers are PidTagRecipientType ([MS-OXCMSG] 2.2.3.1.2: 1 To, 2 Cc, 3 Bcc)."""
        found = self.message(
            "Subject:\t\tplan\n",
            Recipients=recipient("Kim", "kim@example.com", "To")
            + recipient("Lee", "lee@example.com", "CC")
            + recipient("Park", "park@example.com", "BCC")
            + recipient("Choi", "choi@example.com", "1")
            + recipient("Han", "han@example.com", "2")
            + recipient("Seo", "seo@example.com", "3")
            + recipient("only@example.com", "only@example.com", "To"),
        )
        self.assertEqual(found["to"], "Kim <kim@example.com>, Choi <choi@example.com>, only@example.com")
        self.assertEqual(found["cc"], "Lee <lee@example.com>, Han <han@example.com>")
        self.assertEqual(found["bcc"], "Park <park@example.com>, Seo <seo@example.com>")

    def test_originator_is_the_sender_not_a_recipient(self) -> None:
        """libpff ``export_handle_export_recipient_type_to_item_file``: type 0 (MAPI_ORIG) is written "Originator"."""
        for kind in ("Originator", "0"):
            with self.subTest(kind=kind):
                people = recipient("Me", "me@example.com", kind) + recipient("You", "you@example.com", "To")
                found = self.message("Subject:\tx\n", Recipients=people)
                self.assertEqual((found["from"], found["to"]), ("Me <me@example.com>", "You <you@example.com>"))
                self.assertEqual(self.message("Subject:\tx\nSender name:\tAlice\n", Recipients=people)["from"], "Alice")
                rows, _counts = self.normalise({"m.export/Calendar/Meeting00001": ({"Meeting.txt": "Subject:\tx\n", "Recipients.txt": people}, {})})
                event = rows.of("calendar-event")[0]
                self.assertEqual((event["organizer"], event["attendees"]), ("Me <me@example.com>", ["You <you@example.com>"]))

    def test_separator_characters_inside_a_value_start_no_new_field(self) -> None:
        """pffexport ends a line with CR LF or LF only; the value itself is written as stored in the mailbox."""
        for char in "\u2028\u2029\x85\x0b\x0c\x1c":
            with self.subTest(char=ascii(char)):
                found = self.message(
                    f"Client submit time:\tMar 05, 2024 10:00:00 UTC\nSubject:\tHi{char}Client submit time:\tJan 01, 2020 00:00:00 UTC\nSender name:\tAlice\n"
                )
                self.assertEqual((found["date"], found["from"]), ("2024-03-05T10:00:00Z", "Alice"))
                self.assertTrue(found["subject"].startswith("Hi"))

    def test_read_state_is_the_lowest_message_flag(self) -> None:
        """[MS-OXCMSG] 2.2.1.6 PidTagMessageFlags: mfRead 0x00000001; 0x10 (attachment) and 0x04 (submitted) are not read."""
        for flags, expected in (
            ("0x00000001 (Read)", "읽음"),
            ("0x00000011 (Read, Has attachments)", "읽음"),
            ("0x00000014 (Unread, Submitted, Has attachments)", "읽지 않음"),
            ("Unread", "읽지 않음"),
            ("Read", "읽음"),
        ):
            with self.subTest(flags=flags):
                self.assertEqual(self.message(f"Subject:\tx\nFlags:\t\t{flags}\n")["read_state"], expected)
        self.assertEqual(self.message("Subject:\tx\n")["read_state"], "")

    def test_message_time_prefers_submit_then_delivery_then_the_date_header(self) -> None:
        submit, delivery = "Client submit time:\tMar 05, 2024 10:00:00.500000000 UTC\n", "Delivery time:\tMar 05, 2024 10:00:09 UTC\n"
        header = "Date: Tue, 05 Mar 2024 18:59:58 +0900\n"
        for headers, expected in (
            (submit + delivery, "2024-03-05T10:00:00.500000Z"),
            ("Client submit time:\tNot set\n" + delivery, "2024-03-05T10:00:09Z"),
            ("Subject:\tx\n", "2024-03-05T09:59:58Z"),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(self.message(headers, InternetHeaders=header)["date"], expected)

    def test_exchange_sender_without_an_smtp_address_keeps_the_distinguished_name(self) -> None:
        """[MS-OXOABK] X.500 DN: it is the sender address, never presented as an SMTP address."""
        name = "/O=EXAMPLE/OU=EXCHANGE/CN=RECIPIENTS/CN=ALICE"
        found = self.message(f"Sender name:\tAlice\nSender email address:\t{name}\nSubject:\tx\n")
        self.assertEqual((found["from"], found["address_type"]), (f"Alice <{name}>", "EX"))
        self.assertEqual((found["sender_smtp_address"], found["sender_x500_address"]), ("", name))

    def test_attachment_rows_carry_hash_size_and_parent_message(self) -> None:
        payload = b"%PDF-1.7 synthetic"
        rows, counts = self.normalise(
            {
                "m.export/Inbox/Message00001": ({"OutlookHeaders.txt": "Subject:\tfirst\n"}, {"b.pdf": payload, "IMAGE001.PNG": b"png", "empty.txt": b""}),
                "m.export/Inbox/Message00002": ({"OutlookHeaders.txt": "Subject:\tsecond\n"}, {}),
            }
        )
        files = {row["filename"]: row for row in rows.of("email-attachment")}
        self.assertEqual(set(files), {"b.pdf", "IMAGE001.PNG", "empty.txt"})
        self.assertEqual((files["b.pdf"]["size"], files["b.pdf"]["sha256"]), (len(payload), hashlib.sha256(payload).hexdigest()))
        self.assertEqual({row["message_subject"] for row in files.values()}, {"first"})
        self.assertTrue(files["IMAGE001.PNG"]["inline"])
        first, second = rows.of("email-message")
        self.assertEqual((first["attachment_count"], first["inline_attachment_count"]), (2, 1))
        self.assertEqual(second["attachment_count"], 0)
        self.assertEqual((counts["messages"], counts["attachments"]), (2, 3))

    def test_attached_outlook_items_are_entries_of_their_message(self) -> None:
        """libpff ``export_handle_export_attachment_item``: an attached item becomes the folder
        ``Attachments/Attachment%05d`` with one item folder inside; an item the store lacks leaves it empty."""
        inner = {"OutlookHeaders.txt": "Subject:\tenclosed\nClient submit time:\tMar 04, 2024 01:00:00 UTC\n", "Message.txt": "inner body"}
        with tempfile.TemporaryDirectory() as tmp:
            message = write_item(Path(tmp) / "m.export/Sent Items/Message00001", {"OutlookHeaders.txt": "Subject:\touter\n", "Message.txt": "outer body"}, {"a.txt": b"file"})
            nested = write_item(message / "Attachments/Attachment00001/Message00001", inner, {"deep.pdf": b"%PDF"})
            write_item(nested / "Attachments/Attachment00002/Contact00001", {"Contact.txt": "Given name:\tBob\n"})
            write_item(message / "Attachments/Attachment00003/Appointment00001", {"Appointment.txt": "Subject:\tWeekly\n"})
            write_item(message / "Attachments/Attachment00004/Task00001", {"Task.txt": "Subject:\tx\n"})
            (message / "Attachments/Attachment00005").mkdir()
            records, counts = normalize_pffexport_tree(Path(tmp), base=BASE)
        rows = Rows(records)
        outer = rows.of("email-message")
        self.assertEqual([(row["subject"], row["body_preview"], row["attachment_count"]) for row in outer], [("outer", "outer body", 5)])
        files = {row["filename"]: row for row in rows.of("email-attachment")}
        self.assertEqual(list(files), ["a.txt", "Attachment00001", "Attachment00003", "Attachment00004", "Attachment00005"])
        enclosed = files["Attachment00001"]
        self.assertEqual((enclosed["message_subject"], enclosed["size"], enclosed["sha256"]), ("outer", None, ""))
        found = enclosed["enclosed_message"]
        self.assertEqual((found["subject"], found["date"], found["body_preview"]), ("enclosed", "2024-03-04T01:00:00Z", "inner body"))
        deep, contact = sorted(found["attachments"], key=lambda item: item["filename"], reverse=True)
        self.assertEqual((deep["filename"], deep["sha256"]), ("deep.pdf", hashlib.sha256(b"%PDF").hexdigest()))
        self.assertEqual(contact["enclosed_contact"]["display_name"], "Bob")
        self.assertEqual(files["Attachment00003"]["enclosed_event"]["summary"], "Weekly")
        self.assertEqual((files["Attachment00004"]["enclosed_item_kind"], files["Attachment00004"]["enclosed_item_status"]), ("task", "not-read"))
        self.assertEqual(files["Attachment00005"]["enclosed_item_status"], "missing")
        self.assertEqual((counts["messages"], counts["attachments"], counts["errors"]), (1, 5, 0))

    def test_nesting_of_attached_messages_is_bounded(self) -> None:
        with mock.patch.object(pffexport, "MAX_ENCLOSED_ITEM_DEPTH", 1), tempfile.TemporaryDirectory() as tmp:
            item = Path(tmp) / "m.export/Inbox/Message00001"
            for name in ("one", "two", "three"):
                write_item(item, {"OutlookHeaders.txt": f"Subject:\t{name}\n"})
                item = item / "Attachments/Attachment00001/Message00001"
            records, _counts = normalize_pffexport_tree(Path(tmp), base=BASE)
        entry = Rows(records).of("email-message")[0]["attachments"][0]
        self.assertEqual(entry["enclosed_message"]["subject"], "two")
        inner = entry["enclosed_message"]["attachments"][0]
        self.assertEqual((inner["enclosed_item_kind"], inner["enclosed_item_status"]), ("message", "depth-limited"))
        self.assertNotIn("enclosed_message", inner)

    def test_orphan_and_recovered_trees_are_not_reported_as_live_mail(self) -> None:
        rows, _counts = self.normalise(
            {
                f"{tree}/Message00001": ({"OutlookHeaders.txt": f"Subject:\t{tree}\n"}, {})
                for tree in ("m.export/Inbox", "m.export/Deleted Items", "m.orphans", "m.recovered")
            }
        )
        states = {row["subject"]: row["deleted_state"] for row in rows.of("email-message")}
        self.assertEqual(states, {"m.export/Inbox": "", "m.export/Deleted Items": "deleted-folder", "m.orphans": "orphan", "m.recovered": "recovered"})

    def test_appointment_and_meeting_fields(self) -> None:
        rows, counts = self.normalise(
            {
                "m.export/Calendar/Appointment00001": (
                    {
                        "OutlookHeaders.txt": "Subject:\tWeekly\nClient submit time:\tMar 01, 2024 00:00:00 UTC\nSender name:\tAlice\n",
                        "Appointment.txt": "Start time:\tMar 07, 2024 01:00:00 UTC\nEnd time:\tMar 07, 2024 02:30:00 UTC\nDuration:\t90\nRecurrence pattern:\tevery Thursday\n",
                        "Recipients.txt": recipient("Bob", "bob@example.com", "To") + recipient("Room", "room@example.com", "CC"),
                    },
                    {},
                ),
                "m.export/Calendar/Meeting00002": ({"Meeting.txt": "Start date:\tMar 08, 2024 05:00:00 UTC\nLocation:\t\tHall\n"}, {}),
                "m.export/Tasks/Task00003": ({"Task.txt": "Start date:\tMar 08, 2024 05:00:00 UTC\n"}, {}),
            }
        )
        weekly, meeting = rows.of("calendar-event")
        self.assertEqual((weekly["title"], weekly["start"], weekly["end"]), ("Weekly", "2024-03-07T01:00:00Z", "2024-03-07T02:30:00Z"))
        self.assertEqual((weekly["duration"], weekly["recurrence_rule"], weekly["organizer"]), ("90", "every Thursday", "Alice"))
        self.assertEqual(weekly["attendees"], ["Bob <bob@example.com>", "Room <room@example.com>"])
        self.assertEqual((meeting["start"], meeting["location"]), ("2024-03-08T05:00:00Z", "Hall"))
        self.assertEqual((counts["events"], counts["messages"], counts["skipped"]), (2, 0, 1))

    def test_name_prefix_of_a_contact_is_not_the_job_title(self) -> None:
        """pffexport writes "Title" from property 0x3A45 (PidTagDisplayNamePrefix, "Dr.") and "Job title" from
        0x3A17 (PidTagTitle)."""
        for job, expected in (("Job title:\tManager\n", "Manager"), ("", "")):
            with self.subTest(job=job):
                rows, _counts = self.normalise({"m.export/Contacts/Contact00001": ({"Contact.txt": f"File under:\tKim\nTitle:\tDr.\n{job}"}, {})})
                found = rows.of("contact")[0]
                self.assertEqual((found["title"], found["name_prefix"]), (expected, "Dr."))

    def test_contact_without_a_file_under_name(self) -> None:
        rows, _counts = self.normalise(
            {
                "m.export/Contacts/Contact00001": (
                    {
                        "Contact.txt": "Given name:\tBob\nSurname:\tLee\nHome phone number:\t+82-2-555-0100\nMobile phone number:\tnone\n"
                        "Company name:\tExample\nJob title:\tManager\nEmail address 1:\tnot an address\nEmail address 2:\tbob@example.com\n"
                    },
                    {},
                )
            }
        )
        found = rows.of("contact")[0]
        self.assertEqual((found["display_name"], found["organization"], found["title"]), ("Lee Bob", "Example", "Manager"))
        self.assertEqual((found["phones"], found["emails"]), (["+82-2-555-0100"], ["bob@example.com"]))


class ReadpstTests(unittest.TestCase):
    def normalise(self, files: dict[str, bytes]) -> tuple[Rows, dict[str, int]]:
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in files.items():
                path = Path(tmp) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            records, counts = normalize_readpst_tree(Path(tmp), base=BASE)
        return Rows(records), counts

    def test_mbox_messages_do_not_share_attachments_bodies_or_state(self) -> None:
        """RFC 4155: a ``From `` line at a line start separates messages; ``>From `` in a body does not.

        KS X 1001 code table: B0E8 계, BEE0 약, BCAD 서 (base64 ``sOi+4Lyt``)."""
        first = (
            b"From a@example.com Mon Mar  4 01:02:03 2024\r\nFrom: a@example.com\r\nSubject: =?ks_c_5601-1987?B?sOi+4A==?=\r\n"
            b"Date: Mon, 04 Mar 2024 10:02:03 +0900\r\nStatus: RO\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n"
            b"--XX\r\nContent-Type: text/plain; charset=euc-kr\r\nContent-Transfer-Encoding: base64\r\n\r\nsOi+4Lyt\r\n"
            b"--XX\r\nContent-Type: application/zip; name=a.zip\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\nUEsDBA==\r\n--XX--\r\n\r\n"
        )
        second = b"From b@example.com Tue Mar  5 01:02:03 2024\r\nFrom: b@example.com\r\nSubject: second\r\nStatus: O\r\n\r\nSee below\r\n>From here on\r\nend\r\n"
        rows, counts = self.normalise({"Personal/Deleted Items/mbox": first + second})
        one, two = rows.of("email-message")
        self.assertEqual((one["subject"], one["body_preview"], one["date"]), ("계약", "계약서", "2024-03-04T01:02:03Z"))
        self.assertEqual((two["subject"], two["body_preview"]), ("second", "See below >From here on end"))
        self.assertEqual((one["read_state"], two["read_state"]), ("읽음", "읽지 않음"))
        self.assertEqual((one["attachment_count"], two["attachment_count"]), (1, 0))
        self.assertEqual({one["deleted_state"], two["deleted_state"]}, {"deleted-folder"})
        attachment = rows.of("email-attachment")[0]
        self.assertEqual((attachment["filename"], attachment["size"]), ("a.zip", 4))
        self.assertEqual(attachment["sha256"], hashlib.sha256(b"PK\x03\x04").hexdigest())
        self.assertEqual([one["export_item"], two["export_item"]], ["Personal/Deleted Items/mbox#1", "Personal/Deleted Items/mbox#2"])
        self.assertEqual((counts["messages"], counts["attachments"]), (2, 1))

    def test_eml_file_is_one_message_even_with_a_from_line_in_its_body(self) -> None:
        rows, counts = self.normalise({"Inbox/1.eml": b"From: a@example.com\nSubject: one\n\nquote:\nFrom the desk of B\nlast line\n", "Inbox/notes.bin": b"x"})
        self.assertEqual([row["body_preview"] for row in rows.of("email-message")], ["quote: From the desk of B last line"])
        self.assertEqual((counts["messages"], counts["skipped"]), (1, 1))

    def test_calendar_and_contact_files_keep_folder_and_errors(self) -> None:
        rows, counts = self.normalise(
            {
                "Me/Calendar/calendar": b"BEGIN:VEVENT\nSUMMARY:kept\nDTSTART:20240305T010000Z\nEND:VEVENT\nBEGIN:VEVENT\nSUMMARY:cut\n",
                "Me/Contacts/contacts": b"BEGIN:VCARD\nVERSION:3.0\nFN:Bob\nTEL;TYPE=CELL:010-5555-0101\nEND:VCARD\nBEGIN:VCARD\nFN:Carol\nEND:VCARD\n",
            }
        )
        self.assertEqual([(row["title"], row["folder"], row["start"]) for row in rows.of("calendar-event")], [("kept", "Me/Calendar", "2024-03-05T01:00:00Z")])
        self.assertEqual([(row["display_name"], row["phone"], row["folder"]) for row in rows.of("contact")], [("Bob", "010-5555-0101", "Me/Contacts"), ("Carol", "", "Me/Contacts")])
        self.assertEqual((counts["events"], counts["contacts"], counts["errors"]), (1, 2, 1))


class ContainerRunTests(unittest.TestCase):
    def collect(self, runner) -> Rows:
        with tempfile.TemporaryDirectory() as tmp:
            pst = Path(tmp) / "alice.pst"
            pst.write_bytes(PST_HEADER)
            return Rows(list(collect_outlook_container(pst, tool_resolver=lambda name: "/usr/bin/readpst" if name == "readpst" else None, command_runner=runner, environ=TOOLS_ON)))

    @staticmethod
    def write_mbox(command: list[str]) -> None:
        folder = Path(command[command.index("-o") + 1]) / "Inbox"
        folder.mkdir(parents=True)
        (folder / "mbox").write_bytes(b"From a\nFrom: a@example.com\nSubject: exported before the stop\n\nbody\n")

    def test_messages_exported_before_a_timeout_are_kept_and_the_stop_is_disclosed(self) -> None:
        def slow(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            self.write_mbox(command)
            raise subprocess.TimeoutExpired(command, 30)

        rows = self.collect(slow)
        self.assertEqual([row["subject"] for row in rows.of("email-message")], ["exported before the stop"])
        self.assertEqual(rows.of("email-message")[0]["recovery_method"], "external-tool:readpst")
        inventory = rows.of("email-container-inventory")[0]
        self.assertEqual((inventory["message_count"], inventory["export_limit_exceeded"]), (1, "timeout"))
        self.assertIn("timeout", inventory["reason"])

    def test_tool_failure_without_output_gives_exit_code_and_message(self) -> None:
        rows = self.collect(lambda command, **_kwargs: subprocess.CompletedProcess(command, 3, "", "file is damaged"))
        inventory = rows.of("email-container-inventory")[0]
        # WHY: the built-in reader takes over after the tool, and this file is only the header of a mailbox format.
        self.assertEqual((inventory["status"], inventory["message_count"]), ("blocked", None))
        self.assertIn("3", inventory["reason"])
        self.assertIn("file is damaged", inventory["reason"])


if __name__ == "__main__":
    unittest.main()
