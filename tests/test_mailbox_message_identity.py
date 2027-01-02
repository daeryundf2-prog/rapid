"""One mailbox ordinal must identify the same bytes in collection, preview, search and export."""

import hashlib
import io
import tempfile
import unittest
import zipfile
from pathlib import Path

from fastapi import HTTPException

from rapidtriage.api.app.email.attachment_file import _mbox_message, file_attachment
from rapidtriage.api.app.email.attachments import build_email_attachment_package
from rapidtriage.api.app.email.messages import parse_mbox_messages_with_diagnostics
from rapidtriage.api.app.email.preview import build_email_preview
from rapidtriage.artifacts.cloud import CloudExportProvider
from rapidtriage.artifacts.email.sources import collect_mbox
from rapidtriage.artifacts.email_clients import EmailClientsProvider
from rapidtriage.artifacts.email_pst import split_mbox
from rapidtriage.core.docs.mail_text import iter_mail_messages


class MailboxIdentityTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "test.mbox"

    def test_preview_and_save_select_the_same_second_message(self):
        for body in (
            b"normal", b"From", b" From a", b">From a", b"From: a", b"From \nremaining",
            b"From \r\nremaining", b">>From b", b"de: From a", b"x" * 65536 + b"From a",
        ):
            with self.subTest(body=body[:40]):
                second = b"Subject: B\n\nsecond\n"
                raw = b"From a\nSubject: A\n\n" + body + b"\n\nFrom b\n" + second
                self.path.write_bytes(raw)
                messages, _ = parse_mbox_messages_with_diagnostics(self.path)
                self.assertEqual([m.message["Subject"] for m in messages], ["A", "B"])
                self.assertEqual(messages[1].raw_offset, raw.index(second))
                self.assertEqual(_mbox_message(io.BytesIO(raw), 2), second)
                self.assertEqual([m["Subject"] for m in iter_mail_messages(self.path, "mbox")], ["A", "B"])

    def test_a_broken_mime_header_keeps_its_place_between_readable_messages(self):
        def package(index):
            return build_email_attachment_package(
                run_id="demo", source_path=self.path, suffix=".mbox", message_index=index, attachment_index=1, include_content=True)

        for broken in (b"Content-Disposition: attachment; filename*=utf-8\x00''a.txt",
                       b"Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain; name*=utf-8\x00''a.txt"):
            with self.subTest(header=broken):
                self.path.write_bytes(
                    b"From a\nSubject: first\n\nhello\n\nFrom b\nSubject: unreadable\n" + broken
                    + b"\n\nbad\n--b--\nFrom c\nSubject: last\nContent-Type: application/pdf; name=a.pdf\n\nlast")
                first, failed, last = build_email_preview(self.path, ".mbox")["email"]["messages"]
                self.assertEqual((first["subject"], failed["index"], last["subject"], last["index"]), ("first", 2, "last", 3))
                self.assertIn("2번째", failed["message_incomplete_note_ko"])
                self.assertEqual(package(3)["hashes"]["sha256"], hashlib.sha256(b"last").hexdigest())
                for read in (package, lambda index: file_attachment(self.path, index, 1)):
                    with self.assertRaises(HTTPException) as caught:
                        read(2)
                    self.assertEqual(caught.exception.status_code, 422)

    def test_an_envelope_without_a_full_date_starts_a_message_before_a_mail_header(self):
        for envelope in (b"From joe Sat Jan  3 01:05:34 96\n", b"From joe Sat Jan  3 1996\n"):
            with self.subTest(envelope=envelope):
                self.path.write_bytes(b"From a@x.org\nSubject: A\n\none\n\n" + envelope + b"Subject: B\n\ntwo\n\n" + envelope + b"and so on\n")
                self.assertEqual([m["Subject"] for m in iter_mail_messages(self.path, "mbox")], ["A", "B"])

    def test_time_range_in_body_keeps_the_next_attachment_at_ordinal_two(self):
        from rapidtriage.artifacts.email_clients.mail_stores import iter_mbox_messages
        from rapidtriage.artifacts.email_external import parse_external_email_export

        first = b"Subject: A\n\nAgenda\nFrom 09:00 to 10:00 in 2024\nSubject: tea\n\nSee you\n"
        second = b"Subject: B\nContent-Type: application/octet-stream; name=b.bin\n\nsecond"
        envelope = b"From - Mon Jan 15 10:30:00 2024\n"
        raw = envelope + first + b"\n" + envelope + second
        self.path.write_bytes(raw)
        self.assertEqual([m.raw for m in iter_mbox_messages(self.path, read_limit=len(raw))], [first, second])
        self.assertEqual(split_mbox(raw), [first, second])
        self.assertEqual([m["Subject"] for m in iter_mail_messages(self.path, "mbox")], ["A", "B"])
        self.assertEqual([m["headers"]["subject"] for m in parse_external_email_export(self.path, {})], ["A", "B"])
        self.assertEqual([m.raw for m in parse_mbox_messages_with_diagnostics(self.path)[0]], [first, second])
        self.assertEqual(b"".join(file_attachment(self.path, 2, 1).blocks()), b"second")

    def test_a_message_covered_by_a_declared_length_is_named(self):
        hidden = b"one\n\nFrom b@x.org Mon Jan  1 00:00:00 2024\nSubject: B\n\ntwo\n\n"
        last = b"From c@x.org Mon Jan  1 00:00:00 2024\nSubject: C\n\nthree\n"
        raw = b"From a@x.org\nSubject: A\nContent-Length: %d\n\n" % len(hidden) + hidden + last
        self.path.write_bytes(raw)
        root = self.path.parent
        store = root / "pc/Users/kim/AppData/Roaming/Thunderbird/Profiles/x.default/Mail/Local Folders"
        store.mkdir(parents=True)
        (store / "Inbox").write_bytes(raw)
        (store / "Inbox.msf").touch()
        (root / "cloud").mkdir()
        with zipfile.ZipFile(root / "cloud/takeout-1.zip", "w") as archive:
            archive.writestr("Takeout/archive_browser.html", "<html>Takeout</html>")
            archive.writestr("Takeout/Mail/All mail.mbox", raw)
        for name, records in (
            ("file", collect_mbox(self.path)),
            ("thunderbird", EmailClientsProvider().collect(root / "pc")),
            ("cloud", CloudExportProvider().collect(root / "cloud")),
        ):
            with self.subTest(name):
                rows = [row.details for row in records if row.artifact_type in ("email-message", "cloud-mail")]
                self.assertEqual([(row["subject"], row.get("enclosed_mail_start_count")) for row in rows], [("A", 1), ("C", None)])
                self.assertIn("1군데", rows[0]["incomplete_note_ko"])

    def test_mail_client_splits_a_folder_like_the_mail_collector(self):
        from rapidtriage.artifacts.email_clients.mail_stores import iter_mbox_messages

        raw = b"From - Mon Jan  1 00:00:00 2024\nSubject: A\n\none\n\nFrom Monday we serve tea\n\nFrom b@x.org\nSubject: B\n\ntwo\n"
        self.path.write_bytes(raw)
        self.assertEqual(sum(row.artifact_type == "email-message" for row in collect_mbox(self.path)), 2)
        self.assertEqual(len(list(iter_mbox_messages(self.path, read_limit=len(raw)))), 2)

    def test_separator_newline_is_never_part_of_a_saved_file(self):
        header = b"Content-Type: application/octet-stream; name=a.bin\n\n"
        for index in range(1, 11):
            with self.subTest(index=index):
                payload = f"file{index}".encode()
                raw = (b"From a\nSubject: preamble\n\nhi\n\n" * (index - 1)
                       + b"From a\n" + header + payload + b"\nFrom b\nSubject: B\n\nend\n")
                self.path.write_bytes(raw)
                saved = file_attachment(self.path, index, 1)
                self.assertEqual(b"".join(saved.blocks()), payload)
                digest = hashlib.sha256(payload).hexdigest()
                records = [r.details for r in collect_mbox(self.path) if r.artifact_type == "email-message"]
                self.assertEqual(records[index - 1]["attachments"][0]["sha256"], digest)
                preview = build_email_preview(self.path, ".mbox")["email"]
                self.assertEqual(preview["messages"][index - 1]["attachments"][0]["sha256"], digest)
                self.assertEqual(preview["truncated"], index + 1 > 10)

    def test_crlf_separator_respects_the_declared_end_of_a_binary_attachment(self):
        header = b"Subject: A\r\nContent-Type: application/octet-stream; name=a.bin\r\n"
        for payload, declared in ((b"abc", False), (b"a" * 65535, False), (b"abc\r", True), (b"abc\r\n", True)):
            with self.subTest(size=len(payload), declared=declared):
                size = b"Content-Length: %d\r\n" % len(payload) if declared else b""
                first = header + size + b"\r\n" + payload
                separator = b"" if payload.endswith(b"\r\n") else b"\r\n"
                second = b"Subject: B\r\n\r\nend\r\n"
                raw = b"From a\r\n" + first + separator + b"From b\r\n" + second
                self.path.write_bytes(raw)
                self.assertEqual(b"".join(file_attachment(self.path, 1, 1).blocks()), payload)
                self.assertEqual(split_mbox(raw), [first, second])
                self.assertEqual(_mbox_message(io.BytesIO(raw), 2), second)
                digest = hashlib.sha256(payload).hexdigest()
                self.assertEqual(next(iter(collect_mbox(self.path))).details["attachments"][0]["sha256"], digest)
                preview = build_email_preview(self.path, ".mbox")["email"]["messages"]
                self.assertEqual(preview[0]["attachments"][0]["sha256"], digest)

    def test_file_only_message_has_the_same_hash_in_client_and_export_samples(self):
        from rapidtriage.artifacts.email_external import parse_external_email_export

        root = self.path.parent
        store = root / "Users/kim/AppData/Roaming/Thunderbird/Profiles/x.default/Mail/Local Folders/Inbox"
        store.parent.mkdir(parents=True)
        envelope = b"From - Mon Jan 15 10:30:00 2024\n"
        header = b"Subject: file\nContent-Type: application/octet-stream; name=a.bin\n"
        second = envelope + b"Subject: next\n\nbody\n"
        for newline in (b"\n", b"\r\n"):
            for length, tail in ((b"", b"\n" + second), (b"Content-Length: 3\n", b"\n\n" + second), (b"Content-Length: 3\n", b"\n")):
                with self.subTest(newline=newline, length=length, tail=tail):
                    raw = (envelope + header + length + b"\nabc" + tail).replace(b"\n", newline)
                    self.path.write_bytes(raw)
                    store.write_bytes(raw)
                    client = next(r.details for r in EmailClientsProvider().collect(root) if r.artifact_type == "email-attachment")
                    sample = parse_external_email_export(self.path, {"relative_path": self.path.name})[0]["attachments"][0]
                    for entry in (client, sample):
                        self.assertEqual((entry["size"], entry["sha256"]), (3, hashlib.sha256(b"abc").hexdigest()))
                    self.assertEqual(b"".join(file_attachment(self.path, 1, 1).blocks()), b"abc")
