"""One mailbox ordinal must identify the same bytes in collection, preview, search and export."""

import hashlib
import io
import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.email.attachment_file import _mbox_message, file_attachment
from rapidtriage.api.app.email.messages import parse_mbox_messages_with_diagnostics
from rapidtriage.api.app.email.preview import build_email_preview
from rapidtriage.artifacts.email.sources import collect_mbox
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

    def test_a_blank_line_before_the_headers_does_not_lose_them(self):
        for prefix in (b"\n", b" \t\r\n", b"\xef\xbb\xbf", b">From a\n"):
            with self.subTest(prefix=prefix):
                raw = b"From a\n" + prefix + b"Subject: A\n\nfirst\n"
                self.path.write_bytes(raw)
                [message], _ = parse_mbox_messages_with_diagnostics(self.path)
                self.assertEqual((message.message["Subject"], message.raw_offset), ("A", raw.index(b"Subject")))
                self.assertEqual([m["Subject"] for m in iter_mail_messages(self.path, "mbox")], ["A"])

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
