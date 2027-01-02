import hashlib
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.email_clients import EmailClientsProvider, iter_mbox_messages
from tests import r5_l1_fixtures as fx


class ThunderbirdMboxTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.box = self.root / "Users/sample/AppData/Roaming/Thunderbird/Profiles/x.default/Mail/Local Folders/Inbox"
        self.box.parent.mkdir(parents=True)

    def test_broken_attachment_header_does_not_discard_other_messages(self) -> None:
        first = fx.mbox(fx._message("이전", "a@example.org", attachment=True))
        broken = fx.mbox(b"Subject: broken\nContent-Disposition: attachment; filename*=utf-8\x00''hello\n\nbad\n")
        last = fx.mbox(fx._message("이후", "b@example.org", attachment=True))
        data = first + broken + last
        self.box.write_bytes(data)
        rows = list(EmailClientsProvider().collect(self.root))
        messages = [r.details for r in rows if r.artifact_type == "email-message"]
        self.assertEqual([(m["source_index"], m["subject"]) for m in messages], [(0, "이전"), (2, "이후")])
        attachments = [r.details for r in rows if r.artifact_type == "email-attachment"]
        self.assertEqual([a["message_subject"] for a in attachments], ["이전", "이후"])
        self.assertEqual({r["source_sha256"] for r in messages + attachments}, {hashlib.sha256(data).hexdigest()})
        error, = [r.details for r in rows if r.details.get("parser_error")]
        self.assertEqual((error["source_index"], error["source_offset"]), (1, len(first)))
        folder, = rows[0].details["mail_folders"]
        self.assertEqual((folder["messages"], folder["complete"]), (2, False))

    def test_byte_limits_keep_a_prefix_of_the_attachment(self) -> None:
        envelope = b"From - Mon Jan 15 10:30:00 2024\r\n"
        head = (
            b"Subject: large\r\nContent-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n"
            b"Content-Type: application/pdf; name=a.pdf\r\nContent-Transfer-Encoding: base64\r\n\r\n"
        )
        mail = head + b"A" * 76 + b"\r\nQUJD\r\n--M--\r\n\r\n"
        self.box.write_bytes(envelope + mail)
        limit = len(head) + 32
        message, = iter_mbox_messages(self.box, read_limit=len(envelope) + limit)
        self.assertEqual(message.raw, mail[:limit])
        self.assertTrue(message.truncated)
        with patch("rapidtriage.artifacts.email_clients.provider.iter_mbox_messages", partial(iter_mbox_messages, message_limit=limit)):
            rows = list(EmailClientsProvider().collect(self.root))
        attachment, = [r.details for r in rows if r.artifact_type == "email-attachment"]
        self.assertEqual((attachment["size"], attachment["sha256"]), (24, hashlib.sha256(bytes(24)).hexdigest()))
        self.assertTrue(attachment["incomplete"])
        self.assertTrue(attachment["message_bytes_truncated"])
        self.assertFalse(any(r.artifact_type == "collection-error" for r in rows))
        self.assertEqual(rows[0].details["caps_hit"], ["message-byte-cap"])
        self.assertFalse(rows[0].details["mail_folders"][0]["complete"])

    def test_dated_envelope_with_headers_after_a_single_line_break(self) -> None:
        for sender, newline in ((b"-", b"\r\n"), (b"mail@example.org", b"\n")):
            with self.subTest(sender=sender):
                envelope = b"From " + sender + b" Mon Jan 15 10:30:00 2024\n"
                first = envelope + fx._message("first", "a@example.org", body="one\nFrom inside\nSubject: quoted")
                second = envelope + fx._message("deleted", "b@example.org", status="0008", attachment=True)
                self.box.write_bytes((first + second).replace(b"\n", newline))
                rows = list(EmailClientsProvider().collect(self.root))
                messages = [r.details for r in rows if r.artifact_type == "email-message"]
                self.assertEqual([m["subject"] for m in messages], ["first", "deleted"])
                self.assertEqual(messages[0]["body_preview"], "one From inside Subject: quoted")
                self.assertEqual(messages[1]["source_offset"], len(first.replace(b"\n", newline)))
                self.assertEqual(messages[1]["deleted_state"], "deleted-or-recovered-candidate")
                attachment, = [r.details for r in rows if r.artifact_type == "email-attachment"]
                self.assertEqual((attachment["message_subject"], attachment["source_index"]), ("deleted", 1))
