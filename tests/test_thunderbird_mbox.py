import hashlib
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.email_clients import EmailClientsProvider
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
