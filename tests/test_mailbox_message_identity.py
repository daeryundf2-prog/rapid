import io
import tempfile
import unittest
from pathlib import Path

from rapidtriage.api.app.email.attachment_file import _mbox_message
from rapidtriage.api.app.email.messages import parse_mbox_messages_with_diagnostics


class MailboxIdentityTests(unittest.TestCase):
    def test_preview_and_save_select_the_same_second_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'test.mbox'
            for body in (b'normal', b'From', b' From a', b'>From a', b'From: a', b'From \nremaining'):
                raw = b'From a\nSubject: A\n\n' + body + b'\n\nFrom b\nSubject: B\n\nsecond\n'
                path.write_bytes(raw)
                with self.subTest(body=body):
                    messages, _ = parse_mbox_messages_with_diagnostics(path)
                    self.assertEqual([m.message['Subject'] for m in messages], ['A', 'B'])
                    self.assertEqual(messages[1].raw_offset, raw.index(b'Subject: B'))
                    self.assertEqual(_mbox_message(io.BytesIO(raw), 2), b'Subject: B\n\nsecond\n')

    def test_a_blank_line_before_the_headers_does_not_lose_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'test.mbox'
            raw = b'From a\n\nSubject: A\n\nfirst\n'
            path.write_bytes(raw)
            [message], _ = parse_mbox_messages_with_diagnostics(path)
        self.assertEqual((message.message['Subject'], message.raw_offset), ('A', raw.index(b'Subject')))
