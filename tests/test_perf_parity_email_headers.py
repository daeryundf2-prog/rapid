"""Parity: memoised header policy (email_pst.HEADER_POLICY) vs stdlib ``policy.default``."""

from __future__ import annotations

import email
import gc
import json
import tempfile
import unittest
import weakref
from email import policy
from email.headerregistry import HeaderRegistry, UniqueUnstructuredHeader
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import email_pst
from rapidtriage.artifacts.email_clients import mozilla_status
from rapidtriage.artifacts.email_pst import (
    HEADER_POLICY,
    mbox_message,
    pffexport_message,
    split_mbox,
)

MESSAGES = [
    # RFC 2047 encoded-words, folded subject, duplicate To, non-ASCII display names, attachments.
    b"From: =?utf-8?B?7ZmN6ri464+Z?= <hong@example.com>\n"
    b"To: a@x.org, \"Bob, Jr\" <bob@y.org>\nTo: second@x.org\n"
    b"Subject: =?utf-8?Q?caf=C3=A9?= folded\n  continuation\n\tmore\n"
    b"Date: Mon, 1 Jan 2024 10:00:00 +0900\nMessage-ID: <m1@x>\nReceived: from a by b\nReceived: from c\n  by d\n"
    b"X-Mozilla-Status: 0005\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=\"BB\"\n\n"
    b"--BB\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\nhello \xed\x95\x9c\n"
    b"--BB\nContent-Type: image/png; name=a.png\nContent-ID: <img1>\nContent-Transfer-Encoding: base64\n\niVBORw0KGgo=\n"
    b"--BB\nContent-Type: application/pdf\nContent-Disposition: attachment; filename*=utf-8''%ED%95%9C.pdf\n\nxx\n--BB--\n",
    # Malformed addresses / date, bad encoded-word, raw 8-bit header bytes, CRLF line endings.
    b"From: <<broken@@x>>, \"unterminated <a@b\r\nTo: =?bogus?Q?x?= ;;; @@\r\nCc: undisclosed-recipients:;\r\n"
    b"Subject: \xc3\xa9t\xe9 raw\r\nDate: not a date\r\nX-Mozilla-Status: zz\r\nStatus: RO\r\n"
    b"Content-Type: text/html; charset=\"unknown-8bit\"\r\nMessage-ID: no brackets\r\n\r\n<p>x</p>\r\n",
    # Odd header casing, missing body, Reply-To group, empty headers.
    b"fRoM: Someone <s@x>\nsubject:\nREPLY-TO: grp: a@x, b@y;\nreturn-path: <>\ncontent-type: text/plain; charset=\"iso-8859-1\"\n"
    b"Content-Transfer-Encoding: quoted-printable\n\ncaf=E9\n",
    b"",
    b"Content-Type: multipart/alternative; boundary=\n\n--\n",
]


def _dump(obj: object) -> str:
    return json.dumps(obj, sort_keys=True, default=str)


def _headers(message: email.message.Message) -> list[object]:
    return [(name, str(value), [repr(d) for d in getattr(value, "defects", ())]) for name, value in message.items()]


def _snapshot(raw: bytes, pol: policy.Policy) -> str:
    parsed = email.message_from_bytes(raw, policy=pol)
    return _dump({
        "row": mbox_message(parsed, folder="Inbox", deleted=""),  # type: ignore[arg-type]
        "moz": mozilla_status(parsed),
        "headers": _headers(parsed),
        "defects": [repr(d) for d in parsed.defects],
        "parts": [(p.get_content_type(), p.get_params(), _headers(p)) for p in parsed.walk()],
    })


class EmailHeaderPolicyParityTest(unittest.TestCase):
    def test_collected_messages_release_long_subjects(self) -> None:
        parsed_subjects = []

        for index in range(32):
            raw = f"Subject: {index} ".encode() + b"a b " * 512 + b"\n\nbody"
            message = email.message_from_bytes(raw, policy=HEADER_POLICY)
            mbox_message(message, folder="test", deleted="")
            parsed_subjects.append(weakref.ref(message["Subject"]))
        del message
        gc.collect()
        self.assertEqual(sum(ref() is not None for ref in parsed_subjects), 0)

    def test_new_message_uses_current_header_registry(self) -> None:
        class UpdatedSubject(UniqueUnstructuredHeader):
            @classmethod
            def parse(cls, value, kwds):
                super().parse("revised " + value, kwds)

        registry = HeaderRegistry()
        pol = HEADER_POLICY.clone(header_factory=registry)
        raw = b"Subject: sample\n\n"
        self.assertEqual(email.message_from_bytes(raw, policy=pol)["Subject"], "sample")
        registry.map_to_type("Subject", UpdatedSubject)
        self.assertEqual(email.message_from_bytes(raw, policy=pol)["Subject"], "revised sample")

    def test_mbox_messages_identical(self) -> None:
        for _ in range(2):  # second pass hits the cache
            for raw in MESSAGES:
                self.assertEqual(_snapshot(raw, policy.default), _snapshot(raw, HEADER_POLICY))

    def test_split_mbox_identical(self) -> None:
        data = b"".join(b"From x Mon Jan  1 00:00:00 2024\n" + raw + b"\n" for raw in MESSAGES)
        for chunk in split_mbox(data):
            self.assertEqual(_snapshot(chunk, policy.default), _snapshot(chunk, HEADER_POLICY))

    def test_pffexport_message_identical(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for index, raw in enumerate(MESSAGES):
                item = Path(tmp) / f"Message{index:05d}"
                item.mkdir()
                (item / "InternetHeaders.txt").write_bytes(raw.split(b"\n\n", 1)[0])
                new = _dump(pffexport_message(item, folder="Inbox", deleted=""))
                with mock.patch.object(email_pst, "HEADER_POLICY", policy.default):
                    old = _dump(pffexport_message(item, folder="Inbox", deleted=""))
                self.assertEqual(old, new)

    def test_policy_equivalent_settings(self) -> None:
        self.assertIs(HEADER_POLICY.header_factory, policy.default.header_factory)
        self.assertIs(HEADER_POLICY.content_manager, policy.default.content_manager)
        self.assertIs(HEADER_POLICY.message_factory, policy.default.message_factory)


if __name__ == "__main__":
    unittest.main()
