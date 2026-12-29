"""The same table may contain rows of different kinds. Only populated cells assert a role."""

import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile.detect import classify_export
from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row
from rapidtriage.core.triage_rules.base import FlagContext, RowView
from rapidtriage.core.triage_rules.messenger import DeletedRecovered
from rapidtriage.core.triage_rules.mobile import DeletedCallsSms


def parse(name, **row):
    path = Path(name)
    kind, fields = classify_export(row, path)
    return kind, normalize_mobile_row(kind, fields, path)


class TableRoles(unittest.TestCase):
    def test_deleted_sms(self):
        for extra in ({"이벤트 ID": "301"}, {"이벤트 ID": ""}, {"제목": "subject"}, {"통화 시간": ""}, {"통화 시간(초)": " "}):
            with self.subTest(extra=extra):
                kind, details = parse("sms_혼합.csv", From="A", To="B", Body="text", Deleted="Deleted", **extra)
                self.assertEqual((kind, details["message_text"]), ("mobile-message", "text"))
                row = RowView(kind="mobile-export", collection="artifacts", source_kind="artifacts", index=0,
                              row={"artifact_type": kind, "details": details})
                for rule in (DeletedCallsSms(), DeletedRecovered()):
                    self.assertIsNotNone(rule.apply(row, FlagContext()))
        self.assertEqual(parse("events.csv", 공급자="source", **{"이벤트 ID": "2", "내용": "log"})[0], "")

    def test_media_belongs_to_its_record(self):
        for key in ("MediaPath", "Media Filename", "미디어 경로"):
            for path in ("", "clip.aac"):
                with self.subTest(key=key, path=path):
                    kind, d = parse("calls.csv", Number="555", Type="incoming", Duration="61", **{key: path})
                    self.assertEqual((kind, d["phone_number"], d["duration_seconds"]), ("mobile-call", "555", "61"))
                    self.assertEqual(parse("contacts.csv", Name="A", Phone="555", **{key: path})[0], "mobile-contact")
            self.assertEqual(parse("media.json", Duration=61, **{key: "clip.aac"})[0], "mobile-media")
        for key in ("계정 ID", "파일명"):
            self.assertEqual(parse("contacts.csv", Name="A", Phone="555", Email="a@example.org", **{key: ""})[0], "mobile-contact")
        self.assertEqual(parse("calls.csv", Phone="555", Duration="", Type="missed")[0], "mobile-call")

    def test_attachment_only_message(self):
        kind, d = parse("export.csv", Body="", Sender="", To="", MessageID="2", Attachment="photo.png")
        self.assertEqual((kind, d["message_id"], d["attachment_name"], d["media_reference"]),
                         ("mobile-message", "2", "photo.png", "photo.png"))
