import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile.collector.exports import collect_mobile_export


def mobile(name, data):
    with tempfile.TemporaryDirectory() as root:
        path = Path(root) / Path(name).name
        path.write_text(data if isinstance(data, str) else json.dumps(data))
        return list(collect_mobile_export(path, hint=Path(name)))


class MobileSourceTests(unittest.TestCase):
    def test_blank(self):
        for name, row, kind in (
            ("calls", dict(phone="555", calltype="incoming", duration=22, url=""), "call"),
            ("contacts", dict(name="a", phone="555", latitude="", longitude=""), "contact"),
            ("calls", dict(number="555", calltype="incoming", duration=22, sender="", body=None), "call"),
        ):
            with self.subTest(row=row):
                self.assertEqual(mobile(name + ".json", row)[0].artifact_type, "mobile-" + kind)

    def test_aliases(self):
        for field in ("number", "email_address", "mail"):
            with self.subTest(field=field):
                self.assertEqual(mobile("contacts.json", {"name": "a", field: "555" if field == "number" else "a@example.test"})[0].artifact_type,
                                 "mobile-contact")

    def test_csv(self):
        row = mobile("contacts.csv", "Name,Phone,Phone\na,555,666\n")[0].details
        self.assertTrue({"555", "666"} <= set(row["raw"].values()))

    def test_wrapper(self):
        for name, row, kind in (
            ("SMS", dict(id=1, address="555", body="hi"), "message"),
            ("WhatsApp/messages", dict(id=1, text="hi", author="a"), "message"),
            ("contacts", dict(name="a", mobile="555"), "contact"),
            ("calls", dict(number="555", type="incoming", date=1700000000), "call"),
        ):
            with self.subTest(name=name):
                self.assertEqual(mobile(name + ".json", {"record": row})[0].artifact_type, "mobile-" + kind)

    def test_senders(self):
        data = {"type": "private_group", "name": "same", "messages": [
            {"type": "message", "from": "same", "from_id": key, "text": key} for key in ("left", "right")
        ]}
        rows = mobile("Telegram/result.json", data)
        view = next(r.details["unified_contact_call_sms_view"] for r in rows if "unified_contact_call_sms_view" in r.details)
        self.assertEqual([r["message_count"] for r in view], [1, 1])
        citations = next(r.details["mobile_actor_citation_manifest"] for r in rows if "mobile_actor_citation_manifest" in r.details)
        self.assertEqual([entry["linked_message_count"] for entry in citations["actor_entries"]], [1, 1])
        data["messages"] = [{"type": "message", "from_id": "left", "text": "hello"}]
        message = mobile("Telegram/result.json", data)[0].details
        self.assertTrue(message["telegram_message_review_profile"]["author_present"])
        self.assertEqual(message["sender_id"], "left")

    def test_path(self):
        row = mobile("contacts/calls.json", {"type": "missed", "phone": "555", "date": 1700000000000})[0]
        self.assertEqual(row.artifact_type, "mobile-call")
        self.assertIn("missed-call", row.details["risk_flags"])

    def test_call_null(self):
        for key in ("duration", "call_type", "missed"):
            self.assertEqual(mobile("contacts.json", {"name": "a", "phone": "555", key: None})[0].artifact_type, "mobile-contact")

    def test_service(self):
        for service, fields in [("WhatsApp", {"attachment": "KakaoTalk_2023.jpg"}), ("Telegram", {"file": "files/whatsapp.pdf"}),
                                ("Telegram", {"forwarded_from": "KakaoTalk"})]:
            with self.subTest(fields=fields):
                row = mobile(service + "/messages.json", {"id": 1, "sender": "a", "text": "hi", **fields})[0]
                self.assertEqual(row.details["service"], service)

    def test_photo(self):
        row = mobile("Telegram/result.json", {"type": "personal_chat", "messages": [
            {"type": "message", "from": "a", "text": "", "photo": "photos/a.jpg", "thumbnail": "thumb.jpg"}]})[0]
        self.assertEqual(row.details["media_reference"], "photos/a.jpg")

    def test_peer(self):
        rows = mobile("SMS.json", [{"address": "555", "body": "ok", "date": 1700000000000},
                                   {"name": "a", "phone": "555"}, {"phone": "555", "calltype": "incoming", "duration": 45}])
        view = next(r.details["unified_contact_call_sms_view"] for r in rows if "unified_contact_call_sms_view" in r.details)
        actor = next(a for a in view if a["actor"] == "555")
        self.assertEqual((actor["message_count"], actor["call_count"], actor["contact_record_count"]), (1, 1, 1))
        self.assertFalse(rows[0].details["sender"])

    def test_entities(self):
        message = {"id": 1, "type": "message", "from": "a", "from_id": "user", "date_unixtime": "1700000000",
                   "text": ["Call ", {"type": "bold", "text": "now"}]}
        for data in (message, [message], {"record": message}):
            rows = mobile("Telegram/result.json", data)
            self.assertEqual([r.details["message_text"] for r in rows if r.artifact_type == "mobile-message"], ["Call now"])

    def test_time(self):
        time = "2024-01-15T12:00:00+09:00"
        row = mobile("WhatsApp/messages.json", {"sender": "a", "body": "hi", "timestamp": time[:10], "date": time})[0]
        self.assertEqual(row.details["timestamp"], time)
