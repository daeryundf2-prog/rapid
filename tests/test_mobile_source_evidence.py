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
        for header, cells, field, value in (
            ("Name,Phone,Phone", "a,,666", "phone_number", "666"), ("Name,Phone,Phone", "a,555,", "phone_number", "555"),
            ("Name,E-mail,Email", "a,,a@example.test", "email", "a@example.test"),
        ):
            with self.subTest(cells=cells):
                self.assertEqual(mobile("contacts.csv", f"{header}\n{cells}\n")[0].details[field], value)

    def test_parts_of_a_record(self):
        for name, row in (
            ("WhatsApp/messages", dict(id=2, text="hi", author="a", quoted=dict(id=1, text="old", author="b"))),
            ("contacts", dict(name="a", mobile="555", company=dict(name="b", number="666"))),
            ("calls", dict(number="555", type="incoming", date=1700000000, line=dict(number="666", type="home"))),
            ("WhatsApp/messages", dict(settings=dict(id=1, text="on"), messages=[dict(id=1, text="hi", sender="a")])),
        ):
            with self.subTest(name=name):
                rows = [r for r in mobile(name + ".json", row) if "raw" in r.details]
                self.assertEqual(len(rows), 1)
                self.assertIn(rows[0].details.get("message_text", "hi"), ("hi",))

    def test_wrapped_list(self):
        row = {"record": dict(id=1, address="555", body="hi")}
        for name, data in (("SMS.json", [row]), ("SMS.jsonl", json.dumps(row) + "\n")):
            with self.subTest(name=name):
                self.assertEqual(mobile(name, data)[0].details["message_text"], "hi")

    def test_line_list(self):
        self.assertEqual(mobile("messages.json", [dict(sender="a", text=["one", "two"])])[0].details["message_text"], '["one", "two"]')

    def test_empty_call_cells(self):
        row = dict(phone="555", duration="", date="2024-01-15")
        self.assertEqual(mobile("calls.json", row)[0].artifact_type, "mobile-call")
        self.assertEqual(mobile("export.json", row)[0].artifact_type, "mobile-call")
        self.assertEqual(mobile("calls.json", dict(phone="", type="missed"))[0].artifact_type, "mobile-call")
        self.assertEqual(mobile("export.json", dict(url="", title="page"))[0].artifact_type, "mobile-browser")

    def test_service_fields(self):
        for field, value, service in (
            ("messenger", "KakaoTalk", "KakaoTalk"), ("source_app", "Telegram", "Telegram"), ("client", "Signal", "Signal"),
            ("db_path", "/data/com.whatsapp/databases/msgstore.db", "WhatsApp"), ("key_remote_jid", "1555@s.whatsapp.net", "WhatsApp"),
        ):
            with self.subTest(field=field):
                row = mobile("export.json", [{"id": 1, "body": "hi", field: value}])[0]
                self.assertEqual((row.artifact_type, row.details["service"]), ("mobile-message", service))

    def test_account_names(self):
        rows = mobile("Telegram/result.json", {
            "contacts": {"list": [dict(user_id=7, first_name="a", last_name="b", phone_number="555-0100")]},
            "chats": {"list": [dict(type="personal_chat", name="a", id=1, messages=[
                {"type": "message", "from": "nick", "from_id": "user7", "text": "hi"}])]},
        })
        view = next(r.details["unified_contact_call_sms_view"] for r in rows if "unified_contact_call_sms_view" in r.details)
        actor = next(a for a in view if a["actor"] == "Telegram:user7")
        self.assertIn("nick", actor["contact_names"])
        self.assertEqual((actor["phones"], actor["message_count"], actor["contact_record_count"]), (["555-0100"], 1, 1))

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
        exact = "2024-01-15T03:00:00Z"
        for fields, expected in (
            ({"date": time[:10], "sent": exact}, "2024-01-15T03:00:00+00:00"),
            ({"date": "2024-01-15 12:00", "sent": exact}, "2024-01-15T03:00:00+00:00"),
            ({"timestamp": time[:10], "date": "1990-02-03T00:00:00Z"}, time[:10]),
        ):
            with self.subTest(fields=fields):
                self.assertEqual(mobile("messages.json", [{"sender": "a", "body": "hi", **fields}])[0].details["timestamp"], expected)

    def test_contact_account_requires_service_provenance(self):
        for path, service, count in (
            ("export.json", "KakaoTalk", 0), ("export.json", "Signal", 0), ("export.json", "", 0),
            ("Telegram/result.json", "other", 0), ("export.json", "Telegram", 1), ("Telegram/result.json", "", 1),
        ):
            with self.subTest(path=path, service=service):
                rows = mobile(path, [
                    dict(name="A", phone="555-0100", user_id=7, service=service),
                    {"from": "B", "from_id": "user7", "text": "body", "service": "Telegram"},
                ])
                summary = rows[-1].details
                view = summary["unified_contact_call_sms_view"]
                index = next(i for i, actor in enumerate(view) if actor["actor"] == "Telegram:user7")
                self.assertEqual(view[index]["contact_record_count"], count)
                self.assertEqual(view[index]["phones"], ["555-0100"] if count else [])
                self.assertEqual(summary["mobile_actor_citation_manifest"]["actor_entries"][index]["linked_contact_count"], count)
