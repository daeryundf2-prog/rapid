"""Rows of mobile exports and backups say only what the source states: service, place, duration, direction and time."""

from __future__ import annotations

import datetime as dt
import plistlib
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.android.app_data_profile import (
    build_android_sqlite_schema_inventory,
)
from rapidtriage.artifacts.android.provider import AndroidApkProvider
from rapidtriage.artifacts.email.sources import emlx_trailer_metadata
from rapidtriage.artifacts.mobile.collector.ios_sources import (
    collect_ios_plist_metadata,
)
from rapidtriage.artifacts.mobile.correlation import build_mobile_correlation_summary
from rapidtriage.artifacts.mobile.correlation.actors import (
    build_unified_contact_call_sms_view,
)
from rapidtriage.artifacts.mobile.correlation.media_timeline import (
    build_mobile_timeline_correlation_profile,
)
from rapidtriage.artifacts.mobile.detect import detect_artifact_type
from rapidtriage.artifacts.mobile.helpers import normalize_keys
from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row
from rapidtriage.artifacts.mobile.roots import detect_mobile_acquisition_roots


def normalized(row: dict[str, object], name: str) -> tuple[str, dict[str, object]]:
    keys = normalize_keys(row)
    kind = detect_artifact_type(keys, Path(name))
    return kind, normalize_mobile_row(kind, keys, Path(name))


class MobileRowAttributionTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_contact_columns_are_shared_by_detection_and_normalization(self) -> None:
        for column in ("Mobile", "Mobile Number", "MobilePhone", "Cell Phone", "Number"):
            kind, row = normalized({"FirstName": "A", "Last Name": "B", column: "05550001"}, "contacts.csv")
            self.assertEqual((kind, row["contact_name"], row["phone_number"]), ("mobile-contact", "A B", "05550001"))
            self.assertTrue(row["validation_checks"]["has_required_field_candidate"])
        _, row = normalized({"First Name": "민수", "Last Name": "김", "Mobile": "123"}, "contacts.csv")
        self.assertEqual(row["contact_name"], "김민수")
        for first, last, name in (("太郎", "山田", "山田太郎"), ("John", "Smith", "John Smith"), ("민수", "Kim", "민수 Kim"), ("", "박", "박"), ("ジョン", "スミス", "ジョン スミス"), ("エリ", "山田", "山田エリ")):
            _, row = normalized({"First Name": first, "Last Name": last, "Mobile": "123"}, "contacts.csv")
            self.assertEqual(row["contact_name"], name)
        _, row = normalized({"First Name": "Ana", "Middle Name": "M.", "Last Name": "López", "Mobile": "123"}, "contacts.csv")
        self.assertEqual(row["contact_name"], "Ana M. López")
        _, row = normalized({"Name": "AB", "Given Name": "A", "Mobile": "123"}, "people.json")
        self.assertEqual(row["contact_name"], "AB")
        self.assertEqual(normalized({"Name": "A", "Number": "123"}, "calls.csv")[0], "mobile-call")
        for name, fields, kind in (
            ("Contacts/call_log.csv", {"Name": "A", "Number": "1", "Date": "2025-01-01"}, "mobile-call"),
            ("contacts/accounts.csv", {"Username": "a", "Mail": "a@example.org"}, "mobile-account"),
            ("cell_towers.csv", {"Name": "Tower 1", "Cell": "45012"}, ""),
            ("devices.csv", {"Name": "a", "Mobile": "yes"}, ""),
            ("contacts/files.csv", {"Name": "a", "Path": "/a/b", "Number": "3"}, "mobile-file"),
        ):
            self.assertEqual(normalized(fields, name)[0], kind, name)

    def test_null_fields_are_no_evidence_of_a_message_or_page(self) -> None:
        """RFC 8259 null is no value. Files of the public ALEAPP cases knownDataLogger and copilot: every line of the action log
        has the message fields, null for a system event, and every chat session has ``"url": null``."""
        event = {"kind": "system_event", "action": "profile_snapshot", "content": None, "direction": None, "conversation_id": None}
        self.assertEqual(detect_artifact_type(normalize_keys(event), Path("actions-live.jsonl")), "")
        session = {"id": "FdFAMafCb3dBngeDDl2HC", "title": "Sample title 1", "type": "chat", "url": None}
        self.assertEqual(detect_artifact_type(normalize_keys(session), Path("offline_sessions.json")), "")
        for row in ({**event, "content": "Lunch", "direction": "in"}, {**event, "direction": "in"}, {"body": None, "sender": "+15550102030"}):
            with self.subTest(row=row):
                self.assertEqual(detect_artifact_type(normalize_keys(row), Path("actions-live.jsonl")), "mobile-message")
        # WHY: format: a short CSV line lacks its last cells; it stays the message row that the header makes it.
        self.assertEqual(detect_artifact_type(normalize_keys({"body": "hi", "sender": None}), Path("export.csv")), "mobile-message")

    def test_empty_json_fields_do_not_change_calls_or_contacts(self) -> None:
        for blank in ("", "  ", None):
            for field in ("url", "latitude", "longitude", "sender"):
                call = {"number": "555", "calltype": "incoming", "duration": 0, "body": None, field: blank}
                kind, details = normalized(call, "calls.json")
                self.assertEqual((kind, details["duration_seconds"]), ("mobile-call", "0"))
            contact = {"name": "A", "phone": "555", "duration": blank, "latitude": blank, "longitude": blank}
            self.assertEqual(normalized(contact, "contacts.json")[0], "mobile-contact")
        self.assertEqual(normalized({"latitude": 0, "longitude": 0}, "export.json")[0], "mobile-location")
        self.assertEqual(normalized({"sender": "", "body": "hi"}, "export.json")[0], "mobile-message")
        self.assertEqual(normalized({"number": "555", "duration": None}, "export.json")[0], "mobile-call")
        contact = {"displayname": "A", "phonenumber": "555", "email": "a@example.test"}
        self.assertEqual(normalized(contact, "contacts_calls.json")[0], "mobile-contact")
        call = {"name": "A", "phone": "555", "type": "missed"}
        for fields in (call, {**call, "duration": None}):
            kind, details = normalized(fields, "contacts/calls.json")
            self.assertEqual((kind, details["call_type"]), ("mobile-call", "missed"))
        self.assertEqual(normalized({"name": "A", "number": "555", "duration": None}, "contacts.json")[0], "mobile-contact")

    def test_the_words_of_a_message_do_not_name_its_service(self) -> None:
        """Android Telephony.TextBasedSmsColumns: ``address`` and ``body`` are free text; services send their login codes
        by text message under their own name (3GPP TS 23.040, 9.1.2.5: alphanumeric sender)."""
        sms = {"Date": "2024-01-01T00:00:00Z", "From": "+821012345678", "To": "+821087654321", "Body": "install WhatsApp now"}
        for change in ({}, {"From": "Telegram", "Body": "Login code: 12345"}, {"Participants": "Kim; Line Lee"}, {"Chat Name": "Discord"}):
            with self.subTest(change):
                kind, details = normalized({**sms, **change}, "sms.csv")
                self.assertEqual((kind, details["service"], details["service_family"]), ("mobile-message", "", "unknown-chat"))
                self.assertNotIn("messenger-app-conversation", details["risk_flags"])
        for change in ({"Application": "com.whatsapp"}, {"From": "821012345678@s.whatsapp.net"}, {"Service": "WhatsApp"}):
            with self.subTest(change):
                self.assertEqual(normalized({**sms, **change}, "sms.csv")[1]["service"], "WhatsApp")
        self.assertEqual(normalized(sms, "WhatsApp/messages.csv")[1]["service"], "WhatsApp")

    def test_message_fields_take_precedence_over_row_and_thumbnail_metadata(self) -> None:
        row = {
            "id": 7, "row_id": 312, "message_id": "msg-27", "from": "가", "text": "사진",
            "filename": "사진.jpg", "attachment_path": "files/사진.jpg", "thumbnail": "thumb.jpg",
            "reaction": "웃음", "likes": 2,
        }
        _, details = normalized(row, "messages.json")
        self.assertEqual(details["message_id"], "msg-27")
        self.assertEqual(details["media_reference"], "files/사진.jpg")
        self.assertEqual(details["reaction"], "웃음")
        self.assertEqual(details["raw"], normalize_keys(row))

    def test_coordinates_stay_on_the_globe(self) -> None:
        """RFC 5870 (geo URI, WGS-84): latitude is -90..90, longitude -180..180. Google Takeout: E7 fields are degrees * 10**7."""
        for row, expected in (
            ({"Latitude": "37.5665", "Longitude": "126.978"}, (37.5665, 126.978)),
            ({"Latitude": "126.978", "Longitude": "37.5665"}, (None, 37.5665)),
            ({"latitudeE7": 90, "longitudeE7": -120}, (0.000009, -0.000012)),
            ({"latitudeE7": 375665000, "longitudeE7": 1269780000}, (37.5665, 126.978)),
        ):
            with self.subTest(row):
                kind, details = normalized(row, "locations.json")
                self.assertEqual((kind, details["latitude"], details["longitude"]), ("mobile-location", *expected))
                self.assertEqual("precise-location" in details["risk_flags"], None not in expected)

    def test_duration_seconds_holds_seconds(self) -> None:
        """Android CallLog.Calls.DURATION is in seconds, UsageStats.getTotalTimeInForeground in milliseconds; Cellebrite
        reports write a call duration as H:MM:SS."""
        for row, name, expected in (
            ({"Number": "+8210", "Date": "1700000000", "Duration": "00:01:20"}, "calls.csv", ("80", "00:01:20", None)),
            ({"Number": "+8210", "Date": "1700000000", "Duration": "61"}, "calls.csv", ("61", None, None)),
            ({"Number": "+8210", "Date": "1700000000", "Duration": "1 min 20 s"}, "calls.csv", ("", "1 min 20 s", "unit-unrecorded")),
            ({"App": "com.kakao.talk", "Foreground Time": "5400000"}, "appusage.csv", ("", "5400000", "unit-unrecorded")),
            ({"App": "com.kakao.talk", "Foreground Time": "1:30:00"}, "appusage.csv", ("5400", "1:30:00", None)),
        ):
            with self.subTest(row):
                details = normalized(row, name)[1]
                self.assertEqual(tuple(details.get(key) for key in ("duration_seconds", "duration_raw", "duration_status")), expected)

    def test_direction_is_a_direction(self) -> None:
        """Telegram Desktop result.json: ``type`` is "message" or "service". A report column ``Status`` may hold Read or Sent."""
        sms = {"Date": "2024-01-01T00:00:00Z", "From": "+8210", "To": "+8211", "Body": "hi"}
        for change, expected in (
            ({"type": "message"}, ""), ({"Status": "Read"}, ""), ({"Status": "Sent"}, "Sent"), ({"Type": "Incoming"}, "Incoming"),
            ({"Type": "SMS", "Status": "보낸 메시지"}, "보낸 메시지"), ({"Direction": "1", "Type": "Incoming"}, "1"),
        ):
            with self.subTest(change):
                self.assertEqual(normalized({**sms, **change}, "sms.csv")[1]["direction"], expected)

    def test_property_list_dates_are_utc(self) -> None:
        """Apple CFBinaryPList.c: a date is seconds since 2001-01-01T00:00:00 GMT; plist DTD: ``<date>`` is ISO 8601 with Z."""
        written = dt.datetime(2024, 1, 1, 12, 0, 0)
        for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
            with self.subTest(fmt):
                data = plistlib.dumps({"Last Backup Date": written, "Device Name": "x"}, fmt=fmt)
                path = self.root / "Info.plist"
                path.write_bytes(data)
                self.assertEqual(collect_ios_plist_metadata(path).details["timestamp"], "2024-01-01T12:00:00+00:00")
                self.assertEqual(emlx_trailer_metadata(data)["trailer_metadata"]["Last Backup Date"], "2024-01-01T12:00:00+00:00")

    def test_a_shortened_list_keeps_the_whole_count(self) -> None:
        calls = [{"artifact_type": "mobile-call", "phone_number": f"010-0000-{number:04d}", "timestamp": ""} for number in range(300)]
        messages = [{"artifact_type": "mobile-message", "message_id": str(number), "participants": [], "media_reference": f"{number}.jpg", "timestamp": ""} for number in range(101)]
        for rows, actors, links in (([*calls, *messages], (300, 200, True), (100, True)), ([*calls[:200], *messages[:100]], (200, 200, False), (100, False))):
            with self.subTest(actors=actors):
                summary = build_mobile_correlation_summary(rows)
                self.assertEqual(
                    (summary["unified_contact_call_sms_view_count"], len(summary["unified_contact_call_sms_view"]), summary["unified_contact_call_sms_view_truncated"]), actors
                )
                self.assertEqual(summary["mobile_actor_review_profile"]["actor_count"], actors[0])
                self.assertEqual(summary["mobile_actor_citation_manifest"]["actor_entries_truncated"], actors[2])
                self.assertEqual((summary["media_message_link_count"], summary["media_message_links_truncated"]), links)

    def test_call_citations_use_the_same_identifier_as_call_counts(self) -> None:
        summary = build_mobile_correlation_summary([
            {"artifact_type": "mobile-contact", "contact_name": "A", "phone_number": "555"},
            {"artifact_type": "mobile-call", "contact_name": "A", "phone_number": "555"},
            {"artifact_type": "mobile-call", "contact_name": "A", "phone_number": "666"},
            {"artifact_type": "mobile-call", "contact_name": "A"},
        ])
        entries = summary["mobile_actor_citation_manifest"]["actor_entries"]
        self.assertEqual([(item["call_count"], item["linked_call_count"]) for item in entries], [(1, 1)] * 3)

    def test_actors_and_timeline_follow_the_clock_and_not_the_spelling(self) -> None:
        """RFC 3339 section 5.1: times sort as text only when they share one offset. A name is no phone number and a JID
        (XMPP address, RFC 7622) no mail address."""
        def message(number: int, timestamp: str, sender: str) -> dict[str, object]:
            return {"artifact_type": "mobile-message", "message_id": str(number), "timestamp": timestamp, "sender": sender, "participants": [sender]}

        early, late = "2024-01-01T09:00:00+09:00", "2024-01-01T01:00:00+00:00"
        calls = [{"artifact_type": "mobile-call", "timestamp": "1/10/2023 3:04:05 PM(UTC+0)", "phone_number": "+8210"},
                 {"artifact_type": "mobile-call", "timestamp": late, "phone_number": "", "contact_name": "Lee"}]
        messages = [message(2, late, "+8210"), message(1, early, "+8210"), message(3, late, "Kim"),
                    message(4, late, "8210@s.whatsapp.net"), message(5, late, "kim@example.com")]
        actors = {row["actor"]: row for row in build_unified_contact_call_sms_view(messages, [], calls)}
        self.assertEqual((actors["+8210"]["first_seen_at"], actors["+8210"]["last_seen_at"]), (early, late))
        found = {name: (row["phones"], row["emails"]) for name, row in actors.items()}
        self.assertEqual(found, {"+8210": (["+8210"], []), "Kim": ([], []), "Lee": ([], []), "8210@s.whatsapp.net": ([], []),
                                 "kim@example.com": ([], ["kim@example.com"])})
        profile = build_mobile_timeline_correlation_profile(
            message_rows=messages[:2], media_rows=[], contact_rows=[], call_rows=calls[:1], message_media_links=[])
        self.assertEqual([event["message_id"] for event in profile["events"]], ["1", "2", ""])

    def test_a_database_with_many_tables_says_that_the_list_is_cut(self) -> None:
        """An inventory names its real number of tables; messenger databases have more than the 80 listed (106 in WeChat's
        fts_message.db of the public iLEAPP cases)."""
        path = self.root / "msgstore.db"
        with closing(sqlite3.connect(path)) as connection:
            for number in range(106):
                connection.execute(f"CREATE TABLE t{number:03}(id INTEGER)")
        inventory = build_android_sqlite_schema_inventory(path)
        self.assertEqual((inventory["table_count"], len(inventory["tables"]), inventory["tables_truncated"]), (106, 80, True))
        with mock.patch("rapidtriage.artifacts.android.app_data_profile.MAX_ANDROID_SQLITE_TABLES", 106):
            self.assertFalse(build_android_sqlite_schema_inventory(path)["tables_truncated"])

    def test_every_user_and_the_device_protected_storage_are_collected(self) -> None:
        """AOSP "File-Based Encryption": credential-protected data lies in /data/user/<user>, device-protected data in
        /data/user_de/<user>; the text messages are in user_de/<user>/com.android.providers.telephony."""
        names = ("data/data/com.a.b/files/x", "data/user/10/com.a.b/files/x", "data/user_de/0/com.android.providers.telephony/databases/mmssms.db",
                 "data/user/readme/com.a.b/x")
        for name in names:
            path = self.root / "dump" / name
            path.parent.mkdir(parents=True)
            path.write_bytes(b"x")
        provider = AndroidApkProvider()
        found = {}
        for record in provider.collect(self.root):
            layout = record.details["android_app_data_profile"]["source_layout_profile"]
            found[Path(record.path).relative_to(self.root.resolve() / "dump").as_posix()] = (
                record.details["package"], layout["android_user_number"], layout["layout"])
        self.assertEqual(found, {
            names[0]: ("com.a.b", "", "private-app-data"), names[1]: ("com.a.b", "10", "private-app-data"),
            names[2]: ("com.android.providers.telephony", "0", "device-protected-app-data")})
        self.assertEqual(provider.collection_notes, [])
        files = sorted(path for path in self.root.rglob("*") if path.is_file())
        self.assertEqual([item.signature for item in detect_mobile_acquisition_roots(self.root, files[2:])], ["data/data"])
        with mock.patch("rapidtriage.artifacts.android.provider.MAX_APP_DATA_FILES", 1):
            self.assertEqual(len(list(provider.collect(self.root))), 1)
        self.assertEqual(len(provider.collection_notes), 1)
        self.assertIn("2개", provider.collection_notes[0])


if __name__ == "__main__":
    unittest.main()
