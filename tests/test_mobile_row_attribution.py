"""Rows of mobile exports and backups say only what the source states: service, place, duration, direction and time."""

from __future__ import annotations

import datetime as dt
import plistlib
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.email.sources import emlx_trailer_metadata
from rapidtriage.artifacts.mobile.collector.ios_sources import (
    collect_ios_plist_metadata,
)
from rapidtriage.artifacts.mobile.correlation.actors import (
    build_unified_contact_call_sms_view,
)
from rapidtriage.artifacts.mobile.correlation.media_timeline import (
    build_mobile_timeline_correlation_profile,
)
from rapidtriage.artifacts.mobile.detect import detect_artifact_type
from rapidtriage.artifacts.mobile.helpers import normalize_keys
from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row


def normalized(row: dict[str, object], name: str) -> tuple[str, dict[str, object]]:
    keys = normalize_keys(row)
    kind = detect_artifact_type(keys, Path(name))
    return kind, normalize_mobile_row(kind, keys, Path(name))


class MobileRowAttributionTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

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


if __name__ == "__main__":
    unittest.main()
