"""The same table may contain rows of different kinds. Only populated cells assert a role."""

import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile.detect import classify_export
from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row
from rapidtriage.core.triage_rules.base import FlagContext, RowView
from rapidtriage.core.triage_rules.messenger import DeletedRecovered
from rapidtriage.core.triage_rules.mobile import DeletedCallsSms


def parse(filename, **row):
    path = Path(filename)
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

    def test_names_and_numbers(self):
        for phone in ("", "010-0000-0001"):
            for key in ("Phone", "전화번호", "Phone Number"):
                with self.subTest(key=key, phone=phone):
                    owner = "010-0000-0002"
                    _, call = parse("calls.csv", **{key: owner, "상대 번호": phone, "통화 유형": "수신"})
                    self.assertEqual(call["phone_number"], phone or owner)
                    self.assertEqual(call["raw"][key], owner)
            _, d = parse("sms.csv", 발신자="A", 수신자="B", 내용="text", **{"발신 번호": phone, "수신 번호": phone})
            self.assertEqual((d["sender"], d["recipient"]), ("A", "B"))
            self.assertEqual((d.get("sender_phone", ""), d.get("recipient_phone", "")), (phone, phone))

    def test_membership_does_not_establish_receipt(self):
        from rapidtriage.core.derived.engine import (
            DerivedCollector,
            collect_row,
            family_plans,
            load_catalog,
            load_url_classes,
        )

        plan = family_plans(load_catalog())["messenger"]
        for direction, role in (("수신", "person_sender"), ("발신", "person_recipient"), ("", "person")):
            kind, details = parse("문자.csv", 전화번호="010-0000-0002", 내용="text", 방향=direction, **{"상대 번호": "010-0000-0001"})
            collector = DerivedCollector(load_url_classes())
            collect_row(collector, plan, details, kind="mobile-export", record_index=1, artifact_type=kind)
            person, = collector.rows("people")
            self.assertEqual(person["value"], "010-0000-0001")
            self.assertEqual(person["semantics"], {role: 1})
            self.assertEqual("person_recipient" in person["semantics"], direction == "발신")

    def test_independent_event_clocks(self):
        from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events

        sent, received = "2025-04-17 09:30:00", "2025-04-19T11:03:00+09:00"
        for name, fields in (
            ("sms.csv", {"From": "A", "Body": "text", "Sent Time": sent, "Received Time": received}),
            ("메일.csv", {"보낸 사람": "A", "제목": "title", "보낸 일시": sent, "받은 일시": received}),
        ):
            kind, d = parse(name, **fields)
            self.assertEqual((d["timestamp"], d["timestamp_timezone"]), ("2025-04-17T09:30:00", "local-unknown"))
            self.assertEqual(d["received_at"], received)
            events = list(iter_artifact_detail_events(kind, d))
            self.assertEqual([(e["timestamp_kind"], e["timestamp"]) for e in events],
                             [("sent", d["timestamp"]), ("received", received)])
        for field, expected in (("수신 일시", "received"), ("일시", "event")):
            kind, d = parse("mail.csv", 제목="title", 발신자="A", **{field: received})
            self.assertEqual([e["timestamp_kind"] for e in iter_artifact_detail_events(kind, d)], [expected])
        _, d = parse("sms.csv", From="A", Body="text", Date=sent, Created=received)
        self.assertEqual(d["timestamp"], "2025-04-17T09:30:00")

    def test_empty_cells_of_the_own_kind(self):
        """A record without its text, subject or length stays one of its table; an empty foreign column decides nothing."""
        time = "2025-04-17 09:30:00"
        for name, cells, expected in (
            ("export.csv", {"보낸 사람": "A", "받는 사람": "B", "내용": "", "날짜": time}, "message"),
            ("메일.csv", {"보낸 사람": "A", "받는 사람": "B", "제목": "", "본문": "text"}, "mail"),
            ("mail.csv", {"From": "A", "To": "B", "Subject": "", "Body": "text"}, "mail"),
            ("통화기록.csv", {"이름": "A", "전화번호": "555", "통화 시간(초)": "", "날짜": time}, "call"),
            ("export.csv", {"이름": "A", "전화번호": "555", "이벤트 ID": ""}, "contact"),
            ("export.csv", {"상대방 번호": "555", "통화 유형": "수신", "이벤트 ID": ""}, "call"),
            ("통화녹음.csv", {"이름": "A", "전화번호": "555", "미디어 경로": "a.m4a", "통화 시간(초)": "61"}, "call"),
            ("연락처.csv", {"이름": "A", "전화번호": "555", "파일명": "photo.jpg", "계정 이름": "a@example.org"}, "contact"),
            ("calendar.csv", {"Subject": "topic", "Start Date": "2025-04-17", "End Time": "10:30", "URL": ""}, "calendar"),
            ("bank.csv", {"Transaction Date": time, "Deposit": "5", "URL": "", "Duration": ""}, "bank"),
        ):
            with self.subTest(name=name, cells=cells):
                self.assertEqual(parse(name, **cells)[0], f"mobile-{expected}")

    def test_flags_and_exact_times_beside_a_send_time(self):
        exact = "2025-04-17T00:30:00Z"
        for cells, time, kind in (
            ({"Timestamp": exact, "Sent": 1, "Received": 0}, "2025-04-17T00:30:00+00:00", "recorded-message-time"),
            ({"Timestamp": exact, "Sent": "Yes"}, "2025-04-17T00:30:00+00:00", "recorded-message-time"),
            ({"Timestamp": exact, "Sent Time": "2025-04-17 09:30:00"}, "2025-04-17T00:30:00+00:00", "sent"),
            ({"Timestamp": exact, "Sent Time": "2025-04-17 09:29:00"}, "2025-04-17T09:29:00", "sent"),
            ({"Timestamp": "2025-04-17 09:30:00", "Sent Time": "2025-04-17"}, "2025-04-17T09:30:00", "recorded-message-time"),
        ):
            with self.subTest(cells=cells):
                _, d = parse("sms.csv", From="A", Body="text", **cells)
                self.assertEqual((d["timestamp"], d["timestamp_kind"]), (time, kind))
                self.assertNotIn("timestamp_unread_raw", d)
        _, d = parse("문자.csv", 발신자="A", 내용="text", 날짜="2025-04-17 00:00:00", 시간="09:30")
        self.assertEqual(d["timestamp"], "2025-04-17T09:30:00")

    def test_calendar_times_name_their_zone(self):
        _, d = parse("일정.csv", 제목="topic", **{"시작 일시": "2025-04-17T09:30:00+09:00", "종료 일시": "2025-04-17 10:30:00"})
        self.assertNotIn("start_time_timezone", d)
        self.assertEqual(d["end_time_timezone"], "local-unknown")

    def test_other_side(self):
        _, d = parse("calls.csv", From="555", To="666", Direction="Outgoing", Duration="6")
        self.assertEqual(d["phone_number"], "666")
        _, d = parse("calls.csv", From="555", To="666", Duration="6")
        self.assertEqual(d["phone_number"], "")
        _, d = parse("문자.csv", 내용="text", 방향="수신", **{"상대방 이름": "A", "상대 번호": "555"})
        self.assertEqual((d["sender"], d["sender_phone"], d["recipient"]), ("A", "555", ""))
        _, d = parse("문자.csv", 발신자="A", 전화번호="555", 내용="text")
        self.assertEqual((d["sender"], d["listed_phone"]), ("A", "555"))
        self.assertNotIn("sender_phone", d)

    def test_split_call_time(self):
        _, d = parse("calls.csv", **{"통화 날짜": "2025-04-17", "통화 시작 시각": "09:30:00", "통화 유형": "수신", "통화 시간(초)": "65"})
        self.assertEqual((d["timestamp"], d["duration_seconds"]), ("2025-04-17T09:30:00", "65"))

        _, d = parse("calls.csv", Phone="555", Duration="65", **{"Call Date": "2025-04-17", "Call Start Time": "09:30:00"})
        self.assertEqual((d["timestamp"], d["duration_seconds"]), ("2025-04-17T09:30:00", "65"))

    def test_contact_service_is_not_an_app_installation(self):
        kind, d = parse("export.json", name="A", phone="555", package="Telegram", user_id="4")
        self.assertEqual((kind, d["contact_account"]), ("mobile-contact", "Telegram:user4"))
        self.assertEqual(parse("apps.json", name="A", package="app.test", version="1")[0], "mobile-app")

    def test_report_fields_by_type(self):
        from rapidtriage.core.report_items import (
            EvidenceDisplay,
            ReportItem,
            _fill_record,
        )

        time = "2025-04-17T09:30:00+09:00"
        for name, cells, label, expected in (
            ("sms.csv", {"발신자": "src", "발신 번호": "555", "수신자": "dst", "내용": "text", "보낸 일시": time},
             "보낸 시각", ["src", "555", "dst", "text"]),
            ("calls.csv", {"Name": "src", "Phone": "555", "Type": "incoming", "Duration": "60", "Date": time},
             "통화 시각", ["src", "555", "60"]),
            ("contacts.csv", {"Name": "src", "Phone": "555", "Email": "a@example.org"}, "", ["src", "555", "a@example.org"]),
            ("media.csv", {"Media Path": "dir/clip.jpg", "Timestamp": time}, "기록 시각", ["clip.jpg"]),
            ("mail.csv", {"보낸 사람": "src", "받는 사람": "dst", "제목": "topic", "본문": "body", "수신 일시": time},
             "받은 시각", ["src", "dst", "topic", "body"]),
            ("통장.csv", {"거래일": "2025-04-17", "거래시간": "09:30", "출금(원)": "700", "보낸분/받는분": "other", "적요": "rent", "내용": "note", "상대 계좌번호": "002"},
             "거래 시각", ["700", "other", "rent / note", "002"]),
            ("media.csv", {"미디어 경로": "a.jpg", "보낸 사람": "src", "받은 시각": time}, "받은 시각", ["src", "a.jpg"]),
            ("calls.csv", {"Name": "src", "Phone": "555", "Type": "incoming", "Duration": "6", "Media Path": "b.m4a"}, "", ["b.m4a"]),
            ("일정.csv", {"제목": "topic", "시작일": "2025-04-17", "시작 시간": "09:30", "참석자": "guest"}, "시작 시각", ["topic", "guest"]),
            ("bank.csv", {"계좌번호": "001", "예금주": "holder", "입금액": "200", "출금액": "100", "거래금액": "0", "거래일시": time},
             "거래 시각", ["001", "holder", "입금액", "200", "출금액", "100", "거래 금액"]),
            ("calendar.csv", {"제목": "topic", "시작 일시": time, "장소": "place", "설명": "info"}, "시작 시각", ["topic", "place", "info"]),
        ):
            with self.subTest(name=name):
                kind, details = parse(name, **cells)
                item = ReportItem(citation="", title="", place="", step="artifacts-mobile-export")
                _fill_record(item, {"artifact_type": kind, "details": details}, "artifacts", EvidenceDisplay.for_run({}), "")
                if label:
                    self.assertEqual(item.time_label, label)
                for value in expected:
                    self.assertIn(value, str((item.title, item.details, item.excerpt)))
