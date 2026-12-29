"""Synthetic tabular rows. Each case specifies its input columns, values and expected output independently."""

from __future__ import annotations

import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile.detect import classify_export
from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row

KOREAN = [
    ("contact", "이름|전화번호", "A|010-0000-0000", "contact_name", "A"),
    ("contact", "성명|전화 번호", "A|01000000000", "phone_number", "01000000000"),
    ("contact", "연락처 이름|휴대폰", "A|01000000000", "contact_name", "A"),
    ("contact", "표시 이름|전자 메일 주소", "B|x@test.invalid", "email", "x@test.invalid"),
    ("contact", "이름|이메일", "A|x@test.invalid", "email", "x@test.invalid"),
    ("contact", "이름|휴대 전화 번호|소속", "A|01000000000|T", "organization", "T"),
    ("contact", "이름|핸드폰 번호", "A|01000000000", "phone_number", "01000000000"),
    ("contact", "이름|이동전화", "A|01000000000", "phone_number", "01000000000"),
    ("contact", "성명|메일 주소", "A|x@test.invalid", "email", "x@test.invalid"),
    ("contact", "이름|Phone 1 - Value", "A|01000000000", "phone_number", "01000000000"),
    ("call", "통화 시간(초)|전화번호", "200|01000000000", "duration_seconds", "200"),
    ("call", "통화시간 （초）|상대방 번호", "0|01000000000", "duration_seconds", "0"),
    ("call", "통화일시|통화 유형", "2026. 12. 29. 오전 12:05|수신", "timestamp", "2026-12-29T00:05:00"),
    ("call", "통화 시각|상대 번호", "2026. 12. 29. 오후 12:05|01000000000", "timestamp", "2026-12-29T12:05:00"),
    ("call", "통화시간(s)|이름", "12|A", "contact_name", "A"),
    ("call", "통화 구분|상대방 전화번호", "발신|01000000000", "phone_number", "01000000000"),
    ("call", "일자|시각|통화 종류", "2026. 12. 29.|오후 3:04|거절", "timestamp", "2026-12-29T15:04:00"),
    ("call", "통화 유형|통화 시간", "수신|00:03:20", "duration_seconds", "200"),
    ("message", "보낸 사람|내용", "A|T", "sender", "A"),
    ("message", "받은 사람|메시지", "B|T", "recipient", "B"),
    ("message", "보낸이|받는 사람|메시지 내용", "A|B|T", "message_text", "T"),
    ("message", "발신자|수신자|문자 내용", "A|B|T", "recipient", "B"),
    ("message", "발신 번호|수신 번호|본문", "X|Y|T", "sender", "X"),
    ("message", "송신자|전송 일시|내용", "A|2026. 12. 29. 오후 3:20|T", "timestamp", "2026-12-29T15:20:00"),
    ("message", "보낸 시각|보낸 사람|내용", "2026. 12. 29.|A|T", "timestamp", "2026-12-29"),
    ("message", "수신 일시|받는 이|본문", "2026-12-29 08:00|B|T", "timestamp", "2026-12-29T08:00:00"),
    ("message", "채팅방 이름|대화 내용", "T|X", "conversation_title", "T"),
    ("message", "대화방명|내용|메시지 ID", "T|X|M", "message_id", "M"),
    ("message", "서비스|보낸 사람|내용", "S|A|T", "service", "S"),
    ("message", "발신인|내용|첨부 파일명", "A|T|a.txt", "attachment_name", "a.txt"),
    ("message", "전화번호|내용", "01000000000|T", "counterpart", "01000000000"),
    ("message", "날짜|시간|발신자|내용", "2026. 12. 29.|오전 3:00|A|T", "timestamp", "2026-12-29T03:00:00"),
    ("mail", "메일 제목|보낸 사람|본문", "S|A|T", "subject", "S"),
    ("mail", "제목|받는 사람|내용", "S|B|T", "body", "T"),
    ("mail", "제목|보낸 사람|참조", "S|A|C", "cc", "C"),
    ("mail", "제목|수신자|숨은 참조", "S|B|D", "bcc", "D"),
    ("calendar", "일정 제목|시작 일시|종료 일시", "S|2026-12-29|2026-12-30", "end_time", "2026-12-30"),
    ("calendar", "제목|시작 날짜|시작 시간", "S|2026-12-29|오후 2:00", "start_time", "2026-12-29T14:00:00"),
    ("calendar", "일정명|시작일|장소", "S|2026-12-29|X", "location", "X"),
    ("browser", "URL|제목", "https://test.invalid|S", "title", "S"),
    ("browser", "웹 주소|방문 횟수", "https://test.invalid|2", "visit_count", "2"),
    ("browser", "방문 URL|방문 일시", "https://test.invalid|2026. 12. 29.", "timestamp", "2026-12-29"),
    ("browser", "방문 주소|브라우저", "https://test.invalid|T", "browser", "T"),
    ("file", "파일명|크기", "a.txt|10", "file_name", "a.txt"),
    ("file", "파일 경로|파일 크기(바이트)", "/a.txt|10", "size", "10"),
    ("file", "파일 이름|전체 경로", "a.txt|/a.txt", "file_path", "/a.txt"),
    ("file", "이름|크기(B)", "a.txt|10", "file_name", "a.txt"),
    ("file", "경로|MIME 유형", "/a.txt|text/plain", "mime_type", "text/plain"),
    ("account", "계정 ID|서비스", "T|S", "account_identifier", "T"),
    ("account", "계정명|이메일", "T|x@test.invalid", "account_name", "T"),
    ("bank", "계좌 번호|은행명", "000-000|X", "account_number", "000-000"),
    ("bank", "계좌번호|예금주", "000-000|A", "holder", "A"),
    ("bank", "거래 일시|입금액(원)", "2026-12-29|100", "deposit", "100"),
    ("bank", "거래 일자|출금 금액", "2026-12-29|100", "withdrawal", "100"),
    ("bank", "거래일|거래 후 잔액", "2026-12-29|100", "balance", "100"),
    ("bank", "계좌번호|거래 금액", "000-000|100", "amount", "100"),
    ("app", "앱 이름|패키지 이름", "T|test.invalid", "app_name", "T"),
    ("app", "패키지명|버전", "test.invalid|2", "version", "2"),
    ("location", "위도|경도", "0|1", "longitude", 1.0),
    ("media", "미디어 경로|파일 크기", "/a|2", "media_path", "/a"),
]

AMBIGUOUS = [
    "이름", "번호", "이름|번호", "순번|내용", "성명|일시", "이름|주소", "제목|내용", "날짜|시간",
    "발신", "수신", "부재중", "거절", "시간|방향", "전화번호부|이름", "전화번호(끝 네 자리)", "메시지 수",
    "통화시간(분)", "통화시간(ms)", "수신 횟수", "방문 수|제목", "이름|메일 개수", "발신자 수|내용",
    "통화 시간대", "번호|계좌 개수", "거래 번호|날짜", "이벤트 수|수준", "수신 동의|본문", "작성자|내용",
    "사용자|이름", "항목 번호|설명",
]


def parse(row):
    kind, keys = classify_export(row, Path("table.csv"))
    return kind, normalize_mobile_row(kind, keys)


class ExportColumnTests(unittest.TestCase):
    def test_korean(self):
        self.assertEqual(len({case[1] for case in KOREAN}), 60)
        for family, headings, values, field, expected in KOREAN:
            with self.subTest(headings):
                row = dict(zip(headings.split("|"), values.split("|"), strict=True))
                kind, details = parse(row)
                self.assertEqual((kind, details[field]), ("mobile-" + family, expected))
                self.assertEqual(details["raw"], row)

    def test_no_assignment(self):
        self.assertEqual(len(set(AMBIGUOUS)), 30)
        for headings in AMBIGUOUS:
            with self.subTest(headings):
                row = dict.fromkeys(headings.split("|"), "123")
                kind, details = parse(row)
                self.assertEqual(kind, "")
                self.assertEqual(details["raw"], row)
                self.assertFalse(details["timestamp"])

    def test_file_and_sequence_number(self):
        row = {"이름": "a.txt", "파일 경로": "/a.txt", "번호": "1", "기타 (원문)": "T"}
        kind, details = parse(row)
        self.assertEqual((kind, details["file_name"]), ("mobile-file", "a.txt"))
        self.assertNotIn("contact_name", details)
        self.assertNotIn("phone_number", details)
        self.assertEqual(details["raw"], row)
        _, details = parse({"이름": "A", "이메일": "x@test.invalid", "번호": "1"})
        self.assertEqual(details["phone_number"], "")

    def test_values(self):
        for written, result in (("발신", "outgoing"), ("수신", "incoming"), ("부재중", "missed"), ("거절", "rejected")):
            row = {"전화번호": "010-0000-0000", "수/발신": written, "통화 시간": "3분 20초"}
            kind, details = parse(row)
            self.assertEqual((kind, details["call_type"], details["duration_seconds"]), ("mobile-call", result, "200"))
            self.assertEqual("missed-call" in details["risk_flags"], written == "부재중")
            self.assertEqual(details["raw"], row)
        for phone in ("+82 10-0000-0000", "821000000000", "01000000000", "+82 (0)10 0000 0000"):
            _, details = parse({"전화번호": phone, "수/발신": "수신", "내용": "T"})
            self.assertEqual((details["phone_number_e164"], details["direction"]), ("+821000000000", "incoming"))
            self.assertEqual(details["counterpart"], phone)
        self.assertNotIn("phone_number_e164", parse({"전화번호": "8210"})[1])
        self.assertEqual(parse({"통화 시간": "3분 추정"})[1]["duration_seconds"], "")

    def test_no_assignment_in_known_tables(self):
        for headings in AMBIGUOUS:
            with self.subTest(headings):
                row = {"파일명": "file.txt", "파일 크기(바이트)": "1", **dict.fromkeys(headings.split("|"), "123")}
                kind, details = parse(row)
                self.assertEqual(kind, "mobile-file")
                self.assertEqual(details["file_name"], "file.txt")
                self.assertEqual(details["size"], "1")
                self.assertNotIn("phone_number", details)
                self.assertNotIn("contact_name", details)
                self.assertEqual(details["raw"], row)

    def test_english_first(self):
        row = {"Name": "A", "Phone": "T", "Phone 1 - Value": "B"}
        kind, details = parse(row)
        self.assertEqual((kind, details["phone_number"]), ("mobile-contact", "T"))
        self.assertEqual(details["raw"], {"name": "A", "phone": "T", "phone1value": "B"})
        self.assertEqual(parse({"Name": "A", "Mobile": "yes"})[0], "")
        self.assertEqual(parse({"Name": "A", "Phone 1 - Value": "T"})[1]["phone_number"], "T")
        self.assertEqual(parse({"Subject": "S", "Start Date": "2026-12-29"})[1]["title"], "S")

    def test_qualified_sender_and_call_status(self):
        _, details = parse({"날짜": "2026-12-29", "사용자": "A", "메시지": "T"})
        self.assertEqual(details["sender"], "A")
        self.assertEqual(parse({"사용자": "A", "메시지": "T"})[0], "")
        _, details = parse({"통화 유형": "부재중", "수/발신": "수신", "통화시간(ms)": "200"})
        self.assertEqual((details["call_type"], details["direction"]), ("missed", "incoming"))
        self.assertEqual(details["duration_seconds"], "")
        self.assertEqual(details["raw"]["통화시간(ms)"], "200")

    def test_japanese_and_mixed(self):
        for row, field, expected in (
            ({"名前": "A", "電話番号": "01000000000"}, "contact_name", "A"),
            ({"送信者": "A", "宛先": "B", "本文": "T"}, "recipient", "B"),
            ({"通話時間（秒）": "23", "発着信": "着信"}, "duration_seconds", "23"),
            ({"Sender": "A", "보낸 사람": "B", "내용": "T"}, "sender", "A"),
            ({"발신자": "A", "보낸 사람": "B", "내용": "T"}, "sender", ""),
        ):
            with self.subTest(row):
                _, details = parse(row)
                self.assertEqual(details[field], expected)
                self.assertEqual(details["raw"], row)

    def test_value_decides_a_heading_with_two_meanings(self):
        _, details = parse({"전화번호": "01000000000", "통화 시간": "2026-12-29 14:05:06", "통화 시간(초)": "65", "구분": "수신"})
        self.assertEqual(
            (details["timestamp"], details["duration_seconds"], details["direction"]), ("2026-12-29T14:05:06", "65", "incoming")
        )
        _, details = parse({"전화번호": "01000000000", "구분": "단체", "이름": "A"})
        self.assertNotIn("direction", details)

    def test_the_number_of_the_other_side_wins_over_the_owners(self):
        call = {"전화번호": "01000000001", "상대방 번호": "01000000002", "통화 유형": "부재중"}
        self.assertEqual(parse(call)[1]["phone_number"], "01000000002")
        text = {"전화번호": "01000000001", "상대방 번호": "01000000002", "내용": "T"}
        self.assertEqual(parse(text)[1]["counterpart"], "01000000002")

    def test_a_contact_keeps_a_number_and_its_whole_name(self):
        _, details = parse({"성": "김", "이름": "갑", "휴대폰": "01000000001", "전화번호": ""})
        self.assertEqual((details["contact_name"], details["phone_number"]), ("김갑", "01000000001"))
        self.assertTrue(parse({"이름": "A", "휴대폰": "01000000001", "전화번호": "0200000002"})[1]["phone_number"])

    def test_tables_about_something_else_give_no_person_and_no_message(self):
        for headings in (
            "사용자|이메일|로그인 일시|IP", "번호|제목|내용|작성자|이메일|등록일", "주문 번호|받는 사람|전화번호|상품명",
            "운송장 번호|보내는 사람|받는 사람|내용|일시", "번호|이름|일련 번호", "번호|이름|유형|수정한 날짜",
        ):
            with self.subTest(headings):
                self.assertEqual(parse(dict.fromkeys(headings.split("|"), "123"))[0], "")
