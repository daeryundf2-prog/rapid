"""iCalendar events and vCard contacts: RFC 5545 / RFC 6350 content lines, times without a time-zone
database, recurrence exceptions and damaged files. All values are synthetic or RFC examples."""

from __future__ import annotations

import datetime as dt
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from zoneinfo import ZoneInfo

from rapidtriage.artifacts.email_pst import (
    collect_ics_file,
    fallback_utc_offset,
    parse_ics_events,
    parse_ics_time,
)
from rapidtriage.artifacts.email_pst.calendar import parse_vcards
from rapidtriage.artifacts.email_pst.constants import FIXED_TZ_OFFSETS


def event(*lines: str) -> str:
    return "\r\n".join(["BEGIN:VCALENDAR", "BEGIN:VEVENT", *lines, "END:VEVENT", "END:VCALENDAR", ""])


def without_tzdata(value: str, tzid: str) -> tuple[str, bool, str, str]:
    with mock.patch("zoneinfo.ZoneInfo", side_effect=KeyError("no tzdata")):
        return parse_ics_time(value, {"TZID": tzid})


class ContentLineTests(unittest.TestCase):
    def test_folded_line_loses_the_break_and_exactly_one_white_space(self) -> None:
        """RFC 5545 3.1: the folding example, with a space and with a tab as the folding character."""
        text = event(
            "DESCRIPTION:This is a lo",
            " ng description",
            "  that exists on a long line.",
            "SUMMARY:wee",
            "\tkly",
        )
        events, errors = parse_ics_events(text)
        self.assertEqual(errors, 0)
        self.assertEqual(events[0]["description"], "This is a long description that exists on a long line.")
        self.assertEqual(events[0]["summary"], "weekly")

    def test_text_escapes_are_undone_once_from_left_to_right(self) -> None:
        """RFC 5545 3.3.11: ``\\\\`` ``\\;`` ``\\,`` ``\\n``/``\\N``; an escaped backslash before ``n`` is no line break."""
        events, _errors = parse_ics_events(
            event(
                "DESCRIPTION:Project XYZ Final Review\\nConference Room - 3B\\NCome Prepared.",
                "LOCATION:C:\\\\new\\; shelf a\\, b",
            )
        )
        self.assertEqual(events[0]["description"], "Project XYZ Final Review\nConference Room - 3B\nCome Prepared.")
        self.assertEqual(events[0]["location"], "C:\\new; shelf a, b")

    def test_quoted_parameter_values_keep_colon_and_semicolon(self) -> None:
        """RFC 5545 3.2: a parameter value with ``:`` ``;`` or ``,`` is a quoted string (ALTREP is the RFC example)."""
        events, _errors = parse_ics_events(
            event(
                'DESCRIPTION;ALTREP="cid:part1.0001@example.org":The Fall\'98 Wild Wizards Conference',
                'ATTENDEE;CN="Kim: Sales; Seoul";PARTSTAT=DECLINED:MAILTO:kim@example.com',
                "ORGANIZER:mailto:lee@example.com",
            )
        )
        self.assertEqual(events[0]["description"], "The Fall'98 Wild Wizards Conference")
        self.assertEqual(events[0]["attendees"], ["Kim: Sales; Seoul <kim@example.com>"])
        self.assertEqual(events[0]["organizer"], "lee@example.com")

    def test_alarm_properties_do_not_overwrite_the_event(self) -> None:
        """RFC 5545 3.6.6: a VALARM nested in a VEVENT has its own SUMMARY, ATTENDEE, DURATION and ATTACH."""
        events, _errors = parse_ics_events(
            event(
                "SUMMARY:Board meeting",
                "DURATION:PT1H",
                "BEGIN:VALARM",
                "SUMMARY:Reminder",
                "DURATION:PT5M",
                "ATTENDEE:mailto:alarm@example.com",
                "ATTACH:CID:sound",
                "END:VALARM",
                "LOCATION:Room 1",
            )
        )
        self.assertEqual((events[0]["summary"], events[0]["duration"], events[0]["location"]), ("Board meeting", "PT1H", "Room 1"))
        self.assertEqual((events[0]["attendees"], events[0]["attachments"]), ([], []))

    def test_event_offsets_and_loss_of_a_damaged_event_is_counted(self) -> None:
        """An event cut off by the next BEGIN:VEVENT is not merged into it; it and the line
        without a colon show in the error count."""
        text = (
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:cut@example.com\r\nLOCATION:Room of the cut event\r\n"
            "BEGIN:VEVENT\r\nUID:whole@example.com\r\ndamaged line without a separator\r\nSUMMARY:Whole\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
        events, errors = parse_ics_events(text)
        self.assertEqual([item["uid"] for item in events], ["whole@example.com"])
        self.assertNotIn("location", events[0])
        self.assertEqual(events[0]["summary"], "Whole")
        self.assertEqual(events[0]["source_char_offset"], text.rindex("BEGIN:VEVENT"))
        self.assertEqual(errors, 2)

    def test_event_limit_keeps_the_first_events(self) -> None:
        text = "".join(f"BEGIN:VEVENT\r\nUID:{index}\r\nEND:VEVENT\r\n" for index in range(3))
        self.assertEqual([item["uid"] for item in parse_ics_events(text, limit=2)[0]], ["0", "1"])


class CalendarTimeTests(unittest.TestCase):
    def test_impossible_dates_are_blank_not_a_neighbouring_day(self) -> None:
        """RFC 5545 3.3.4 / 3.3.5: 30 February, hour 25 and a missing seconds field are not times."""
        for value, params in (("20240230", {}), ("20240230T010203Z", {}), ("20240305T250000Z", {}), ("20240305T0102Z", {})):
            with self.subTest(value=value):
                self.assertEqual(parse_ics_time(value, params)[0], "")

    def test_floating_time_is_not_labelled_utc(self) -> None:
        """RFC 5545 3.3.5 form 1: local time without TZID or ``Z`` has no zone."""
        moment, all_day, label, status = parse_ics_time("19980118T230000", {})
        self.assertEqual((moment, all_day, status), ("1998-01-18T23:00:00", False, "floating"))
        self.assertNotIn("UTC", label)

    def test_us_rule_when_a_changeover_month_starts_on_sunday(self) -> None:
        """US rule since 2007 (second Sunday of March 02:00, first Sunday of November 02:00). 1 March and
        1 November 2026 are Sundays, so summer time runs 8 March - 1 November. CST = UTC-6, CDT = UTC-5.
        RFC 5545 3.3.5: the skipped hour takes the offset before the gap, the repeated hour is its first pass (CDT)."""
        for value, expected in (
            ("20260301T120000", "2026-03-01T18:00:00Z"),
            ("20260308T015959", "2026-03-08T07:59:59Z"),
            ("20260308T023000", "2026-03-08T08:30:00Z"),
            ("20260308T030000", "2026-03-08T08:00:00Z"),
            ("20261101T013000", "2026-11-01T06:30:00Z"),
            ("20261101T020000", "2026-11-01T08:00:00Z"),
        ):
            with self.subTest(value=value):
                self.assertEqual(without_tzdata(value, "Central Standard Time"), (expected, False, "Central Standard Time", "converted-offset-table"))

    def test_eu_rule_when_the_last_sunday_is_the_last_day(self) -> None:
        """EU rule since 1996 (last Sunday of March / October, 01:00 UTC): 28 March and 31 October 2021.
        RFC 5545 3.3.5: the skipped hour takes the offset before the gap, the repeated hour is its first pass (CEST)."""
        for zone, value, expected in (
            ("Europe/Berlin", "20210328T015959", "2021-03-28T00:59:59Z"),
            ("Europe/Berlin", "20210328T023000", "2021-03-28T01:30:00Z"),
            ("Europe/Berlin", "20210328T030000", "2021-03-28T01:00:00Z"),
            ("Europe/Berlin", "20211031T023000", "2021-10-31T00:30:00Z"),
            ("Europe/Berlin", "20211031T030000", "2021-10-31T02:00:00Z"),
            ("Europe/London", "20210328T020000", "2021-03-28T01:00:00Z"),
            ("Europe/London", "20211031T020000", "2021-10-31T02:00:00Z"),
            ("Europe/London", "20211024T120000", "2021-10-24T11:00:00Z"),
        ):
            with self.subTest(zone=zone, value=value):
                self.assertEqual(without_tzdata(value, zone)[0], expected)

    def test_zones_without_summer_time(self) -> None:
        """Fixed offsets: Korea +9, India +5:30, Arizona -7 (no summer time)."""
        for zone, expected in (
            ("Korea Standard Time", "2024-07-01T00:00:00Z"),
            ("India Standard Time", "2024-07-01T03:30:00Z"),
            ("US Mountain Standard Time", "2024-07-01T16:00:00Z"),
        ):
            with self.subTest(zone=zone):
                self.assertEqual(without_tzdata("20240701T090000", zone)[0], expected)

    def test_leap_second_is_the_last_second_of_its_minute(self) -> None:
        """RFC 5545 3.3.12: without leap second support, second 60 is equivalent to second 59."""
        self.assertEqual(parse_ics_time("20161231T235960Z", {})[0], "2016-12-31T23:59:59Z")
        self.assertEqual(parse_ics_time("19970630T235960", {})[0], "1997-06-30T23:59:59")
        self.assertEqual(parse_ics_time("20170101T085960", {"TZID": "Asia/Seoul"})[0], "2016-12-31T23:59:59Z")
        self.assertEqual(parse_ics_time("20161231T235961Z", {})[0], "")

    def test_fixed_offsets_are_not_used_for_years_they_do_not_hold(self) -> None:
        """IANA tz database: Seoul had summer time (UTC+10) in 1987 and 1988, Shanghai in 1986-1991."""
        for zone, value in (("Korea Standard Time", "19880701T120000"), ("China Standard Time", "19910701T120000")):
            with self.subTest(zone=zone):
                moment, _all_day, label, status = without_tzdata(value, zone)
                self.assertEqual((moment[10:], status), ("T12:00:00", "unconverted"))
                self.assertIn(zone, label)
        self.assertEqual(without_tzdata("19890701T120000", "Korea Standard Time")[0], "1989-07-01T03:00:00Z")
        self.assertEqual(parse_ics_time("19880701T120000", {"TZID": "Korea Standard Time"})[0], "1988-07-01T02:00:00Z")

    def test_offset_table_agrees_with_the_time_zone_database(self) -> None:
        for zone in FIXED_TZ_OFFSETS:
            info = ZoneInfo(zone)
            for year in range(1905, 2026):
                for month in (1, 4, 7, 10):
                    wall = dt.datetime(year, month, 15)
                    found = fallback_utc_offset(zone, wall)
                    if found is not None:
                        self.assertEqual(found, wall.replace(tzinfo=info).utcoffset(), f"{zone} {wall}")

    def test_years_outside_a_rule_stay_unconverted(self) -> None:
        """Before 2007 the US rule differed (first Sunday of April): no offset may be guessed."""
        for zone, value in (("Eastern Standard Time", "20060320T090000"), ("W. Europe Standard Time", "19951001T090000")):
            with self.subTest(zone=zone):
                moment, _all_day, label, status = without_tzdata(value, zone)
                self.assertEqual(status, "unconverted")
                self.assertFalse(moment.endswith("Z"))
                self.assertIn(zone, label)


class RecurrenceTests(unittest.TestCase):
    def test_each_exception_date_uses_the_offset_of_its_own_day(self) -> None:
        """RFC 5545 3.8.5.1 EXDATE lists and 3.8.4.4 RECURRENCE-ID;RANGE: 09:00 New York is 14:00Z before and
        13:00Z after 10 March 2024."""
        events, _errors = parse_ics_events(
            event(
                "UID:series@example.com",
                "DTSTART;TZID=America/New_York:20240302T090000",
                "RRULE:FREQ=WEEKLY;UNTIL=20240401T000000Z;BYDAY=SA,\r\n SU",
                "EXDATE;TZID=America/New_York:20240309T090000,20240316T090000",
                "EXDATE;VALUE=DATE:20240324",
                "RECURRENCE-ID;RANGE=THISANDFUTURE:19960120T120000Z",
            )
        )
        found = events[0]
        self.assertEqual(found["dtstart"], "2024-03-02T14:00:00Z")
        self.assertEqual(found["rrule"], "FREQ=WEEKLY;UNTIL=20240401T000000Z;BYDAY=SA,SU")
        self.assertEqual([item["time"] for item in found["exdates"]], ["2024-03-09T14:00:00Z", "2024-03-16T13:00:00Z", "2024-03-24"])
        self.assertEqual([item["all_day"] for item in found["exdates"]], [False, False, True])
        self.assertEqual(found["exdates"][1]["value"], "20240316T090000")
        self.assertEqual(found["recurrence_id"]["time"], "1996-01-20T12:00:00Z")
        self.assertEqual(found["recurrence_id"]["params"], {"RANGE": "THISANDFUTURE"})


class CalendarFileTests(unittest.TestCase):
    def test_files_in_utf16_and_cp949_keep_korean_text(self) -> None:
        """RFC 5545 3.1.4 asks for UTF-8; Korean exports also come in CP949 and UTF-16 with a byte order mark."""
        text = event("SUMMARY:똠방각하 계약 검토", "DTSTART:20240305T010000Z")
        for codec in ("utf-8", "cp949", "utf-16"):
            with self.subTest(codec=codec), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "meeting.ics"
                path.write_bytes(text.encode(codec))
                rows = list(collect_ics_file(path))
                self.assertEqual([row.details["title"] for row in rows], ["똠방각하 계약 검토"])
                self.assertEqual(rows[0].details["start"], "2024-03-05T01:00:00Z")
                self.assertEqual(rows[0].details["source_sha256"], hashlib.sha256(path.read_bytes()).hexdigest())


class ContactTests(unittest.TestCase):
    def test_rfc6350_examples(self) -> None:
        """RFC 6350 6.2.1 FN, 6.2.2 N, 6.4.1 TEL, 6.6.4 ORG and 3.3 property groups."""
        cards = parse_vcards(
            "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Mr. John Q. Public\\, Esq.\r\nN:Public;John;Quinlan;Mr.;Esq.\r\n"
            'TEL;VALUE=uri;PREF=1;TYPE="voice,home":tel:+1-555-555-5555;ext=5555\r\n'
            "TEL;TYPE=CELL:010-5555-0101\r\n"
            "item1.EMAIL;TYPE=work:jqpublic@xyz.\r\n example.com\r\nEMAIL;PREF=1:jane_doe@example.com\r\n"
            "ORG:ABC\\, Inc.;North American Division;Marketing\r\nTITLE:Research Scientist\r\nEND:VCARD\r\n"
        )
        self.assertEqual(
            cards,
            [
                {
                    "display_name": "Mr. John Q. Public, Esq.",
                    "phones": ["+1-555-555-5555;ext=5555", "010-5555-0101"],
                    "emails": ["jqpublic@xyz.example.com", "jane_doe@example.com"],
                    "organization": "ABC, Inc. North American Division Marketing",
                    "title": "Research Scientist",
                }
            ],
        )

    def test_name_components_give_given_then_family_name(self) -> None:
        """RFC 6350 6.2.2: N is family;given;additional;prefixes;suffixes. FN, wherever it stands, wins."""
        without_fn = parse_vcards("BEGIN:VCARD\nN:Stevenson;John;Philip,Paul;Dr.;Jr.,M.D.,A.C.P.\nEND:VCARD\n")
        self.assertEqual(without_fn[0]["display_name"], "John Stevenson")
        self.assertEqual(parse_vcards("BEGIN:VCARD\nN:Stevenson;John\nFN:Johnny\nEND:VCARD\n")[0]["display_name"], "Johnny")
        self.assertEqual(parse_vcards("BEGIN:VCARD\nFN:Johnny\nN:Stevenson;John\nEND:VCARD\n")[0]["display_name"], "Johnny")
        self.assertEqual(parse_vcards("BEGIN:VCARD\nN:홍길동;;;;\nEND:VCARD\n")[0]["display_name"], "홍길동")

    def test_escaped_semicolon_is_part_of_its_component(self) -> None:
        """RFC 6350 3.4: an escaped SEMICOLON is never a field separator; ``\\\\`` before ``;`` is an escaped backslash."""
        card = parse_vcards("BEGIN:VCARD\nN:Lee\\; Jr;Bob\nORG:A\\;B;C\\\\;D\\nE\nEND:VCARD\n")[0]
        self.assertEqual((card["display_name"], card["organization"]), ("Bob Lee; Jr", "A;B C\\ D\nE"))

    def test_cut_card_does_not_mix_with_its_neighbours(self) -> None:
        cards = parse_vcards(
            "EMAIL:outside@example.com\nBEGIN:VCARD\nFN:First\nEMAIL:first@example.com\nEND:VCARD\n"
            "BEGIN:VCARD\nTEL:010-0000-0000\n"
            "BEGIN:VCARD\nFN:Third\nEND:VCARD\nBEGIN:VCARD\nFN:Cut at the end of the file\n"
        )
        self.assertEqual([card["display_name"] for card in cards], ["First", "Third"])
        self.assertEqual([card["emails"] for card in cards], [["first@example.com"], []])
        self.assertEqual(cards[1]["phones"], [])


if __name__ == "__main__":
    unittest.main()
