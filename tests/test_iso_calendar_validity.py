"""Malformed recorded timestamps cannot acquire a UTC instant during parsing."""

import pytest

from rapidtriage.core.filetime import event_timestamp_utc_ticks, parse_iso_utc


@pytest.mark.parametrize(
    "raw",
    (
        "2024-02-30T01:02:03Z",
        "2023-02-29T01:02:03Z",
        "2024-04-31T01:02:03+09:00",
        "2024-04-30T24:00:00Z",
        "2024-04-30T01:02:03+09:75",
        "2024-04-30T01:02:03-24:00",
    ),
)
def test_invalid_calendar_values_do_not_become_confirmed_instants(raw):
    assert (parse_iso_utc(raw), event_timestamp_utc_ticks(raw)) == (None, (None, "unparsed"))


def test_leap_day_and_exact_ticks_still_convert():
    raw = "2024-02-29T01:02:03.1234567+09:00"
    utc = "2024-02-28T16:02:03.1234567Z"
    assert parse_iso_utc(raw) == parse_iso_utc(utc)
    assert event_timestamp_utc_ticks(raw) == event_timestamp_utc_ticks(utc)
