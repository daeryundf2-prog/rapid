"""Inserts of an event message template.

FormatMessage (Microsoft Learn, winbase.h): ``%n`` is the n-th insert of the event and ``%%`` one percent sign.
Both belong to the message text; an inserted value is not read as message text again.
"""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.windows.eventlog.messages import render_message_template


def sequence(*values: str) -> dict[str, object]:
    return {"binxml_event_data_sequence": [{"value": value} for value in values]}


class EventMessageInsertTests(unittest.TestCase):
    def test_empty_value_keeps_its_number(self) -> None:
        message, missing, used = render_message_template("domain=%1 user=%2", sequence("", "kim"))
        self.assertEqual((message, missing), ("domain= user=kim", ["%1"]))
        self.assertEqual(used, [{"expression": "%2", "field": "positional[2]"}])

    def test_empty_template_value_keeps_its_number(self) -> None:
        data = {"evtx_binxml": {"template_values": [{"text": ""}, {"text": "kim"}]}}
        self.assertEqual(render_message_template("domain=%1 user=%2", data)[0], "domain= user=kim")

    def test_all_empty_event_data_does_not_fall_back_to_template_values(self) -> None:
        data = {**sequence("", ""), "evtx_binxml": {"template_values": [{"text": "4624"}]}}
        self.assertEqual(render_message_template("user=%1", data)[0], "user=")

    def test_inserted_text_is_not_a_template(self) -> None:
        url = "https://x.example/a%20b%2Fc.exe"
        data = {"RemoteName": url, "Reason": "%%2313", **sequence("%2", "{RemoteName}")}
        for template, expected in (
            ("URL={RemoteName}", f"URL={url}"),
            ("Reason={Reason}", "Reason=%%2313"),
            ("%1 | %2", "%2 | {RemoteName}"),
        ):
            with self.subTest(template=template):
                message, missing, _used = render_message_template(template, data)
                self.assertEqual((message, missing), (expected, []))

    def test_escaped_percent_of_the_template(self) -> None:
        for template, expected in (("100%% of %1", "100% of kim"), ("%%1", "%1"), ("%%%1", "%kim")):
            with self.subTest(template=template):
                self.assertEqual(render_message_template(template, sequence("kim"))[0], expected)


if __name__ == "__main__":
    unittest.main()
