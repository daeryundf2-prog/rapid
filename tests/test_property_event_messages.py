"""The XML RenderingInfo message survives even when EventData contains a similarly named field."""

import unittest

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.artifacts.windows.eventlog import render_event_message


class EventMessageProperties(unittest.TestCase):
    @settings(max_examples=24, derandomize=True, database=None)
    @given(st.sampled_from(["user", "decision", "channel", "command"]), st.text("a01가", min_size=1, max_size=10))
    def test_rendered_message_wins_over_payload_text(self, key, value):
        text = f"{key}={value} | completed"
        rendered = render_event_message(provider_name="Fixture", event_id="1", category="event",
                                        data={"Message": "payload only"}, raw_preview="", is_native_evtx=False,
                                        rendered_message=text)
        self.assertEqual((rendered["message"], rendered["message_source"]), (text, "xml-renderinginfo-message"))
