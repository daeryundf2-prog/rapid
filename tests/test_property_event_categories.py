"""The EVTX collector uses the provider to disambiguate an event ID shared across manifests (D30 #8)."""

import unittest

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.artifacts.windows.eventlog import (
    PROVIDER_SERVICE_CONTROL_MANAGER,
    event_category_for,
)

SERVICE_EVENTS = (
    ("7045", "service-installed"),
    ("7034", "service-crashed"),
    ("7036", "service-state-changed"),
)


class EventCategoryProperties(unittest.TestCase):
    @settings(max_examples=30, derandomize=True, database=None)
    @given(st.sampled_from(SERVICE_EVENTS), st.text("abc017", min_size=1, max_size=9))
    def test_service_categories_belong_to_the_registered_provider(self, example, suffix):
        event_id, category = example
        provider = PROVIDER_SERVICE_CONTROL_MANAGER
        self.assertEqual(event_category_for(event_id, "System", provider)[0], category)
        for other in (f"fixture-{suffix}", f"{provider}-{suffix}"):
            self.assertEqual(event_category_for(event_id, "System", other)[0], "event")

    @unittest.expectedFailure  # PR #221 distinguishes literal provider names from punctuation variants.
    @settings(max_examples=30, derandomize=True, database=None)
    @given(st.sampled_from(SERVICE_EVENTS), st.sampled_from([PROVIDER_SERVICE_CONTROL_MANAGER.replace(" ", "-"), "!"]))
    def test_punctuation_does_not_identify_the_service_provider(self, example, provider):
        event_id, _ = example
        self.assertEqual(event_category_for(event_id, "System", provider)[0], "event")
