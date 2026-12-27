"""A catalog provider named Any is only that provider; a fully decoded live EVTX record needs no extra validation."""

from __future__ import annotations

import unittest

from rapidtriage.artifacts.windows.eventlog.message_catalog import (
    event_message_catalog_entry,
)
from rapidtriage.artifacts.windows.eventlog.recovery import (
    native_evtx_validation_required,
)


class EventlogCatalogAndValidationTests(unittest.TestCase):
    def test_a_provider_named_any_is_not_a_wildcard(self) -> None:
        catalog = {"any": {"4624": {"message": "synthetic any", "catalog_provider": "any"}}}
        self.assertIsNone(event_message_catalog_entry(catalog, "Microsoft-Windows-Security-Auditing", "4624"))
        self.assertIsNone(event_message_catalog_entry({"*": {"4624": {"message": "synthetic star"}}}, "Fixture", "4624"))

    def test_a_decoded_live_record_needs_no_native_validation(self) -> None:
        self.assertFalse(native_evtx_validation_required("decoded", {}))
        self.assertFalse(native_evtx_validation_required("basic-rendered", {}))
        self.assertTrue(native_evtx_validation_required("partial-tokenized", {}))
        self.assertTrue(native_evtx_validation_required("decoded", {"validation_required": True}))


if __name__ == "__main__":
    unittest.main()
