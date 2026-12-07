"""Automatic message catalogs use only the event provider's identity and declared aliases."""

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from rapidtriage.artifacts.windows import eventlog


class EventlogCatalogIdentityTests(unittest.TestCase):
    guid = "11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78"

    def collect(self, providers, **identity):
        with TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            (root / "event-message-catalog.json").write_text(
                json.dumps({"providers": {name: {"1116": text} for name, text in providers.items()}}),
                encoding="utf-8",
            )
            source = root / "events.json"
            source.write_text(json.dumps([{"EventID": 1116, "Channel": "Application", **identity}]), encoding="utf-8")
            records = eventlog.WindowsEventLogProvider(record_detail="full", evtx_engine="python").collect(root)
            (event,) = [row for row in records if row.artifact_type == "eventlog-event" and Path(row.path) == source]
            return event.details["message_rendering"]["message_source"], event.details["event_message"]

    def test_guid_cannot_claim_a_differently_spelled_catalog_provider(self):
        other = eventlog.PROVIDER_DEFENDER.replace("-", "")
        source, _ = self.collect({other: "Other text"}, ProviderGuid=self.guid)
        self.assertEqual(source, "rapidtriage-builtin-event-template")

    def test_catalog_preserves_both_providers_and_prefers_an_explicit_name(self):
        other = eventlog.PROVIDER_DEFENDER.replace("-", "")
        catalogs = {eventlog.PROVIDER_DEFENDER: "Canonical text", other: "Other text"}
        for identity, expected in (
            ({"ProviderGuid": self.guid}, "Canonical text"),
            ({"ProviderName": other, "ProviderGuid": self.guid}, "Other text"),
            ({"ProviderName": eventlog.PROVIDER_DEFENDER.upper()}, "Canonical text"),
        ):
            with self.subTest(identity=identity):
                self.assertEqual(self.collect(catalogs, **identity), ("provider-message-catalog", expected))

    def test_named_event_cannot_claim_a_file_catalog_via_a_legacy_compact_key(self):
        provider = eventlog.PROVIDER_SECURITY_AUDITING
        compact = provider.replace("-", "").lower()
        source, _ = self.collect({compact: "Other text"}, ProviderName=provider)
        self.assertNotEqual(source, "provider-message-catalog")
        result = self.collect({compact: "Other text"}, ProviderName=compact)
        self.assertEqual(result, ("provider-message-catalog", "Other text"))

    def test_whitespace_name_and_family_alias_resolve_through_the_guid(self):
        for provider in (eventlog.PROVIDER_DEFENDER, "defender"):
            with self.subTest(provider=provider):
                result = self.collect({provider: "Selected text"}, ProviderName="  ", ProviderGuid=self.guid)
                self.assertEqual(result, ("provider-message-catalog", "Selected text"))

    def test_punctuation_only_catalog_key_is_not_a_provider(self):
        for key in ("*", "-"):
            with self.subTest(key=key):
                source, _ = self.collect({key: "Any provider"}, ProviderName="Fixture-Other")
                self.assertNotEqual(source, "provider-message-catalog")
