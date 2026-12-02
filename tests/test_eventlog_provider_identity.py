from pathlib import Path
import unittest

from rapidtriage.artifacts.windows import eventlog


class ProviderIdentityTests(unittest.TestCase):
    def export(self, *, catalog=None, **fields):
        return eventlog.details_from_mapping(
            fields,
            parser="windows-eventlog-json",
            source_format="json",
            source_path=Path("sample.json"),
            source_index=0,
            source_hashes={},
            message_catalog=catalog,
        )

    def test_builtin_messages_require_the_registered_provider(self):
        families = (
            ("sysmon", eventlog.PROVIDER_SYSMON, 1),
            ("defender", eventlog.PROVIDER_DEFENDER, 1116),
            ("wmi", eventlog.PROVIDER_WMI_ACTIVITY, 5857),
            ("firewall", eventlog.PROVIDER_FIREWALL, 2004),
            ("kernelpnp", "Microsoft-Windows-Kernel-PnP", 410),
            ("driverframeworksusermode", "Microsoft-Windows-DriverFrameworks-UserMode", 2003),
            ("partition", "Microsoft-Windows-Partition", 1006),
            ("wlanautoconfig", "Microsoft-Windows-WLAN-AutoConfig", 8001),
            ("printservice", "Microsoft-Windows-PrintService", 307),
            ("bitsclient", "Microsoft-Windows-Bits-Client", 59),
        )
        for marker, provider, event_id in families:
            with self.subTest(provider=provider):
                fields = {"EventID": event_id, "Channel": provider + "/Operational"}
                canonical = self.export(ProviderName=provider.upper(), **fields)
                self.assertEqual(canonical["message_rendering"]["status"], "rendered-builtin-template")
                other = self.export(ProviderName="Fixture-" + marker + "-x", **fields)
                self.assertEqual(other["message_rendering"]["status"], "no-template-available")
                self.assertEqual(other["event_category"], "event")

    def test_catalog_family_alias_requires_the_registered_provider(self):
        catalog = {"defender": {"1116": {"message": "catalog detection"}}}
        fields = {"EventID": 1116, "Channel": "Application"}
        known = self.export(ProviderName=eventlog.PROVIDER_DEFENDER, catalog=catalog, **fields)
        other = self.export(ProviderName="Fixture-defender-x", catalog=catalog, **fields)
        self.assertEqual(known["message_rendering"]["status"], "rendered-provider-catalog-template")
        self.assertEqual(other["message_rendering"]["status"], "no-template-available")
