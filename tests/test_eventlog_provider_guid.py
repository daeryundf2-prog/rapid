"""Synthetic export rows for exact provider GUID and channel precedence."""

import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog import details_from_mapping


def export_category(event_id, channel, **identity):
    return details_from_mapping(
        {"EventID": event_id, "Channel": channel, **identity},
        parser="windows-eventlog-json",
        source_format="json",
        source_path=Path("sample.json"),
        source_index=0,
        source_hashes={},
    )["event_category"]


class EventlogProviderGuidTests(unittest.TestCase):
    def test_known_guid_matches_named_category(self):
        cases = (
            ("Microsoft-Windows-PowerShell", "4104", "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}"),
            ("Microsoft-Windows-Security-Auditing", "4624", "54849625-5478-4994-a5ba-3e3b0328c30d"),
            ("Microsoft-Windows-Eventlog", "104", "fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148"),
            ("Microsoft-Windows-Sysmon", "1", "5770385f-c22a-43e0-bf4c-06f5698ffbd9"),
            ("Microsoft-Windows-TaskScheduler", "106", "de7b24ea-73c8-4a09-985d-5bdadcfa9017"),
            ("Microsoft-Windows-TerminalServices-LocalSessionManager", "21", "5d896912-022d-40aa-a3a8-4fa5515c76d7"),
            ("Microsoft-Windows-TerminalServices-RemoteConnectionManager", "1149", "c76baa63-ae81-421c-b425-340b4b24157f"),
            ("Microsoft-Windows-Windows Defender", "1116", "11cd958a-c507-4ef3-b3f2-5fd9dfbd2c78"),
            ("Microsoft-Windows-Windows Firewall With Advanced Security", "2004", "d1bc9aff-2abf-4d71-9146-ecb2a986eb85"),
            ("Microsoft-Windows-WMI-Activity", "5857", "1418ef04-b0b4-4623-bf7e-d74ab47bbdaa"),
            ("Microsoft-Windows-Kernel-PnP", "410", "9c205a39-1250-487d-abd7-e831c6290539"),
            ("Microsoft-Windows-DriverFrameworks-UserMode", "2003", "2e35aaeb-857f-4beb-a418-2e6c0e54d988"),
            ("Microsoft-Windows-WLAN-AutoConfig", "8001", "9580d7dd-0379-4658-9870-d5be7d52d6de"),
            ("Microsoft-Windows-PrintService", "307", "747ef6fd-e535-4d16-b510-42c90f6873a1"),
            ("Microsoft-Windows-Bits-Client", "59", "ef1cc15b-46c1-414e-bb95-e76b077bd51e"),
        )
        for name, event_id, guid in cases:
            with self.subTest(name=name):
                named = export_category(event_id, "", ProviderName=name)
                self.assertNotEqual(named, "event")
                self.assertEqual(export_category(event_id, "", ProviderGuid=guid), named)

    def test_partition_guid_keeps_the_usb_category_of_its_diagnostic_channel(self):
        channel = "Microsoft-Windows-Partition/Diagnostic"
        guid = "{412BDFF2-A8C4-470D-8F33-63FE0D8C20E2}"
        self.assertEqual(export_category("1006", channel, ProviderName="Microsoft-Windows-Partition"), "usb-device-event")
        self.assertEqual(export_category("1006", channel, ProviderGuid=guid), "usb-device-event")

    def test_recorded_name_and_unknown_guid_do_not_fall_back_to_channel(self):
        channel = "Microsoft-Windows-PowerShell/Operational"
        known = "{a0c1853b-5c40-4b15-8766-3cf1c58f985a}"
        self.assertEqual(export_category("4104", channel), "powershell-script-block")
        self.assertEqual(export_category("4104", channel, ProviderGuid=known, ProviderName="Fixture"), "event")
        self.assertEqual(export_category("4104", channel, ProviderGuid="00000000-0000-0000-0000-000000000001"), "event")
