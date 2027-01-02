import unittest
from pathlib import Path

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

    def test_session_inputs_keep_the_provider_of_forwarded_logons(self):
        from rapidtriage.artifacts.windows.eventlog.logon_sessions import (
            build_logon_session_records,
            logon_session_input_record,
        )

        guid = "{54849625-5478-4994-A5BA-3E3B0328C30D}"
        inputs = []
        for name, identity, channel, user in (
            ("-", guid, "ForwardedEvents", "forwarded"),
            ("-", "-", "Security", "local"),
            ("Microsoft Windows security auditing.", "", "Security", "display"),
            ("MicrosoftWindowsSecurityAuditing", guid, "Security", "other"),
            ("", "{00000000-0000-0000-0000-000000000001}", "Security", "unknown"),
        ):
            details = self.export(EventID=4624, Channel=channel, ProviderName=name, ProviderGuid=identity, TargetUserName=user)
            inputs.append(logon_session_input_record(eventlog.event_record(Path("events.json"), "eventlog-event", details)))
        sessions = build_logon_session_records(Path("."), inputs)
        self.assertEqual([row.details["user_name"] for row in sessions], ["forwarded", "local", "display"])

    def test_catalog_family_alias_requires_the_registered_provider(self):
        catalog = {"defender": {"1116": {"message": "catalog detection"}}}
        fields = {"EventID": 1116, "Channel": "Application"}
        known = self.export(ProviderName=eventlog.PROVIDER_DEFENDER, catalog=catalog, **fields)
        other = self.export(ProviderName="Fixture-defender-x", catalog=catalog, **fields)
        self.assertEqual(known["message_rendering"]["status"], "rendered-provider-catalog-template")
        self.assertEqual(other["message_rendering"]["status"], "no-template-available")

    def test_service_install_account_and_rule_follow_the_classified_provider(self):
        scm = "{555908D1-A6D7-4695-8E1E-26931D2012F4}"
        other_guid = "{00000000-0000-0000-0000-000000000001}"
        for name, guid, is_scm in (
            (eventlog.PROVIDER_SERVICE_CONTROL_MANAGER, other_guid, True),
            ("MICROSOFT-WINDOWS-SERVICE CONTROL MANAGER", "", True),
            ("", scm, True),
            ("", "", True),
            ("-", "-", True),
            ("Fixture", scm, False),
            ("", other_guid, False),
        ):
            with self.subTest(name=name, guid=guid):
                details = self.export(
                    EventID=7045, Channel="System", ProviderName=name, ProviderGuid=guid,
                    ServiceName="sample", AccountName="run-as",
                )
                row = eventlog.event_record(Path("sample.json"), "eventlog-event", details)
                detections = eventlog.build_builtin_detection_records([row])
                self.assertEqual(
                    (details["event_category"], details["user_name"], details["service_account_name"],
                     [record.details["rule"]["id"] for record in detections]),
                    ("service-installed", "", "run-as", ["RT-EVTX-SERVICE-INSTALLED"])
                    if is_scm else ("event", "run-as", "", []),
                )

    def test_placeholder_provider_keeps_the_channel_meaning(self):
        details = self.export(EventID=104, Channel="System", Provider="-", ProviderGuid="-", SubjectUserName="mallory")
        row = eventlog.event_record(Path("sample.json"), "eventlog-event", details)
        self.assertEqual(details["event_category"], "system-log-cleared")
        self.assertIn("user=mallory", details["event_message"])
        self.assertTrue(eventlog.build_builtin_detection_records([row]))
