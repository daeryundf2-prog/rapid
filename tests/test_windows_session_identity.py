import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog.exports import collect_xml_events
from rapidtriage.artifacts.windows.eventlog.logon_sessions import (
    build_logon_session_records,
    logon_session_input_record,
)
from rapidtriage.artifacts.windows.eventlog.provider_identity import (
    PROVIDER_SECURITY_AUDITING,
)
from tests.test_reread_rows import follow


def sessions(*events, forwarded=False, recovered=False, user="operator", computer="PC", provider=""):
    provider = provider or (
        'Guid="{54849625-5478-4994-a5ba-3e3b0328c30d}"'
        if forwarded
        else f'Name="{PROVIDER_SECURITY_AUDITING}"'
    )
    channel = "ForwardedEvents" if forwarded else "Security"
    xml = []
    for n, (code, domain, sid, login) in enumerate(events):
        side = "Subject" if code == 4672 else "Target"
        xml.append(f"""<Event><System><Provider {provider}/><EventID>{code}</EventID>
        <TimeCreated SystemTime="2025-03-01T00:{n:02}:00Z"/><EventRecordID>{n + 1}</EventRecordID>
        <Channel>{channel}</Channel><Computer>{computer}</Computer></System><EventData>
        <Data Name="{side}UserName">{user}</Data><Data Name="{side}DomainName">{domain}</Data>
        <Data Name="{side}UserSid">{sid}</Data><Data Name="{side}LogonId">{login}</Data>
        <Data Name="LogonType">3</Data></EventData></Event>""")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "Security.xml"
        path.write_text("<Events>" + "".join(xml) + "</Events>")
        records = [logon_session_input_record(row) for row in collect_xml_events(path)]
        if recovered:
            records[-1].details["evtx_record_state"] = "slack-recovered"
        return [r.details for r in build_logon_session_records(path.parent, records)]


A = "S-1-5-21-1-2-3-1001"
B = "S-1-5-21-1-2-3-1002"
START = (4624, "A", A, "0x41")
END = (4634, "A", A, "0x41")


class SessionIdentityTests(unittest.TestCase):
    def test_domain_alias_and_sid(self):
        for left, right in [
            ("DEV.A.TEST", "DEV.B.TEST"),
            ("SALES.CORP.TEST", "CORP"),
            ("A", "A"),
        ]:
            rows = sessions((4624, left, A, "0x41"), (4634, right, B, "0x41"))
            self.assertEqual([r["duration_seconds"] for r in rows], [None, None])
        self.assertEqual(
            len(sessions((4624, "DEV.A.TEST", "", "3"), (4634, "DEV.B.TEST", "", "3"))),
            2,
        )
        self.assertEqual(
            sessions((4624, "A.LOCAL", A, "0x41"), END)[0]["duration_seconds"], 60
        )

        for left, right in [("corp.acme.test", "ACME"), ("ad.example.test", "HQ")]:
            rows = sessions((4624, left, A, "0x41"), (4672, right, A, "0x41"), (4634, right, A, "0x41"))
            self.assertEqual([r["duration_seconds"] for r in rows], [120])
        self.assertEqual(sessions((4624, "corp.acme.test", "", "3"), (4634, "ACME", "", "3"))[0]["duration_seconds"], 60)
        # One account has no SID and two others do: the record without an account stays apart.
        rows = sessions((4624, "A", A, "3"), (4624, "B", B, "3"), (4634, "", "", "3"))
        self.assertEqual([r["duration_seconds"] for r in rows], [None] * 3)

        for first, last in [(("", A), ("A", "")), (("A", ""), ("", A))]:
            rows = sessions((4624, *first, "3"), (4634, *last, "3"))
            self.assertEqual([r["duration_seconds"] for r in rows], [60])

    def test_privilege_subject(self):
        rows = sessions(START, (4672, "B", B, "0x41"), END)
        self.assertEqual(rows[0]["event_ids"], ["4624", "4634"])
        self.assertEqual(rows[0]["duration_seconds"], 120)
        self.assertEqual(rows[1]["target_domain_name"], "B")

    def test_recovery_does_not_split_live_account(self):
        rows = sessions(
            START, (4634, "", A, "0x41"), (4624, "B", B, "0x41"), recovered=True
        )
        self.assertEqual([r["duration_seconds"] for r in rows], [60, None])

    def test_recovered_record_joins_the_live_account(self):
        rows = sessions(
            (4624, "A", "", "3"), (4634, "A", "", "3"), (4624, "", A, "3"), recovered=True
        )
        self.assertEqual(
            [(r["duration_seconds"], r["recovery_candidate_count"]) for r in rows],
            [(60, 1)],
        )

    def test_marks_of_an_earlier_reading_stay(self):
        """The rows that the version before this one gave: no SID, no account domain, the short domain in the key."""
        new = sessions(START, (4672, "A", A, "0x41"), END, (4624, "lab.test", B, "0x41"))
        self.assertEqual([row["session_key"] for row in new], ["PC|operator|0x41|a", "PC|operator|0x41|lab"])
        old = [
            {
                **row,
                "parser_version": "eventlog-normalized-v30",
                "events": [
                    {name: value for name, value in event.items() if name not in {"user_sid", "account_domain_name"}}
                    for event in row["events"]
                ],
            }
            for row in new
        ]
        self.assertEqual(old[0]["events"][1]["target_domain_name"], "")
        self.assertEqual(follow(old, new, kind="eventlog-logon-session"), {0: 0, 1: 1})

    def test_id_and_type_are_separate(self):
        self.assertEqual(len(sessions((4624, "A", A, "3"), (4634, "A", A, ""))), 2)

    def test_forwarded_security(self):
        self.assertEqual(len(sessions(START, forwarded=True)), 1)

    def test_display_name_of_the_provider(self):
        name = 'Name="Microsoft Windows security auditing."'
        self.assertEqual(len(sessions(START, END, provider=name)), 1)

    def test_privilege_only(self):
        self.assertEqual(
            sessions((4672, "B", B, "3"))[0]["session_status"],
            "supplementary-events-only",
        )
