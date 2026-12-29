"""Event log rows read the usual command forms, FormatMessage escapes and EventData whitespace as Windows records them."""

from __future__ import annotations

import tempfile
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog import WindowsEventLogProvider
from rapidtriage.artifacts.windows.eventlog.detections import (
    BUILTIN_EVENT_RULES,
    builtin_rule_matches,
)
from rapidtriage.artifacts.windows.eventlog.message_catalog import (
    apply_manifest_insertions,
)
from rapidtriage.artifacts.windows.eventlog.messages import render_message_template
from rapidtriage.artifacts.windows.eventlog.taxonomy import suspicious_terms
from rapidtriage.artifacts.windows.execution.validation import execution_risk_flags

PAYLOAD = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"
RULES = {str(rule["id"]): rule for rule in BUILTIN_EVENT_RULES}


def _process_event(command: str) -> dict[str, object]:
    return {"event_id": "4688", "event_category": "process-created", "command_line": command, "data": {}}


def test_encoded_powershell_and_vssadmin_exe_forms_are_flagged() -> None:
    encoded = [
        rf"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -nop -w hidden -enc {PAYLOAD}",
        f"powershell -e {PAYLOAD}",
        f'"C:\\Program Files\\PowerShell\\7\\pwsh.exe" -NoProfile -ec {PAYLOAD}',
    ]
    for command in encoded:
        assert builtin_rule_matches(RULES["RT-EVTX-PS-ENCODED"], _process_event(command)), command
        assert "powershell -enc" in suspicious_terms({"CommandLine": command}, command), command
        assert "suspicious-command:powershell -enc" in execution_risk_flags("bam-entry", command, {}), command
    vss = '"C:\\Windows\\system32\\vssadmin.exe" Delete Shadows /All /Quiet'
    assert "vssadmin delete shadows" in suspicious_terms({"CommandLine": vss}, vss)
    assert "suspicious-command:vssadmin delete shadows" in execution_risk_flags("bam-entry", vss, {})
    # WHY: in the powershell.exe argument format "-ExecutionPolicy" shares the first letter but is no encoded command.
    assert "powershell -enc" not in suspicious_terms({}, "powershell.exe -ex RemoteSignedPolicyName")
    # WHY: in the JSON encoding of a data field (ParentCommandLine) a quoted image's closing quote is written \".
    parent = f'"C:\\Program Files\\PowerShell\\7\\pwsh.exe" -ec {PAYLOAD}'
    assert "powershell -enc" in suspicious_terms({"ParentCommandLine": parent})


def test_format_message_escapes_render_as_whitespace_and_values_stay_literal() -> None:
    template = "An account was successfully logged on.%n%nSubject:%n%tSecurity ID:%t%t%1!s! (%2)%."
    data = {"binxml_event_data_sequence": [{"value": "S-1-5-18"}, {"value": "50%n"}]}

    message, missing, _used = render_message_template(template, data)

    assert message == "An account was successfully logged on. Subject: Security ID: S-1-5-18 (50%n)."
    assert missing == []
    assert apply_manifest_insertions("Security ID:%t%1!s!", ["SubjectUserSid"]) == "Security ID:%t{SubjectUserSid}"


def test_xml_export_keeps_event_data_whitespace() -> None:
    event = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        "<Provider Name='Microsoft-Windows-Sysmon'/><EventID>11</EventID><Level>4</Level>"
        "<TimeCreated SystemTime='2024-05-01T10:00:00.0000000Z'/><EventRecordID>7</EventRecordID>"
        "<Channel>Microsoft-Windows-Sysmon/Operational</Channel><Computer>WS01</Computer></System>"
        "<EventData><Data Name='TargetFilename'>C:\\Users\\Public\\svchost.exe </Data></EventData></Event>"
    )
    with tempfile.TemporaryDirectory() as temp:
        (Path(temp) / "evtx-export-0.xml").write_text(
            f"<?xml version='1.0' encoding='utf-8'?><Events>{event}</Events>", encoding="utf-8"
        )
        rows = [record.to_dict() for record in WindowsEventLogProvider().collect(Path(temp))]

    events = [row for row in rows if row["artifact_type"] == "eventlog-event"]
    assert [row["details"]["data"]["TargetFilename"] for row in events] == ["C:\\Users\\Public\\svchost.exe "]
