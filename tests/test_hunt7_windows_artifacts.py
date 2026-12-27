"""Hunt 7 (Windows) regressions: event-log rule counts, BAM key paths, damaged task files, legacy .evt strings,
ShimCache header counts, task actions and paths, Defender MPLog, XP Chromium profiles and SRUM dates."""

from __future__ import annotations

import dataclasses
import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog import build_builtin_detection_records
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.triage_rules.engine import TriageInputs, run_triage_flags


def run_rules(kind: str, rows: list[dict[str, object]]) -> dict[str, object]:
    with tempfile.TemporaryDirectory() as tmp:
        payload_path = Path(tmp) / f"{kind}.json"
        payload_path.write_text(json.dumps({"kind": kind, "artifacts": rows, "record_count": len(rows)}), encoding="utf-8")
        return run_triage_flags(
            TriageInputs(output_dir=Path(tmp), artifact_payloads={kind: payload_path}), Path(tmp) / "out", source_label="synthetic"
        )


class EventRuleCountTests(unittest.TestCase):
    """W01: an event and the built-in detection row beside it are one flagged event."""

    def test_event_with_builtin_detection_row_is_flagged_once(self) -> None:
        def event(path: str, **details: object) -> ArtifactRecord:
            base = {"parser": "synthetic", "evtx_record_state": "live", "timestamp": "2026-01-02T03:04:05+00:00"}
            return ArtifactRecord(
                provider="windows-eventlog-artifacts", artifact_type="eventlog-event", path=path, supported=True, details={**base, **details}
            )

        events = [
            event(
                "C:/ev/System.evtx", event_id="104", provider_name="Microsoft-Windows-Eventlog", channel="System", record_id="7",
                computer="HOST1", event_category="system-log-cleared",
            ),
            event(
                "C:/ev/Microsoft-Windows-Bits-Client%4Operational.evtx", event_id="59", provider_name="Microsoft-Windows-Bits-Client",
                channel="Microsoft-Windows-Bits-Client/Operational", record_id="9", url="https://payload.example.net/a.exe",
                computer="HOST1", event_category="bits-client-event",
            ),
        ]
        rows: list[dict[str, object]] = []
        for record in events:
            rows.append(dataclasses.asdict(record))
            detections = build_builtin_detection_records([record])
            self.assertTrue(detections)
            rows.extend(dataclasses.asdict(detection) for detection in detections)
        by_rule = run_rules("eventlog", rows)["by_rule"]
        self.assertEqual(by_rule.get("eventlog.log_cleared"), 1)
        self.assertEqual(by_rule.get("eventlog.bits_non_microsoft_transfer"), 1)


class BamKeyPathTests(unittest.TestCase):
    """W02: a BAM row cites the UserSettings key it was read from, with or without ``State``."""

    def test_both_layouts_cite_their_own_key(self) -> None:
        from rapidtriage.artifacts.windows.execution.bam_dam import build_native_bam_dam_records
        from tests.test_parser_quality_registry import REG_DWORD, HiveWriter, Key, dword

        sid = "S-1-5-21-111-222-333-1001"
        root = Key("ROOT")
        for relative, program in (("Services\\bam\\UserSettings", "a.exe"), ("Services\\bam\\State\\UserSettings", "b.exe")):
            sid_key = root.path(f"ControlSet001\\{relative}\\{sid}")
            sid_key.value(f"\\Device\\HarddiskVolume3\\Tools\\{program}", 3, (133_485_408_000_000_000).to_bytes(8, "little") + bytes(16))
            sid_key.value("Version", REG_DWORD, dword(1))
        with tempfile.TemporaryDirectory() as tmp:
            hive = Path(tmp) / "SYSTEM"
            hive.write_bytes(HiveWriter().build(root))
            keys = {
                record.details["executable_path"].rsplit("\\", 1)[-1]: record.details["source_key"]
                for record in build_native_bam_dam_records(hive)
                if record.artifact_type == "bam-schema-entry"
            }
        self.assertEqual(
            keys,
            {
                "a.exe": f"SYSTEM\\ControlSet001\\Services\\bam\\UserSettings\\{sid}",
                "b.exe": f"SYSTEM\\ControlSet001\\Services\\bam\\State\\UserSettings\\{sid}",
            },
        )


TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><URI>\\{name}</URI></RegistrationInfo>
  <Actions Context="Author">{actions}</Actions>
</Task>"""


def task_xml(name: str, *commands: str) -> str:
    return TASK_XML.format(name=name, actions="".join(f"<Exec><Command>{command}</Command></Exec>" for command in commands))


def write_tasks(root: Path, tasks: dict[str, str]) -> list[dict[str, object]]:
    from rapidtriage.artifacts.windows.system.tasks import collect_task_scheduler

    folder = root / "Windows" / "System32" / "Tasks"
    folder.mkdir(parents=True)
    for name, text in tasks.items():
        (folder / name).write_bytes(text.encode("utf-16"))
    return [dataclasses.asdict(record) for record in collect_task_scheduler(root)]


def flags_of(payloads: dict[str, list[dict[str, object]]]) -> list[dict[str, object]]:
    with tempfile.TemporaryDirectory() as tmp:
        paths = {}
        for kind, rows in payloads.items():
            paths[kind] = Path(tmp) / f"{kind}.json"
            paths[kind].write_text(json.dumps({"kind": kind, "artifacts": rows, "record_count": len(rows)}, default=str), encoding="utf-8")
        out = Path(tmp) / "out"
        run_triage_flags(TriageInputs(output_dir=Path(tmp), artifact_payloads=paths), out, source_label="synthetic")
        return [json.loads(line) for line in (out / "flags.jsonl").read_text(encoding="utf-8").splitlines()]


class DamagedTaskFileTests(unittest.TestCase):
    """W03: a task file that is present but not readable XML is not reported as a missing (deleted) file."""

    def test_damaged_task_file_is_not_called_missing(self) -> None:
        def tree_row(name: str) -> dict[str, object]:
            key = f"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\{name}"
            return dataclasses.asdict(
                ArtifactRecord(
                    provider="windows-registry", artifact_type="registry-key-tree-node", path="C:/ev/SOFTWARE", supported=True,
                    details={"key_path": key, "name": name, "value_names": ["Id", "Index", "SD"]},
                )
            )

        with tempfile.TemporaryDirectory() as tmp:
            system_rows = write_tasks(
                Path(tmp),
                {
                    "Good": task_xml("Good", "C:\\Windows\\System32\\notepad.exe"),
                    "Evil": task_xml("Evil", "C:\\Users\\Public\\x.exe")[:-40],
                },
            )
        self.assertIn("collection-error", [row["artifact_type"] for row in system_rows])
        lines = flags_of({"windows-system": system_rows, "windows-registry": [tree_row("Good"), tree_row("Evil"), tree_row("Gone")]})
        notes = {
            flag["evidence"]["task"]: flag["note"] for line in lines for flag in line["flags"] if flag["id"] == "accounts.task_mismatch"
        }
        self.assertEqual(set(notes), {"gone", "evil"}, notes)
        self.assertIn("작업 파일이 없음", notes["gone"])
        self.assertIn("읽지 못함", notes["evil"])
        self.assertNotIn("없음", notes["evil"])


if __name__ == "__main__":
    unittest.main()
