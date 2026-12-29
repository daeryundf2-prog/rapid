"""Hunt 6 (d, b) regressions: SrumECmd columns, Sysmon/PowerShellCore event fields, execution corroboration,
stale evidence hashes, linked-run evidence size and the split RAW registration hash in the report."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows import eventlog
from rapidtriage.artifacts.windows.execution import collect_srum_imports
from rapidtriage.artifacts.windows.execution.summary import ExecutionSummaryBuilder
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.models import ArtifactRecord
from rapidtriage.core.report_evidence import evidence_facts
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

HAS_FASTAPI = True
try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError as exc:  # pragma: no cover - optional dependency
    if exc.name == "fastapi":
        HAS_FASTAPI = False
    else:
        raise

if HAS_FASTAPI:
    from rapidtriage.api.app import create_app
    from rapidtriage.api.app.case_workspace import CaseWorkspace

TOKEN = "rapidtriage-test-token"


def event(**fields: object) -> dict[str, object]:
    return eventlog.details_from_mapping(
        fields, parser="windows-eventlog-json", source_format="json", source_path=Path("sample.json"),
        source_index=0, source_hashes={},
    )


class SrumECmdExportTests(unittest.TestCase):
    def test_exeinfo_names_the_program_and_profilename_the_network(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp) / "SRUM"
            folder.mkdir()
            (folder / "20251225_SrumECmd_NetworkUsages_Output.csv").write_text(
                "Id,Timestamp,ExeInfo,ExeInfoDescription,ExeTimestamp,SidType,Sid,UserName,UserId,AppId,"
                "BytesReceived,BytesSent,InterfaceLuid,InterfaceType,L2ProfileFlags,L2ProfileId,ProfileName\n"
                "7,2025-12-01 10:00:00,\\device\\harddiskvolume3\\users\\a\\onedrive.exe,,,,S-1-5-21-1,a,1,301,"
                "10,5000000000,1689399632855040,IF_TYPE_IEEE80211,0,268435458,CorpWiFi\n",
                encoding="utf-8",
            )
            [row] = [record.details for record in collect_srum_imports(Path(temp))]
        self.assertEqual(
            (row["app_id"], row["executable_path"], row["network_profile"]),
            ("\\device\\harddiskvolume3\\users\\a\\onedrive.exe",) * 2 + ("CorpWiFi",),
        )


class EventFieldTests(unittest.TestCase):
    def test_sysmon_parent_image_and_target_filename_are_pivots(self) -> None:
        sysmon = "Microsoft-Windows-Sysmon"
        created = event(ProviderName=sysmon, Channel=f"{sysmon}/Operational", EventID=1,
                        Image="C:\\Windows\\System32\\cmd.exe", ParentImage="C:\\Windows\\explorer.exe")
        written = event(ProviderName=sysmon, Channel=f"{sysmon}/Operational", EventID=11,
                        Image="C:\\Windows\\System32\\cmd.exe", TargetFilename="C:\\Users\\Public\\a.exe")
        self.assertEqual(
            (created["parent_process_name"], written["local_file"]),
            ("C:\\Windows\\explorer.exe", "C:\\Users\\Public\\a.exe"),
        )

    def test_powershell_core_script_block_is_a_script_block(self) -> None:
        for identity in ({"ProviderName": "PowerShellCore"}, {"ProviderGuid": "{F90714A8-5509-434A-BF6D-B1624C8A19A2}"}):
            with self.subTest(identity=identity):
                details = event(**identity, Channel="PowerShellCore/Operational", EventID=4104,
                                ScriptBlockText="vssadmin delete shadows /all /quiet")
                row = eventlog.event_record(Path("sample.json"), "eventlog-event", details)
                rules = [record.details["rule"]["id"] for record in eventlog.build_builtin_detection_records([row])]
                self.assertEqual(details["event_category"], "powershell-script-block")
                self.assertIn("high-value-event-id:4104", details["risk_flags"])
                self.assertIn("RT-EVTX-VSC-DELETION", rules)


class ExecutionCorroborationTests(unittest.TestCase):
    @staticmethod
    def status(*artifact_types: str) -> str:
        builder = ExecutionSummaryBuilder()
        for artifact_type in artifact_types:
            builder.observe(ArtifactRecord(provider="windows-execution", artifact_type=artifact_type, path="x",
                                           supported=True, details={"executable_path": "C:\\Tools\\evil.exe"}))
        record = builder.build(Path("."))
        assert record is not None
        [group] = record.details["groups"]
        return group["correlation_profile"]["status"]

    def test_hive_decoded_rows_corroborate_like_reg_export_rows(self) -> None:
        self.assertEqual(
            (self.status("bam-entry", "amcache-entry"), self.status("bam-schema-entry", "amcache-schema-row"),
             self.status("bam-entry", "bam-schema-entry")),
            ("multi-signal-corroborated", "multi-signal-corroborated", "multi-signal-review-required"),
        )


class SplitRawRegistrationHashReportTests(unittest.TestCase):
    def test_registration_hash_of_one_raw_part_names_that_part(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            first = Path(temp) / "disk.001"
            first.write_bytes(b"a" * 512)
            (Path(temp) / "disk.002").write_bytes(b"b" * 512)
            intake = {"path": str(first), "source_type": "raw", "hashes": {"sha256": "ab" * 32},
                      "hash_status": "computed", "size_bytes": 1024}
            facts = dict(evidence_facts({"source": {"type": "raw-image", "source_path": str(first)}}, None, intake))
        [(label, value)] = [(label, value) for label, value in facts.items() if label.startswith("등록 때 계산한 해시")]
        self.assertIn("disk", label)
        self.assertIn("001", label)
        self.assertIn("이 조각 파일 하나의 값입니다. 분할 이미지 파일 2개 전체의 해시가 아닙니다.", value)


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class CaseEvidenceApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.temp = Path(self._temp.name)
        self.store = RunJobStore()
        app = create_app(self.store, auth_token=TOKEN, cases_db_path=self.temp / "workspace" / "rapidtriage-cases.db")
        self.client = TestClient(app, headers={"X-RapidTriage-Token": TOKEN})
        self.workspace = self.client.app.state.case_workspace
        created = self.client.post("/api/cases", json={"case_number": "2026-1", "name": "n", "examiner": "kim"})
        self.assertEqual(created.status_code, 201, created.text)
        self.case_id = created.json()["case"]["case_id"]

    def tearDown(self) -> None:
        self.workspace.join_hash_jobs()
        self.client.close()
        self._temp.cleanup()

    def test_a_hash_this_server_lost_can_be_started_again(self) -> None:
        export = self.temp / "export.bin"
        export.write_bytes(b"bytes to hash")
        url = f"/api/cases/{self.case_id}/evidence"
        # WHY: the worker ends without recording an outcome, so the evidence row stays `hashing` in the DB.
        with patch.object(CaseWorkspace, "_hash_worker", lambda *_args: None):
            added = self.client.post(url, json={
                "evidence_number": "E-01", "source_type": "export", "path": str(export), "verify_hash": True})
            self.workspace.join_hash_jobs()
        self.assertEqual(added.status_code, 201, added.text)
        citation = added.json()["evidence"]["citation_id"]
        self.assertEqual(self.client.get(url).json()["evidence"][0]["hash_status"], "interrupted")

        again = self.client.post(f"{url}/{citation}/hash")
        self.workspace.join_hash_jobs()

        self.assertEqual(again.status_code, 202, again.text)
        stored = self.workspace.intake.get_evidence(self.case_id, citation)
        self.assertEqual((stored["hash_status"], stored["hashes"].get("sha256")),
                         ("computed", hashlib.sha256(b"bytes to hash").hexdigest()))

    def test_evidence_created_by_linking_a_run_counts_every_raw_part(self) -> None:
        first = self.temp / "disk.001"
        first.write_bytes(b"a" * 1000)
        (self.temp / "disk.002").write_bytes(b"b" * 700)
        run_dir = self.temp / "old-run"
        run_dir.mkdir()
        summary = run_dir / "rapidtriage-run-summary.json"
        summary.write_text(json.dumps({
            "profile_version": "rapidtriage-run-summary-v1", "mode": "fraud", "root": str(first),
            "output_dir": str(run_dir), "outputs": {"summary": str(summary)},
        }), encoding="utf-8")
        job = self.store.import_completed_run(run_dir)

        linked = self.client.post(f"/api/cases/{self.case_id}/runs/link",
                                  json={"run_id": job.run_id, "evidence_number": "E-07"})

        self.assertEqual(linked.status_code, 201, linked.text)
        [evidence] = self.client.get(f"/api/cases/{self.case_id}/evidence").json()["evidence"]
        self.assertEqual((evidence["source_type"], evidence["size_bytes"]), ("raw", 1700))


if __name__ == "__main__":
    unittest.main()
