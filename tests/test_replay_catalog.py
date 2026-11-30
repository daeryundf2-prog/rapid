import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.run import run_triage_mode
from tests.test_d16_run import read_json, run_cli


def rendered_event(output):
    path = output / "artifacts" / "rapidtriage-artifacts-eventlog.json"
    for record in iter_payload_records(read_json(path), payload_path=path):
        if record["artifact_type"] == "eventlog-event":
            details = record["details"]
            rendering = details["message_rendering"]
            source = rendering["provenance"].get("provider_message_resource_source") or {}
            return details["event_id"], details["event_message"], rendering["status"], source.get("template_sha256")
    raise AssertionError("missing event")


class ReplayCatalogTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.input = self.base / "input"
        logs = self.input / "Windows/System32/winevt/Logs"
        logs.mkdir(parents=True)
        (logs / "Fixture.xml").write_text(
            '<Events><Event><System><Provider Name="Fixture"/><EventID>9001</EventID>'
            '<EventRecordID>7</EventRecordID><Channel>Fixture/Operational</Channel></System>'
            '<EventData><Data Name="Item">sheet</Data></EventData></Event></Events>', encoding="utf-8",
        )
        self.catalog = self.base / "catalog.json"
        self.template = "Synthetic event for {Item}."
        self.catalog.write_text(json.dumps({"Fixture": {"9001": self.template}}), encoding="utf-8")
        self.original = self.base / "original"
        self.options = {
            "record_detail": "full", "message_catalog_path": str(self.catalog),
            "structure_rows": False, "evtx_engine": "python",
        }
        run_triage_mode(self.input, mode="seizure", read_only=True, output_dir=self.original,
                       skip_groups=["messaging", "mobile"], collector_options={"eventlog": self.options})
        self.audit = self.original / "rapidtriage-run-audit.json"
        self.replay = self.base / "replay"

    def test_replay_restores_event_and_collector_settings(self):
        with redirect_stdout(io.StringIO()):
            run_cli(self.input, self.replay, "--replay-audit", str(self.audit))
        expected = ("9001", "Synthetic event for sheet.", "rendered-provider-catalog-template",
                    hashlib.sha256(self.template.encode()).hexdigest())
        self.assertEqual(rendered_event(self.original), expected)
        self.assertEqual(rendered_event(self.replay), expected)
        settings = read_json(self.replay / self.audit.name)["provenance"]["options"]["collector_options"]["eventlog"]
        for key, value in self.options.items():
            if key == "message_catalog_path":
                self.assertTrue(Path(settings[key]).samefile(value))
            else:
                self.assertEqual(settings[key], value)

    def test_replay_refuses_changed_missing_and_unversioned_catalog(self):
        audit = read_json(self.audit)
        content = self.catalog.read_bytes()
        for condition in ("changed", "missing", "unversioned"):
            with self.subTest(condition):
                self.replay = self.base / condition
                if condition == "changed":
                    self.catalog.write_bytes(content + b" ")
                elif condition == "missing":
                    self.catalog.unlink()
                else:
                    self.catalog.write_bytes(content)
                    audit["provenance"]["options"]["collector_options"]["eventlog"].pop("message_catalog_sha256", None)
                    self.audit.write_text(json.dumps(audit), encoding="utf-8")
                with redirect_stderr(io.StringIO()) as errors, redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
                    run_cli(self.input, self.replay, "--replay-audit", str(self.audit))
                self.assertIn("message_catalog", errors.getvalue())
                self.assertFalse(self.replay.exists())
