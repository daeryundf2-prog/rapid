"""CLI commands whose exit code or written file a script relies on.

Exit codes: argparse uses 2 for a refused request; ``report-numbers`` exits 1 on a mismatch and
``forensic-validation-batches-assess --strict-*`` non-zero unless every dataset is ready (``--help`` texts and
docs/rapidtriage-user-guide.md). NTFS metadata bytes come from the builders in ``tests.windows_artifact_fixtures``.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from rapidtriage.cli import build_parser, main, validation
from rapidtriage.core import telemetry
from rapidtriage.core.ntfs_metadata import extract_ntfs_metadata
from rapidtriage.core.recovery import (
    CANDIDATE_KIND_DELETED_ENTRY,
    CANDIDATE_KIND_EXISTING,
)
from rapidtriage.core.telemetry.recorder import ACTIVE_ENV, DIR_ENV, DISABLE_ENV
from tests.search_index_fixture import EXPECTED_DOCS, build_fixture_run
from tests.windows_artifact_fixtures import build_minimal_mft, build_minimal_usn_journal

USN_REASON_FILE_CREATE = 0x00000100
USN_REASON_FILE_DELETE = 0x00000200
MMLS = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000002047   0000002048   Unallocated
002:  000:000   0000002048   0000206847   0000204800   NTFS / exFAT (0x07)
"""


# One parser serves every call of the module: building it takes most of a command's time.
_PARSER = functools.cache(build_parser)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _CliCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name).resolve()
        parser = mock.patch("rapidtriage.cli.build_parser", _PARSER)
        parser.start()
        self.addCleanup(parser.stop)

    def run_cli(self, *args: object) -> tuple[int, str, str]:
        """``(exit code, stdout, stderr)``."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main([str(arg) for arg in args])
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, out.getvalue(), err.getvalue()

    def write_json(self, name: str, payload: object) -> Path:
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        return path


class NtfsMetaCommandTests(_CliCase):
    def setUp(self) -> None:
        super().setUp()
        self.image = self.dir / "disk.raw"
        self.image.write_bytes(b"\x00" * 1024)
        self.out = self.dir / "meta"
        self.journal = b"\x00" * 64 + build_minimal_usn_journal(
            "생성.txt", datetime(2024, 4, 1, 4, 6, 7, tzinfo=timezone.utc), USN_REASON_FILE_CREATE
        ) + build_minimal_usn_journal("deleted.txt", datetime(2024, 4, 1, 4, 5, 8, tzinfo=timezone.utc), USN_REASON_FILE_DELETE)
        self.commands: list[list[str]] = []

    def extract(self, *args: object, streams: dict[str, bytes], tools: bool = True) -> tuple[int, str, str]:
        """Run ``ntfs-meta`` with Sleuth Kit replaced: ``streams`` maps an ``icat`` address to its content."""

        def runner(command) -> subprocess.CompletedProcess:
            argv = [str(part) for part in command]
            text = MMLS if argv[0] == "mmls" else "r/r 90-128-3:\t$UsnJrnl:$Max\nr/r 90-128-7:\t$UsnJrnl:$J\n"
            return subprocess.CompletedProcess(argv, 0, text, "")

        def stream(command, path: Path) -> subprocess.CompletedProcess:
            argv = [str(part) for part in command]
            self.commands.append(argv)
            content = streams.get(argv[-1])
            path.write_bytes(content or b"")
            return subprocess.CompletedProcess(argv, 0 if content else 1, b"", b"" if content else b"no such inode")

        fake = functools.partial(
            extract_ntfs_metadata, runner=runner, stream_runner=stream, tool_resolver=lambda name: f"/usr/bin/{name}" if tools else None
        )
        with mock.patch("rapidtriage.cli.collect.extract_ntfs_metadata", fake):
            return self.run_cli("ntfs-meta", self.image, "--output-dir", self.out, *args)

    def test_manifest_and_audit_describe_the_extracted_streams(self) -> None:
        code, _, err = self.extract("--parse", streams={"0": build_minimal_mft(), "90-128-7": self.journal})
        self.assertEqual(code, 0, err)
        manifest = json.loads((self.out / "rapidtriage-ntfs-meta.json").read_text(encoding="utf-8"))
        self.assertEqual((manifest["partition"]["start_sector"], manifest["partition"]["byte_offset"]), (2048, 2048 * 512))
        self.assertEqual((self.out / "UsnJrnl_J.bin").read_bytes(), self.journal)
        self.assertEqual(manifest["outputs"]["usn_journal"]["sha256"], hashlib.sha256(self.journal).hexdigest())
        self.assertEqual({row["target"] for row in manifest["skipped"]}, {"logfile", "boot"})

        journal = manifest["parse"]["usn_journal"]
        self.assertEqual((journal["record_count"], journal["record_limit_reached"], journal["scanned_bytes"]), (2, False, len(self.journal)))
        self.assertEqual(journal["candidate_kind_counts"], {CANDIDATE_KIND_EXISTING: 1, CANDIDATE_KIND_DELETED_ENTRY: 1})
        stamps = [datetime.fromisoformat(str(journal["timestamp_range"][edge]).replace("Z", "+00:00")) for edge in ("earliest", "latest")]
        self.assertEqual(stamps, [datetime(2024, 4, 1, 4, 5, 8, tzinfo=timezone.utc), datetime(2024, 4, 1, 4, 6, 7, tzinfo=timezone.utc)])
        self.assertEqual(manifest["parse"]["mft"]["native_record_count"], 1)

        (audit_path,) = self.out.glob("*audit*.json")
        audit = json.loads(audit_path.read_text(encoding="utf-8"))
        hashed = {Path(row["path"]).name: row["sha256"] for row in audit["integrity"]["generated_outputs"]}
        self.assertEqual(hashed, {name: _sha256(self.out / name) for name in ("rapidtriage-ntfs-meta.json", "MFT.bin", "UsnJrnl_J.bin")})

    def test_missing_journal_is_named_and_adds_no_parse_result(self) -> None:
        code, out, _ = self.extract("--parse", "--json", streams={"0": build_minimal_mft()})
        payload = json.loads(out)
        self.assertEqual((code, payload["extraction_status"], list(payload["outputs"])), (0, "partial", ["mft"]))
        self.assertEqual(list(payload["parse"]), ["mft"])
        self.assertFalse((self.out / "UsnJrnl_J.bin").exists())
        self.assertIn("usn_journal", {row["target"] for row in payload["skipped"]})

    def test_full_journal_and_partition_choices_reach_the_tool(self) -> None:
        self.assertEqual(self.extract("--full-journal", "--partition-offset", 2048, streams={"0": b"x", "90-128-7": b"y"})[0], 0)
        journal = next(argv for argv in self.commands if argv[-1] == "90-128-7")
        self.assertEqual(journal, ["icat", "-o", "2048", str(self.image), "90-128-7"])

    def test_refused_extraction_exits_2_without_a_manifest(self) -> None:
        for name, args, tools in (("no Sleuth Kit", (), False), ("no such partition", ("--partition-offset", 63), True)):
            with self.subTest(name):
                code, _, err = self.extract(*args, streams={"0": b"x"}, tools=tools)
                self.assertEqual(code, 2)
                self.assertTrue(err)
                self.assertFalse((self.out / "rapidtriage-ntfs-meta.json").exists())


class ReportNumbersCommandTests(_CliCase):
    def test_exit_code_follows_the_bound_numbers(self) -> None:
        report = self.dir / "report.md"
        report.write_text("# 보고서\n\n- 검토 항목 수: 3\n- 보고서 포함 후보 수: 2\n", encoding="utf-8")
        same = self.write_json("same.json", {"summary": {"bookmark_count": 3, "report_item_count": 2}})
        other = self.write_json("other.json", {"summary": {"bookmark_count": 3, "report_item_count": 1}})
        cut = self.dir / "cut.json"
        cut.write_bytes(same.read_bytes()[:-2])

        self.assertEqual(self.run_cli("report-numbers", report, "--case", same)[0], 0)
        code, out, _ = self.run_cli("report-numbers", report, "--case", other, "--json")
        result = json.loads(out)
        self.assertEqual((code, result["verdict"], len(result["mismatches"])), (1, "failed", 1))
        self.assertIn("line 4", result["mismatches"][0])
        self.assertIn("incomplete", self.run_cli("report-numbers", report)[1])
        for path, case in ((report, cut), (report, self.dir / "absent.json"), (self.dir / "absent.md", same)):
            with self.subTest(path=path.name, case=case.name):
                self.assertEqual(self.run_cli("report-numbers", path, "--case", case)[0], 2)


class SearchIndexCommandTests(_CliCase):
    def test_index_holds_every_fixture_document_where_asked(self) -> None:
        run = build_fixture_run(self.dir)["run_dir"]
        elsewhere = self.dir / "index" / "case.db"
        for args, target in (((), run / "rapidtriage-search.db"), (("--output", elsewhere, "--run-id", "case-7"), elsewhere)):
            with self.subTest(target=target.name):
                code, out, err = self.run_cli("search-index", run, "--json", *args)
                self.assertEqual((code, json.loads(out)["doc_count"]), (0, EXPECTED_DOCS), err)
                with closing(sqlite3.connect(target)) as connection:
                    self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone(), ("ok",))

    def test_unreadable_run_exits_2_and_leaves_no_index(self) -> None:
        run = build_fixture_run(self.dir)["run_dir"]
        summary = run / "rapidtriage-run-summary.json"
        summary.write_bytes(summary.read_bytes()[:-10])
        for target in (run, self.dir / "absent"):
            with self.subTest(target.name):
                code, _, err = self.run_cli("search-index", target)
                self.assertEqual(code, 2)
                self.assertIn("run summary not readable", err)
        self.assertEqual(list(run.glob("*search*")), [])


    def test_a_copied_run_is_indexed_in_the_copy(self) -> None:
        """The copy's summary still names the original output_dir; the original must not change."""
        run = build_fixture_run(self.dir)["run_dir"]
        copy = self.dir / "copy"
        shutil.copytree(run, copy)
        for named in (copy, copy / "rapidtriage-run-summary.json"):
            with self.subTest(named.name):
                self.assertEqual(self.run_cli("search-index", named)[0], 0)
                self.assertEqual([(folder / "rapidtriage-search.db").exists() for folder in (run, copy)], [False, True])
                (copy / "rapidtriage-search.db").unlink()

    def test_a_validation_diff_is_attached_to_the_named_copy(self) -> None:
        run = build_fixture_run(self.dir)["run_dir"]
        copy = self.dir / "copy"
        shutil.copytree(run, copy)
        diff = self.write_json("diff.json", {"command": "cross-tool-validate", "status": "pass"})
        code, out, err = self.run_cli("run-attach-validation-diff", copy, "--diff-output", f"usn={diff}", "--json")
        self.assertEqual(code, 0, err)
        attached = Path(json.loads(out)["attached_outputs"][0]["attached_path"])
        self.assertEqual((attached.parent, (run / "validation-diffs").exists()), ((copy / "validation-diffs").resolve(), False))


class ImageWorkflowCommandTests(_CliCase):
    def compare(self, rapid_rows: int, trusted_rows: int, *, last_hash: str = "a") -> dict:
        paths = []
        for name, count, last in (("rapid", rapid_rows, "a"), ("trusted", trusted_rows, last_hash)):
            hashes = ["a"] * (count - 1) + [last]
            path = self.dir / f"{name}.csv"
            path.write_text(
                "source_path,partition_start_sector,extracted_sha256\n" + "".join(f"f{i},63,{h * 64}\n" for i, h in enumerate(hashes)),
                encoding="utf-8",
            )
            paths.append(path)
        code, out, err = self.run_cli(
            "image-workflow-validate", "--item-number", "24", "--rapid-output", paths[0], "--trusted-output", paths[1],
            "--trusted-tool", "fls", "--json",
        )
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def test_rows_behind_the_cap_are_never_a_pass(self) -> None:
        cut = ["rapid-output-row-cap-truncated", "reference-output-row-cap-truncated"]
        gap = "virtual-disk-trusted-conversion-diff-required"
        with mock.patch.object(validation, "IMAGE_WORKFLOW_MAX_ROWS", 2):
            for name, rows, last, status, blockers in (
                ("exactly the cap", (2, 2), "a", "pass", []),
                ("mismatch behind the cap", (3, 3), "b", "incomplete-row-cap-reached", [gap, *cut]),
                ("one file cut", (2, 3), "a", "incomplete-row-cap-reached", [gap, cut[1]]),
                ("mismatch before the cap", (2, 2), "b", "diffs-present", [gap]),
            ):
                with self.subTest(name):
                    result = self.compare(*rows, last_hash=last)
                    self.assertEqual((result["status"], result["commercial_grade_evidence"]), (status, status == "pass"))
                    self.assertEqual(result["reportability_decision"]["blockers"], blockers)
                    self.assertEqual((result["row_cap"], result["rapid_row_count"], result["trusted_row_count"]), (2, 2, 2))


class TelemetryCommandTests(_CliCase):
    def setUp(self) -> None:
        super().setUp()
        self.log = self.dir / "telemetry"
        environ = mock.patch.dict(os.environ, {DIR_ENV: str(self.log), ACTIVE_ENV: "1"})
        environ.start()
        self.addCleanup(environ.stop)
        os.environ.pop(DISABLE_ENV, None)

    def test_disable_stops_recording_until_enable(self) -> None:
        def status() -> tuple[bool, int]:
            code, out, _ = self.run_cli("telemetry", "status")
            payload = json.loads(out)
            self.assertEqual((code, payload["directory"]), (0, str(self.log)))
            return payload["recording"], payload["event_count"]

        telemetry.record("crash_reported", {"component": "api"})
        self.assertEqual(status(), (True, 1))
        self.assertEqual(self.run_cli("telemetry", "disable")[0], 0)
        telemetry.record("crash_reported", {"component": "api"})
        self.assertEqual(status(), (False, 1))
        self.assertEqual(self.run_cli("telemetry", "enable")[0], 0)
        telemetry.record("crash_reported", {"component": "api"})
        self.assertEqual(status(), (True, 2))

    def test_export_writes_only_a_reviewed_new_bundle(self) -> None:
        telemetry.record("crash_reported", {"component": "api"})
        code, out, _ = self.run_cli("telemetry", "export", "--out", self.dir / "bundle")
        events = self.dir / "bundle" / "events.jsonl"
        manifest = json.loads((self.dir / "bundle" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual((code, json.loads(out)), (0, manifest))
        text = events.read_bytes().replace(b"\r\n", b"\n")
        self.assertEqual((manifest["event_count"], len(text.splitlines())), (1, 1))
        self.assertEqual(manifest["events_sha256"], hashlib.sha256(text).hexdigest())
        self.assertEqual(self.run_cli("telemetry", "export")[0], 2)
        self.assertEqual(self.run_cli("telemetry", "export", "--out", self.dir / "bundle")[0], 2)

        (log,) = self.log.glob("events-*.jsonl")
        line = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
        line["props"]["path"] = "C:\\Users\\kim\\secret.docx"
        log.write_text(json.dumps(line) + "\n", encoding="utf-8")
        self.assertEqual(self.run_cli("telemetry", "export", "--out", self.dir / "second")[0], 2)
        self.assertFalse((self.dir / "second").exists())


class ReadinessCommandTests(_CliCase):
    EVIDENCE = ("source_evidence", "rapid_output", "trusted_reference_output", "row_level_diff_output", "reviewer_signoff")

    def setUp(self) -> None:
        super().setUp()
        self.root = self.dir / "batches"
        self.assertEqual(self.run_cli("forensic-validation-batches", "--items", "1-2", "--output-dir", self.root)[0], 0)

    def assess(self, *args: str) -> int:
        return self.run_cli("forensic-validation-batches-assess", "--root-dir", self.root, *args)[0]

    def import_evidence(self, *items: int, **diff: object) -> dict:
        """External evidence of ``items``; ``diff`` changes the row-level diff of the last one."""
        datasets = []
        for item in items:
            paths = {}
            for name in self.EVIDENCE:
                content: object = {"note": f"{name} {item}"}
                if name == "row_level_diff_output":
                    content = {
                        "status": "pass",
                        "comparisons": [{"reference_name": "tool", "status": "pass", "record_field_comparison": {"mismatch_count": 0}}],
                        "cross_tool_validation_assessment": {"ready_for_validated_gate": True, "ready_for_commercial_grade": False},
                        **(diff if item == items[-1] else {}),
                    }
                paths[name] = str(self.write_json(f"external/{item}-{name}.json", content).relative_to(self.dir))
            datasets.append({"item_number": item, "evidence_paths": paths})
        manifest = self.write_json("external.json", {"datasets": datasets})
        code, out, err = self.run_cli("forensic-validation-evidence-import", "--root-dir", self.root, "--manifest", manifest, "--json")
        self.assertEqual(code, 0, err)
        return json.loads(out)

    def test_strict_external_passes_only_while_every_dataset_holds(self) -> None:
        self.assertEqual((self.assess(), self.assess("--strict-external")), (0, 2))
        imported = self.import_evidence(1)
        self.assertEqual((imported["imported_dataset_count"], imported["missing_dataset_count"]), (1, 1))
        self.assertEqual(self.assess("--strict-external"), 2)
        self.import_evidence(1, 2)
        self.assertEqual((self.assess("--strict-external"), self.assess("--strict-commercial")), (0, 2))
        evidence = self.dir / "external" / "2-source_evidence.json"
        original = evidence.read_bytes()
        evidence.write_bytes(original + b" ")
        self.assertEqual(self.assess("--strict-external"), 2)
        evidence.write_bytes(original)
        self.assertEqual(self.assess("--strict-external"), 0)
        evidence.unlink()
        self.assertEqual(self.assess("--strict-external"), 2)

    def test_a_diff_that_disagrees_keeps_the_gate_closed(self) -> None:
        clean = {"reference_name": "tool", "status": "pass"}
        for name, diff in (
            ("failed diff", {"status": "fail"}),
            ("nothing compared", {"comparisons": []}),
            ("one mismatch", {"comparisons": [clean, {**clean, "mft_field_comparison": {"mismatch_count": 1}}]}),
            ("uncompared field", {"comparisons": [{**clean, "usn_field_comparison": {"missing_common_field_count": 1}}]}),
            ("one failed tool", {"comparisons": [clean, {**clean, "status": "fail"}]}),
            ("not assessed", {"cross_tool_validation_assessment": {}}),
        ):
            with self.subTest(name):
                imported = self.import_evidence(1, 2, **diff)
                gate = imported["assessment"]
                self.assertEqual((gate["external_ready_dataset_count"], gate["ready_for_external_validated_gate"]), (1, False))

    def test_an_assessment_without_packs_or_with_a_cut_pack_is_not_ready(self) -> None:
        self.import_evidence(1, 2)
        pack = next(self.root.glob("batch-*/rapidtriage-forensic-validation-pack.json"))
        code, out, _ = self.run_cli("forensic-validation-pack-assess", "--pack", pack, "--json")
        self.assertEqual((code, json.loads(out)["ready_for_validated_gate"]), (0, True))
        pack.write_bytes(pack.read_bytes()[:-30])
        self.assertEqual(self.run_cli("forensic-validation-pack-assess", "--pack", pack)[0], 2)
        self.assertEqual(self.assess("--strict-external"), 2)
        pack.unlink()
        self.assertEqual(self.assess("--strict-external"), 2)

    def test_a_pack_without_datasets_is_not_ready(self) -> None:
        """User guide: batches are assessed "without silently skipping" one, alone or next to a ready batch."""
        name = "rapidtriage-forensic-validation-pack.json"
        self.write_json(f"empty/batch-001/{name}", {"datasets": []})
        for flag in ("--strict-external", "--strict-commercial"):
            with self.subTest(flag, batches="only an empty one"):
                self.assertEqual(self.run_cli("forensic-validation-batches-assess", "--root-dir", self.dir / "empty", flag)[0], 2)
        self.import_evidence(1, 2)
        self.assertEqual(self.assess("--strict-external"), 0)
        self.write_json(f"batches/batch-999/{name}", {"datasets": []})
        self.assertEqual(self.assess("--strict-external"), 2)


if __name__ == "__main__":
    unittest.main()
