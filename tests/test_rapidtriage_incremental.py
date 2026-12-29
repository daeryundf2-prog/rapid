from __future__ import annotations

import json
import os
import plistlib
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import rapidtriage.core.run as run_module
from rapidtriage.cli import main
from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.files.recorded_times import FILE_TIME_PARSER_VERSION
from rapidtriage.core.run.parser_versions import parser_versions
from tests.pst_builder import PstBuilder, mail
from tests.test_d14_artefacts import build_wal_only_history
from tests.windows_artifact_fixtures import build_windows_artifact_fixture

IDENTITY = {"profile_version": "run-evidence-identity-v1", "source_path": "/case/root", "input_kind": "windows"}


class RapidTriageIncrementalIngestTests(unittest.TestCase):
    def test_docx_search_revision_invalidates_only_docs_and_its_dependents(self) -> None:
        evidence = {"evidence_identity": IDENTITY, "input_fingerprint": "same-docx-content"}
        kind = "windows-eventlog"
        current = run_module.stage_reuse.run_stage_reuse_bindings(
            **evidence, mode="fraud", input_kind="windows", artifact_kinds=[kind],
            max_file_count=1, rule_set=None, collector_options=None, known_good={}, extract={},
        )
        common = {"mode": "fraud", "input_kind": "windows", "rule_set": None, "file_times": FILE_TIME_PARSER_VERSION}
        # WHY: Holding evidence and user options fixed isolates cache invalidation to the DOCX search revision.
        docs = {**common, "max_file_count": 1, "memory_residue": False}
        files = {**docs, "known_good": {}, "fuzzy_comparison_version": 2, "unread_evidence": 3}
        manifest = {**common, "artifact_kinds": [kind], "collector_options": {}, "parser_versions": parser_versions()}
        derived = {**files, "manifest": manifest}
        prior_options = {
            f"artifacts-{kind}": {"kind": kind, "input_kind": "windows", "rule_set": None, "collector_options": {}, "unread_evidence": 3},
            "manifest": manifest,
            "docs": docs,
            "files": files,
            "docs-extract": {**docs, "extract": {}},
            "files-extract": {**files, "extract": {}},
            "timeline": derived,
            "indicators": derived,
        }
        prior = {
            stage: run_module.incremental_indexing.build_stage_reuse_binding(**evidence, options=options)
            for stage, options in prior_options.items()
        }
        incompatible = {stage for stage, binding in prior.items() if current[stage] != binding}
        self.assertEqual(incompatible, {"docs", "docs-extract", "timeline", "indicators"})

    def test_resume_and_fresh_rows_match_by_kind_including_members_and_aggregates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root, out = base / "source", base / "output"
            root.mkdir()
            build_windows_artifact_fixture(root)
            app = root / "Users/alice/AppData/Roaming/Slack"
            app.mkdir(parents=True)
            (app / "sample.txt").write_text("fixture", encoding="utf-8")
            backup = root / "backup"
            backup.mkdir()
            with sqlite3.connect(backup / "Manifest.db") as db:
                db.execute("CREATE TABLE Files(fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)")
                db.execute("INSERT INTO Files VALUES ('abc', 'HomeDomain', 'Documents/note.txt', 1)")
            info = backup / "Info.plist"
            info.write_bytes(plistlib.dumps({"Device Name": "Fixture"}))
            builder = PstBuilder()
            inbox = builder.folder("Inbox")
            for i in range(15):
                builder.message(inbox, mail(f"Fixture {i}"))
            pst = root / "o.pst"
            pst.write_bytes(builder.build())
            archive = root / "mail.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("inner/a.eml", b"Subject: Sample\r\nFrom: a@example.test\r\n\r\nBody")
                z.writestr("inbox.pst", pst.read_bytes())

            def collect(output, resume=False):
                run_module.run_triage_mode(root, mode="fraud", output_dir=output, case_db=False, resume=resume)
                kinds = {}
                for path in (output / "artifacts").glob("rapidtriage-artifacts-*.json"):
                    payload = json.loads(path.read_bytes())
                    rows = list(iter_payload_records(payload, payload_path=path, expand=True))
                    for row in rows:
                        row.pop("incremental_reuse", None)
                    kinds[payload["kind"]] = rows
                return kinds

            note = root / "a.txt"
            note.write_bytes(b"initial")
            initial = collect(out)
            types = {r["artifact_type"] for rows in initial.values() for r in rows}
            self.assertTrue({"eventlog-logon-session", "eventlog-summary", "registry-summary", "windows-user-profile",
                             "chat-app-inventory", "ios-backup-source", "ios-backup-file"} <= types)
            messages = [r["path"] for r in initial["email"] if r["artifact_type"] == "email-message"]
            self.assertEqual(sum(p.startswith(f"{pst}::") for p in messages), 15)
            self.assertEqual(sum(p.startswith(f"{archive}::inbox.pst::") for p in messages), 15)
            self.assertIn(f"{archive}::inner/a.eml", messages)
            note.write_bytes(b"changed")
            for step in ("unrelated", "changed", "removed"):
                if step == "changed":
                    builder.message(inbox, mail("New"))
                    pst.write_bytes(builder.build())
                    info.write_bytes(plistlib.dumps({"Device Name": "Updated"}))
                if step == "removed":
                    archive.unlink()
                resumed = collect(out, resume=True)
                fresh = collect(base / step)
                self.assertEqual(set(resumed), set(fresh))
                for kind in fresh:
                    with self.subTest(step=step, kind=kind):
                        self.assertEqual(resumed[kind], fresh[kind])
                if step == "unrelated":
                    email = json.loads((out / "artifacts/rapidtriage-artifacts-email.json").read_bytes())
                    self.assertNotIn("incremental_delta", email)
                    self.assertEqual(len(resumed["email"]), len(initial["email"]))

    def test_resume_refreshes_visits_when_only_the_history_wal_changes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = build_wal_only_history(base, ("sample",))
            output = base / "run"
            wal = next(root.rglob("History-wal"))
            contents = wal.read_bytes()

            def visits(*, resume: bool) -> list[int]:
                run_module.run_triage_mode(root, mode="fraud", output_dir=output, case_db=False, resume=resume)
                path = output / "artifacts" / "rapidtriage-artifacts-browser.json"
                rows = iter_payload_records(json.loads(path.read_bytes()), payload_path=path, expand=True)
                return sorted(row["details"]["source_row_id"] for row in rows if row["artifact_type"] == "browser-visit")

            self.assertEqual(visits(resume=False), [11, 12])
            wal.unlink()
            self.assertEqual(visits(resume=True), [])
            wal.write_bytes(contents)
            self.assertEqual(visits(resume=True), [11, 12])

    def test_interrupted_resume_cannot_reuse_visits_from_a_removed_wal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = build_wal_only_history(base, ("sample",))
            out = base / "run"

            def visits(resume: bool) -> list[int]:
                run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False, resume=resume)
                path = out / "artifacts" / "rapidtriage-artifacts-browser.json"
                rows = iter_payload_records(json.loads(path.read_bytes()), payload_path=path)
                return sorted(row["details"]["source_row_id"] for row in rows if row["artifact_type"] == "browser-visit")

            self.assertEqual(visits(False), [11, 12])
            next(root.rglob("History-wal")).unlink()
            with mock.patch.object(run_module.stages, "collect_artifact_stages", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    visits(True)
            (root / "added.txt").write_bytes(b"new")
            self.assertEqual(visits(True), [])

    def test_unchanged_evidence_still_requires_a_complete_record_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = build_wal_only_history(base, ("sample",))
            out = base / "run"
            run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False)
            path = out / "artifacts" / "rapidtriage-artifacts-browser.json"
            path.with_suffix(".jsonl").write_bytes(b"")
            run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False, resume=True)
            rows = iter_payload_records(json.loads(path.read_bytes()), payload_path=path)
            self.assertEqual(sorted(row["details"]["source_row_id"] for row in rows if row["artifact_type"] == "browser-visit"), [11, 12])

    def test_resume_recollects_browser_when_jsonl_ends_inside_a_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = build_wal_only_history(base, ("sample",))
            out = base / "run"
            run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False)
            path = out / "artifacts" / "rapidtriage-artifacts-browser.json"
            records = path.with_suffix(".jsonl")
            records.write_bytes(records.read_bytes().rstrip()[:-1])
            (root / "added.txt").write_bytes(b"new")
            run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False, resume=True)
            rows = iter_payload_records(json.loads(path.read_bytes()), payload_path=path)
            self.assertEqual(sorted(row["details"]["source_row_id"] for row in rows if row["artifact_type"] == "browser-visit"), [11, 12])

    def test_resume_recollects_browser_when_previous_record_stream_is_short(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            root = build_wal_only_history(base, ("sample",))
            out = base / "run"
            run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False)
            path = out / "artifacts" / "rapidtriage-artifacts-browser.json"
            payload = json.loads(path.read_bytes())
            records = path.parent / payload["records_file"]
            records.write_bytes(b"")
            (root / "added.txt").write_text("new", encoding="utf-8")
            run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False, resume=True)
            result = json.loads(path.read_bytes())
            rows = iter_payload_records(result, payload_path=path, expand=True)
            self.assertEqual(sorted(row["details"]["source_row_id"] for row in rows if row["artifact_type"] == "browser-visit"), [11, 12])
            self.assertEqual(result["record_count"], payload["record_count"])
            self.assertNotEqual(result["summary"]["collection_status"], "delta-merged")

    def test_resume_after_interruption_rebuilds_files_from_current_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp) / "evidence", Path(tmp) / "output"
            root.mkdir()
            args = ["run", str(root), "--mode", "fraud", "--output-dir", str(out)]
            (root / "a.txt").write_text("1", encoding="utf-8")
            self.assertEqual(main(args), 0)
            (root / "a.txt").write_text("22", encoding="utf-8")
            with mock.patch.object(run_module.stages, "run_files_scan", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    main([*args, "--resume"])
            (root / "b.txt").write_text("b", encoding="utf-8")
            self.assertEqual(main([*args, "--resume"]), 0)
            rows = json.loads((out / "rapidtriage-files.json").read_text(encoding="utf-8"))["candidates"]
            self.assertEqual({row["name"]: row["size"] for row in rows}, {"a.txt": 2, "b.txt": 1})

    @unittest.skipUnless(os.name == "posix", "a backslash can be part of a POSIX filename")
    def test_resume_keeps_a_literal_backslash_distinct_from_a_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, output = Path(tmp).resolve() / "E", Path(tmp).resolve() / "O"
            root.mkdir()
            names = ["a.txt", "한글.txt", "with space.txt", "under_score.txt", "part/memo.txt"]
            for i, name in enumerate(names, 1):
                path = root / name
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(b"x" * i)
            expected = {name: i for i, name in enumerate(names, 1)}

            def scan(resume):
                run_module.run_triage_mode(root, mode="fraud", output_dir=output, case_db=False, resume=resume)
                result = json.loads((output / "rapidtriage-files.json").read_bytes())
                return {Path(row["path"]).relative_to(root).as_posix(): row["size"] for row in result["candidates"]}

            self.assertEqual(scan(False), expected)
            literal = r"part\memo.txt"
            (root / literal).write_bytes(b"literal")
            self.assertEqual(scan(True), {**expected, literal: 7})
            (root / "part/memo.txt").unlink()
            del expected["part/memo.txt"]
            self.assertEqual(scan(True), {**expected, literal: 7})

    @unittest.skipUnless(os.name == "posix", "legacy POSIX paths can have ambiguous separators")
    def test_resume_refuses_to_guess_the_path_in_a_legacy_fingerprint(self) -> None:
        old = {"relative_path": "part/memo.txt", "sha256": "same"}
        previous = {"files": [old], "root": "/case/root", "evidence_identity": IDENTITY}
        current = {**previous, "files": [{**old, "relative_path_exact": r"part\memo.txt"}]}
        self.assertFalse(run_module.incremental_indexing.incremental_fingerprints_equivalent(previous, current))

    @unittest.skipUnless(os.name == "posix", "a trailing space can be part of a POSIX name")
    def test_resume_preserves_the_exact_inventory_name_with_trailing_space(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp).resolve() / "root", Path(tmp).resolve() / "run"
            root.mkdir()
            (root / "report.txt ").write_bytes(b"inventory")
            (root / "report.txt").write_bytes(b"old")
            run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False)
            (root / "report.txt").write_bytes(b"changed")
            run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False, resume=True)
            payload = json.loads((out / "rapidtriage-files.json").read_bytes())
            self.assertEqual({row["name"]: row["size"] for key in ("inventory", "candidates") for row in payload[key]},
                             {"report.txt ": 9, "report.txt": 7})

    def test_resume_rebuilds_a_short_inventory_instead_of_carrying_the_loss_forward(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp).resolve() / "root", Path(tmp).resolve() / "run"
            root.mkdir()
            for name in ("one.exe", "two.exe", "note.txt"):
                (root / name).write_bytes(b"file")
            run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False)
            path = out / "rapidtriage-files.json"
            payload = json.loads(path.read_bytes())
            payload["inventory"].pop()
            path.write_text(json.dumps(payload), encoding="utf-8")
            (root / "note.txt").write_bytes(b"changed")
            run_module.run_triage_mode(root, mode="fraud", output_dir=out, case_db=False, resume=True)
            result = json.loads(path.read_bytes())
            self.assertCountEqual([row["name"] for row in result["inventory"]], ["one.exe", "two.exe"])
            self.assertEqual(result["summary"]["inventory_count"], 2)

    def test_resume_keeps_current_inventory_and_removes_deleted_entries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            evidence, output = Path(tmp).resolve() / "E", Path(tmp).resolve() / "O"
            evidence.mkdir()
            controls = {f"{i}.txt": i for i in range(1, 6)}
            for name, size in controls.items():
                (evidence / name).write_bytes(b"x" * size)
            tool = evidence / "tool.exe"
            tool.write_bytes(b"MZ")
            args = ["run", str(evidence), "--mode", "fraud", "--output-dir", str(output)]

            def scan(*extra):
                self.assertEqual(main([*args, *extra]), 0)
                payload = json.loads((output / "rapidtriage-files.json").read_text(encoding="utf-8"))
                self.assertEqual({r["name"]: r["size"] for r in payload["candidates"]}, controls)
                return [r["path"] for r in payload["inventory"]], payload["summary"]["inventory_count"]

            self.assertEqual(scan(), ([str(tool)], 1))
            controls["1.txt"] = 9
            (evidence / "1.txt").write_bytes(b"x" * 9)
            self.assertEqual(scan("--resume"), ([str(tool)], 1))
            tool.rename(evidence / "new.txt")
            controls["new.txt"] = 2
            self.assertEqual(scan("--resume"), ([], 0))
            (evidence / "new.txt").rename(tool)
            del controls["new.txt"]
            self.assertEqual(scan("--resume"), ([str(tool)], 1))
            tool.unlink()
            self.assertEqual(scan("--resume"), ([], 0))

    def test_run_resume_unchanged_reuses_all_stages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_windows_artifact_fixture(root)
            (root / "note.txt").write_text("invoice evidence note", encoding="utf-8")

            self.assertEqual(
                main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]),
                0,
            )
            collections: list[str] = []
            original = run_module.artifact_collection.timed_artifact_collection

            def spy(input_root, *, kind, **options):
                collections.append(kind)
                return original(input_root, kind=kind, **options)

            with mock.patch.object(run_module.artifact_collection, "timed_artifact_collection", side_effect=spy):
                self.assertEqual(
                    main(
                        [
                            "run",
                            str(root),
                            "--mode",
                            "fraud",
                            "--output-dir",
                            str(output_dir),
                            "--resume",
                        ]
                    ),
                    0,
                )

            # WHY: the event log, jump list and registry hives in this evidence are fragments.
            registry = json.loads((output_dir / "artifacts/rapidtriage-artifacts-windows-registry.json").read_bytes())
            self.assertIn("source-cut", registry["summary"]["parser_error_reasons"])
            unread = ["eventlog", "recent-files", "windows-registry"]
            self.assertEqual(sorted(collections), unread)
            summary_payload = json.loads(
                (output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8")
            )
            self.assertTrue(summary_payload["safety"]["resume_effective"])
            checkpoints = json.loads(
                (output_dir / "rapidtriage-run-checkpoints.json").read_text(encoding="utf-8")
            )
            reused = {
                item["stage"]: item
                for item in checkpoints["checkpoints"]
                if item["stage"].startswith("artifacts-")
            }
            self.assertTrue(reused)
            self.assertEqual(sorted(stage for stage, item in reused.items() if not item["reused"]), [f"artifacts-{kind}" for kind in unread])
            self.assertTrue({"files", "docs"} <= set(summary_payload["safety"]["reused_outputs"]))



if __name__ == "__main__":
    unittest.main()
