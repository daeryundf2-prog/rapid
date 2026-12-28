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
from rapidtriage.core.incremental import (
    EVIDENCE_DELTA_MANIFEST_NAME,
    EVIDENCE_DELTA_SCOPE_MANIFEST_NAME,
    build_evidence_delta,
)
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
        common = {"mode": "fraud", "input_kind": "windows", "rule_set": None}
        # WHY: Holding evidence and user options fixed isolates cache invalidation to the DOCX search revision.
        docs = {**common, "max_file_count": 1, "memory_residue": False}
        files = {**docs, "known_good": {}, "fuzzy_comparison_version": 2, "unread_evidence": 2}
        manifest = {**common, "artifact_kinds": [kind], "collector_options": {}, "parser_versions": parser_versions()}
        derived = {**files, "manifest": manifest}
        prior_options = {
            f"artifacts-{kind}": {"kind": kind, "input_kind": "windows", "rule_set": None, "collector_options": {}, "unread_evidence": 2},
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

    def test_build_evidence_delta_sets(self) -> None:
        previous = {
            "fingerprint": "prev",
            "root": "/case/root",
            "evidence_identity": IDENTITY,
            "summary": {"truncated": False},
            "files": [
                {"relative_path": "a.txt", "size_bytes": 3, "mtime_ns": 1, "sha256": "aaa"},
                {"relative_path": "b.txt", "size_bytes": 3, "mtime_ns": 1, "sha256": "bbb"},
                {"relative_path": "gone.txt", "size_bytes": 1, "mtime_ns": 1, "sha256": "ccc"},
            ],
        }
        current = {
            "fingerprint": "cur",
            "root": "/case/root",
            "evidence_identity": IDENTITY,
            "summary": {"truncated": False},
            "files": [
                {"relative_path": "a.txt", "size_bytes": 3, "mtime_ns": 1, "sha256": "aaa"},
                {"relative_path": "b.txt", "size_bytes": 5, "mtime_ns": 2, "sha256": "ddd"},
                {"relative_path": "new.txt", "size_bytes": 1, "mtime_ns": 3, "sha256": "eee"},
            ],
        }

        delta = build_evidence_delta(previous, current)

        self.assertTrue(delta["usable"])
        self.assertEqual(delta["counts"]["added"], 1)
        self.assertEqual(delta["counts"]["removed"], 1)
        self.assertEqual(delta["counts"]["changed"], 1)
        self.assertEqual(delta["counts"]["unchanged"], 1)
        self.assertEqual(delta["scope_paths"], ["b.txt", "new.txt"])
        self.assertEqual(delta["unchanged_paths"], ["a.txt"])

    def test_build_evidence_delta_blocks_moved_or_truncated_roots(self) -> None:
        base = {
            "fingerprint": "x",
            "root": "/case/root",
            "evidence_identity": IDENTITY,
            "summary": {"truncated": False},
            "files": [{"relative_path": "a.txt", "size_bytes": 1, "mtime_ns": 1, "sha256": "a"}],
        }
        moved = {**base, "root": "/other/root"}
        delta = build_evidence_delta(base, moved)
        self.assertFalse(delta["usable"])
        self.assertTrue(any("root" in blocker for blocker in delta["blockers"]))

        truncated = {**base, "summary": {"truncated": True}}
        delta = build_evidence_delta(base, truncated)
        self.assertFalse(delta["usable"])

        other_exhibit = {**base, "evidence_identity": {**IDENTITY, "source_path": "/other/exhibit"}}
        delta = build_evidence_delta(base, other_exhibit)
        self.assertFalse(delta["usable"])
        self.assertTrue(any("evidence identity" in blocker for blocker in delta["blockers"]))

        no_identity = {key: value for key, value in base.items() if key != "evidence_identity"}
        self.assertFalse(build_evidence_delta(no_identity, base)["usable"])

    def test_build_evidence_delta_recollects_files_without_a_content_hash(self) -> None:
        previous = {
            "fingerprint": "x",
            "root": "/case/root",
            "evidence_identity": IDENTITY,
            "summary": {"truncated": False},
            "files": [{"relative_path": "big.bin", "size_bytes": 9, "mtime_ns": 1, "sha256": None}],
        }
        delta = build_evidence_delta(previous, {**previous, "fingerprint": "y"})
        self.assertTrue(delta["usable"])
        self.assertEqual(delta["changed"], ["big.bin"])
        self.assertEqual(delta["unchanged_paths"], [])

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
                    self.assertEqual(email["incremental_delta"]["reused_record_count"], len(initial["email"]))
                    self.assertEqual(email["incremental_delta"]["dropped_record_count"], 0)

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

    def test_delta_recollects_browser_when_jsonl_ends_inside_a_record(self) -> None:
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

    def test_delta_recollects_browser_when_previous_record_stream_is_short(self) -> None:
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

    def test_delta_rebuilds_only_when_sqlite_companions_would_be_split(self) -> None:
        database = {"relative_path": "History", "sha256": "prior"}
        for suffix in ("-wal", "-shm", "-journal"):
            with self.subTest(suffix=suffix):
                companion = {"relative_path": f"History{suffix}", "sha256": "stable"}
                previous = {"root": "/case/root", "evidence_identity": IDENTITY, "files": [database, companion]}
                for index in (0, 1):
                    files = [database, companion]
                    files[index] = {**files[index], "sha256": "current"}
                    self.assertFalse(build_evidence_delta(previous, {**previous, "files": files})["usable"])
                unrelated = {"relative_path": "note.txt", "sha256": "new"}
                current = {**previous, "files": [database, companion, unrelated]}
                self.assertTrue(build_evidence_delta(previous, current)["usable"])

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
    def test_delta_keeps_a_literal_backslash_distinct_from_a_directory(self) -> None:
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
    def test_delta_refuses_to_guess_the_path_in_a_legacy_fingerprint(self) -> None:
        old = {"relative_path": "part/memo.txt", "sha256": "same"}
        previous = {"files": [old], "root": "/case/root", "evidence_identity": IDENTITY}
        current = {**previous, "files": [{**old, "relative_path_exact": r"part\memo.txt"}]}
        self.assertFalse(build_evidence_delta(previous, current)["usable"])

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

    def test_delta_keeps_current_inventory_and_removes_deleted_entries(self) -> None:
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

    def test_run_resume_unchanged_reuses_all_stages_without_delta(self) -> None:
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

            def spy(input_root, *, kind, rule_set):
                collections.append(str(input_root.root_path))
                return original(input_root, kind=kind, rule_set=rule_set)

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

            self.assertEqual(collections, [])
            self.assertFalse((output_dir / EVIDENCE_DELTA_MANIFEST_NAME).exists())
            summary_payload = json.loads(
                (output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8")
            )
            self.assertTrue(summary_payload["safety"]["resume_effective"])
            self.assertEqual(summary_payload["safety"]["delta_applied_outputs"], [])
            checkpoints = json.loads(
                (output_dir / "rapidtriage-run-checkpoints.json").read_text(encoding="utf-8")
            )
            reused = {
                item["stage"]: item
                for item in checkpoints["checkpoints"]
                if item["stage"].startswith("artifacts-")
            }
            self.assertTrue(reused)
            self.assertTrue(all(item["reused"] for item in reused.values()))

    def test_run_resume_changed_file_delta_merges_artifact_stages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_windows_artifact_fixture(root)
            changed_file = root / "evidence-note.txt"
            changed_file.write_text("invoice evidence v1", encoding="utf-8")
            stable_file = root / "stable-note.txt"
            stable_file.write_text("stable content", encoding="utf-8")

            self.assertEqual(
                main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]),
                0,
            )
            changed_file.write_text("invoice evidence v2 changed", encoding="utf-8")

            collected_roots: dict[str, set[str]] = {}
            scope_files: set[str] = set()
            evidence_links: set[int] = set()
            original = run_module.artifact_collection.timed_artifact_collection

            def spy(input_root, *, kind, rule_set, **kwargs):
                collected_roots.setdefault(str(input_root.root_path), set()).add(kind)
                if input_root.root_path == root.resolve():
                    return original(input_root, kind=kind, rule_set=rule_set, **kwargs)
                scope = Path(input_root.root_path)
                scope_files.update(str(path.relative_to(scope)) for path in scope.rglob("*") if path.is_file())
                evidence_links.add(changed_file.stat().st_nlink)
                return original(input_root, kind=kind, rule_set=rule_set, **kwargs)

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

            delta_manifest_path = output_dir / EVIDENCE_DELTA_MANIFEST_NAME
            self.assertTrue(delta_manifest_path.is_file())
            delta_manifest = json.loads(delta_manifest_path.read_text(encoding="utf-8"))
            self.assertTrue(delta_manifest["usable"])
            self.assertTrue(delta_manifest["artifacts_delta_enabled"])
            self.assertEqual(delta_manifest["delta"]["counts"]["changed"], 1)
            self.assertEqual(delta_manifest["delta"]["counts"]["unchanged"] >= 1, True)

            scope_manifest = json.loads(
                (output_dir / EVIDENCE_DELTA_SCOPE_MANIFEST_NAME).read_text(encoding="utf-8")
            )
            self.assertEqual(scope_manifest["file_count"], 1)
            self.assertEqual(
                [entry["relative_path"] for entry in scope_manifest["entries"]],
                ["evidence-note.txt"],
            )
            scope_root = Path(scope_manifest["scope_root"])
            self.assertEqual(scope_files, {"evidence-note.txt"})
            # WHY: the scope is a copy of the changed evidence; the finished run removes it.
            self.assertFalse(scope_root.exists())
            self.assertEqual(evidence_links, {1}, "the evidence file is copied into the scope, never hard-linked")

            # Only providers with directory-wide rows need the whole tree.
            full = {"browser", "eventlog", "windows-registry", "windows-os-account", "windows-execution",
                    "windows-search-index", "synthetic-media"}
            self.assertEqual(set(collected_roots), {str(scope_root), str(root.resolve())})
            self.assertEqual(collected_roots[str(root.resolve())], full)

            checkpoints = json.loads(
                (output_dir / "rapidtriage-run-checkpoints.json").read_text(encoding="utf-8")
            )
            artifact_rows = {
                item["stage"]: item
                for item in checkpoints["checkpoints"]
                if item["stage"].startswith("artifacts-")
            }
            self.assertTrue(artifact_rows)
            for stage, item in artifact_rows.items():
                merged = stage.removeprefix("artifacts-") not in full
                self.assertEqual(item["delta_merged"], merged, stage)
                self.assertEqual(item["status"], "delta-merged" if merged else "completed", stage)
            files_checkpoint = next(
                item for item in checkpoints["checkpoints"] if item["stage"] == "files"
            )
            self.assertTrue(files_checkpoint["delta_merged"])

            summary_payload = json.loads(
                (output_dir / "rapidtriage-run-summary.json").read_text(encoding="utf-8")
            )
            self.assertFalse(summary_payload["safety"]["resume_effective"])
            self.assertIn("files", summary_payload["safety"]["delta_applied_outputs"])
            self.assertTrue(
                any(
                    name.startswith("artifacts-")
                    for name in summary_payload["safety"]["delta_applied_outputs"]
                )
            )
            self.assertEqual(
                summary_payload["safety"]["evidence_delta"]["profile_version"],
                "evidence-delta-ingest-v1",
            )

            files_payload = json.loads(
                (output_dir / "rapidtriage-files.json").read_text(encoding="utf-8")
            )
            delta_info = files_payload["incremental_delta"]
            self.assertEqual(delta_info["mode"], "delta-merged")
            self.assertEqual(delta_info["scope_file_count"], 1)
            candidate_paths = {row["path"] for row in files_payload["candidates"]}
            self.assertNotIn(str(scope_root / "evidence-note.txt"), candidate_paths)
            reused_rows = [
                row
                for row in files_payload["candidates"]
                if row.get("incremental_reuse", {}).get("decision") == "reused-unchanged-evidence"
            ]
            self.assertTrue(
                any(row["path"] == str(stable_file.resolve()) for row in reused_rows)
            )

            scheduler = json.loads(
                (output_dir / "rapidtriage-parser-scheduler.json").read_text(encoding="utf-8")
            )
            self.assertGreater(scheduler["delta_merged_count"], 0)
            self.assertTrue(
                any(
                    event["status"] == "delta-merged" and event["delta_merged"]
                    for event in scheduler["events"]
                )
            )

            artifact_outputs = [
                path
                for path in (output_dir / "artifacts").glob("rapidtriage-artifacts-*.json")
            ]
            merged_with_delta = 0
            for artifact_path in artifact_outputs:
                payload = json.loads(artifact_path.read_text(encoding="utf-8"))
                if "incremental_delta" not in payload:
                    continue
                merged_with_delta += 1
                for row in payload["artifacts"]:
                    self.assertNotIn(str(scope_root), json.dumps(row))
            self.assertGreater(merged_with_delta, 0)

    def test_run_resume_removed_file_merges_removal_only_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            output_dir = Path(tmp_dir) / "run-out"
            root.mkdir(parents=True, exist_ok=True)
            build_windows_artifact_fixture(root)
            removed_file = root / "doomed-note.txt"
            removed_file.write_text("temporary invoice note", encoding="utf-8")

            self.assertEqual(
                main(["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]),
                0,
            )
            removed_file.unlink()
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

            delta_manifest = json.loads(
                (output_dir / EVIDENCE_DELTA_MANIFEST_NAME).read_text(encoding="utf-8")
            )
            self.assertTrue(delta_manifest["usable"])
            self.assertEqual(delta_manifest["delta"]["counts"]["removed"], 1)
            self.assertEqual(delta_manifest["delta"]["counts"]["changed"], 0)
            scope_manifest = delta_manifest["scope_manifest"]
            self.assertEqual(scope_manifest["file_count"], 0)

            files_payload = json.loads(
                (output_dir / "rapidtriage-files.json").read_text(encoding="utf-8")
            )
            candidate_paths = {row["path"] for row in files_payload["candidates"]}
            self.assertNotIn(str(removed_file.resolve()), candidate_paths)


if __name__ == "__main__":
    unittest.main()
