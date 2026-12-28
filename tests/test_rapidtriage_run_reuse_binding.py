"""D12 run identity, per-stage reuse keys and read-only output placement.

- ``--resume`` into an output directory of another exhibit must not reuse
  its rows, even when relative paths, sizes and mtimes are identical.
- An output-affecting option (``--max-file-count``) is part of the stage
  cache key: lifting the limit on resume gives the fresh-run result.
- A read-only run never writes inside the source folder.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from rapidtriage.cli import main
from rapidtriage.core import native_engines
from rapidtriage.core.artifacts import materialize_artifact_payload
from rapidtriage.core.carving import run_bounded_carving
from rapidtriage.core.jobs import default_run_output_dir
from rapidtriage.core.run import RUN_PROFILES, run_triage_mode
from rapidtriage.core.run.incremental_indexing import (
    build_run_evidence_identity,
    build_run_input_fingerprint,
    build_stage_reuse_binding,
    fingerprint_reuse_blockers,
    incremental_fingerprints_equivalent,
    load_or_build_json,
)

RUN_ARGS = ["--mode", "seizure", "--no-case-db", "--skip-group", "messaging", "--skip-group", "mobile"]
FIXED_NS = 1_600_000_000_000_000_000


def run_cli(root: Path, output_dir: Path | None, *extra: str) -> None:
    args = ["run", str(root), *RUN_ARGS, *extra]
    if output_dir is not None:
        args += ["--output-dir", str(output_dir)]
    if main(args) != 0:
        raise AssertionError(f"run failed: {args}")


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def eventlog_events(output_dir: Path) -> list[tuple[str, str]]:
    summary_path = output_dir / "artifacts" / "rapidtriage-artifacts-eventlog.json"
    payload = read_json(summary_path)
    records = summary_path.parent / payload["records_file"]
    rows = [json.loads(line) for line in records.read_text(encoding="utf-8").splitlines() if line.strip()]
    return sorted(
        (row["details"]["record_id"], Path(row["details"]["source_path"]).parent.name)
        for row in rows
        if row["artifact_type"] == "eventlog-event"
    )


def write_exhibit(root: Path, record_id: int) -> None:
    root.mkdir(parents=True)
    events = root / "events.xml"
    events.write_text(
        '<Events><Event><System><Provider Name="Sample"/><EventID>42</EventID>'
        f"<EventRecordID>{record_id}</EventRecordID><Channel>System</Channel></System></Event></Events>",
        encoding="utf-8",
    )
    os.utime(events, ns=(FIXED_NS, FIXED_NS))


def tree_snapshot(root: Path) -> dict[str, object]:
    entries: dict[str, object] = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_dir():
            entries[relative] = ("dir", path.stat().st_mtime_ns)
        else:
            entries[relative] = ("file", hashlib.sha256(path.read_bytes()).hexdigest(), path.stat().st_mtime_ns)
    entries["."] = ("dir", root.stat().st_mtime_ns)
    return entries


class ResumeEvidenceIdentityTests(unittest.TestCase):
    def test_missing_fingerprint_recollects_changed_event_above_hash_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, output = Path(tmp) / "source", Path(tmp) / "out"
            log = root / "Windows/System32/winevt/Logs/sample.xml"
            log.parent.mkdir(parents=True)
            skip = [kind for kind in RUN_PROFILES["seizure"].artifacts_kinds if kind != "eventlog"]
            for record_id in (10, 12, 14):
                log.write_text(
                    f"<Events><Event><System><EventID>17</EventID><EventRecordID>{record_id}</EventRecordID>"
                    "<Channel>System</Channel></System></Event>" + " " * (16 * 1024**2) + "</Events>",
                    encoding="utf-8",
                )
                os.utime(log, ns=(FIXED_NS, FIXED_NS))
                if record_id == 14:
                    (output / "rapidtriage-run-fingerprint.json").unlink()
                result = run_triage_mode(root, mode="seizure", output_dir=output, resume=record_id != 10,
                                         case_db=False, skip_tasks=skip)
                path = Path(result["outputs"]["artifacts_eventlog"])
                rows = materialize_artifact_payload(read_json(path), payload_path=path)["artifacts"]
                self.assertEqual([int(r["details"]["record_id"]) for r in rows
                                  if r["artifact_type"] == "eventlog-event"], [record_id])
                self.assertNotIn("artifacts-eventlog", result["safety"]["reused_outputs"])

    def test_resume_into_other_exhibit_output_is_refused(self) -> None:
        """WHY: this run was accepted and collected again, but its case DB kept the rows and verdicts of exhibit A."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            exhibit_a, exhibit_b = base / "exhibit-A", base / "exhibit-B"
            write_exhibit(exhibit_a, 11)
            write_exhibit(exhibit_b, 12)
            shared = base / "shared-out"
            run_cli(exhibit_a, shared)
            before = tree_snapshot(shared)

            with self.assertRaises(SystemExit):
                run_cli(exhibit_b, shared, "--resume")

            self.assertEqual(tree_snapshot(shared), before)

    def test_resume_of_another_exhibit_at_the_same_path_recollects_instead_of_reusing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            exhibit_b = base / "exhibit-B"
            shared, fresh = base / "shared-out", base / "fresh-out"

            write_exhibit(exhibit_b, 11)
            run_cli(exhibit_b, shared)
            shutil.rmtree(exhibit_b)
            write_exhibit(exhibit_b, 12)
            run_cli(exhibit_b, shared, "--resume")
            run_cli(exhibit_b, fresh)

            self.assertEqual(eventlog_events(shared), [("12", "exhibit-B")])
            self.assertEqual(eventlog_events(shared), eventlog_events(fresh))
            safety = read_json(shared / "rapidtriage-run-summary.json")["safety"]
            self.assertNotIn("artifacts-eventlog", safety["reused_outputs"])
            self.assertFalse(safety["resume_effective"])
            self.assertIn("input fingerprint changed", safety["resume_disabled_reason"])

    def test_resume_of_same_exhibit_still_reuses_stage_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            exhibit = base / "exhibit"
            write_exhibit(exhibit, 11)
            output = base / "out"
            run_cli(exhibit, output)
            run_cli(exhibit, output, "--resume")
            safety = read_json(output / "rapidtriage-run-summary.json")["safety"]
            self.assertTrue(safety["resume_effective"])
            self.assertIn("artifacts-eventlog", safety["reused_outputs"])
            self.assertIn("files", safety["reused_outputs"])

    def test_metadata_only_or_foreign_fingerprints_cannot_prove_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "exhibit"
            write_exhibit(root, 11)
            identity = build_run_evidence_identity(str(root), input_kind="windows", scan_root=root)
            current = build_run_input_fingerprint(root, evidence_identity=identity)
            self.assertEqual(fingerprint_reuse_blockers(current, current), [])
            self.assertTrue(incremental_fingerprints_equivalent(current, current))

            metadata_only = {
                **current,
                "content_hash_policy": {"hash_contents": False},
                "files": [{**record, "sha256": None, "hash_status": "disabled"} for record in current["files"]],
            }
            no_identity = {key: value for key, value in current.items() if key != "evidence_identity"}
            other = build_run_input_fingerprint(
                root,
                evidence_identity={**identity, "source_path": str(Path(tmp) / "other")},
            )
            above_cap = build_run_input_fingerprint(root, evidence_identity=identity, max_content_hash_bytes=1)
            for previous, reason in (
                (metadata_only, "no content hashes"),
                (no_identity, "no evidence identity"),
                (other, "evidence identity changed"),
                (above_cap, "without a content hash"),
            ):
                with self.subTest(reason=reason):
                    blockers = fingerprint_reuse_blockers(previous, current)
                    self.assertTrue(any(reason in blocker for blocker in blockers), blockers)
                    self.assertFalse(incremental_fingerprints_equivalent(previous, current))

    def test_stage_payload_is_reused_only_with_its_own_binding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stage.json"
            identity = {"source_path": "exhibit"}
            first = build_stage_reuse_binding(evidence_identity=identity, input_fingerprint="f", options={"limit": 1})
            payload, reused = load_or_build_json(path, resume=True, producer=lambda: {"rows": 1}, reuse_binding=first)
            self.assertFalse(reused)
            path.write_text(json.dumps(payload), encoding="utf-8")

            again, reused = load_or_build_json(path, resume=True, producer=lambda: {"rows": 3}, reuse_binding=first)
            self.assertTrue(reused)
            self.assertEqual(again["rows"], 1)
            for changed in (
                build_stage_reuse_binding(evidence_identity=identity, input_fingerprint="f", options={"limit": 0}),
                build_stage_reuse_binding(evidence_identity=identity, input_fingerprint="g", options={"limit": 1}),
                build_stage_reuse_binding(evidence_identity={"source_path": "x"}, input_fingerprint="f", options={"limit": 1}),
            ):
                rebuilt, reused = load_or_build_json(path, resume=True, producer=lambda: {"rows": 3}, reuse_binding=changed)
                self.assertFalse(reused)
                self.assertEqual(rebuilt["rows"], 3)


class StageOptionCacheKeyTests(unittest.TestCase):
    def test_lifting_max_file_count_on_resume_matches_fresh_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "source"
            source.mkdir()
            for index in range(3):
                (source / f"note{index}.txt").write_text("synthetic note", encoding="utf-8")
            cached, fresh = base / "cached", base / "fresh"

            run_cli(source, cached, "--max-file-count", "1")
            run_cli(source, cached, "--max-file-count", "0", "--resume")
            run_cli(source, fresh, "--max-file-count", "0")

            resumed_files = read_json(cached / "rapidtriage-files.json")
            fresh_files = read_json(fresh / "rapidtriage-files.json")
            self.assertEqual(resumed_files["filters"]["limit"], 0)
            self.assertEqual(
                sorted(row["path"] for row in resumed_files["candidates"]),
                sorted(row["path"] for row in fresh_files["candidates"]),
            )
            self.assertEqual(len(resumed_files["candidates"]), 3)
            safety = read_json(cached / "rapidtriage-run-summary.json")["safety"]
            self.assertNotIn("files", safety["reused_outputs"])
            self.assertNotIn("docs", safety["reused_outputs"])


class ReadOnlyOutputPlacementTests(unittest.TestCase):
    def test_run_without_output_dir_leaves_source_tree_untouched(self) -> None:
        for flags in (("--read-only",), ()):
            with self.subTest(flags=flags), tempfile.TemporaryDirectory() as tmp:
                source = Path(tmp) / "seized"
                (source / "docs").mkdir(parents=True)
                (source / "docs" / "note.txt").write_text("synthetic note", encoding="utf-8")
                before = tree_snapshot(source)

                run_cli(source, None, *flags)

                self.assertEqual(tree_snapshot(source), before)
                output = default_run_output_dir(source.resolve(), "seizure")
                self.assertTrue(output.name.startswith("seized-rapidtriage-run-seizure-"))
                self.assertTrue((output / "rapidtriage-run-summary.json").is_file())
                self.assertEqual(
                    read_json(output / "rapidtriage-run-summary.json")["safety"]["read_only"], bool(flags)
                )

    def test_run_rejects_output_inside_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "seized"
            source.mkdir()
            (source / "note.txt").write_text("synthetic note", encoding="utf-8")
            before = tree_snapshot(source)
            for flags in ((), ("--read-only",), ("--read-only", "--allow-output-in-evidence")):
                with self.assertRaises(SystemExit):
                    run_cli(source, source / "out", *flags)
                self.assertEqual(tree_snapshot(source), before)

    def test_default_output_dir_is_away_from_a_source_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence-root"
            root.mkdir()
            output = default_run_output_dir(root, "seizure", run_id="abc123")
            self.assertFalse(output.is_relative_to(root.parent))
            self.assertEqual(output.name, "evidence-root-rapidtriage-run-seizure-abc123")


OLD_BUILD = {"package_source_sha256": "a" * 64, "python_version": "3.0.synthetic"}
UNKNOWN_BUILD = {"package_source_sha256": "", "python_version": ""}


class ProducingBuildTests(unittest.TestCase):
    """A resumed run after an upgrade: outputs computed from other outputs follow one build's rules.

    ``docs/rapidtriage-known-limitations.md``: "``--resume`` reuses completed provider outputs only"; those rows, the
    extracted copies and carved entries stay, and the run names the build that wrote them.
    """

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root, self.out = Path(temp.name) / "exhibit", Path(temp.name) / "out"
        write_exhibit(self.root, 11)
        note = self.root / "Users" / "kim" / "note.txt"
        note.parent.mkdir(parents=True)
        note.write_text("evidence https://evil.example/a", encoding="utf-8")
        profile = replace(RUN_PROFILES["seizure"], artifacts_kinds=("eventlog",))
        patcher = mock.patch.dict(RUN_PROFILES, {"seizure": profile})
        patcher.start()
        self.addCleanup(patcher.stop)

    def old_build(self):
        identity = {**native_engines.package_source_identity(), **OLD_BUILD}
        return mock.patch.object(native_engines, "package_source_identity", return_value=identity)

    def run_case(self, **options) -> dict:
        return run_triage_mode(self.root, mode="seizure", output_dir=self.out, case_db=False, **options)

    def forget_build(self) -> None:
        """Outputs as a release without the producing build wrote them."""
        for path in [*self.out.glob("*.json"), *self.out.glob("*/*.json")]:
            payload = read_json(path)
            if isinstance(payload.get("stage_reuse"), dict):
                for key in OLD_BUILD:
                    payload["stage_reuse"].pop(key)
                path.write_text(json.dumps(payload), encoding="utf-8")

    def test_only_the_same_build_reuses_outputs_computed_from_other_outputs(self) -> None:
        self.run_case()
        same = self.run_case(resume=True)
        self.assertEqual(set(same["safety"]["reused_outputs"]), {
            "artifacts-eventlog", "docs", "files", "indicators", "manifest", "timeline",
        })
        self.assertEqual(same["disclosures"]["reused_from_other_builds"], {})
        for producer in (OLD_BUILD, UNKNOWN_BUILD):
            with self.subTest(producer=producer):
                with self.old_build():
                    self.run_case()
                if producer is UNKNOWN_BUILD:
                    self.forget_build()
                indicators = self.out / "rapidtriage-indicators.json"
                payload = read_json(indicators)
                payload["indicators"] = [{"type": "sha256", "value": "b" * 64, "count": 1, "sources": []}]
                indicators.write_text(json.dumps(payload), encoding="utf-8")

                resumed = self.run_case(resume=True)
                self.assertEqual(resumed["safety"]["reused_outputs"], ["artifacts-eventlog"])
                self.assertNotIn("b" * 64, indicators.read_text(encoding="utf-8"))
                self.assertEqual(resumed["disclosures"]["reused_from_other_builds"], {"artifacts-eventlog": [producer]})
                step = next(row for row in resumed["steps"] if row["name"] == "artifacts-eventlog")
                self.assertIn("다른 빌드", " ".join(step["warning_messages"]))
                report = (self.out / "rapidtriage-run-report.md").read_text(encoding="utf-8")
                self.assertIn("만든 빌드 " + (producer["package_source_sha256"][:12] or "기록 없음"), report)
                self.assertEqual(self.run_case(resume=True)["disclosures"]["reused_from_other_builds"], {"artifacts-eventlog": [producer]})

    def test_changed_evidence_is_not_merged_into_the_rows_of_another_build(self) -> None:
        # WHY: the file list is merged only when the scan covers the whole evidence tree, so without a Users folder.
        shutil.rmtree(self.root / "Users")
        for other_build in (False, True):
            with self.subTest(other_build=other_build):
                (self.root / "note.txt").write_text("first note", encoding="utf-8")
                with self.old_build() if other_build else mock.patch.dict({}):
                    self.run_case()
                (self.root / "note.txt").write_text("second note, revised", encoding="utf-8")
                resumed = self.run_case(resume=True)
                # Event log summaries cover the whole tree even on the same build.
                merged = [] if other_build else ["files"]
                eventlog = read_json(self.out / "artifacts/rapidtriage-artifacts-eventlog.json")
                self.assertEqual(eventlog["summary"]["artifact_type_counts"]["eventlog-summary"], 1)
                self.assertNotIn("incremental_delta", eventlog)
                self.assertEqual(resumed["safety"]["delta_applied_outputs"], merged)
                self.assertEqual(resumed["disclosures"]["reused_from_other_builds"], {})
                self.assertEqual(len(eventlog_events(self.out)), 1)

    def test_extracted_copies_keep_their_recorded_digests_and_name_the_build(self) -> None:
        with self.old_build():
            first = self.run_case(read_only=False, extract_enabled=True)
        before = read_json(Path(first["outputs"]["docs_extract_manifest"]))["entries"]
        self.assertTrue(before)
        resumed = self.run_case(read_only=False, extract_enabled=True, resume=True)
        self.assertEqual(read_json(Path(resumed["outputs"]["docs_extract_manifest"]))["entries"], before)
        self.assertEqual(resumed["disclosures"]["reused_from_other_builds"]["docs-extract"], [OLD_BUILD])

    def test_a_carve_continued_by_another_build_names_the_earlier_one(self) -> None:
        for name in ("a", "b"):
            (self.root / f"{name}.bin").write_bytes(b"%PDF-1.4\n" + name.encode() + b"\n%%EOF\n")
        checkpoint = self.out / "rapidtriage-carve.checkpoint.json"
        with self.old_build():
            self.assertNotIn("other_builds", run_bounded_carving(self.root, self.out)["resume"])
        self.assertEqual(run_bounded_carving(self.root, self.out, resume=True)["resume"]["other_builds"], [OLD_BUILD])
        self.assertEqual(run_bounded_carving(self.root, self.out, resume=True)["resume"]["other_builds"], [OLD_BUILD])
        state = read_json(checkpoint)
        del state["producers"]
        checkpoint.write_text(json.dumps(state), encoding="utf-8")
        self.assertEqual(run_bounded_carving(self.root, self.out, resume=True)["resume"]["other_builds"], [UNKNOWN_BUILD])


if __name__ == "__main__":
    unittest.main()
