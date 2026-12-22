"""Run import provenance and confinement (Codex audit 2026-11-29 items 3, 4 and 5).

3. A re-import of changed summary bytes records who imported them, their digest and
   the digest they replaced, and keeps the replaced summary; an unchanged re-import
   records nothing.
4. ``POST /api/runs/import`` rechecks the summary file inside the named folder (a link
   out of the output roots is refused) and reads it bounded (regular file, size cap).
5. The default case catalog passes the same evidence-root check as a named one, and
   ``--remote`` refuses to start when it lies inside an evidence root.

Synthetic temporary folders only: evidence/, out/ (output root), home/ (server account).
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app
from rapidtriage.cli.web import require_server_roots
from rapidtriage.core import run_summary_file
from rapidtriage.core.jobs import IMPORT_REVISIONS_LOG_NAME, RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "audit-1129-token-0123456789abcdef"
ROOTS_ENV = "RAPIDTRIAGE_ANALYSIS_ROOTS"
OUTPUT_ROOTS_ENV = "RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS"
SECRET_MARK = "synthetic-outside-summary-5c1e"


def write_summary(folder: Path, **fields: object) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / run_summary_file.RUN_SUMMARY_NAME
    payload = {"mode": "seizure", "outputs": {}, "output_dir": str(folder), **fields}
    path.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
    return path


class _Sandbox(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.evidence = self.base / "evidence"
        self.evidence.mkdir()
        self.output_root = self.base / "out"
        self.output_root.mkdir()
        self.home = self.base / "home"
        self.home.mkdir()
        env = mock.patch.dict(
            os.environ,
            {
                ROOTS_ENV: str(self.evidence),
                OUTPUT_ROOTS_ENV: str(self.output_root),
                "HOME": str(self.home),
                "USERPROFILE": str(self.home),
                "RAPIDTRIAGE_NO_BROWSER": "1",
            },
        )
        env.start()
        self.addCleanup(env.stop)
        for key in (
            "RAPIDTRIAGE_TOKENS_FILE",
            "RAPIDTRIAGE_REVIEWER",
            "RAPIDTRIAGE_DISABLE_AUTH",
            "RAPIDTRIAGE_CASE_DB_UNRESTRICTED",
            "RAPIDTRIAGE_CASE_DB_ROOTS",
        ):
            os.environ.pop(key, None)
        self.state = self.base / "state" / "runs.json"
        self.store = RunJobStore(state_path=self.state)
        self.client = TestClient(create_app(self.store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})

    def import_as(self, actor: str, folder: Path):
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_REVIEWER": actor}):
            return self.client.post("/api/runs/import", json={"output_dir": str(folder)})


class ReimportRevisionTests(_Sandbox):
    """Item 3: a changed re-import names its importer and the revision it replaced."""

    def test_changed_reimport_records_actor_digests_and_keeps_prior_summary(self) -> None:
        run_dir = self.output_root / "run"
        summary_path = write_summary(run_dir, file_count=1)
        first_bytes = summary_path.read_bytes()
        first = self.import_as("operator-a", run_dir)
        self.assertEqual(first.status_code, 201, first.text)
        first_digest = hashlib.sha256(first_bytes).hexdigest()
        imported = first.json()["transition_log"][-1]
        self.assertEqual(imported["event_type"], "job-imported")
        self.assertEqual(imported["details"]["actor"], "operator-a")
        self.assertEqual(imported["details"]["summary_sha256"], first_digest)

        summary_path = write_summary(run_dir, file_count=2)
        second_digest = hashlib.sha256(summary_path.read_bytes()).hexdigest()
        second = self.import_as("operator-b", run_dir)
        self.assertEqual(second.status_code, 201, second.text)
        payload = second.json()
        self.assertEqual(payload["run_id"], first.json()["run_id"])
        self.assertEqual(payload["owner"], "operator-a")  # ownership stays with the first importer
        self.assertEqual(payload["completed_at"], first.json()["completed_at"])
        self.assertEqual(payload["summary"]["file_count"], 2)
        events = [entry["event_type"] for entry in payload["transition_log"]]
        self.assertEqual(events, ["job-created", "job-imported", "job-reimported"])  # history kept, appended
        reimported = payload["transition_log"][-1]
        self.assertEqual(reimported["details"]["actor"], "operator-b")
        self.assertEqual(reimported["details"]["summary_sha256"], second_digest)
        self.assertEqual(reimported["details"]["prior_summary_sha256"], first_digest)

        revisions = self.store.import_revisions(payload["run_id"])
        self.assertEqual(len(revisions), 1)
        self.assertEqual(revisions[0]["summary_sha256"], first_digest)
        self.assertEqual(revisions[0]["summary"]["file_count"], 1)
        self.assertEqual(revisions[0]["reimport_actor"], "operator-b")
        self.assertEqual(revisions[0]["reimport_summary_sha256"], second_digest)
        self.assertEqual(revisions[0]["revision_id"], reimported["details"]["revision_id"])
        self.assertTrue((self.state.parent / IMPORT_REVISIONS_LOG_NAME).is_file())

        reloaded = RunJobStore(state_path=self.state)
        job = reloaded.get(payload["run_id"])
        self.assertEqual([entry["event_type"] for entry in job.transition_log], events)
        self.assertEqual(reloaded.import_revisions(payload["run_id"])[0]["summary"]["file_count"], 1)

    def test_unchanged_reimport_is_idempotent(self) -> None:
        run_dir = self.output_root / "run"
        write_summary(run_dir, file_count=1)
        first = self.import_as("operator-a", run_dir)
        self.assertEqual(first.status_code, 201, first.text)
        again = self.import_as("operator-b", run_dir)
        self.assertEqual(again.status_code, 201, again.text)
        self.assertEqual(again.json()["transition_log"], first.json()["transition_log"])
        self.assertEqual(again.json()["updated_at"], first.json()["updated_at"])
        self.assertEqual(self.store.import_revisions(first.json()["run_id"]), [])

    def test_in_memory_store_keeps_revisions(self) -> None:
        store = RunJobStore()
        run_dir = self.output_root / "mem"
        write_summary(run_dir, file_count=1)
        job = store.import_completed_run(run_dir, owner="operator-a")
        write_summary(run_dir, file_count=2)
        updated = store.import_completed_run(run_dir, owner="operator-b")
        self.assertEqual(updated.owner, "operator-a")
        self.assertEqual(updated.transition_log[-1]["details"]["actor"], "operator-b")
        self.assertEqual([record["summary"]["file_count"] for record in store.import_revisions(job.run_id)], [1])

    def test_unicode_line_separators_survive_the_revision_log(self) -> None:
        run_dir = self.output_root / "sep"
        write_summary(run_dir, note="line\u2028para\u2029end")
        run_id = self.import_as("operator-a", run_dir).json()["run_id"]
        write_summary(run_dir, note="changed")
        self.assertEqual(self.import_as("operator-b", run_dir).status_code, 201)
        revisions = RunJobStore(state_path=self.state).import_revisions(run_id)
        self.assertEqual([record["summary"]["note"] for record in revisions], ["line\u2028para\u2029end"])

    def test_failed_state_write_keeps_the_registered_summary(self) -> None:
        run_dir = self.output_root / "fail"
        write_summary(run_dir, file_count=1)
        run_id = self.store.import_completed_run(run_dir, owner="operator-a").run_id
        write_summary(run_dir, file_count=2)
        with mock.patch.object(self.store, "_write_state_locked", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                self.store.import_completed_run(run_dir, owner="operator-b")
        self.assertEqual(self.store.get(run_id).summary["file_count"], 1)  # matches runs.json
        retried = self.store.import_completed_run(run_dir, owner="operator-b")  # recorded, not a no-op
        self.assertEqual(retried.summary["file_count"], 2)
        self.assertEqual(RunJobStore(state_path=self.state).get(run_id).summary["file_count"], 2)
        # The failed attempt's archive record has no job-reimported entry; the retry's has.
        taken = {
            entry["details"]["revision_id"]
            for entry in self.store.get(run_id).transition_log
            if entry["event_type"] == "job-reimported"
        }
        self.assertEqual([record["revision_id"] in taken for record in self.store.import_revisions(run_id)], [False, True])

    def test_unnamed_owner_is_kept_on_reimport(self) -> None:
        run_dir = self.output_root / "shared"
        write_summary(run_dir, file_count=1)
        run_id = self.store.import_completed_run(run_dir, owner=None).run_id  # shared token: nobody named
        write_summary(run_dir, file_count=2)
        job = self.store.import_completed_run(run_dir, owner="operator-b")
        self.assertIsNone(job.owner)
        self.assertEqual(job.transition_log[-1]["details"]["actor"], "operator-b")
        self.assertEqual(self.store.get(run_id).owner, None)

    def test_torn_log_line_does_not_hide_other_revisions(self) -> None:
        run_dir = self.output_root / "torn"
        write_summary(run_dir, file_count=1)
        run_id = self.store.import_completed_run(run_dir, owner="operator-a").run_id
        log = self.state.parent / IMPORT_REVISIONS_LOG_NAME
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_bytes('{"run_id": "x", "note": "\uac00'.encode()[:-1])  # cut inside a UTF-8 character
        write_summary(run_dir, file_count=2)
        self.store.import_completed_run(run_dir, owner="operator-b")
        revisions = self.store.import_revisions(run_id)
        self.assertEqual([record["summary"]["file_count"] for record in revisions], [1])

    def test_digestless_run_is_recorded_as_a_revision_even_when_equal_in_python(self) -> None:
        run_dir = self.output_root / "legacy"
        write_summary(run_dir, verified=True)
        run_id = self.store.import_completed_run(run_dir, owner="operator-a").run_id
        # A runs.json written before digests were recorded.
        state = json.loads(self.state.read_text(encoding="utf-8"))
        for entry in state["runs"][0]["transition_log"]:
            entry["details"] = {}
        self.state.write_text(json.dumps(state), encoding="utf-8")
        store = RunJobStore(state_path=self.state)
        write_summary(run_dir, verified=1)  # == True in Python, different bytes and type
        job = store.import_completed_run(run_dir, owner="operator-b")
        self.assertIs(type(job.summary["verified"]), int)
        self.assertEqual(job.transition_log[-1]["event_type"], "job-reimported")
        self.assertIsNone(job.transition_log[-1]["details"]["prior_summary_sha256"])
        self.assertEqual(job.transition_log[-1]["details"]["actor"], "operator-b")
        self.assertIs(store.import_revisions(run_id)[0]["summary"]["verified"], True)


class GenericImportConfinementTests(_Sandbox):
    """Item 4: the generic import rechecks the final summary file and reads it bounded."""

    def test_summary_link_out_of_the_output_roots_is_refused(self) -> None:
        outside = self.home / "elsewhere"
        target = write_summary(outside, secret=SECRET_MARK)
        run_dir = self.output_root / "linked"
        run_dir.mkdir()
        try:
            os.symlink(target, run_dir / run_summary_file.RUN_SUMMARY_NAME)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        response = self.import_as("operator-a", run_dir)
        self.assertEqual(response.status_code, 422, response.text)
        self.assertNotIn(SECRET_MARK, response.text)
        self.assertEqual(self.store.list(), [])

    def test_summary_link_into_evidence_is_refused(self) -> None:
        target = write_summary(self.evidence / "planted", secret=SECRET_MARK)
        run_dir = self.output_root / "to-evidence"
        run_dir.mkdir()
        try:
            os.symlink(target, run_dir / run_summary_file.RUN_SUMMARY_NAME)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        response = self.import_as("operator-a", run_dir)
        self.assertEqual(response.status_code, 422, response.text)
        self.assertEqual(self.store.list(), [])

    def test_folder_under_the_summary_name_is_not_descended(self) -> None:
        # run/rapidtriage-run-summary.json/ is a folder whose own summary links outside.
        target = write_summary(self.home / "elsewhere", secret=SECRET_MARK)
        nested = self.output_root / "nested" / run_summary_file.RUN_SUMMARY_NAME
        nested.mkdir(parents=True)
        try:
            os.symlink(target, nested / run_summary_file.RUN_SUMMARY_NAME)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlinks unavailable: {exc}")
        response = self.import_as("operator-a", nested.parent)
        self.assertEqual(response.status_code, 422, response.text)
        self.assertNotIn(SECRET_MARK, response.text)
        self.assertEqual(self.store.list(), [])
        case_db = self.client.post(
            "/api/case-db/import-run",
            json={"database": str(self.output_root / "n.db"), "run_output": str(nested.parent), "case_id": "n"},
        )
        self.assertEqual(case_db.status_code, 422, case_db.text)
        self.assertFalse((self.output_root / "n.db").exists())

    def test_oversized_summary_is_refused_before_parsing(self) -> None:
        run_dir = self.output_root / "big"
        write_summary(run_dir, pad="x" * 256)
        with mock.patch.object(run_summary_file, "RUN_SUMMARY_MAX_BYTES", 64):
            response = self.import_as("operator-a", run_dir)
        self.assertEqual(response.status_code, 400, response.text)
        self.assertIn("larger than 64 bytes", response.json()["detail"])
        self.assertEqual(self.store.list(), [])

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs mkfifo")
    def test_fifo_summary_is_refused_without_blocking(self) -> None:
        fifo_dir = self.output_root / "fifo"
        fifo_dir.mkdir()
        fifo = fifo_dir / run_summary_file.RUN_SUMMARY_NAME
        os.mkfifo(fifo)
        response = self.client.post("/api/runs/import", json={"output_dir": str(fifo)})
        self.assertEqual(response.status_code, 400, response.text)
        self.assertEqual(self.store.list(), [])

    def test_regular_summary_inside_the_roots_still_imports(self) -> None:
        run_dir = self.output_root / "ok"
        write_summary(run_dir, file_count=3)
        response = self.import_as("operator-a", run_dir)
        self.assertEqual(response.status_code, 201, response.text)
        self.assertEqual(response.json()["summary"]["file_count"], 3)


class ImportedOutputPathConfinementTests(_Sandbox):
    """Grader r0: imported manifest paths are not authority for which files the server serves."""

    def setUp(self) -> None:
        super().setUp()
        self.outside = self.base / "outside"
        self.outside.mkdir()
        self.secret = self.outside / "secret.txt"
        self.secret.write_text(SECRET_MARK, encoding="utf-8")
        self.run_dir = self.output_root / "run"

    def import_run(self) -> str:
        response = self.import_as("operator-a", self.run_dir)
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["run_id"]

    def assert_refused(self, response) -> None:
        self.assertIn(response.status_code, {403, 404}, response.text)
        self.assertNotIn(SECRET_MARK, response.text)

    def test_declared_root_output_dir_cannot_serve_a_file_outside_the_imported_folder(self) -> None:
        write_summary(self.run_dir, output_dir="/", outputs={"pw": str(self.secret)})
        run_id = self.import_run()
        job = self.store.get(run_id)
        self.assertEqual(job.output_dir(), self.run_dir.resolve())
        self.assert_refused(self.client.get(f"/api/runs/{run_id}/outputs/pw/file"))
        self.assert_refused(self.client.get(f"/api/runs/{run_id}/outputs/pw/preview"))
        self.assertNotIn(SECRET_MARK, self.client.get(f"/api/runs/{run_id}/output-files").text)

    def test_output_symlink_out_of_the_run_folder_is_refused(self) -> None:
        write_summary(self.run_dir, outputs={"pw": str(self.run_dir / "link.txt")})
        (self.run_dir / "link.txt").symlink_to(self.secret)
        run_id = self.import_run()
        self.assert_refused(self.client.get(f"/api/runs/{run_id}/outputs/pw/file"))

    def test_extract_folder_symlink_out_of_the_run_folder_is_refused(self) -> None:
        write_summary(self.run_dir)
        (self.outside / "x").mkdir()
        (self.outside / "x" / "secret.txt").write_text(SECRET_MARK, encoding="utf-8")
        (self.run_dir / "extract").symlink_to(self.outside, target_is_directory=True)
        run_id = self.import_run()
        self.assert_refused(self.client.get(f"/api/runs/{run_id}/extract/x/file"))

    def test_catalog_saved_before_the_fix_is_confined_on_load(self) -> None:
        write_summary(self.run_dir, output_dir="/", outputs={"pw": str(self.secret)})
        run_id = self.import_run()
        record = json.loads(self.state.read_text(encoding="utf-8"))
        for job in record["runs"]:
            job["summary"]["output_dir"] = "/"
        self.state.write_text(json.dumps(record), encoding="utf-8")
        restored = RunJobStore(state_path=self.state)
        self.assertEqual(restored.get(run_id).output_dir(), self.run_dir.resolve())
        client = TestClient(create_app(restored, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.assert_refused(client.get(f"/api/runs/{run_id}/outputs/pw/file"))

    def legacy_catalog(self, *, origin: str) -> TestClient:
        """runs.json as written before import transitions recorded ``summary_path``."""
        record = json.loads(self.state.read_text(encoding="utf-8"))
        for job in record["runs"]:
            job["origin"] = origin
            for entry in job["transition_log"]:
                if isinstance(entry.get("details"), dict):
                    entry["details"].pop("summary_path", None)
        self.state.write_text(json.dumps(record), encoding="utf-8")
        return TestClient(create_app(RunJobStore(state_path=self.state), auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})

    def test_legacy_import_without_summary_path_fails_closed(self) -> None:
        report = self.run_dir / "report.md"
        write_summary(self.run_dir, outputs={"report": str(report)})
        report.write_text("synthetic report", encoding="utf-8")
        (self.run_dir / "extract" / "x").mkdir(parents=True)
        (self.run_dir / "extract" / "x" / "note.txt").write_text("synthetic", encoding="utf-8")
        run_id = self.import_run()
        client = self.legacy_catalog(origin="imported")
        for url in ("outputs/report/file", "outputs/report/preview", "output-files", "extract/x/file"):
            with self.subTest(url=url):
                response = client.get(f"/api/runs/{run_id}/{url}")
                self.assertEqual(response.status_code, 403, response.text)
                self.assertIn("다시 가져오세요", response.json()["detail"])
        reimported = client.post("/api/runs/import", json={"output_dir": str(self.run_dir)})
        self.assertEqual(reimported.status_code, 201, reimported.text)
        self.assertEqual(reimported.json()["transition_log"][-1]["event_type"], "job-reimported")
        self.assertEqual(client.get(f"/api/runs/{run_id}/outputs/report/file").text, "synthetic report")

    def test_local_run_without_summary_path_still_serves_outputs(self) -> None:
        report = self.run_dir / "report.md"
        write_summary(self.run_dir, outputs={"report": str(report)})
        report.write_text("synthetic report", encoding="utf-8")
        run_id = self.import_run()
        client = self.legacy_catalog(origin="web")
        response = client.get(f"/api/runs/{run_id}/outputs/report/file")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.text, "synthetic report")

    def test_output_inside_the_imported_folder_still_downloads(self) -> None:
        report = self.run_dir / "report.md"
        write_summary(self.run_dir, outputs={"report": str(report)})
        report.write_text("synthetic report", encoding="utf-8")
        run_id = self.import_run()
        response = self.client.get(f"/api/runs/{run_id}/outputs/report/file")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.text, "synthetic report")


class DefaultCatalogInEvidenceTests(_Sandbox):
    """Item 5: the implicit default catalog gets the evidence-root check of a named one."""

    def setUp(self) -> None:
        super().setUp()
        # The service account's home lies inside the evidence root.
        self.evidence_home = self.evidence / "svc-home"
        self.evidence_home.mkdir()
        env = mock.patch.dict(os.environ, {"HOME": str(self.evidence_home), "USERPROFILE": str(self.evidence_home)})
        env.start()
        self.addCleanup(env.stop)
        self.default_catalog = self.evidence_home / ".rapidtriage" / "case-catalog.json"
        self.run_dir = self.output_root / "run"
        write_summary(self.run_dir, root=str(self.evidence))

    def test_add_run_without_catalog_is_refused(self) -> None:
        before = sorted(path.name for path in self.evidence.rglob("*"))
        response = self.client.post(
            "/api/case-catalog/add-run", json={"run_output": str(self.run_dir), "case_id": "c1"}
        )
        self.assertEqual(response.status_code, 403, response.text)
        self.assertIn("evidence root", response.json()["detail"])
        self.assertFalse(self.default_catalog.exists())
        self.assertEqual(sorted(path.name for path in self.evidence.rglob("*")), before)
        named = self.client.post(
            "/api/case-catalog/add-run",
            json={"catalog": str(self.default_catalog), "run_output": str(self.run_dir), "case_id": "c1"},
        )
        self.assertEqual(named.status_code, response.status_code, named.text)  # same answer either way

    def test_list_without_catalog_is_refused(self) -> None:
        self.default_catalog.parent.mkdir()
        self.default_catalog.write_text(json.dumps({"cases": []}), encoding="utf-8")
        response = self.client.get("/api/case-catalog")
        self.assertEqual(response.status_code, 403, response.text)

    def test_remote_start_refuses_a_default_catalog_in_evidence(self) -> None:
        with self.assertRaises(RuntimeError) as raised:
            require_server_roots("--remote")
        self.assertIn("default case catalog", str(raised.exception))
        with mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)}):
            require_server_roots("--remote")


class LegacyImportWriteConfinementTests(_Sandbox):
    """Grader c2: a legacy import (no recorded summary path) gets no write or listing in its declared folder."""

    def setUp(self) -> None:
        super().setUp()
        self.run_dir = self.output_root / "run"
        self.decoy = self.output_root / "decoy"
        (self.decoy / "extract" / "planted").mkdir(parents=True)
        (self.decoy / "file.txt").write_text("synthetic decoy", encoding="utf-8")
        write_summary(self.run_dir)
        response = self.import_as("operator-a", self.run_dir)
        self.assertEqual(response.status_code, 201, response.text)
        self.run_id = response.json()["run_id"]
        record = json.loads(self.state.read_text(encoding="utf-8"))
        for job in record["runs"]:
            job["summary"]["output_dir"] = str(self.decoy)
            job["request"]["output_dir"] = str(self.decoy)
            for entry in job["transition_log"]:
                if isinstance(entry.get("details"), dict):
                    entry["details"].pop("summary_path", None)
        self.state.write_text(json.dumps(record), encoding="utf-8")
        self.legacy = TestClient(
            create_app(RunJobStore(state_path=self.state), auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN}
        )

    def decoy_tree(self) -> list[str]:
        return sorted(str(path.relative_to(self.decoy)) for path in self.decoy.rglob("*"))

    def test_writes_are_refused_and_leave_the_declared_folder_untouched(self) -> None:
        before = self.decoy_tree()
        base = f"/api/runs/{self.run_id}"
        calls = {
            "extract": lambda: self.legacy.post(f"{base}/extract", json={"rows": [{"path": str(self.decoy / "file.txt")}]}),
            "search-index-build": lambda: self.legacy.post(f"{base}/search/index/build", json={}),
            "case-notes": lambda: self.legacy.put(f"{base}/case-notes", json={"examiner": "e", "summary": "s"}),
            "case-db-ensure": lambda: self.legacy.post(f"{base}/case-db/ensure", json={}),
            "validation-package": lambda: self.legacy.get(f"{base}/validation-package"),
            "analyses": lambda: self.legacy.post(f"{base}/analyses", json={"kind": "search-index", "options": {}}),
        }
        for name, call in calls.items():
            with self.subTest(route=name):
                response = call()
                self.assertEqual(response.status_code, 403, response.text)
                self.assertIn("다시 가져오세요", response.text)
        self.assertEqual(self.decoy_tree(), before)

    def test_listings_do_not_read_the_declared_folder(self) -> None:
        from rapidtriage.api.app.dashboard import build_export_history

        base = f"/api/runs/{self.run_id}"
        for url in ("dashboard", "search/index", "search/history", "case-notes", "tree"):
            with self.subTest(url=url):
                response = self.legacy.get(f"{base}/{url}")
                self.assertEqual(response.status_code, 403, response.text)
                self.assertIn("다시 가져오세요", response.text)
        store = RunJobStore(state_path=self.state)
        exports = build_export_history(store, self.run_id, store.get(self.run_id))
        self.assertNotIn("planted", json.dumps(exports))
        from rapidtriage.api.app.helpers import allowed_source_roots

        legacy_job = store.get(self.run_id)
        self.assertEqual(allowed_source_roots(legacy_job.summary, job=legacy_job), [])
        record = self.legacy.get(base)
        self.assertEqual(record.status_code, 200, record.text)
        self.assertIsNone(record.json()["progress"])
        self.assertFalse(record.json()["search_index_available"])

    def test_startup_lazy_trees_skip_the_declared_folder(self) -> None:
        from rapidtriage.api.app import factory

        confined_dir = self.output_root / "confined"
        write_summary(confined_dir)
        store = RunJobStore(state_path=self.state)
        store.import_completed_run(confined_dir / run_summary_file.RUN_SUMMARY_NAME, owner="operator-a")
        with mock.patch.object(factory.application, "ensure_lazy_trees_below") as serve:
            with TestClient(create_app(store, auth_token=TOKEN)):
                pass
        served = [call.args[0] for call in serve.call_args_list]
        self.assertNotIn(self.decoy.resolve(), served)
        self.assertIn(confined_dir.resolve(), served)


if __name__ == "__main__":
    unittest.main()
