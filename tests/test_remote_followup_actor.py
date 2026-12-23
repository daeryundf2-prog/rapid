"""Remote-use follow-up (audit GAP-5, PR #92 P3 leftovers): who did what, and token-file upkeep.

Per-user tokens name the server's actor; the writes that used to record nobody (bookmarks,
case report, reviewer bundle, original export, search history, saved-search edits, hash sets,
analyses, case-DB imports) now record that name, edits keep an append-only trail and
regenerated reports keep the previous version. The tokens file is re-read when it changes,
``GET /api/whoami`` tells the console whose name it records, and run removals go to an
append-only log beside ``runs.json``. All data is synthetic (temporary folders only).
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient
from starlette.types import Receive, Scope, Send

from rapidtriage.api.app import create_app, report_download, routes_reports
from rapidtriage.api.app.analyses import ANALYSIS_RUNNER
from rapidtriage.api.app.helpers import REQUEST_TOKEN_ACTOR
from rapidtriage.api.app.search_index_service import AUTO_INDEX_ENV, SEARCH_HISTORY
from rapidtriage.core.analysis_state import TERMINAL_STATUSES
from rapidtriage.core.bundle import builder as bundle_module
from rapidtriage.core.case_db import open_case_database
from rapidtriage.core.deliverable_verify import verify_deliverable
from rapidtriage.core.jobs import RunControlConflict, RunJobStore, RunRequest
from rapidtriage.core.schema_validation import load_schema, validate
from rapidtriage.core.search_index.hashsets import DATA_DIR_ENV
from rapidtriage.core.user_tokens import TOKENS_FILE_ENV, load_user_tokens
from tests.search_index_fixture import build_fixture_run

ROOTS_ENV = "RAPIDTRIAGE_ANALYSIS_ROOTS"
OUTPUT_ROOTS_ENV = "RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS"
KIM = "tok-kim-0123456789abcdefghij"
LEE = "tok-lee-0123456789abcdefghij"
PARK = "tok-park-0123456789abcdefghi"
CLEARED_ENV = ("RAPIDTRIAGE_TOKEN", "RAPIDTRIAGE_AUTH_TOKEN", "RAPIDTRIAGE_DISABLE_AUTH", "RAPIDTRIAGE_REVIEWER", TOKENS_FILE_ENV, "RAPIDTRIAGE_CASE_DB_UNRESTRICTED")


def write_tokens(path: Path, **tokens: str) -> Path:
    path.write_text("".join(f"{name}={token}\n" for name, token in tokens.items()), encoding="utf-8")
    path.chmod(0o600)
    return path


def json_file(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class _Sandbox(unittest.TestCase):
    """evidence/ (input root), out/ (output root), home/; per-user tokens kim and lee."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.base = base
        self.evidence = base / "evidence"
        self.case_dir = self.evidence / "case1"
        (self.case_dir / "docs").mkdir(parents=True)
        (self.case_dir / "docs" / "note.txt").write_text("synthetic evidence\n", encoding="utf-8")
        self.output_root = base / "out"
        self.output_root.mkdir()
        (base / "home").mkdir()
        env = mock.patch.dict(
            os.environ,
            {
                ROOTS_ENV: str(self.evidence),
                OUTPUT_ROOTS_ENV: str(self.output_root),
                "HOME": str(base / "home"),
                "USERPROFILE": str(base / "home"),
                "RAPIDTRIAGE_NO_BROWSER": "1",
                DATA_DIR_ENV: str(base / "data"),
            },
        )
        env.start()
        self.addCleanup(env.stop)
        for key in CLEARED_ENV:
            os.environ.pop(key, None)
        self.store = RunJobStore(state_path=base / "state" / "runs.json")
        self.tokens = write_tokens(base / "tokens", kim=KIM, lee=LEE)
        self.app = create_app(self.store, tokens_file=self.tokens)
        self.addCleanup(lambda: ANALYSIS_RUNNER.shutdown(owner=self.app.state.analysis_owner))
        self.kim = TestClient(self.app, headers={"X-RapidTriage-Token": KIM})
        self.lee = TestClient(self.app, headers={"X-RapidTriage-Token": LEE})

    def own_run(self, name: str) -> tuple[str, Path]:
        run = self.kim.post(
            "/api/runs",
            json={"root": str(self.case_dir), "mode": "fraud", "output_dir": str(self.output_root / name),
                  "read_only": True, "wait": True},
        )
        self.assertEqual(run.status_code, 202, run.text)
        return run.json()["run_id"], Path(run.json()["summary"]["output_dir"])

    def bookmark(self, client: TestClient, run_id: str, **body: object) -> dict:
        response = client.post(f"/api/runs/{run_id}/bookmarks", json={"source": "files", "pointer": "/candidates/0", **body})
        self.assertIn(response.status_code, (200, 201), response.text)
        return response.json()


class BookmarkAttributionTests(_Sandbox):
    """GAP-5 (ported audit repro): report bookmarks record no author."""

    def test_bookmark_and_its_history_name_the_token_owner(self) -> None:
        run_id, output_dir = self.own_run("bm")
        self.bookmark(self.kim, run_id, include_in_report=True)
        self.bookmark(self.lee, run_id, note="not relevant", include_in_report=False)
        case = json_file(output_dir / "rapidtriage-case.json")
        text = json.dumps(case, ensure_ascii=False)
        self.assertIn('"kim"', text, "bookmark creation is not attributed")
        self.assertIn('"lee"', text, "bookmark edit (report exclusion) is not attributed")

    def test_created_by_updated_by_and_an_append_only_trail(self) -> None:
        run_id, output_dir = self.own_run("bm2")
        self.bookmark(self.kim, run_id, include_in_report=True)
        self.bookmark(self.lee, run_id, note="not relevant", include_in_report=False)
        # A client-sent name is no author: lee's token decides.
        self.bookmark(self.lee, run_id, tags=["x"], reviewer="kim")
        case = json_file(output_dir / "rapidtriage-case.json")
        validate(case, load_schema("case.schema.json"))
        (bookmark,) = case["bookmarks"]
        self.assertEqual((bookmark["created_by"], bookmark["updated_by"]), ("kim", "lee"))
        trail = [(entry["action"], entry["actor"], entry["changed_fields"]) for entry in bookmark["review_history"]]
        self.assertEqual(
            trail,
            [
                ("created", "kim", ["bookmark", "review", "tags", "note"]),
                ("updated", "lee", ["review.include_in_report", "note"]),
                ("updated", "lee", ["tags"]),
            ],
        )
        audit = json_file(output_dir / "rapidtriage-case.audit.json")
        self.assertEqual(audit["provenance"]["options"]["actor"], "lee")

    def test_without_a_server_actor_the_fallback_is_local_user(self) -> None:
        app = create_app(self.store, auth_token="single-token-0123456789abcdef")
        client = TestClient(app, headers={"X-RapidTriage-Token": "single-token-0123456789abcdef"})
        run_id, output_dir = self.own_run("bm3")
        response = client.post(f"/api/runs/{run_id}/bookmarks", json={"source": "files", "pointer": "/candidates/0"})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["case"]["bookmarks"][0]["created_by"], "local-user")
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_REVIEWER": "park"}):
            client.post(f"/api/runs/{run_id}/bookmarks", json={"source": "files", "pointer": "/candidates/0", "note": "n"})
        bookmark = json_file(output_dir / "rapidtriage-case.json")["bookmarks"][0]
        self.assertEqual([entry["actor"] for entry in bookmark["review_history"]], ["local-user", "park"])


class ReportAttributionTests(_Sandbox):
    """GAP-5: case report / reviewer bundle name who generated them and keep earlier versions."""

    def test_case_report_records_generated_by_and_keeps_the_previous_version(self) -> None:
        run_id, output_dir = self.own_run("rep")
        self.bookmark(self.kim, run_id, include_in_report=True)
        first = self.kim.post(f"/api/runs/{run_id}/case-report", json={"investigator": "client-says-lee"})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertIsNone(first.json()["previous_version"])
        audit = json_file(output_dir / "rapidtriage-case-report.audit.md")
        self.assertEqual(audit["provenance"]["options"]["generated_by"], "kim")
        # The client's investigator stays a display field next to the server's actor.
        self.assertEqual(audit["provenance"]["options"]["investigator"], "client-says-lee")
        self.assertEqual(json_file(output_dir / "rapidtriage-case-report.exports.json")["generated_by"], "kim")

        second = self.lee.post(f"/api/runs/{run_id}/case-report", json={"title": "second"})
        self.assertEqual(second.status_code, 200, second.text)
        previous = Path(second.json()["previous_version"])
        self.assertEqual(previous.parent, output_dir / "rapidtriage-case-report-history")
        self.assertEqual(json_file(previous / "rapidtriage-case-report.audit.md")["provenance"]["options"]["generated_by"], "kim")
        self.assertEqual(json_file(previous / "rapidtriage-case-report.exports.json")["generated_by"], "kim")
        for name in ("rapidtriage-case-report.md", "rapidtriage-case-report.html", "rapidtriage-case-report.docx", "rapidtriage-case-report.pdf"):
            self.assertTrue((previous / name).is_file(), name)
        self.assertEqual(json_file(output_dir / "rapidtriage-case-report.audit.md")["provenance"]["options"]["generated_by"], "lee")

    def test_reviewer_bundle_records_generated_by_and_keeps_the_previous_version(self) -> None:
        run_id, output_dir = self.own_run("bun")
        self.bookmark(self.kim, run_id, include_in_report=True)
        first = self.kim.post(f"/api/runs/{run_id}/reviewer-bundle", json={})
        self.assertEqual(first.status_code, 200, first.text)
        self.assertEqual(first.json()["generated_by"], "kim")
        bundle_dir = output_dir / "rapidtriage-reviewer-bundle"
        self.assertEqual(json_file(bundle_dir / "rapidtriage-bundle-audit.json")["generated_by"], "kim")
        self.assertEqual(json_file(bundle_dir / "rapidtriage-case-report.exports.json")["generated_by"], "kim")

        second = self.lee.post(f"/api/runs/{run_id}/reviewer-bundle", json={})
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(json_file(bundle_dir / "rapidtriage-bundle-manifest.json")["generated_by"], "lee")
        (previous,) = (output_dir / "rapidtriage-reviewer-bundle-history").iterdir()
        self.assertEqual(json_file(previous / "rapidtriage-reviewer-bundle" / "rapidtriage-bundle-audit.json")["generated_by"], "kim")
        self.assertTrue((previous / "rapidtriage-reviewer-bundle.zip").is_file())

        # Downloading serves the bundle the last POST built: no rebuild, no new history version.
        bundle_hash = hashlib.sha256((output_dir / "rapidtriage-reviewer-bundle.zip").read_bytes()).hexdigest()
        download = self.kim.get(f"/api/runs/{run_id}/reviewer-bundle/file")
        self.assertEqual(download.status_code, 200, download.text)
        self.assertEqual(hashlib.sha256(download.content).hexdigest(), bundle_hash)
        self.assertEqual(download.headers["X-RapidTriage-SHA256"], bundle_hash)
        self.assertEqual(
            (output_dir / "rapidtriage-reviewer-bundle.zip.sha256").read_text(encoding="utf-8"),
            f"{bundle_hash}  rapidtriage-reviewer-bundle.zip\n",
        )
        self.assertTrue((previous / "rapidtriage-reviewer-bundle.zip.sha256").is_file())
        build = json_file(output_dir / "rapidtriage-run-audit.json")["provenance"]["options"]["tool_build"]
        report = (bundle_dir / "rapidtriage-case-report.md").read_text(encoding="utf-8")
        self.assertIn(f"분석에 쓴 Rapid 소스 해시(SHA-256): `{build['package_source_sha256']}`", report)
        verified = verify_deliverable(output_dir)
        self.assertEqual([item for item in verified["items"] if item["status"] in ("missing", "changed", "broken")], [])
        self.assertEqual(len(list((output_dir / "rapidtriage-reviewer-bundle-history").iterdir())), 1)

    def concurrently(self, *calls):
        """Run ``calls`` at once (a barrier releases them together); their results in order."""
        barrier = threading.Barrier(len(calls))
        results: list[object] = [None] * len(calls)

        def run(index: int, call) -> None:
            barrier.wait()
            results[index] = call()

        threads = [threading.Thread(target=run, args=(index, call)) for index, call in enumerate(calls)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(120)
        return results

    @staticmethod
    def slowed(real):
        """``real`` made slow (widening the generation window) and counting overlapping calls."""
        state = {"active": 0, "peak": 0}
        guard = threading.Lock()

        def wrapper(*args, **kwargs):
            with guard:
                state["active"] += 1
                state["peak"] = max(state["peak"], state["active"])
            try:
                time.sleep(0.3)
                return real(*args, **kwargs)
            finally:
                with guard:
                    state["active"] -= 1

        return wrapper, state

    def test_concurrent_reviewer_bundles_both_succeed_and_keep_whole_versions(self) -> None:
        # PR #105 review P2-1: two examiners building at once got a 400 and half-written history versions.
        run_id, output_dir = self.own_run("bunrace")
        self.bookmark(self.kim, run_id, include_in_report=True)
        self.assertEqual(self.kim.post(f"/api/runs/{run_id}/reviewer-bundle", json={}).status_code, 200)
        slow, state = self.slowed(bundle_module.write_case_report_exports)
        with mock.patch.object(bundle_module, "write_case_report_exports", slow):
            responses = self.concurrently(
                lambda: self.kim.post(f"/api/runs/{run_id}/reviewer-bundle", json={}),
                lambda: self.lee.post(f"/api/runs/{run_id}/reviewer-bundle", json={}),
                lambda: self.lee.get(f"/api/runs/{run_id}/reviewer-bundle/file"),
            )
        self.assertEqual([response.status_code for response in responses], [200, 200, 200], [r.text[:300] for r in responses])
        self.assertEqual(state["peak"], 1)
        versions = sorted((output_dir / "rapidtriage-reviewer-bundle-history").iterdir())
        self.assertEqual(len(versions), 2)
        authors = []
        for folder in [*versions, output_dir]:
            self.assertTrue((folder / "rapidtriage-reviewer-bundle.zip").is_file(), folder)
            authors.append(json_file(folder / "rapidtriage-reviewer-bundle" / "rapidtriage-bundle-audit.json")["generated_by"])
        self.assertEqual(sorted(authors), ["kim", "kim", "lee"])

    def test_concurrent_case_reports_keep_whole_versions(self) -> None:
        # PR #105 review P3-1: concurrent reports left torn history copies (no audit, no manifest).
        run_id, output_dir = self.own_run("reprace")
        self.bookmark(self.kim, run_id, include_in_report=True)
        self.assertEqual(self.kim.post(f"/api/runs/{run_id}/case-report", json={}).status_code, 200)
        slow, state = self.slowed(routes_reports.write_case_report_exports)
        with mock.patch.object(routes_reports, "write_case_report_exports", slow):
            responses = self.concurrently(
                lambda: self.kim.post(f"/api/runs/{run_id}/case-report", json={}),
                lambda: self.lee.post(f"/api/runs/{run_id}/case-report", json={}),
            )
        self.assertEqual([response.status_code for response in responses], [200, 200])
        self.assertEqual(state["peak"], 1)
        versions = sorted((output_dir / "rapidtriage-case-report-history").iterdir())
        self.assertEqual(len(versions), 2)
        authors = []
        for folder in [*versions, output_dir]:
            audit_author = json_file(folder / "rapidtriage-case-report.audit.md")["provenance"]["options"]["generated_by"]
            self.assertEqual(json_file(folder / "rapidtriage-case-report.exports.json")["generated_by"], audit_author, folder)
            for name in ("rapidtriage-case-report.md", "rapidtriage-case-report.docx", "rapidtriage-case-report.pdf"):
                self.assertGreater((folder / name).stat().st_size, 0, folder / name)
            authors.append(audit_author)
        self.assertEqual(sorted(authors), ["kim", "kim", "lee"])

    def test_downloading_a_missing_export_keeps_the_report_author(self) -> None:
        # PR #105 review P3-2: re-exporting on GET recorded the downloader as generated_by.
        run_id, output_dir = self.own_run("repget")
        self.bookmark(self.kim, run_id, include_in_report=True)
        created = self.kim.post(f"/api/runs/{run_id}/case-report", json={})
        self.assertEqual(created.status_code, 200, created.text)
        exports = created.json()["exports"]
        manifest = Path(exports["manifest"])
        audit = output_dir / "rapidtriage-case-report.audit.md"
        expected_manifest, expected_audit = manifest.read_bytes(), audit.read_bytes()
        variants = {variant: Path(exports[variant]).read_bytes() for variant in ("pdf", "docx")}
        for variant, expected in variants.items():
            with self.subTest(variant=variant):
                path = Path(exports[variant])
                path.unlink()
                with mock.patch("zipfile.time.localtime", return_value=time.struct_time((2002, 2, 2, 0, 0, 0, 5, 33, -1))):
                    download = self.lee.get(f"/api/runs/{run_id}/case-report/file/{variant}")
                self.assertEqual(download.status_code, 200, download.text)
                self.assertEqual(download.content, expected)
                self.assertEqual(path.read_bytes(), expected)
        self.assertEqual(json_file(manifest)["generated_by"], "kim")
        self.assertEqual(manifest.read_bytes(), expected_manifest)
        self.assertEqual(audit.read_bytes(), expected_audit)
        self.assertFalse((output_dir / "rapidtriage-case-report-history").exists())

    def test_in_flight_report_download_keeps_its_verified_generation(self) -> None:
        run_id, _ = self.own_run("repsnapshot")
        self.bookmark(self.kim, run_id, include_in_report=True)
        base = f"/api/runs/{run_id}/case-report"
        generated = self.kim.post(base, json={})
        self.assertEqual(generated.status_code, 200, generated.text)
        pdf = Path(generated.json()["exports"]["pdf"])
        original = pdf.read_bytes()
        replacement = b"different generation"

        async def app(scope: Scope, receive: Receive, send: Send) -> None:
            async def replace_after_headers(message):
                if message["type"] == "http.response.start" and message["status"] == 200:
                    pdf.write_bytes(replacement)
                await send(message)

            await self.app(scope, receive, replace_after_headers)

        with TestClient(app, headers={"X-RapidTriage-Token": LEE}) as downloader:
            response = downloader.get(f"{base}/file/pdf")
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.content, original)
        self.assertEqual(pdf.read_bytes(), replacement)

        rejected = self.lee.get(f"{base}/file/pdf", headers={"Range": "bytes=0-4"})
        self.assertEqual(rejected.status_code, 409)

    def test_verified_download_does_not_need_space_on_the_report_volume(self) -> None:
        run_id, output_dir = self.own_run("repreadonly")
        self.bookmark(self.kim, run_id, include_in_report=True)
        base = f"/api/runs/{run_id}/case-report"
        generated = self.kim.post(base, json={})
        self.assertEqual(generated.status_code, 200, generated.text)
        expected = Path(generated.json()["exports"]["pdf"]).read_bytes()
        private_tmp = self.base / "private"
        private_tmp.mkdir()

        stage = report_download._report_stage

        def system_temp_only(root):
            if root is not None and Path(root).is_relative_to(output_dir):
                raise PermissionError("report volume is read-only")
            return stage(private_tmp)

        with mock.patch.object(report_download, "_report_stage", side_effect=system_temp_only):
            ranged = self.lee.get(f"{base}/file/pdf", headers={"Range": "bytes=0-4"})
            self.assertEqual(ranged.status_code, 206, ranged.text)
            self.assertEqual(ranged.content, expected[:5])
            invalid = self.lee.get(f"{base}/file/pdf", headers={"Range": f"bytes={len(expected)}-"})
            self.assertEqual(invalid.status_code, 416)
            self.assertEqual(list(private_tmp.iterdir()), [])

        for failure in (OSError("no space"), FileNotFoundError("no temporary directory")):
            with self.subTest(failure=type(failure).__name__):
                with mock.patch.object(report_download, "_report_stage", side_effect=failure):
                    unavailable = self.lee.get(f"{base}/file/pdf")
                self.assertEqual(unavailable.status_code, 503, unavailable.text)
        self.assertEqual(Path(generated.json()["exports"]["pdf"]).read_bytes(), expected)

    def test_report_download_does_not_fall_back_from_explicit_temp_storage(self) -> None:
        run_id, output = self.own_run("reptmpdir")
        self.bookmark(self.kim, run_id, include_in_report=True)
        base = f"/api/runs/{run_id}/case-report"
        created = self.kim.post(base, json={})
        self.assertEqual(created.status_code, 200, created.text)
        pdf = Path(created.json()["exports"]["pdf"])
        expected = pdf.read_bytes()
        with mock.patch.dict(os.environ, {"TMPDIR": str(output / "offline-private-scratch")}):
            unavailable = self.lee.get(f"{base}/file/pdf")
        self.assertEqual(unavailable.status_code, 503, unavailable.text)
        self.assertEqual(pdf.read_bytes(), expected)

    @unittest.skipUnless(os.name == "posix", "POSIX staging permissions")
    def test_report_download_refuses_staging_that_is_readable_by_other_accounts(self) -> None:
        run_id, _ = self.own_run("reppublicscratch")
        self.bookmark(self.kim, run_id, include_in_report=True)
        base = f"/api/runs/{run_id}/case-report"
        generated = self.kim.post(base, json={})
        self.assertEqual(generated.status_code, 200, generated.text)
        scratch = self.base / "permission-test"
        scratch.mkdir()

        def public_stage(*, dir=None, **kwargs):
            directory = tempfile.TemporaryDirectory(dir=scratch, **kwargs)
            Path(directory.name).chmod(0o755)
            return directory

        with mock.patch("rapidtriage.api.app.report_download.TemporaryDirectory", side_effect=public_stage):
            response = self.lee.get(f"{base}/file/pdf")
        self.assertEqual(response.status_code, 503, response.text if not response.is_success else "")
        self.assertEqual(list(scratch.iterdir()), [])

    @staticmethod
    def _grant_inherited_read(directory: Path) -> None:
        subprocess.run(
            ["/bin/chmod", "+a", "everyone allow list,search,readattr,file_inherit,directory_inherit", str(directory)],
            check=True,
            capture_output=True,
            timeout=10,
        )

    @unittest.skipUnless(sys.platform == "darwin", "native macOS ACLs")
    def test_report_download_refuses_inherited_scratch_access_before_copying(self) -> None:
        run_id, _ = self.own_run("repaclscratch")
        self.bookmark(self.kim, run_id, include_in_report=True)
        base = f"/api/runs/{run_id}/case-report"
        generated = self.kim.post(base, json={})
        self.assertEqual(generated.status_code, 200, generated.text)
        pdf = Path(generated.json()["exports"]["pdf"])
        expected = pdf.read_bytes()
        scratch = self.base / "shared-stage"
        scratch.mkdir()
        self._grant_inherited_read(scratch)

        with mock.patch.dict(os.environ, {"TMPDIR": str(scratch)}):
            response = self.lee.get(f"{base}/file/pdf", headers={"Range": "bytes=0-4"})
        self.assertEqual(response.status_code, 503, response.text if not response.is_success else "")
        self.assertEqual(pdf.read_bytes(), expected)
        self.assertEqual(list(scratch.iterdir()), [])

    @unittest.skipUnless(sys.platform == "darwin", "native macOS ACLs")
    def test_report_download_keeps_503_if_rejected_scratch_cannot_be_removed(self) -> None:
        run_id, _ = self.own_run("repacldelete")
        self.bookmark(self.kim, run_id, include_in_report=True)
        base = f"/api/runs/{run_id}/case-report"
        generated = self.kim.post(base, json={})
        self.assertEqual(generated.status_code, 200, generated.text)
        scratch = self.base / "undeletable-stage"
        scratch.mkdir()
        subprocess.run(
            ["/bin/chmod", "+a", "everyone deny delete,delete_child,directory_inherit", str(scratch)],
            check=True,
            capture_output=True,
            timeout=10,
        )
        try:
            with mock.patch.dict(os.environ, {"TMPDIR": str(scratch)}):
                response = self.lee.get(f"{base}/file/pdf")
            self.assertEqual(response.status_code, 503)
            remaining = list(scratch.iterdir())
            self.assertEqual(len(remaining), 1)
            self.assertEqual(list(remaining[0].iterdir()), [])
        finally:
            for directory in (scratch, *scratch.iterdir()):
                subprocess.run(["/bin/chmod", "-N", str(directory)], check=True, capture_output=True, timeout=10)

    def test_sent_report_survives_a_staging_cleanup_failure(self) -> None:
        """The bytes are already sent: a cleanup failure is logged with the staging path, never raised."""
        run_id, _ = self.own_run("repcleanupfail")
        self.bookmark(self.kim, run_id, include_in_report=True)
        base = f"/api/runs/{run_id}/case-report"
        generated = self.kim.post(base, json={})
        self.assertEqual(generated.status_code, 200, generated.text)
        expected = Path(generated.json()["exports"]["pdf"]).read_bytes()
        scratch = self.base / "cleanup-denied"
        scratch.mkdir()
        denied = PermissionError("synthetic: staging cannot be removed")
        with (
            mock.patch.dict(os.environ, {"TMPDIR": str(scratch)}),
            mock.patch.object(report_download.shutil, "rmtree", side_effect=denied),
            self.assertLogs("rapidtriage.api.app.report_download", level="WARNING") as logs,
        ):
            response = self.lee.get(f"{base}/file/pdf")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content, expected)
        (left,) = scratch.iterdir()
        self.assertIn(str(left), "\n".join(logs.output))

    @unittest.skipUnless(sys.platform == "darwin", "native macOS ACLs")
    def test_private_download_scratch_does_not_change_run_owned_restoration(self) -> None:
        run_id, output = self.own_run("repaclrestore")
        self._grant_inherited_read(output)
        self.bookmark(self.kim, run_id, include_in_report=True)
        base = f"/api/runs/{run_id}/case-report"
        generated = self.kim.post(base, json={})
        self.assertEqual(generated.status_code, 200, generated.text)
        pdf = Path(generated.json()["exports"]["pdf"])
        expected = pdf.read_bytes()
        pdf.unlink()
        scratch = self.base / "private-stage"
        scratch.mkdir()
        with mock.patch.dict(os.environ, {"TMPDIR": str(scratch)}):
            response = self.lee.get(f"{base}/file/pdf")
        self.assertEqual(response.status_code, 200, response.text if not response.is_success else "")
        self.assertEqual(response.content, expected)
        self.assertIn("group:everyone inherited allow", subprocess.check_output(["/bin/ls", "-le", str(pdf)], text=True, timeout=10))

    @unittest.skipUnless(os.name == "nt", "native Windows ACLs")
    def test_windows_report_staging_does_not_inherit_public_read_access(self) -> None:
        scratch = self.base / "shared-stage"
        scratch.mkdir()
        subprocess.run(
            ["icacls.exe", str(scratch), "/grant", "*S-1-1-0:(OI)(CI)(RX)"],
            check=True,
            capture_output=True,
            timeout=15,
        )
        with report_download._report_stage(scratch) as directory:
            report = directory / "synthetic.pdf"
            report.write_bytes(b"synthetic")
            for path in (directory, report):
                with self.subTest(path=path.name):
                    result = subprocess.run(
                        [
                            "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                            "$ErrorActionPreference = 'Stop'; "
                            "$acl = Get-Acl -LiteralPath $env:RAPID_TEST_ACL_PATH; "
                            "$acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])"
                            " | ForEach-Object { $_.IdentityReference.Value }",
                        ],
                        # WHY: CI runs the tests from PowerShell 7, whose PSModulePath makes Windows PowerShell 5.1 load the
                        # wrong Microsoft.PowerShell.Security module, so Get-Acl fails before reading the evidence report's ACL.
                        env={
                            **{key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"},
                            "RAPID_TEST_ACL_PATH": str(path),
                        },
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(set(result.stdout.split()), {"S-1-3-4", "S-1-5-18", "S-1-5-32-544"})
        self.assertFalse(directory.exists())

    def test_download_rejects_report_bytes_that_no_longer_match_the_manifest(self) -> None:
        run_id, output_dir = self.own_run("repchanged")
        self.bookmark(self.kim, run_id, include_in_report=True)
        base = f"/api/runs/{run_id}/case-report"
        generated = self.kim.post(base, json={})
        self.assertEqual(generated.status_code, 200, generated.text)
        paths = generated.json()["exports"]
        manifest_path = Path(paths["manifest"])
        manifest = manifest_path.read_bytes()
        for variant, suffix in (("md", ""), ("md", "/md"), ("html", "/html"), ("docx", "/docx"), ("pdf", "/pdf")):
            with self.subTest(variant=variant, suffix=suffix):
                path = Path(paths[variant])
                intact = path.read_bytes()
                self.assertEqual(self.lee.get(f"{base}/file{suffix}").content, intact)
                path.write_bytes(bytes([intact[0] ^ 1]) + intact[1:])
                try:
                    rejected = self.lee.get(f"{base}/file{suffix}")
                    self.assertEqual(rejected.status_code, 409)
                    self.assertEqual(manifest_path.read_bytes(), manifest)
                finally:
                    path.write_bytes(intact)

    def test_missing_export_cannot_bless_modified_report_markdown(self) -> None:
        run_id, output_dir = self.own_run("repchangedbase")
        self.bookmark(self.kim, run_id, include_in_report=True)
        base = f"/api/runs/{run_id}/case-report"
        generated = self.kim.post(base, json={})
        self.assertEqual(generated.status_code, 200, generated.text)

        markdown = output_dir / "rapidtriage-case-report.md"
        pdf = output_dir / "rapidtriage-case-report.pdf"
        manifest = output_dir / "rapidtriage-case-report.exports.json"
        expected = manifest.read_bytes()
        markdown.write_text("edited after generation", encoding="utf-8")
        pdf.unlink()

        rejected = self.lee.get(f"{base}/file/pdf")
        self.assertEqual(rejected.status_code, 409)
        self.assertFalse(pdf.exists())
        self.assertEqual(manifest.read_bytes(), expected)


class ExtractAttributionTests(_Sandbox):
    """GAP-5: the original export names who asked for it."""

    def test_extract_manifest_records_the_requester(self) -> None:
        run_id, output_dir = self.own_run("ex")
        response = self.lee.post(f"/api/runs/{run_id}/extract", json={"rows": [{"path": str(self.case_dir / "docs" / "note.txt")}]})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["requested_by"], "lee")
        manifest = json_file(output_dir / "extract" / response.json()["name"] / "rapidtriage-extract-manifest.json")
        self.assertEqual(manifest["requested_by"], "lee")
        validate(manifest, load_schema("extract.schema.json"))


class AnalysisAndHashSetAttributionTests(_Sandbox):
    """GAP-5 (cheap extras): analyses and hash sets name their requester / uploader."""

    def test_analysis_requester_and_canceller(self) -> None:
        run_id, _output_dir = self.own_run("an")
        real_execute = ANALYSIS_RUNNER._execute

        def held(key, context):  # the analysis waits for the cancel request, then runs (and stops)
            context.cancel_event.wait(30)
            real_execute(key, context)

        with mock.patch.object(ANALYSIS_RUNNER, "_execute", held):
            created = self.kim.post(f"/api/runs/{run_id}/analyses", json={"kind": "search-index", "options": {}})
            self.assertEqual(created.status_code, 202, created.text)
            self.assertEqual(created.json()["analysis"]["requested_by"], "kim")
            analysis_id = created.json()["analysis_id"]
            cancelled = self.lee.post(f"/api/runs/{run_id}/analyses/{analysis_id}/cancel")
            self.assertEqual(cancelled.status_code, 200, cancelled.text)
            self.assertEqual(cancelled.json()["cancel_requested_by"], "lee")
            deadline = time.monotonic() + 60
            while (state := self.kim.get(f"/api/runs/{run_id}/analyses/{analysis_id}").json())["status"] not in TERMINAL_STATUSES:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.05)
        self.assertEqual((state["status"], state["requested_by"], state["cancel_requested_by"]), ("cancelled", "kim", "lee"))

    def test_hash_set_uploader_and_deletion_log(self) -> None:
        uploaded = self.kim.post("/api/hash-sets", json={"name": "bad", "label": "known-bad", "lines": "d41d8cd98f00b204e9800998ecf8427e\n"})
        self.assertEqual(uploaded.status_code, 201, uploaded.text)
        self.assertEqual(uploaded.json()["uploaded_by"], "kim")
        hash_set_id = uploaded.json()["id"]
        self.assertEqual(self.lee.delete(f"/api/hash-sets/{hash_set_id}").status_code, 204)
        lines = (self.base / "data" / "hash-sets" / "hash-sets-deleted.jsonl").read_text(encoding="utf-8").splitlines()
        (record,) = [json.loads(line) for line in lines]
        self.assertEqual((record["id"], record["name"], record["uploaded_by"], record["deleted_by"]), (hash_set_id, "bad", "kim", "lee"))


class CaseDbImportAttributionTests(_Sandbox):
    """GAP-5 (cheap extra): case-DB run import audit names the server actor, not local-user."""

    def test_ensure_run_case_db_audit_actor(self) -> None:
        run_id, output_dir = self.own_run("db")
        # A fresh case DB in the run's own folder (the run's canonical DB is imported by the pipeline).
        response = self.lee.post(f"/api/runs/{run_id}/case-db/ensure", json={"database": str(output_dir / "review.db")})
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()["imported"])
        with closing(sqlite3.connect(response.json()["database"])) as connection:
            actors = connection.execute("SELECT actor FROM audit_event WHERE action = 'run.imported'").fetchall()
        self.assertEqual(actors, [("lee",)])


class SearchAttributionTests(unittest.TestCase):
    """GAP-5: search history and saved-search edits/deletes name the server actor."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.addCleanup(SEARCH_HISTORY.flush)
        base = Path(temp.name)
        env = mock.patch.dict(os.environ, {DATA_DIR_ENV: str(base / "data"), AUTO_INDEX_ENV: "1"})
        env.start()
        self.addCleanup(env.stop)
        for key in CLEARED_ENV:
            os.environ.pop(key, None)
        self.run_dir = build_fixture_run(base)["run_dir"]
        self.store = RunJobStore()
        self.run_id = self.store.import_completed_run(self.run_dir).run_id
        self.app = create_app(self.store, tokens_file=write_tokens(base / "tokens", kim=KIM, lee=LEE))
        self.addCleanup(lambda: ANALYSIS_RUNNER.shutdown(owner=self.app.state.analysis_owner))
        self.kim = TestClient(self.app, headers={"X-RapidTriage-Token": KIM})
        self.lee = TestClient(self.app, headers={"X-RapidTriage-Token": LEE})

    def url(self, suffix: str) -> str:
        return f"/api/runs/{self.run_id}{suffix}"

    def test_search_history_records_the_server_actor(self) -> None:
        build = self.kim.post(self.url("/search/index/build"), json={"mode": "full"})
        self.assertEqual(build.status_code, 202, build.text)
        deadline = time.monotonic() + 300
        while self.kim.get(self.url(f"/analyses/{build.json()['analysis_id']}")).json()["status"] not in TERMINAL_STATUSES:
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.1)
        self.assertEqual(self.lee.post(self.url("/search/query"), json={"q": "급여대장"}).status_code, 200)
        history = self.kim.get(self.url("/search/history")).json()["history"]
        self.assertEqual([entry["actor"] for entry in history], ["lee"])

    def test_search_history_fallback_without_an_actor(self) -> None:
        output_dir = Path(tempfile.mkdtemp(dir=self.run_dir))
        reset = REQUEST_TOKEN_ACTOR.set(None)
        try:
            SEARCH_HISTORY.record(output_dir, {"q": "x"}, truncated=False)
        finally:
            REQUEST_TOKEN_ACTOR.reset(reset)
        SEARCH_HISTORY.flush()
        self.assertEqual([entry["actor"] for entry in SEARCH_HISTORY.read(output_dir, 5)], ["local-user"])

    def test_saved_search_update_and_delete_are_audited(self) -> None:
        open_case_database(self.run_dir / "rapidtriage-case.db").create_case(case_id=f"run-{self.run_id}", name="t")
        saved = self.kim.post(self.url("/search/saved"), json={"name": "급여", "q": "급여대장"})
        self.assertEqual(saved.status_code, 201, saved.text)
        saved_id = saved.json()["id"]
        self.assertEqual(self.lee.put(self.url(f"/search/saved/{saved_id}"), json={"name": "급여 전부"}).status_code, 200)
        self.assertEqual(self.lee.delete(self.url(f"/search/saved/{saved_id}")).status_code, 204)
        with open_case_database(self.run_dir / "rapidtriage-case.db").connect() as connection:
            rows = connection.execute(
                "SELECT action, actor, params_json FROM audit_event WHERE action LIKE 'search.saved.%' ORDER BY id"
            ).fetchall()
        self.assertEqual([(row[0], row[1]) for row in rows],
                         [("search.saved.create", "kim"), ("search.saved.update", "lee"), ("search.saved.delete", "lee")])
        deleted = json.loads(rows[2][2])
        # The hard delete keeps what was removed in the audit trail.
        self.assertEqual((deleted["name"], deleted["created_by"]), ("급여 전부", "kim"))

    def test_case_db_saved_search_upsert_keeps_the_original_author(self) -> None:
        database = open_case_database(self.run_dir / "upsert.db")
        database.create_case(case_id="c1", name="t")
        database.save_search(case_id="c1", name="s", keywords=["a"], created_by="kim")
        database.save_search(case_id="c1", name="s", keywords=["b"], created_by="lee")
        saved = database.get_saved_search("c1", name="s")
        self.assertEqual(saved["created_by"], "kim")
        with database.connect() as connection:
            audit = connection.execute("SELECT actor FROM audit_event WHERE action = 'search.saved.update'").fetchall()
        self.assertEqual([tuple(row) for row in audit], [("lee",)])


class TokenFileReloadTests(unittest.TestCase):
    """#92 P3: the tokens file is picked up when it changes; a bad edit keeps the last good set."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for key in CLEARED_ENV:
            os.environ.pop(key, None)
        self.path = write_tokens(Path(temp.name) / "tokens", kim=KIM, lee=LEE)
        self.app = create_app(RunJobStore(), tokens_file=self.path)

    def edit(self, text: str) -> None:
        previous = self.path.stat().st_mtime_ns
        self.path.write_text(text, encoding="utf-8")
        # A coarse-mtime file system: make the change visible.
        if self.path.stat().st_mtime_ns == previous:
            os.utime(self.path, ns=(previous + 1_000_000, previous + 1_000_000))

    def status(self, token: str) -> int:
        return TestClient(self.app, headers={"X-RapidTriage-Token": token}).get("/api/whoami").status_code

    def test_add_revoke_and_invalid_edit(self) -> None:
        self.assertEqual((self.status(KIM), self.status(LEE), self.status(PARK)), (200, 200, 401))
        self.edit(f"kim={KIM}\npark={PARK}\n")
        self.assertEqual((self.status(KIM), self.status(LEE), self.status(PARK)), (200, 401, 200))
        with self.assertLogs("rapidtriage.core.user_tokens", level="WARNING") as logs:
            self.edit(f"kim={KIM}\nkim={LEE}\n")  # repeated name: refused
            self.assertEqual((self.status(KIM), self.status(LEE), self.status(PARK)), (200, 401, 200))
        output = "\n".join(logs.output)
        self.assertIn("keeping the previous tokens", output)
        for token in (KIM, LEE, PARK):
            self.assertNotIn(token, output)
        self.edit(f"lee={LEE}\n")
        self.assertEqual((self.status(KIM), self.status(LEE), self.status(PARK)), (401, 200, 401))

    def test_deleted_file_refuses_every_token(self) -> None:
        """RAPID-RWA-2: deleting the file revokes every token (fail closed), logged without a token."""
        self.path.unlink()
        with self.assertLogs("rapidtriage.core.user_tokens", level="WARNING") as logs:
            self.assertEqual((self.status(KIM), self.status(LEE)), (401, 401))
        output = "\n".join(logs.output)
        self.assertIn("refusing every per-user token", output)
        for token in (KIM, LEE):
            self.assertNotIn(token, output)
        write_tokens(self.path, lee=LEE)
        self.assertEqual((self.status(KIM), self.status(LEE)), (401, 200))

    def test_emptied_file_refuses_every_token(self) -> None:
        """RAPID-RWA-2: a file emptied (or left with comments only) holds zero tokens."""
        for text in ("", "# everyone revoked\n\n"):
            with self.subTest(text=text):
                self.edit(f"kim={KIM}\nlee={LEE}\n")
                self.assertEqual(self.status(KIM), 200)
                with self.assertLogs("rapidtriage.core.user_tokens", level="WARNING"):
                    self.edit(text)
                    self.assertEqual((self.status(KIM), self.status(LEE)), (401, 401))

    def test_unparsable_file_keeps_the_last_good_set(self) -> None:
        """RAPID-RWA-2: only a parse error keeps the previous set, so a typo locks nobody out."""
        with self.assertLogs("rapidtriage.core.user_tokens", level="WARNING") as logs:
            self.edit(f"kim={KIM}\nnot a token line\n")
            self.assertEqual((self.status(KIM), self.status(LEE)), (200, 200))
        self.assertIn("keeping the previous tokens", "\n".join(logs.output))


class TokenCommentWarningTests(unittest.TestCase):
    """#92 P3: a '#' after a token is part of it; the loader warns (line number only)."""

    def test_trailing_comment_is_warned_without_the_token(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = write_tokens(Path(temp) / "tokens", kim=f"{KIM} # kim's laptop", lee=LEE)
            users = load_user_tokens(path)
        self.assertEqual(users.actor_for(f"{KIM} # kim's laptop"), "kim")
        (warning,) = [item for item in users.warnings if "#" in item]
        self.assertIn("line(s) 1", warning)
        self.assertNotIn(KIM, warning)
        self.assertNotIn("laptop", warning)


class WhoamiTests(unittest.TestCase):
    """#92 P3: ``GET /api/whoami`` names the actor the server records (never the token)."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for key in CLEARED_ENV:
            os.environ.pop(key, None)

    def test_per_user_token(self) -> None:
        app = create_app(RunJobStore(), tokens_file=write_tokens(self.base / "tokens", kim=KIM))
        response = TestClient(app, headers={"X-RapidTriage-Token": KIM}).get("/api/whoami")
        self.assertEqual(response.json(), {"actor": "kim", "source": "token", "per_user_tokens": True})
        self.assertNotIn(KIM, response.text)
        self.assertEqual(TestClient(app).get("/api/whoami").status_code, 401)

    def test_single_token_with_and_without_reviewer(self) -> None:
        app = create_app(RunJobStore(), auth_token="single-token-0123456789abcdef")
        client = TestClient(app, headers={"X-RapidTriage-Token": "single-token-0123456789abcdef"})
        self.assertEqual(client.get("/api/whoami").json(), {"actor": None, "source": None, "per_user_tokens": False})
        with mock.patch.dict(os.environ, {"RAPIDTRIAGE_REVIEWER": "park"}):
            self.assertEqual(client.get("/api/whoami").json(), {"actor": "park", "source": "env", "per_user_tokens": False})
        self.assertEqual(TestClient(app).get("/api/whoami").status_code, 401)


class RemovedRunsLogTests(unittest.TestCase):
    """#92 P3: removal records go to an append-only ``runs-removed.jsonl``, not into ``runs.json``."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.output = self.root / "out"
        self.output.mkdir()
        summary = {"command": "run", "output_dir": str(self.output), "outputs": {}}
        (self.output / "rapidtriage-run-summary.json").write_text(json.dumps(summary), encoding="utf-8")

    def test_removal_is_logged_beside_runs_json_and_survives_a_restart(self) -> None:
        state = self.root / "runs.json"
        store = RunJobStore(state_path=state)
        run_id = store.import_completed_run(self.output).run_id
        store.remove(run_id, actor="lee")
        self.assertNotIn("removed_runs", json_file(state))
        lines = (self.root / "runs-removed.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual([(json.loads(line)["run_id"], json.loads(line)["removed_by"]) for line in lines], [(run_id, "lee")])
        restarted = RunJobStore(state_path=state)
        self.assertEqual([record["removed_by"] for record in restarted.removed_runs()], ["lee"])

    def test_legacy_removed_runs_move_to_the_log(self) -> None:
        state = self.root / "runs.json"
        legacy = {"run_id": "old", "status": "completed", "owner": "kim", "root": "/x", "output_dir": None,
                  "removed_at": "2026-11-01T00:00:00+00:00", "removed_by": "kim"}
        state.write_text(json.dumps({"version": 1, "runs": [], "removed_runs": [legacy]}), encoding="utf-8")
        store = RunJobStore(state_path=state)
        self.assertEqual(store.removed_runs(), [legacy])
        self.assertNotIn("removed_runs", json_file(state))
        self.assertEqual(RunJobStore(state_path=state).removed_runs(), [legacy])

    def test_in_memory_store_keeps_records(self) -> None:
        store = RunJobStore()
        run_id = store.import_completed_run(self.output).run_id
        store.remove(run_id, actor="kim")
        self.assertEqual([record["removed_by"] for record in store.removed_runs()], ["kim"])

    def test_an_active_run_is_not_removed_and_keeps_status_and_output_ownership(self) -> None:
        """D30 #12: deleting a queued/running run is 409; status and the output folder claim stay."""
        store = RunJobStore(state_path=self.root / "state" / "runs.json")
        self.addCleanup(store._executor.shutdown)
        token = "synthetic-token-" + "0" * 24
        client = TestClient(create_app(store, auth_token=token), headers={"X-RapidTriage-Token": token})
        entered, release = threading.Event(), threading.Event()

        def paused(*_args, **_kwargs):
            entered.set()
            self.assertTrue(release.wait(10))
            return {}

        output_dir = self.root / "active-out"
        request = RunRequest(root=str(self.output), mode="fraud", output_dir=str(output_dir))
        with mock.patch("rapidtriage.core.jobs.store.execute_run_request", paused):
            job = store.submit(request)
            future = store.completion_future(job.run_id)
            try:
                self.assertTrue(entered.wait(10))
                response = client.delete(f"/api/runs/{job.run_id}")
                self.assertEqual(response.status_code, 409, response.text)
                self.assertIn("진행 중", response.json()["detail"])
                with self.assertRaises(RunControlConflict):
                    store.remove(job.run_id)
                self.assertEqual(client.get(f"/api/runs/{job.run_id}").status_code, 200)
                self.assertEqual(store.busy_output_dir_job(output_dir), job.run_id)
                self.assertEqual(store.removed_runs(), [])
            finally:
                release.set()
                future.result(timeout=10)
        self.assertEqual(client.delete(f"/api/runs/{job.run_id}").status_code, 204)
        self.assertEqual(client.get(f"/api/runs/{job.run_id}").status_code, 404)


if __name__ == "__main__":
    unittest.main()
