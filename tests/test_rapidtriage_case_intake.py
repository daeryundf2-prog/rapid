"""Case intake (AXIOM adoption E1): workspace case DB, case/evidence/run/note APIs, problems, migration."""

from __future__ import annotations

import hashlib
import json
import ntpath
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

HAS_FASTAPI = True
try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError as exc:  # pragma: no cover - optional dependency
    if exc.name == "fastapi":
        HAS_FASTAPI = False
    else:
        raise

from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.constants import SCHEMA_SQL, SCHEMA_VERSION
from rapidtriage.core.case_db.intake import (
    CaseConflictError,
    case_integrity_conflict,
    ensure_intake_schema,
    intake_schema_present,
)
from rapidtriage.core.case_db.schema import register_case_db_functions
from rapidtriage.core.e01_hash import run_e01_streaming_hash
from rapidtriage.core.jobs import (
    RunJob,
    RunJobStore,
    RunRequest,
    default_run_output_dir,
)
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

if HAS_FASTAPI:
    from rapidtriage.api.app import create_app
    from rapidtriage.api.app.case_workspace import CaseWorkspace
    from rapidtriage.api.app.run_problems import partial_items

TOKEN = "rapidtriage-test-token"


def client_for(temp: Path, store: RunJobStore | None = None) -> tuple[TestClient, RunJobStore]:
    store = store or RunJobStore()
    app = create_app(store, auth_token=TOKEN, cases_db_path=temp / "workspace" / "rapidtriage-cases.db")
    return TestClient(app, headers={"X-RapidTriage-Token": TOKEN}), store


def write_run(run_dir: Path, root: Path, **extra: object) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    summary_path = run_dir / "rapidtriage-run-summary.json"
    payload = {
        "profile_version": "rapidtriage-run-summary-v1",
        "mode": "fraud",
        "root": str(root),
        "output_dir": str(run_dir),
        "outputs": {"summary": str(summary_path)},
        "profile": {"description": "fraud", "keywords": ["invoice"], "artifacts_kinds": ["browser"]},
        "safety": {"read_only": True, "dry_run": False, "memory_cap_bytes": 1024},
        "resource_caps": {"max_file_count": 0},
    }
    payload.update(extra)
    summary_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return summary_path


def fake_execute(request, *, run_id=None, **_kwargs):
    output_dir = Path(request.output_dir) if request.output_dir else Path(request.root).parent / f"out-{run_id}"
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = write_run(output_dir, Path(request.root))
    return json.loads(summary_path.read_text(encoding="utf-8"))


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class CaseIntakeApiTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temp = tempfile.TemporaryDirectory()
        self.temp = Path(self._temp.name)
        self.evidence_dir = self.temp / "evidence"
        self.evidence_dir.mkdir()
        (self.evidence_dir / "a.txt").write_text("hello", encoding="utf-8")
        self.image = self.temp / "disk.E01"
        self.image.write_bytes(b"EVF\x09\x0d\x0a\xff\x00" + b"\x00" * 64)
        self.client, self.store = client_for(self.temp)

    def tearDown(self) -> None:
        self.client.app.state.case_workspace.join_hash_jobs()
        self.client.close()
        self._temp.cleanup()

    def create_case(self, **body: object) -> dict:
        payload = {"case_number": "2026-고단-1234", "name": "법인 자금 유출", "case_type": "횡령",
                   "examiner": "홍길동", "requester": "서울중앙지검"}
        payload.update(body)
        response = self.client.post("/api/cases", json=payload)
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["case"]

    def test_create_list_get_patch_case(self) -> None:
        case = self.create_case()
        self.assertEqual(case["case_number"], "2026-고단-1234")
        self.assertEqual(case["requester"], "서울중앙지검")
        self.assertTrue(case["citation_prefix"].startswith("2026-고단-1234"))
        self.assertEqual(case["evidence"], [])
        listed = self.client.get("/api/cases").json()
        self.assertEqual([item["case_id"] for item in listed["cases"]], [case["case_id"]])
        got = self.client.get(f"/api/cases/{case['case_id']}")
        self.assertEqual(got.status_code, 200)
        patched = self.client.patch(f"/api/cases/{case['case_id']}", json={"requester": "경찰청", "status": "closed"})
        self.assertEqual(patched.status_code, 200, patched.text)
        self.assertEqual(patched.json()["case"]["requester"], "경찰청")
        self.assertEqual(patched.json()["case"]["status"], "closed")
        self.assertEqual(self.client.get("/api/cases/case-missing").status_code, 404)
        self.assertEqual(self.client.get("/api/cases/case-missing").json()["detail"], "케이스를 찾을 수 없습니다")

    def test_case_validation_errors_are_korean(self) -> None:
        missing = self.client.post("/api/cases", json={"name": "x"})
        self.assertEqual(missing.status_code, 422)
        self.assertEqual(missing.json()["detail"][0]["msg"], "사건 번호 값이 필요합니다")
        blank = self.client.post("/api/cases", json={"case_number": "   "})
        self.assertEqual(blank.status_code, 422)
        self.assertEqual(blank.json()["detail"], "사건 번호가 비어 있습니다")
        unknown = self.client.post("/api/cases", json={"case_number": "1", "bogus": 1})
        self.assertEqual(unknown.json()["detail"][0]["msg"], "알 수 없는 필드입니다: bogus")
        rel = self.client.post("/api/cases", json={"case_number": "1", "case_root": "relative/dir"})
        self.assertEqual(rel.status_code, 422)
        self.assertIn("케이스 폴더 경로를 허용하지 않습니다", rel.json()["detail"])
        self.create_case()
        dup = self.client.post("/api/cases", json={"case_number": "2026-고단-1234"})
        self.assertEqual(dup.status_code, 409)
        self.assertIn("같은 사건 번호", dup.json()["detail"])
        other = self.create_case(case_number="2026-2")
        clash = self.client.patch(f"/api/cases/{other['case_id']}", json={"case_number": "2026-고단-1234"})
        self.assertEqual(clash.status_code, 409)
        bad_status = self.client.patch(f"/api/cases/{other['case_id']}", json={"status": "gone"})
        self.assertEqual(bad_status.status_code, 422)
        self.assertEqual(bad_status.json()["detail"][0]["msg"], "상태 값이 허용된 값이 아닙니다")

    def test_evidence_add_list_and_path_rules(self) -> None:
        case = self.create_case()
        url = f"/api/cases/{case['case_id']}/evidence"
        folder = self.client.post(url, json={"evidence_number": "E-01", "source_type": "folder",
                                             "path": str(self.evidence_dir), "verify_hash": True})
        self.assertEqual(folder.status_code, 201, folder.text)
        self.assertEqual(folder.json()["evidence"]["hash_status"], "not-applicable")
        self.assertIn("-EVID-000001", folder.json()["evidence"]["citation_id"])
        dup_number = self.client.post(url, json={"evidence_number": "E-01", "source_type": "e01", "path": str(self.image)})
        self.assertEqual(dup_number.status_code, 409)
        dup_path = self.client.post(url, json={"evidence_number": "E-09", "source_type": "folder",
                                               "path": str(self.evidence_dir)})
        self.assertEqual(dup_path.status_code, 409)
        for body, expected in (
            ({"path": "relative\\x", "source_type": "folder"}, "경로를 허용하지 않습니다"),
            ({"path": "~/x", "source_type": "folder"}, "홈 디렉터리"),
            ({"path": str(self.temp / "nope"), "source_type": "folder"}, "증거 경로가 없습니다"),
            ({"path": str(self.image), "source_type": "folder"}, "폴더 증거는 폴더 경로여야"),
            ({"path": str(self.evidence_dir / "a.txt"), "source_type": "e01"}, "E01 증거는"),
        ):
            response = self.client.post(url, json={"evidence_number": "E-77", **body})
            self.assertEqual(response.status_code, 422, (body, response.text))
            self.assertIn(expected, str(response.json()["detail"]))
        if os.name == "nt":
            for raw in ("\\\\server\\share\\x", "\\\\?\\C:\\x"):
                response = self.client.post(url, json={"evidence_number": "E-78", "source_type": "folder", "path": raw})
                self.assertEqual(response.status_code, 422)
                self.assertIn("UNC", response.json()["detail"])
        bad_type = self.client.post(url, json={"evidence_number": "E-79", "source_type": "tape", "path": str(self.image)})
        self.assertEqual(bad_type.json()["detail"][0]["msg"], "증거 종류 값이 허용된 값이 아닙니다")
        listed = self.client.get(url).json()
        self.assertEqual([item["evidence_number"] for item in listed["evidence"]], ["E-01"])
        self.assertEqual(self.client.get("/api/cases/nope/evidence").status_code, 404)

    def test_analysis_roots_confine_evidence_paths(self) -> None:
        case = self.create_case()
        allowed = self.temp / "allowed"
        allowed.mkdir()
        with patch.dict(os.environ, {"RAPIDTRIAGE_ANALYSIS_ROOTS": str(allowed)}):
            outside = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
                "evidence_number": "E-01", "source_type": "folder", "path": str(self.evidence_dir)})
            inside = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
                "evidence_number": "E-02", "source_type": "folder", "path": str(allowed)})
        self.assertEqual(outside.status_code, 422)
        self.assertIn("허용 범위", outside.json()["detail"])
        self.assertEqual(inside.status_code, 201, inside.text)

    def test_output_roots_confine_the_case_folder(self) -> None:
        roots = {"RAPIDTRIAGE_ANALYSIS_ROOTS": str(self.evidence_dir), "RAPIDTRIAGE_ANALYSIS_OUTPUT_ROOTS": str(self.temp)}
        with patch.dict(os.environ, roots):
            replies = {
                name: self.client.post("/api/cases", json={"case_number": name, "case_root": str(folder)})
                for name, folder in (
                    ("outside", self.temp.parent / "rapid-case-outside"),
                    ("evidence", self.evidence_dir / "case"),
                    ("inside", self.temp / "cases"),
                )
            }
        self.assertEqual(replies["outside"].status_code, 422, replies["outside"].text)
        self.assertIn("케이스 폴더 경로가 허용 범위", replies["outside"].json()["detail"])
        self.assertEqual(replies["evidence"].status_code, 422, replies["evidence"].text)
        self.assertIn("증거 루트", replies["evidence"].json()["detail"])
        self.assertEqual(replies["inside"].status_code, 201, replies["inside"].text)

    def test_evidence_hash_verification_matches_and_mismatches(self) -> None:
        case = self.create_case()
        url = f"/api/cases/{case['case_id']}/evidence"
        export = self.temp / "export.zip"
        export.write_bytes(b"PK export bytes")
        md5 = hashlib.md5(export.read_bytes()).hexdigest()
        # WHY: an expected hash on E01 evidence is now accepted and compared with the EWF's decoded
        # media digest (#9 rework); this synthetic .E01 has no real EWF structure, so the media
        # stream cannot be decoded and the worker says that the media was not hashed (no false
        # comparison against container bytes).
        e01_expected = self.client.post(url, json={"evidence_number": "E-09", "source_type": "e01",
                                                   "path": str(self.image), "verify_hash": True, "expected_hash": "0" * 32})
        self.assertEqual(e01_expected.status_code, 201, e01_expected.text)
        self.client.app.state.case_workspace.join_hash_jobs()
        e01_rows = {item["evidence_number"]: item for item in self.client.get(url).json()["evidence"]}
        self.assertEqual(e01_rows["E-09"]["hash_status"], "media-not-hashed")
        self.assertEqual((e01_rows["E-09"]["hashes"], e01_rows["E-09"]["hash_compared_algorithm"]), ({}, None))
        match = self.client.post(url, json={"evidence_number": "E-01", "source_type": "export", "path": str(export),
                                            "verify_hash": True, "expected_hash": md5.upper()})
        self.assertEqual(match.status_code, 201, match.text)
        self.assertIn(match.json()["evidence"]["hash_status"], ("hashing", "matched"))
        other = self.temp / "other.E01"
        other.write_bytes(b"different")
        mobile = self.temp / "mobile.tar"
        mobile.write_bytes(b"different")
        mismatch = self.client.post(url, json={"evidence_number": "E-02", "source_type": "mobile", "path": str(mobile),
                                               "verify_hash": True, "expected_hash": "0" * 64})
        self.assertEqual(mismatch.status_code, 201)
        plain = self.client.post(url, json={"evidence_number": "E-03", "source_type": "export",
                                            "path": str(self.evidence_dir / "a.txt"), "verify_hash": True})
        self.client.app.state.case_workspace.join_hash_jobs()
        rows = {item["evidence_number"]: item for item in self.client.get(url).json()["evidence"]}
        self.assertEqual(rows["E-01"]["hash_status"], "matched")
        self.assertEqual(rows["E-01"]["hashes"]["md5"], md5)
        self.assertEqual(rows["E-02"]["hash_status"], "mismatched")
        self.assertEqual(rows["E-03"]["hash_status"], "computed")
        self.assertEqual(rows["E-01"]["hash_compared_algorithm"], "md5")
        self.assertEqual(rows["E-02"]["hash_compared_algorithm"], "sha256")
        self.assertIsNone(rows["E-03"]["hash_compared_algorithm"])
        self.assertEqual(plain.status_code, 201)
        bad = self.client.post(url, json={"evidence_number": "E-04", "source_type": "e01", "path": str(other),
                                          "verify_hash": True, "expected_hash": "xyz"})
        self.assertEqual(bad.status_code, 422)
        no_verify = self.client.post(url, json={"evidence_number": "E-05", "source_type": "e01", "path": str(other),
                                                "expected_hash": md5})
        self.assertEqual(no_verify.status_code, 422)

    def _e01_canned_payload(self, *, embedded: dict, media_digests: dict, media_available: bool = True,
                            reason: str = "") -> dict:
        # WHY: a fake pyewf-decoded payload (synthetic digests) stands in for a real EWF handle.
        return {
            "digests": {"md5": "c" * 32, "sha1": "c" * 40, "sha256": "c" * 64},
            "media": {
                "available": media_available,
                "reason": reason,
                "embedded_hashes": embedded,
                "digests": media_digests,
                "media_size_bytes": 10,
            },
            "source": {"supported_e01_extension": True},
        }

    def test_evidence_hash_ewf_embedded_hash_matched(self) -> None:
        # WHY: the EWF's own embedded media hash is compared when the examiner gives no expected value.
        case = self.create_case()
        workspace = self.client.app.state.case_workspace
        url = f"/api/cases/{case['case_id']}/evidence"
        media_md5 = "a" * 32
        payload = self._e01_canned_payload(embedded={"md5": media_md5}, media_digests={"md5": media_md5})
        with patch("rapidtriage.api.app.case_workspace.run_e01_streaming_hash", return_value=payload):
            added = self.client.post(url, json={
                "evidence_number": "E-20", "source_type": "e01", "path": str(self.image), "verify_hash": True})
            self.assertEqual(added.status_code, 201, added.text)
            workspace.join_hash_jobs()
        rows = {item["evidence_number"]: item for item in self.client.get(url).json()["evidence"]}
        row = rows["E-20"]
        self.assertEqual(row["hash_status"], "matched")
        self.assertEqual(row["hash_compared_algorithm"], "md5")
        self.assertEqual(row["hash_reference"], "ewf_embedded")
        self.assertEqual(row["hashes"]["md5"], media_md5)

    def test_a_running_evidence_hash_tells_how_far_it_is(self) -> None:
        case = self.create_case()
        workspace = self.client.app.state.case_workspace
        url = f"/api/cases/{case['case_id']}/evidence"
        half, release = threading.Event(), threading.Event()
        real = run_e01_streaming_hash

        def paused(**options):
            result = real(**options)
            options["on_progress"](0.5)
            half.set()
            release.wait(10)
            return result

        with patch("rapidtriage.api.app.case_workspace.run_e01_streaming_hash", paused):
            self.client.post(url, json={
                "evidence_number": "E-21", "source_type": "e01", "path": str(self.image), "verify_hash": True})
            self.assertTrue(half.wait(10), self.client.get(url).text)
            [running] = self.client.get(url).json()["evidence"]
            release.set()
            workspace.join_hash_jobs()
        self.assertEqual((running["hash_status"], running["hash_progress"]["percent"]), ("hashing", 50))
        [done] = self.client.get(url).json()["evidence"]
        # WHY: main no longer calls an undecodable E01 hashed (CHANGELOG "media-not-hashed"); this synthetic .E01 has no
        # EWF media, so the finished job says so (as E-09 above) and drops its progress.
        self.assertEqual(done["hash_status"], "media-not-hashed")
        self.assertNotIn("hash_progress", done)

    def test_evidence_hash_ewf_embedded_hash_mismatched(self) -> None:
        case = self.create_case()
        workspace = self.client.app.state.case_workspace
        url = f"/api/cases/{case['case_id']}/evidence"
        payload = self._e01_canned_payload(embedded={"md5": "a" * 32}, media_digests={"md5": "b" * 32})
        with patch("rapidtriage.api.app.case_workspace.run_e01_streaming_hash", return_value=payload):
            added = self.client.post(url, json={
                "evidence_number": "E-21", "source_type": "e01", "path": str(self.image), "verify_hash": True})
            self.assertEqual(added.status_code, 201, added.text)
            workspace.join_hash_jobs()
        rows = {item["evidence_number"]: item for item in self.client.get(url).json()["evidence"]}
        row = rows["E-21"]
        self.assertEqual(row["hash_status"], "mismatched")
        self.assertEqual(row["hash_reference"], "ewf_embedded")

    def test_evidence_an_earlier_version_called_computed_without_a_media_digest_says_so(self) -> None:
        case = self.create_case()
        workspace = self.client.app.state.case_workspace
        url = f"/api/cases/{case['case_id']}/evidence"
        self.client.post(url, json={"evidence_number": "E-24", "source_type": "e01", "path": str(self.image), "verify_hash": False})
        row = self.client.get(url).json()["evidence"][0]
        workspace.intake.set_evidence_hash(row["citation_id"], status="computed", message="기대 해시가 없어 계산값만 기록했습니다")
        row = self.client.get(url).json()["evidence"][0]
        self.assertEqual(row["hash_status"], "media-not-hashed")
        self.assertIn("계산 못 함", row["hash_status_label"])

    def test_evidence_hash_ewf_no_embedded_hash_is_computed(self) -> None:
        case = self.create_case()
        workspace = self.client.app.state.case_workspace
        url = f"/api/cases/{case['case_id']}/evidence"
        payload = self._e01_canned_payload(embedded={}, media_digests={"md5": "b" * 32})
        with patch("rapidtriage.api.app.case_workspace.run_e01_streaming_hash", return_value=payload):
            added = self.client.post(url, json={
                "evidence_number": "E-22", "source_type": "e01", "path": str(self.image), "verify_hash": True})
            self.assertEqual(added.status_code, 201, added.text)
            workspace.join_hash_jobs()
        rows = {item["evidence_number"]: item for item in self.client.get(url).json()["evidence"]}
        row = rows["E-22"]
        self.assertEqual(row["hash_status"], "computed")
        self.assertIsNone(row["hash_reference"])

    def test_evidence_hash_ewf_user_expected_value_compares_media_hash(self) -> None:
        # WHY: an examiner's expected value on E01 evidence is compared with the decoded media digest.
        case = self.create_case()
        workspace = self.client.app.state.case_workspace
        url = f"/api/cases/{case['case_id']}/evidence"
        media_sha256 = "d" * 64
        payload = self._e01_canned_payload(embedded={"md5": "a" * 32}, media_digests={"sha256": media_sha256})
        with patch("rapidtriage.api.app.case_workspace.run_e01_streaming_hash", return_value=payload):
            added = self.client.post(url, json={
                "evidence_number": "E-23", "source_type": "e01", "path": str(self.image), "verify_hash": True,
                "expected_hash": media_sha256})
            self.assertEqual(added.status_code, 201, added.text)
            workspace.join_hash_jobs()
        rows = {item["evidence_number"]: item for item in self.client.get(url).json()["evidence"]}
        row = rows["E-23"]
        self.assertEqual(row["hash_status"], "matched")
        self.assertEqual(row["hash_reference"], "user_expected")
        self.assertEqual(row["hash_compared_algorithm"], "sha256")

    def test_interrupted_hash_reads_as_interrupted(self) -> None:
        case = self.create_case()
        workspace = self.client.app.state.case_workspace
        evidence = workspace.intake.add_evidence(
            case["case_id"], evidence_number="E-01", display_name="x", source_type="e01", path=str(self.image),
            size_bytes=1, hash_verify=True, hash_expected="", hash_status="hashing", hash_message="", actor="t")
        # Saved by this server and no worker yet: still hashing (no 중단됨 flash before start_hash).
        listed = self.client.get(f"/api/cases/{case['case_id']}/evidence").json()["evidence"]
        self.assertEqual(listed[0]["hash_status"], "hashing")
        # Saved before this server started and no worker: interrupted by a restart.
        workspace._started_at = "9999"
        listed = self.client.get(f"/api/cases/{case['case_id']}/evidence").json()["evidence"]
        self.assertEqual(listed[0]["citation_id"], evidence["citation_id"])
        self.assertEqual(listed[0]["hash_status"], "interrupted")

    def test_split_e01_evidence_size_counts_every_segment(self) -> None:
        # WHY: a 12-segment EWF set showed only the .E01 file's byte size (one twelfth) in 증거 목록.
        (self.temp / "disk.E02").write_bytes(b"\x00" * 100)
        (self.temp / "disk.E03").write_bytes(b"\x00" * 30)
        case = self.create_case()
        added = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
            "evidence_number": "E-01", "source_type": "e01", "path": str(self.image)})
        self.assertEqual(added.status_code, 201, added.text)
        self.assertEqual(added.json()["evidence"]["size_bytes"], self.image.stat().st_size + 130)

    def test_case_run_saves_snapshot_to_db_and_output_dir(self) -> None:
        case = self.create_case(case_root=str(self.temp / "case-folder"))
        evidence = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
            "evidence_number": "E-01", "source_type": "folder", "path": str(self.evidence_dir)}).json()["evidence"]
        with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=fake_execute):
            response = self.client.post(f"/api/cases/{case['case_id']}/runs", json={
                "evidence_citation_id": evidence["citation_id"], "mode": "fraud", "read_only": True,
                "max_file_count": 500, "wait": True})
        self.assertEqual(response.status_code, 202, response.text)
        payload = response.json()
        run_id = payload["run"]["run_id"]
        self.assertEqual(payload["run"]["status"], "completed")
        request = payload["snapshot"]["snapshot"]["request"]
        self.assertEqual(request["root"], str(self.evidence_dir))
        self.assertEqual(request["max_file_count"], 500)
        self.assertTrue(request["read_only"])
        output_dir = Path(payload["run"]["request"]["output_dir"])
        self.assertTrue(str(output_dir).startswith(str(self.temp / "case-folder" / "E-01-rapidtriage-run-fraud-")))
        snapshot_file = json.loads((output_dir / "processing-snapshot.json").read_text(encoding="utf-8"))
        self.assertEqual(snapshot_file["evidence"]["evidence_number"], "E-01")
        self.assertEqual(snapshot_file["case"]["case_number"], "2026-고단-1234")
        self.assertEqual(snapshot_file["request"], request)
        got = self.client.get(f"/api/runs/{run_id}/processing-snapshot").json()
        self.assertEqual(got["source"], "case-db")
        self.assertEqual(got["case"]["case_number"], "2026-고단-1234")
        self.assertEqual(got["evidence"]["evidence_number"], "E-01")
        runs = self.client.get(f"/api/cases/{case['case_id']}/runs").json()["runs"]
        self.assertEqual([(item["run_id"], item["evidence_number"], item["status"]) for item in runs],
                         [(run_id, "E-01", "completed")])
        detail = self.client.get(f"/api/cases/{case['case_id']}").json()["case"]
        self.assertEqual(detail["run_count"], 1)
        self.assertEqual(detail["evidence"][0]["runs"][0]["run_id"], run_id)

    def test_the_report_cover_and_the_hash_check_come_from_the_linked_case(self) -> None:
        case = self.create_case()
        self.client.patch(f"/api/cases/{case['case_id']}", json={
            "examiner": "홍길동", "organization": "한빛포렌식", "requester": "법무법인 가온", "name": "합성 유출 사건"})
        evidence = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
            "evidence_number": "E-01", "source_type": "folder", "path": str(self.evidence_dir)}).json()["evidence"]
        with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=fake_execute):
            run_id = self.client.post(f"/api/cases/{case['case_id']}/runs", json={
                "evidence_citation_id": evidence["citation_id"], "mode": "fraud", "wait": True}).json()["run"]["run_id"]
        for body in ({"template": "korean-expert"}, {"template": "korean-expert", "organization": "다른 기관"}):
            markdown = self.client.post(f"/api/runs/{run_id}/case-report", json=body).json()["markdown"]
            for label, value in (("사건번호", "2026-고단-1234"), ("사건명", "합성 유출 사건"), ("감정인", "홍길동"),
                                 ("감정 기관", body.get("organization", "한빛포렌식")), ("의뢰인", "법무법인 가온")):
                with self.subTest(body=body, label=label):
                    self.assertIn(f"| {label} | {value} |", markdown)

    def test_case_run_errors(self) -> None:
        case = self.create_case()
        evidence = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
            "evidence_number": "E-01", "source_type": "folder", "path": str(self.evidence_dir)}).json()["evidence"]
        url = f"/api/cases/{case['case_id']}/runs"
        self.assertEqual(self.client.post(url, json={"evidence_citation_id": "nope", "mode": "fraud"}).status_code, 404)
        self.assertEqual(self.client.post("/api/cases/x/runs", json={"evidence_citation_id": "n", "mode": "fraud"}).status_code, 404)
        bad_mode = self.client.post(url, json={"evidence_citation_id": evidence["citation_id"], "mode": "zzz"})
        self.assertEqual(bad_mode.status_code, 422)
        self.assertIn("알 수 없는 처리 모드", bad_mode.json()["detail"])
        other_root = self.client.post(url, json={"evidence_citation_id": evidence["citation_id"], "mode": "fraud",
                                                 "root": str(self.temp)})
        self.assertEqual(other_root.status_code, 422)
        self.assertEqual(other_root.json()["detail"], "처리 작업 경로가 증거 경로와 다릅니다")
        missing = self.client.post(url, json={"mode": "fraud"})
        self.assertEqual(missing.json()["detail"][0]["msg"], "증거 인용 ID 값이 필요합니다")
        bad_out = self.client.post(url, json={"evidence_citation_id": evidence["citation_id"], "mode": "fraud",
                                              "output_dir": "rel"})
        self.assertEqual(bad_out.status_code, 422)

    def test_a_run_the_case_could_not_record_is_cancelled_and_named(self) -> None:
        case = self.create_case()
        evidence = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
            "evidence_number": "E-01", "source_type": "folder", "path": str(self.evidence_dir)}).json()["evidence"]
        locked = sqlite3.OperationalError("database is locked")
        release = threading.Event()
        self.addCleanup(release.set)
        with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=lambda *_a, **_k: release.wait(30) and {}), \
                patch("rapidtriage.core.case_db.intake.CaseIntake.save_snapshot", side_effect=locked):
            response = self.client.post(f"/api/cases/{case['case_id']}/runs", json={
                "evidence_citation_id": evidence["citation_id"], "mode": "fraud"})
            (job,) = self.store.list()
            self.assertTrue(job.cancellation_requested)
            release.set()
        self.assertEqual(response.status_code, 409, response.text)
        self.assertIn(job.run_id, response.json()["detail"])
        self.assertIn("취소했습니다", response.json()["detail"])

    def test_snapshot_of_caseless_run_and_link_to_case(self) -> None:
        run_dir = self.temp / "old-run"
        write_run(run_dir, self.evidence_dir)
        job = self.store.import_completed_run(run_dir)
        derived = self.client.get(f"/api/runs/{job.run_id}/processing-snapshot")
        self.assertEqual(derived.status_code, 200, derived.text)
        self.assertEqual(derived.json()["source"], "run-request")
        self.assertIsNone(derived.json()["case_id"])
        self.assertEqual(derived.json()["snapshot"]["profile"]["keywords"], ["invoice"])
        self.assertEqual(self.client.get("/api/runs/nope/processing-snapshot").status_code, 404)

        case = self.create_case()
        link_url = f"/api/cases/{case['case_id']}/runs/link"
        needs_number = self.client.post(link_url, json={"run_id": job.run_id})
        self.assertEqual(needs_number.status_code, 422)
        self.assertEqual(needs_number.json()["detail"], "증거 번호 값이 필요합니다")
        linked = self.client.post(link_url, json={"run_id": job.run_id, "evidence_number": "E-07"})
        self.assertEqual(linked.status_code, 201, linked.text)
        self.assertEqual(linked.json()["snapshot"]["snapshot"]["origin"], "linked-run")
        # The finished run's output folder is not written after the fact (review item 5): the
        # snapshot file lives in the workspace and its path is in the audit.
        self.assertFalse((run_dir / "processing-snapshot.json").exists())
        workspace = self.client.app.state.case_workspace
        snapshot_file = Path(linked.json()["snapshot_file"])
        self.assertTrue(snapshot_file.is_file())
        self.assertEqual(snapshot_file.parent, workspace.linked_snapshot_dir(job.run_id))
        with closing(sqlite3.connect(workspace.path())) as connection:
            params = json.loads(connection.execute(
                "SELECT params_json FROM audit_event WHERE action = 'run.linked'").fetchone()[0])
        self.assertEqual(params["snapshot_file"], str(snapshot_file))
        again = self.client.post(link_url, json={"run_id": job.run_id, "evidence_number": "E-08"})
        self.assertEqual(again.status_code, 409)
        self.assertIn("2026-고단-1234", again.json()["detail"])
        self.assertEqual(self.client.post(link_url, json={"run_id": "missing"}).status_code, 404)
        snap = self.client.get(f"/api/runs/{job.run_id}/processing-snapshot").json()
        self.assertEqual(snap["source"], "case-db")
        self.assertEqual(snap["evidence"]["evidence_number"], "E-07")
        self.assertEqual(snap["evidence"]["source_type"], "folder")

    def test_notes_author_soft_delete_and_history(self) -> None:
        case = self.create_case()
        url = f"/api/cases/{case['case_id']}/notes"
        first = self.client.post(url, json={"text": "  압수 목록 확인  "})
        self.assertEqual(first.status_code, 201, first.text)
        self.assertEqual(first.json()["note"]["author"], "홍길동")
        self.assertEqual(first.json()["note"]["text"], "압수 목록 확인")
        second = self.client.post(url, json={"text": "USB 2개", "author": "김분석"}).json()["note"]
        self.assertEqual(second["author"], "김분석")
        self.assertEqual(self.client.post(url, json={"text": "   "}).json()["detail"], "메모 내용이 비어 있습니다")
        self.assertEqual(self.client.post(url, json={}).json()["detail"][0]["msg"], "메모 내용 값이 필요합니다")
        deleted = self.client.delete(f"{url}/{first.json()['note']['id']}", params={"actor": "이감독"})
        self.assertEqual(deleted.status_code, 200, deleted.text)
        self.assertEqual(deleted.json()["note"]["deleted_by"], "이감독")
        self.assertEqual(self.client.delete(f"{url}/{first.json()['note']['id']}").status_code, 409)
        self.assertEqual(self.client.delete(f"{url}/9999").status_code, 404)
        listed = self.client.get(url).json()
        self.assertEqual([note["text"] for note in listed["notes"]], ["USB 2개"])
        self.assertEqual(listed["deleted_count"], 1)
        self.assertEqual([(h["action"], h["actor"]) for h in listed["history"]],
                         [("deleted", "이감독"), ("created", "김분석"), ("created", "홍길동")])
        with_deleted = self.client.get(url, params={"include_deleted": True}).json()
        self.assertEqual(len(with_deleted["notes"]), 2)
        self.assertEqual(self.client.get("/api/cases/nope/notes").status_code, 404)
        database = self.client.app.state.case_workspace.path()
        with closing(sqlite3.connect(database)) as connection:
            with self.assertRaises(sqlite3.DatabaseError):
                connection.execute("UPDATE case_note_history SET actor = 'x'")
            actions = [row[0] for row in connection.execute("SELECT action FROM audit_event ORDER BY id")]
        self.assertIn("note.deleted", actions)
        self.assertIn("case.created", actions)

    def test_problems_grouped_by_reason(self) -> None:
        run_dir = self.temp / "run"
        artifacts = run_dir / "artifacts"
        artifacts.mkdir(parents=True)
        browser = artifacts / "rapidtriage-artifacts-browser.json"
        browser.write_text(json.dumps({"parser_errors": ["History: database disk image is malformed"],
                                       "artifacts": []}), encoding="utf-8")
        kinds = ("email", "browser", "p2p")
        cut = "상한/절단 적용 — 결과가 전수가 아님: summary.fuzzy_text_duplicates_truncated"
        no_rows = [{"name": f"artifacts-{kind}", "status": "completed", "artifact_count": 0, "warning_level": "notice",
                    "warning_messages": [f"{kind}: 수집된 행 없음"]} for kind in kinds]
        steps = [
            {"name": "docs-extract", "status": "skipped", "disabled_reason": "extraction-disabled"},
            {"name": "timeline", "status": "failed", "message": "boom", "warning_level": "failed"},
            {"name": "files", "status": "completed", "warning_level": "warning", "warning_messages": [cut],
             "cap_disclosures": ["summary.fuzzy_text_duplicates_truncated"]},
            {"name": "artifacts-browser", "status": "failed_isolated", "parser_error_count": 1, "warning_level": "failed",
             "warning_messages": ["browser: 파서 오류 1건(나머지 처리는 계속함)."]},
            {"name": "silent-failure-detector", "status": "failed", "warning_level": "failed",
             "warning_messages": ["누락 위험 점검 3건 중 확인이 필요한 항목이 2건 있습니다."]},
            no_rows[0], no_rows[2],
        ]
        warnings = [{"step": step["name"], "level": step["warning_level"], "message": message}
                    for step in steps for message in step.get("warning_messages", [])]
        write_run(
            run_dir, self.evidence_dir,
            outputs={"summary": str(run_dir / "rapidtriage-run-summary.json"), "artifacts_browser": str(browser)},
            warnings=[*warnings, {"step": "docs", "level": "warning", "message": "합성 경고"}],
            silent_failure_detection={"checks": [
                {"id": "files-scanned", "level": "pass", "message": "ok"},
                {"id": "parser-errors-browser", "level": "failed", "message": "browser: 파서 오류가 있습니다.", "detail": "parser_error_count=1"},
                {"id": "artifact-yield-eventlog", "level": "warning", "message": "이벤트 로그 파일이 있는데 읽은 기록이 없습니다.",
                 "detail": "target_count=3, artifact_count=0"}]},
            steps=steps,
        )
        job = self.store.import_completed_run(run_dir)
        payload = self.client.get(f"/api/runs/{job.run_id}/problems").json()
        groups = {group["reason_id"]: group for group in payload["groups"]}
        self.assertEqual({reason: group["count"] for reason, group in groups.items()}, {
            "parser-error": 1, "step-failed": 1, "silent-failure": 1, "limit": 1, "other-warning": 1,
            "no-rows": 2, "step-skipped": 1,
        })
        self.assertEqual(payload["by_level"], {"error": 2, "warning": 3, "notice": 3})
        self.assertEqual((groups["parser-error"]["items"][0]["step"], groups["parser-error"]["items"][0]["step_label"]),
                         ("artifacts-browser", "브라우저(캐시·WebCache 포함)"))
        self.assertEqual(groups["step-failed"]["items"][0]["message"], "boom")
        self.assertEqual(groups["silent-failure"]["items"][0]["message"],
                         "이벤트 로그 파일이 있는데 읽은 기록이 없습니다. (대상 파일 3, 산출된 아티팩트 0)")
        shown = json.dumps([groups[reason]["items"] for reason in ("limit", "no-rows")], ensure_ascii=False)
        self.assertNotIn("fuzzy_text", shown)
        self.assertEqual(payload["groups"][0]["level"], "error")
        self.assertEqual(payload["unanalyzed"]["total"], 2)
        full = self.client.get(f"/api/runs/{job.run_id}/problems", params={"reason_id": "no-rows", "limit": 100}).json()
        self.assertEqual([g["reason_id"] for g in full["groups"]], ["no-rows"])
        self.assertEqual(full["unanalyzed"], payload["unanalyzed"])
        bad = self.client.get(f"/api/runs/{job.run_id}/problems", params={"limit": 0})
        self.assertEqual(bad.status_code, 422)
        self.assertIn("개수(limit)", bad.json()["detail"][0]["msg"])
        self.assertEqual(self.client.get("/api/runs/nope/problems").status_code, 404)

    def test_problems_of_active_run_conflict(self) -> None:
        active = RunJob(run_id="active01", request=RunRequest(root=str(self.evidence_dir), mode="fraud"), status="running")
        self.store._jobs[active.run_id] = active
        response = self.client.get("/api/runs/active01/problems")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["detail"], "처리 작업이 아직 끝나지 않았습니다")

    def test_link_rules_review_followups(self) -> None:
        case = self.create_case()
        # Case numbers are unique regardless of letter case.
        self.assertEqual(self.client.post("/api/cases", json={"case_number": "2026-고단-1234".upper()}).status_code, 409)
        self.create_case(case_number="2026-abc")
        self.assertEqual(self.client.post("/api/cases", json={"case_number": "2026-ABC"}).status_code, 409)
        # A running run cannot be linked (its snapshot would miss the run's recorded options).
        active = RunJob(run_id="active02", request=RunRequest(root=str(self.evidence_dir), mode="fraud"), status="running")
        self.store._jobs[active.run_id] = active
        link_url = f"/api/cases/{case['case_id']}/runs/link"
        busy = self.client.post(link_url, json={"run_id": "active02", "evidence_number": "E-01"})
        self.assertEqual(busy.status_code, 409)
        self.assertIn("실행 중인 처리 작업", busy.json()["detail"])
        # Evidence registered with backslashes is found for a run whose root uses forward slashes.
        evidence = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
            "evidence_number": "E-01", "source_type": "folder", "path": str(self.evidence_dir)}).json()["evidence"]
        run_dir = self.temp / "fwd-run"
        write_run(run_dir, Path(str(self.evidence_dir).replace("\\", "/")))
        job = self.store.import_completed_run(run_dir)
        job.request = RunRequest(root=str(self.evidence_dir).replace("\\", "/").upper() if os.name == "nt"
                                 else str(self.evidence_dir), mode="fraud")
        linked = self.client.post(link_url, json={"run_id": job.run_id, "evidence_citation_id": "   "})
        self.assertEqual(linked.status_code, 201, linked.text)
        self.assertEqual(linked.json()["snapshot"]["evidence_citation_id"], evidence["citation_id"])
        evidence_rows = self.client.get(f"/api/cases/{case['case_id']}/evidence").json()["evidence"]
        self.assertEqual(len(evidence_rows), 1)
        # Same path spelled differently is still a duplicate.
        if os.name == "nt":
            dup = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
                "evidence_number": "E-02", "source_type": "folder", "path": str(self.evidence_dir).upper()})
            self.assertEqual(dup.status_code, 409)

    # --- adversarial review follow-ups (E1 fixer) ------------------------------------------

    def add_folder_evidence(self, case: dict, number: str = "E-01", path: Path | None = None) -> dict:
        response = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
            "evidence_number": number, "source_type": "folder", "path": str(path or self.evidence_dir)})
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["evidence"]

    def wait_for_job(self, run_id: str, timeout: float = 30.0) -> RunJob:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            job = self.store.get(run_id)
            if job.status not in ("queued", "running"):
                return job
            time.sleep(0.05)
        self.fail(f"run {run_id} did not finish")

    def test_review1_explicit_output_dir_used_by_active_run_is_409(self) -> None:
        case = self.create_case()
        first = self.add_folder_evidence(case)
        other_folder = self.temp / "evidence2"
        other_folder.mkdir()
        second = self.add_folder_evidence(case, "E-02", other_folder)
        shared = self.temp / "shared-out"
        busy = RunJob(run_id="busy0001", request=RunRequest(root=str(self.evidence_dir), mode="fraud",
                                                             output_dir=str(shared)), status="running")
        self.store._jobs[busy.run_id] = busy
        url = f"/api/cases/{case['case_id']}/runs"
        spelled = str(shared).upper() if os.name == "nt" else str(shared)
        clash = self.client.post(url, json={"evidence_citation_id": second["citation_id"], "mode": "fraud",
                                            "output_dir": spelled})
        self.assertEqual(clash.status_code, 409, clash.text)
        self.assertIn("같은 출력 폴더를 쓰는 처리 작업(busy0001)", clash.json()["detail"])
        # A finished run in that folder does not block (only queued/running ones do).
        busy.status = "completed"
        with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=fake_execute):
            ok = self.client.post(url, json={"evidence_citation_id": first["citation_id"], "mode": "fraud",
                                             "output_dir": str(shared), "wait": True})
        self.assertEqual(ok.status_code, 202, ok.text)

    def test_review2_register_only_evidence_is_flagged_and_prechecked(self) -> None:
        case = self.create_case()
        export = self.temp / "export.zip"
        export.write_bytes(b"PK\x03\x04 not really")
        added = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
            "evidence_number": "E-01", "source_type": "export", "path": str(export)})
        self.assertEqual(added.status_code, 201, added.text)
        self.assertFalse(added.json()["evidence"]["runnable"])
        self.assertIn("등록만", added.json()["evidence"]["run_blocked_reason"])
        folder = self.add_folder_evidence(case, "E-02")
        self.assertTrue(folder["runnable"])
        rows = {item["evidence_number"]: item for item in self.client.get(
            f"/api/cases/{case['case_id']}/evidence").json()["evidence"]}
        self.assertFalse(rows["E-01"]["runnable"])
        self.assertTrue(rows["E-02"]["runnable"])
        run = self.client.post(f"/api/cases/{case['case_id']}/runs", json={
            "evidence_citation_id": rows["E-01"]["citation_id"], "mode": "fraud"})
        self.assertEqual(run.status_code, 422)
        self.assertIn("바로 처리할 수 없습니다", run.json()["detail"])
        # The pre-check the wizard calls before anything is saved.
        check = self.client.post("/api/cases/evidence-check", json={"path": str(export), "source_type": "export"})
        self.assertEqual(check.status_code, 200, check.text)
        self.assertEqual((check.json()["ok"], check.json()["runnable"]), (True, False))
        self.assertIn("등록만", check.json()["run_blocked_reason"])
        folder_check = self.client.post("/api/cases/evidence-check", json={
            "path": str(self.evidence_dir), "source_type": "folder"}).json()
        self.assertEqual((folder_check["ok"], folder_check["runnable"]), (True, True))
        missing = self.client.post("/api/cases/evidence-check", json={
            "path": str(self.temp / "nope"), "source_type": "folder"}).json()
        self.assertFalse(missing["ok"])
        self.assertIn("증거 경로가 없습니다", missing["problem"])
        wrong_kind = self.client.post("/api/cases/evidence-check", json={
            "path": str(export), "source_type": "folder"}).json()
        self.assertIn("폴더 증거는 폴더 경로여야", wrong_kind["problem"])
        relative = self.client.post("/api/cases/evidence-check", json={"path": "rel\\x"}).json()
        self.assertIn("경로를 허용하지 않습니다", relative["problem"])

    def test_case_only_file_names_do_not_share_a_verified_citation(self) -> None:
        case = self.create_case()
        url = f"/api/cases/{case['case_id']}"
        registered = self.temp / "Sample.bin"
        processed = self.temp / "sample.bin"
        registered.write_bytes(b"registered")
        registered_response = self.client.post(f"{url}/evidence", json={
            "evidence_number": "E-01", "source_type": "export", "path": str(registered),
            "verify_hash": True, "expected_hash": hashlib.sha256(b"registered").hexdigest(),
        })
        self.assertEqual(registered_response.status_code, 201, registered_response.text)
        self.client.app.state.case_workspace.join_hash_jobs()
        verified = self.client.get(f"{url}/evidence").json()["evidence"][0]
        self.assertEqual(verified["hash_status"], "matched")

        # WHY: On a case-insensitive test volume a backing file supplies the distinct inode of the processed evidence.
        backing = self.temp / "second-input" if processed.exists() else processed
        backing.write_bytes(b"processed")
        self.assertFalse(os.path.samefile(registered, backing))
        native_stat = os.stat

        def volume_stat(path, *args, **kwargs):
            return native_stat(backing if str(path) == str(processed) else path, *args, **kwargs)

        run_dir = self.temp / "old-run"
        write_run(run_dir, processed)
        job = self.store.import_completed_run(run_dir)
        with patch("os.stat", volume_stat), patch("os.path.normcase", ntpath.normcase):
            queued = self.client.post(f"{url}/runs", json={
                "evidence_citation_id": verified["citation_id"], "mode": "fraud", "root": str(processed),
            })
            self.assertEqual(queued.status_code, 422, queued.text)
            self.assertEqual(queued.json()["detail"], "처리 작업 경로가 증거 경로와 다릅니다")
            wrong = self.client.post(f"{url}/runs/link", json={
                "run_id": job.run_id, "evidence_citation_id": verified["citation_id"],
            })
            self.assertEqual(wrong.status_code, 422, wrong.text)
            linked = self.client.post(f"{url}/runs/link", json={"run_id": job.run_id, "evidence_number": "E-02"})
        self.assertEqual(linked.status_code, 201, linked.text)
        snapshot_evidence = linked.json()["snapshot"]["snapshot"]["evidence"]
        self.assertEqual(snapshot_evidence["path"], str(processed))
        self.assertNotEqual(snapshot_evidence["citation_id"], verified["citation_id"])
        self.assertEqual(snapshot_evidence["hash_status"], "not-requested")

    def test_link_uses_the_approved_input_when_the_request_path_now_names_other_evidence(self) -> None:
        case = self.create_case()
        url = f"/api/cases/{case['case_id']}/runs/link"
        evidence = self.add_folder_evidence(case)
        processed = self.temp / "processed"
        processed.mkdir()
        run_dir = self.temp / "old-run"
        write_run(run_dir, processed)
        job = self.store.import_completed_run(run_dir)
        job.request = RunRequest(root=str(self.evidence_dir), approved_root=str(processed), mode="fraud")
        explicit = self.client.post(url, json={"run_id": job.run_id, "evidence_citation_id": evidence["citation_id"]})
        self.assertEqual(explicit.status_code, 422, explicit.text)
        automatic = self.client.post(url, json={"run_id": job.run_id, "evidence_number": "E-02"})
        self.assertEqual(automatic.status_code, 201, automatic.text)
        self.assertEqual(automatic.json()["snapshot"]["snapshot"]["evidence"]["path"], str(processed))

    def test_link_finds_registered_file_by_hard_link(self) -> None:
        case = self.create_case()
        url = f"/api/cases/{case['case_id']}"
        registered = self.evidence_dir / "a.txt"
        alias = self.temp / "alias.txt"
        os.link(registered, alias)
        evidence = self.client.post(f"{url}/evidence", json={
            "evidence_number": "E-01", "source_type": "export", "path": str(registered),
        }).json()["evidence"]
        run_dir = self.temp / "old-run"
        write_run(run_dir, alias)
        job = self.store.import_completed_run(run_dir)
        linked = self.client.post(f"{url}/runs/link", json={"run_id": job.run_id})
        self.assertEqual(linked.status_code, 201, linked.text)
        self.assertEqual(linked.json()["snapshot"]["evidence_citation_id"], evidence["citation_id"])

    def test_review3_link_with_explicit_evidence_requires_same_path_or_audited_force(self) -> None:
        case = self.create_case()
        other_folder = self.temp / "evidence2"
        other_folder.mkdir()
        evidence = self.add_folder_evidence(case, "E-01", other_folder)
        run_dir = self.temp / "old-run"
        write_run(run_dir, self.evidence_dir)
        job = self.store.import_completed_run(run_dir)
        url = f"/api/cases/{case['case_id']}/runs/link"
        wrong = self.client.post(url, json={"run_id": job.run_id, "evidence_citation_id": evidence["citation_id"]})
        self.assertEqual(wrong.status_code, 422, wrong.text)
        self.assertEqual(wrong.json()["detail"], "처리 작업 경로가 증거 경로와 다릅니다")
        no_reason = self.client.post(url, json={"run_id": job.run_id, "evidence_citation_id": evidence["citation_id"],
                                                "force": True, "force_reason": "  "})
        self.assertEqual(no_reason.status_code, 422)
        self.assertEqual(no_reason.json()["detail"], "강제 연결 사유를 입력하세요")
        self.assertIsNone(self.client.app.state.case_workspace.intake.get_snapshot(job.run_id))
        forced = self.client.post(url, json={"run_id": job.run_id, "evidence_citation_id": evidence["citation_id"],
                                             "force": True, "force_reason": "증거 사본 경로로 처리함"})
        self.assertEqual(forced.status_code, 201, forced.text)
        self.assertEqual(forced.json()["snapshot"]["snapshot"]["forced_link"]["reason"], "증거 사본 경로로 처리함")
        with closing(sqlite3.connect(self.client.app.state.case_workspace.path())) as connection:
            params = json.loads(connection.execute(
                "SELECT params_json FROM audit_event WHERE action = 'run.linked'").fetchone()[0])
        self.assertTrue(params["forced"])
        self.assertEqual(params["force_reason"], "증거 사본 경로로 처리함")
        self.assertEqual(params["run_root"], str(self.evidence_dir))
        # Same path (spelled differently) links without force.
        run_dir2 = self.temp / "old-run2"
        write_run(run_dir2, other_folder)
        job2 = self.store.import_completed_run(run_dir2)
        if os.name == "nt":
            job2.request = RunRequest(root=str(other_folder).upper(), mode="fraud")
        same = self.client.post(url, json={"run_id": job2.run_id, "evidence_citation_id": evidence["citation_id"]})
        self.assertEqual(same.status_code, 201, same.text)

    def test_review4_concurrent_case_insensitive_creates_yield_one_case(self) -> None:
        intake = self.client.app.state.case_workspace.intake
        for round_index in range(8):
            numbers = (f"2026-ABC-{round_index}", f"2026-abc-{round_index}")
            barrier = threading.Barrier(2)
            outcomes: list[str] = []

            def create(number: str, case_id: str, barrier: threading.Barrier, outcomes: list[str]) -> None:
                barrier.wait()
                try:
                    intake.create_case(case_id=case_id, fields={"case_number": number}, case_root="", actor="t")
                    outcomes.append("created")
                except CaseConflictError as exc:
                    outcomes.append(str(exc))

            threads = [
                threading.Thread(target=create, args=(number, f"case-r{round_index}-{i}", barrier, outcomes))
                for i, number in enumerate(numbers)
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(30)
            self.assertEqual(outcomes.count("created"), 1, outcomes)
            self.assertIn("같은 사건 번호의 케이스가 이미 있습니다", [o for o in outcomes if o != "created"][0])
        # Two numbers with one citation prefix (normalized) both succeed, with distinct prefixes.
        barrier = threading.Barrier(2)
        made: list[dict] = []

        def create_prefix(number: str, index: int) -> None:
            barrier.wait()
            made.append(intake.create_case(case_id=f"case-p{index}", fields={"case_number": number},
                                           case_root="", actor="t"))

        threads = [threading.Thread(target=create_prefix, args=(n, i)) for i, n in enumerate(("P 1", "P-1"))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        self.assertEqual(len(made), 2)
        self.assertEqual(len({item["citation_prefix"] for item in made}), 2)

    def test_review4_unique_indexes_back_the_precheck(self) -> None:
        self.create_case(case_number="2026-XYZ")
        workspace = self.client.app.state.case_workspace
        with closing(sqlite3.connect(workspace.path())) as connection:
            with self.assertRaises(sqlite3.IntegrityError) as number_clash:
                connection.execute(
                    "INSERT INTO case_record (case_id, name, citation_prefix, created_at, updated_at, case_number) "
                    "VALUES ('x1', 'x', 'OTHER', 't', 't', '2026-xyz')")
            prefix = connection.execute("SELECT citation_prefix FROM case_record").fetchone()[0]
            with self.assertRaises(sqlite3.IntegrityError) as prefix_clash:
                connection.execute(
                    "INSERT INTO case_record (case_id, name, citation_prefix, created_at, updated_at, case_number) "
                    "VALUES ('x2', 'x', ?, 't', 't', 'different')", (prefix,))
        self.assertIn("같은 사건 번호", str(case_integrity_conflict(number_clash.exception, "2026-xyz")))
        self.assertIn("인용 ID 접두", str(case_integrity_conflict(prefix_clash.exception, "different")))

    def test_review5_case_run_records_snapshot_file_in_audit(self) -> None:
        case = self.create_case()
        evidence = self.add_folder_evidence(case)
        with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=fake_execute):
            response = self.client.post(f"/api/cases/{case['case_id']}/runs", json={
                "evidence_citation_id": evidence["citation_id"], "mode": "fraud", "wait": True})
        self.assertEqual(response.status_code, 202, response.text)
        with closing(sqlite3.connect(self.client.app.state.case_workspace.path())) as connection:
            params = json.loads(connection.execute(
                "SELECT params_json FROM audit_event WHERE action = 'run.created'").fetchone()[0])
        self.assertEqual(params["snapshot_file"], response.json()["snapshot_file"])
        self.assertIsNone(params["snapshot_file_error"])

    def test_review7_restart_marks_hashing_interrupted_in_db_and_rehash_recomputes(self) -> None:
        case = self.create_case()
        export = self.temp / "export.bin"
        export.write_bytes(b"bytes to hash")
        workspace = self.client.app.state.case_workspace
        stuck = workspace.intake.add_evidence(
            case["case_id"], evidence_number="E-01", display_name="x", source_type="export", path=str(export),
            size_bytes=1, hash_verify=True, hash_expected="", hash_status="hashing", hash_message="", actor="t")
        self.client.close()
        # A new server over the same workspace DB (the old hash worker is gone).
        self.client, self.store = client_for(self.temp)
        listed = self.client.get(f"/api/cases/{case['case_id']}/evidence").json()["evidence"]
        self.assertEqual(listed[0]["hash_status"], "interrupted")
        workspace = self.client.app.state.case_workspace
        with closing(sqlite3.connect(workspace.path())) as connection:
            stored = connection.execute("SELECT hash_status FROM evidence_source WHERE citation_id = ?",
                                        (stuck["citation_id"],)).fetchone()[0]
            audit = json.loads(connection.execute(
                "SELECT params_json FROM audit_event WHERE action = 'evidence.hash' ORDER BY id DESC").fetchone()[0])
        self.assertEqual(stored, "interrupted")
        self.assertEqual(audit["status"], "interrupted")
        url = f"/api/cases/{case['case_id']}/evidence/{stuck['citation_id']}/hash"
        again = self.client.post(url, params={"actor": "김분석"})
        self.assertEqual(again.status_code, 202, again.text)
        # The response shows the state when it is built: still hashing, or already stored
        # (pinned in test_rehash_response_shows_result_of_a_worker_that_already_finished).
        self.assertIn(again.json()["evidence"]["hash_status"], ("hashing", "computed"))
        workspace.join_hash_jobs()
        row = self.client.get(f"/api/cases/{case['case_id']}/evidence").json()["evidence"][0]
        self.assertEqual(row["hash_status"], "computed")
        self.assertEqual(row["hashes"]["md5"], hashlib.md5(b"bytes to hash").hexdigest())
        folder = self.add_folder_evidence(case, "E-02")
        not_file = self.client.post(f"/api/cases/{case['case_id']}/evidence/{folder['citation_id']}/hash")
        self.assertEqual(not_file.status_code, 422)
        self.assertEqual(self.client.post(f"/api/cases/{case['case_id']}/evidence/nope/hash").status_code, 404)

    def finish_hash_before_response(self):
        """Patch ``start_hash`` so the worker has finished before the route builds its response."""
        original = CaseWorkspace.start_hash

        def start_and_finish(workspace: CaseWorkspace, **kwargs: object) -> None:
            original(workspace, **kwargs)
            workspace.join_hash_jobs()

        return patch.object(CaseWorkspace, "start_hash", start_and_finish)

    def test_rehash_response_shows_result_of_a_worker_that_already_finished(self) -> None:
        case = self.create_case()
        export = self.temp / "export.bin"
        export.write_bytes(b"bytes to hash")
        stuck = self.client.app.state.case_workspace.intake.add_evidence(
            case["case_id"], evidence_number="E-01", display_name="x", source_type="export", path=str(export),
            size_bytes=1, hash_verify=True, hash_expected="", hash_status="hashing", hash_message="", actor="t")
        self.client.close()
        # A new server: the row is left `hashing` from the previous one, so it reads interrupted.
        self.client, self.store = client_for(self.temp)
        listed = self.client.get(f"/api/cases/{case['case_id']}/evidence").json()["evidence"]
        self.assertEqual(listed[0]["hash_status"], "interrupted")
        with self.finish_hash_before_response():
            again = self.client.post(f"/api/cases/{case['case_id']}/evidence/{stuck['citation_id']}/hash")
        self.assertEqual(again.status_code, 202, again.text)
        self.assertEqual(again.json()["evidence"]["hash_status"], "computed")
        self.assertEqual(again.json()["evidence"]["hashes"]["md5"], hashlib.md5(b"bytes to hash").hexdigest())

    def test_add_response_shows_result_of_a_worker_that_already_finished(self) -> None:
        case = self.create_case()
        export = self.temp / "export.bin"
        export.write_bytes(b"bytes to hash")
        with self.finish_hash_before_response():
            added = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
                "evidence_number": "E-01", "source_type": "export", "path": str(export), "verify_hash": True})
        self.assertEqual(added.status_code, 201, added.text)
        self.assertEqual(added.json()["evidence"]["hash_status"], "computed")

    def test_evidence_carries_the_time_of_its_last_finished_hash(self) -> None:
        """review #101 P2-1: a match is a result of its time; the payload names that time."""
        case = self.create_case()
        export = self.temp / "export.bin"
        export.write_bytes(b"bytes to hash")
        added = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
            "evidence_number": "E-01", "source_type": "export", "path": str(export), "verify_hash": False})
        self.assertEqual(added.status_code, 201, added.text)
        self.assertIsNone(added.json()["evidence"]["hash_checked_at"])
        with self.finish_hash_before_response():
            hashed = self.client.post(
                f"/api/cases/{case['case_id']}/evidence/{added.json()['evidence']['citation_id']}/hash")
        self.assertEqual(hashed.status_code, 202, hashed.text)
        workspace = self.client.app.state.case_workspace
        with closing(sqlite3.connect(workspace.path())) as connection:
            audited = connection.execute(
                "SELECT MAX(timestamp) FROM audit_event WHERE action = 'evidence.hash'").fetchone()[0]
        listed = self.client.get(f"/api/cases/{case['case_id']}/evidence").json()["evidence"][0]
        self.assertEqual(listed["hash_status"], "computed")
        self.assertEqual(listed["hash_checked_at"], audited)
        self.assertEqual(hashed.json()["evidence"]["hash_checked_at"], audited)

    def test_rehash_rechecks_the_stored_path_against_the_server_roots_of_now(self) -> None:
        """review #101 re-review P2: 다시 검증 never hashes outside the roots a restarted server allows."""
        case = self.create_case()
        old_root = self.temp / "old-root"
        new_root = self.temp / "new-root"
        old_root.mkdir()
        new_root.mkdir()
        outside = old_root / "outside.bin"
        inside = new_root / "inside.bin"
        outside.write_bytes(b"outside bytes")
        inside.write_bytes(b"inside bytes")
        url = f"/api/cases/{case['case_id']}/evidence"
        with patch.dict(os.environ, {"RAPIDTRIAGE_ANALYSIS_ROOTS": os.pathsep.join([str(old_root), str(new_root)])}):
            added = [
                self.client.post(url, json={"evidence_number": number, "source_type": "export", "path": str(path),
                                            "verify_hash": False}).json()["evidence"]
                for number, path in (("E-01", outside), ("E-02", inside))
            ]
            with self.finish_hash_before_response():
                first = self.client.post(f"{url}/{added[0]['citation_id']}/hash")
        self.assertEqual(first.status_code, 202, first.text)
        before = self.client.get(url).json()["evidence"][0]
        self.assertEqual(before["hash_status"], "computed")
        self.client.close()
        workspace_path = self.client.app.state.case_workspace.path()
        with patch.dict(os.environ, {"RAPIDTRIAGE_ANALYSIS_ROOTS": str(new_root)}):
            # A new server over the same workspace DB, now allowing only new-root.
            self.client, self.store = client_for(self.temp)
            with closing(sqlite3.connect(workspace_path)) as connection:
                audits = connection.execute("SELECT COALESCE(MAX(id), 0) FROM audit_event").fetchone()[0]
            with self.finish_hash_before_response():
                refused = self.client.post(f"{url}/{added[0]['citation_id']}/hash")
                allowed = self.client.post(f"{url}/{added[1]['citation_id']}/hash")
            self.assertEqual(refused.status_code, 422, refused.text)
            self.assertIn("허용 범위", refused.json()["detail"])
            self.assertEqual(allowed.status_code, 202, allowed.text)
            listed = {row["citation_id"]: row for row in self.client.get(url).json()["evidence"]}
        after = listed[added[0]["citation_id"]]
        # Nothing hashed, nothing recorded for the refused item: status, digests and check time unchanged.
        self.assertEqual(after["hash_status"], "computed")
        self.assertEqual(after["hashes"], before["hashes"])
        self.assertEqual(after["hash_checked_at"], before["hash_checked_at"])
        self.assertEqual(listed[added[1]["citation_id"]]["hash_status"], "computed")
        with closing(sqlite3.connect(workspace_path)) as connection:
            refused_audits = connection.execute(
                "SELECT COUNT(*) FROM audit_event WHERE target_id = ? AND id > ?",
                (added[0]["citation_id"], audits),
            ).fetchone()[0]
        self.assertEqual(refused_audits, 0)

    def test_worker_of_this_server_that_recorded_nothing_reads_interrupted(self) -> None:
        case = self.create_case()
        export = self.temp / "export.bin"
        export.write_bytes(b"bytes to hash")
        url = f"/api/cases/{case['case_id']}/evidence"
        with patch.object(CaseWorkspace, "_hash_worker", lambda *_args: None), self.finish_hash_before_response():
            added = self.client.post(url, json={
                "evidence_number": "E-01", "source_type": "export", "path": str(export), "verify_hash": True})
        self.assertEqual(added.status_code, 201, added.text)
        self.assertEqual(added.json()["evidence"]["hash_status"], "interrupted")
        self.assertEqual(self.client.get(url).json()["evidence"][0]["hash_status"], "interrupted")

    def test_review8_note_history_rejects_delete(self) -> None:
        case = self.create_case()
        self.client.post(f"/api/cases/{case['case_id']}/notes", json={"text": "기록"})
        with closing(sqlite3.connect(self.client.app.state.case_workspace.path())) as connection:
            with self.assertRaises(sqlite3.DatabaseError) as raised:
                connection.execute("DELETE FROM case_note_history")
            self.assertIn("append-only", str(raised.exception))
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM case_note_history").fetchone()[0], 1)

    def test_review9_blank_name_falls_back_to_case_number(self) -> None:
        case = self.create_case()
        blank = self.client.patch(f"/api/cases/{case['case_id']}", json={"name": "   "})
        self.assertEqual(blank.status_code, 200, blank.text)
        self.assertEqual(blank.json()["case"]["name"], "2026-고단-1234")
        both = self.client.patch(f"/api/cases/{case['case_id']}", json={"name": "", "case_number": "2026-새번호"})
        self.assertEqual(both.json()["case"]["name"], "2026-새번호")

    def test_review13_default_wait_false_case_run(self) -> None:
        case = self.create_case(case_root=str(self.temp / "case-folder"))
        evidence = self.add_folder_evidence(case)
        with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=fake_execute):
            response = self.client.post(f"/api/cases/{case['case_id']}/runs", json={
                "evidence_citation_id": evidence["citation_id"], "mode": "fraud"})
            self.assertEqual(response.status_code, 202, response.text)
            payload = response.json()
            run_id = payload["run"]["run_id"]
            self.assertIn(payload["run"]["status"], ("queued", "running", "completed"))
            job = self.wait_for_job(run_id)
        self.assertEqual(job.status, "completed", job.error)
        output_dir = Path(job.request.output_dir or "")
        self.assertTrue(output_dir.name.startswith("E-01-rapidtriage-run-fraud-"))
        # The pre-run snapshot file and the run summary share the run's own folder.
        self.assertTrue(os.path.samefile(payload["snapshot_file"], output_dir / "processing-snapshot.json"))
        self.assertTrue((output_dir / "processing-snapshot.json").is_file())
        self.assertTrue((output_dir / "rapidtriage-run-summary.json").is_file())
        runs = self.client.get(f"/api/cases/{case['case_id']}/runs").json()["runs"]
        self.assertEqual([(item["run_id"], item["status"]) for item in runs], [(run_id, "completed")])

    def test_review13_file_evidence_case_run(self) -> None:
        case = self.create_case()
        added = self.client.post(f"/api/cases/{case['case_id']}/evidence", json={
            "evidence_number": "E-01", "source_type": "e01", "path": str(self.image)})
        self.assertEqual(added.status_code, 201, added.text)
        evidence = added.json()["evidence"]
        if not evidence["runnable"]:
            self.skipTest(f"E01 reader unavailable here: {evidence['run_blocked_reason']}")
        def execute_default(request, *, run_id=None, **_kwargs):
            # WHY: like the real run: the request's output folder, else the default next to the evidence file.
            output_dir = (
                Path(request.output_dir)
                if request.output_dir
                else default_run_output_dir(Path(request.root), request.mode, run_id=run_id)
            )
            output_dir.mkdir(parents=True, exist_ok=True)
            return json.loads(write_run(output_dir, Path(request.root)).read_text(encoding="utf-8"))

        with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=execute_default):
            response = self.client.post(f"/api/cases/{case['case_id']}/runs", json={
                "evidence_citation_id": evidence["citation_id"], "mode": "fraud", "wait": True})
        self.assertEqual(response.status_code, 202, response.text)
        run = response.json()["run"]
        self.assertEqual(run["status"], "completed")
        self.assertEqual(run["request"]["root"], str(self.image))
        # WHY: no case folder: one case folder is made beside the evidence image and the run goes inside it.
        snapshot_file = Path(response.json()["snapshot_file"])
        case_folder = snapshot_file.parent.parent
        self.assertTrue(os.path.samefile(case_folder.parent, self.image.parent))
        self.assertEqual(case_folder.name, "rapidtriage-case-2026-고단-1234")
        self.assertTrue(snapshot_file.parent.name.startswith("E-01-rapidtriage-run-fraud-"))
        # WHY: a second run of the same case and evidence lands in the same case folder.
        with patch("rapidtriage.core.jobs.store.execute_run_request", side_effect=execute_default):
            again = self.client.post(f"/api/cases/{case['case_id']}/runs", json={
                "evidence_citation_id": evidence["citation_id"], "mode": "fraud", "wait": True})
        self.assertEqual(again.status_code, 202, again.text)
        self.assertTrue(os.path.samefile(Path(again.json()["snapshot_file"]).parent.parent, case_folder))

    def test_review13_recorded_zero_parser_errors_skip_opening_the_output(self) -> None:
        run_dir = self.temp / "run0"
        artifacts = run_dir / "artifacts"
        artifacts.mkdir(parents=True)
        browser = artifacts / "rapidtriage-artifacts-browser.json"
        browser.write_text(json.dumps({"parser_errors": ["would be counted if opened"]}), encoding="utf-8")
        email = artifacts / "rapidtriage-artifacts-email.json"
        email.write_text(json.dumps({"parser_errors": ["email: bad mbox"]}), encoding="utf-8")
        write_run(
            run_dir, self.evidence_dir,
            outputs={"summary": str(run_dir / "rapidtriage-run-summary.json"),
                     "artifacts_browser": str(browser), "artifacts_email": str(email)},
            steps=[{"name": "artifacts-browser", "status": "completed", "parser_error_count": 0},
                   {"name": "artifacts-email", "status": "completed", "parser_error_count": 1}],
        )
        job = self.store.import_completed_run(run_dir)
        from rapidtriage.api.app import run_problems

        with patch.object(run_problems, "read_output_key", wraps=run_problems.read_output_key) as reader:
            payload = self.client.get(f"/api/runs/{job.run_id}/problems").json()
        opened = [Path(call.args[0]).name for call in reader.call_args_list]
        self.assertEqual(opened, ["rapidtriage-artifacts-email.json"])
        groups = {group["reason_id"]: group for group in payload["groups"]}
        self.assertEqual(groups["parser-error"]["count"], 1)
        self.assertEqual(groups["parser-error"]["items"][0]["message"], "bad mbox")

    def test_review14_temp_workspace_fallback_logs_warning(self) -> None:
        env = {key: value for key, value in os.environ.items() if key != "RAPIDTRIAGE_CASES_DB"}
        with patch.dict(os.environ, env, clear=True):
            workspace = CaseWorkspace(RunJobStore())
            with self.assertLogs("rapidtriage.api.app.case_workspace", level="WARNING") as logs:
                path = workspace.path()
        self.assertIn("temporary DB", logs.output[0])
        self.assertIn(str(path), logs.output[0])

    def test_routes_require_auth_token(self) -> None:
        bare = TestClient(create_app(RunJobStore(), auth_token=TOKEN, cases_db_path=self.temp / "x.db"))
        for method, path in (("get", "/api/cases"), ("post", "/api/cases"), ("get", "/api/runs/x/problems"),
                             ("delete", "/api/cases/x/notes/1")):
            self.assertEqual(getattr(bare, method)(path).status_code, 401, path)

    def test_concurrent_snapshot_file_writes_never_fail_or_leave_temp_files(self) -> None:
        from rapidtriage.api.app.routes_cases import _write_snapshot_file

        output_dir = self.temp / "snapshot-race"
        barrier = threading.Barrier(16)
        results: list[tuple[str | None, str | None]] = []

        def write(index: int) -> None:
            barrier.wait()
            for round_index in range(10):
                results.append(_write_snapshot_file(output_dir, {"writer": index, "round": round_index}))

        threads = [threading.Thread(target=write, args=(index,)) for index in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual([error for _, error in results if error], [])
        stored = json.loads((output_dir / "processing-snapshot.json").read_text(encoding="utf-8"))
        self.assertIn(stored["writer"], range(16))
        self.assertEqual([path.name for path in output_dir.iterdir()], ["processing-snapshot.json"])


class ProblemClassificationTests(unittest.TestCase):
    @unittest.skipUnless(HAS_FASTAPI, "fastapi is required")
    def test_messages_of_partly_read_data(self) -> None:
        cases = {
            "상한/절단 적용 — 결과가 전수가 아님: summary.size_caps.truncated": "cap-truncated",
            "문서 8건: 크기 상한 초과로 본문 미추출 (too-large)": "size-cap",
            "문서 80건: 비인쇄 문자 비율 초과로 본문 미색인 (binary-rejected)": "binary-rejected",
            "recent-files: 행 단위 절단 10행 — 원문 일부만 보존됨": "row-truncated",
            "synthetic-media: 후보 1104개 중 592개 파일 미선별 (파일 수 상한 512개)": "file-count-cap",
            "eventlog: 표시용 미리보기 절단 33803행 (원본 레코드 값은 보존, 경고 아님)": "preview-truncated",
        }
        warnings = [{"step": "docs", "message": message} for message in [*cases, "email: 수집된 행 없음"]]
        found = {item["message"]: item["reason_id"] for item in partial_items({"warnings": warnings})}
        self.assertEqual(found, cases)


class CaseIntakeMigrationTests(unittest.TestCase):
    def test_existing_case_db_migrates_in_place(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "old.db"
            with closing(sqlite3.connect(path)) as connection:
                register_case_db_functions(connection)
                connection.executescript(SCHEMA_SQL)
                connection.execute("INSERT INTO schema_info (key, value) VALUES ('schema_version', '1')")
                connection.execute(
                    "INSERT INTO case_record (case_id, name, citation_prefix, created_at, updated_at) "
                    "VALUES ('legacy', 'Legacy case', 'LEGACY', 't', 't')"
                )
                connection.execute(
                    "INSERT INTO evidence_source (citation_id, case_id, display_name, source_type, original_path, "
                    "added_at) VALUES ('LEGACY-EVID-000001', 'legacy', 'x', 'folder', '/x', 't')"
                )
                connection.commit()
                self.assertFalse(intake_schema_present(connection))
            database = CaseDatabase(path)
            database.initialize()
            with closing(sqlite3.connect(path)) as connection:
                self.assertTrue(intake_schema_present(connection))
            (backup,) = Path(temp).glob("old.db.schema-v1-*.bak")
            with closing(sqlite3.connect(backup)) as connection:
                self.assertFalse(intake_schema_present(connection))
                self.assertEqual(connection.execute("SELECT name FROM case_record").fetchall(), [("Legacy case",)])
            if HAS_FASTAPI:
                app = create_app(RunJobStore(), auth_token=TOKEN, cases_db_path=path)
                client = TestClient(app, headers={"X-RapidTriage-Token": TOKEN})
                self.assertEqual(client.get("/api/cases").json()["cases"], [])
                made = client.post("/api/cases", json={"case_number": "LEGACY-2"})
                self.assertEqual(made.status_code, 201, made.text)
                client.close()
            else:
                with database.connect() as connection:
                    ensure_intake_schema(connection)
            with closing(sqlite3.connect(path)) as connection:
                connection.row_factory = sqlite3.Row
                self.assertTrue(intake_schema_present(connection))
                row = connection.execute("SELECT * FROM case_record WHERE case_id = 'legacy'").fetchone()
                self.assertEqual(row["name"], "Legacy case")
                self.assertEqual(row["case_number"], "")
                evidence = connection.execute("SELECT * FROM evidence_source").fetchone()
                self.assertEqual(evidence["evidence_number"], "")
                self.assertEqual(evidence["hash_verify"], 0)
            self.assertEqual(database.get_case("legacy").name, "Legacy case")
            self.assertEqual(database.schema_version(), SCHEMA_VERSION)
            # A second open is a no-op (idempotent migration).
            CaseDatabase(path).initialize()
            self.assertEqual(list(Path(temp).glob("old.db.schema-*.bak")), [backup])


if __name__ == "__main__":
    unittest.main()
