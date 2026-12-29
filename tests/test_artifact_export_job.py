"""POST /api/runs/{run_id}/artifact-export as a background job (N18).

A ~1M-row workbook used to block the request for minutes; the route now submits the
``artifact-export`` analysis kind (analysis_kinds.py), returns at once, and serves the
file only once the background job's status is ``completed``.
"""

from __future__ import annotations

import csv
import errno
import hashlib
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from openpyxl import load_workbook

HAS_FASTAPI = True
try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError as exc:
    if exc.name == "fastapi":
        HAS_FASTAPI = False
    else:
        raise

if HAS_FASTAPI:
    from rapidtriage.api.app import create_app
    from rapidtriage.api.app.runops import build_run_artifact_export

from rapidtriage.core.audit import audit_path_for
from rapidtriage.core.jobs import RunJobStore
from tests.test_rapidtriage_run import build_run_fixture

TEST_API_TOKEN = "artifact-export-job-test-token"
POLL_TIMEOUT_SECONDS = 15.0


def _client(store: RunJobStore) -> TestClient:
    return TestClient(
        create_app(store, auth_token=TEST_API_TOKEN),
        headers={"X-RapidTriage-Token": TEST_API_TOKEN},
    )


def _completed_run(client: TestClient, tmp_dir: str) -> str:
    root = Path(tmp_dir) / "case-root"
    output_dir = Path(tmp_dir) / "run-out"
    root.mkdir(parents=True, exist_ok=True)
    build_run_fixture(root)
    response = client.post(
        "/api/runs",
        json={
            "root": str(root),
            "mode": "fraud",
            "output_dir": str(output_dir),
            "read_only": True,
            "wait": True,
        },
    )
    assert response.status_code == 202, response.text
    return response.json()["run_id"]


def _poll_status(client: TestClient, run_id: str, *, until: set[str]) -> dict[str, object]:
    deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
    status: dict[str, object] = {}
    while time.monotonic() < deadline:
        status = client.get(f"/api/runs/{run_id}/artifact-export/status").json()
        if status.get("status") in until:
            return status
        time.sleep(0.05)
    return status


@unittest.skipUnless(HAS_FASTAPI, "fastapi is required for RapidTriage API tests")
class ArtifactExportJobTests(unittest.TestCase):
    def _export(self, root: Path) -> tuple[Path, Path]:
        first = {"path": "first.txt"}
        second = {"path": "second.txt", "matched_rules": ["synthetic-hit"], "_private": True}
        records = root / "rows.jsonl"
        records.write_text("\n".join(map(json.dumps, [first, second])), encoding="utf-8")
        outputs = {}
        for kind, payload in {
            "streamed": {"artifacts": [first], "record_count": 2, "records_file": records.name},
            "inline": {"artifacts": [first, second]},
        }.items():
            path = root / f"{kind}.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            outputs[f"artifacts_{kind}"] = str(path)
        (root / "rapidtriage-run-summary.json").write_text(
            json.dumps({"output_dir": str(root), "outputs": outputs}), encoding="utf-8",
        )
        store = RunJobStore()
        job = store.import_completed_run(root)
        result = build_run_artifact_export(store, job.run_id, generated_by=None)
        return Path(result["output"]), Path(result["manifest"])

    def test_workbook_includes_later_rule_hits_and_uncounted_inline_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            output, _ = self._export(Path(tmp_dir))
            workbook = load_workbook(output)
            try:
                for name in ("streamed", "inline"):
                    with self.subTest(name=name):
                        self.assertIn(name, workbook.sheetnames)
                        title, headers, first, second = workbook[name].values
                        self.assertIn("2건", title[0])
                        self.assertNotIn("_private", headers)
                        self.assertIn("matched_rules", headers)
                        self.assertEqual(first[headers.index("증거 경로")], "first.txt")
                        self.assertEqual(second[headers.index("증거 경로")], "second.txt")
                        self.assertIsNone(first[headers.index("matched_rules")])
                        self.assertIn("synthetic-hit", second[headers.index("matched_rules")])
                cover = {row[0]: row[1] for row in workbook["표지"].values}
                self.assertEqual(cover["범위"], "전체 아티팩트 (4건)")
                self.assertEqual(cover["읽지 못한 산출물"], "없음")
            finally:
                workbook.close()

    def _cover(self, source: dict[str, object], **recorded: object) -> dict[str, object]:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "rapidtriage-run-summary.json").write_text(
                json.dumps({"output_dir": str(root), "outputs": {}, "root": "/cases/out/stage/fs", "source": source, **recorded}),
                encoding="utf-8",
            )
            store = RunJobStore()
            result = build_run_artifact_export(store, store.import_completed_run(root).run_id, generated_by=None)
            workbook = load_workbook(result["output"])
            try:
                return {row[0]: row[1] for row in workbook["표지"].values if len(row) > 1}
            finally:
                workbook.close()

    def test_cover_names_the_image_and_the_hash_the_run_recorded(self) -> None:
        image = "D:\\ev\\BSH.E01"
        integrity = {"path": image, "hash_status": "computed", "sha256": "ab" * 32}
        cover = self._cover({"type": "e01", "source_path": image, "source_integrity": integrity})
        self.assertEqual(cover["증거명"], "BSH.E01")
        self.assertEqual(
            cover["무결성 상태"], f"원본 SHA-256 기록 1/1개 파일(취득 해시와의 대조 여부는 기록 없음): BSH.E01 {'ab' * 32}"
        )

        parts = [{"path": "/ev/a.001", "hash_status": "computed", "sha256": "cd" * 32}, {"path": "/ev/a.002", "hash_status": "deferred-large-source"}]
        cover = self._cover({"type": "raw-image", "source_path": "/ev/a.001", "source_integrity": parts})
        self.assertEqual(cover["증거명"], "a.001")
        self.assertIn("기록 1/2개 파일", cover["무결성 상태"])
        self.assertIn("a.002 (파일이 커서 처리할 때 계산하지 않았습니다.)", cover["무결성 상태"])

    def test_cover_of_a_folder_claims_no_hash(self) -> None:
        cover = self._cover({"type": "folder", "source_path": "/cases/out/stage/fs"})
        self.assertEqual((cover["증거명"], cover["무결성 상태"]), ("fs", "미확인"))

    def test_cover_calls_no_run_utc_and_names_the_zone_of_the_evidence(self) -> None:
        zone = {"evidence_timezone": {"name": "Korea Standard Time", "utc_offset": "+09:00"}}
        for disclosures, named in (({"timezone": zone}, "UTC+09:00)"), ({}, "증거에서 확인되지 않음")):
            basis = self._cover({"type": "folder"}, disclosures=disclosures)["시간 기준"]
            self.assertFalse(basis.startswith("UTC"), basis)
            self.assertIn(f"{named}. 시각은 각 행에 기록된 표기 그대로", basis)

    def test_every_detail_of_a_row_has_its_own_column(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            stage = "D:\\out\\_disk_image"
            evidence = f"{stage}\\filesystem"
            details = {
                "timestamp_utc": "2026-01-02T03:04:05Z",
                "path": "HKLM\\SYSTEM\\USBSTOR",
                "device": "\\Device\\HarddiskVolume3\\a.exe",
                "command": f'open "{evidence}\\Users\\a.txt" {stage}2\\b.txt',
                "stream": f"{stage}\\ads\\1.bin",
                "volume": {"label": "증거", "source": f"{evidence}\\Users\\a.txt", "seen": None},
                "_raw": 7,
            }
            rows = [
                {"path": f"{evidence}\\SYSTEM", "details": details},
                {"path": f"{evidence}\\SOFTWARE", "matched_rules": ["r"], "details": {"matched_rules": 2}},
            ]
            (root / "usb.json").write_text(json.dumps({"artifacts": rows}), encoding="utf-8")
            source = {"source_path": "D:\\kim.dd", "analysis_root": evidence, "stage_dir": stage}
            (root / "rapidtriage-run-summary.json").write_text(
                json.dumps({"output_dir": str(root), "outputs": {"artifacts_usb": str(root / "usb.json")}, "root": evidence, "source": source}),
                encoding="utf-8",
            )
            store = RunJobStore()
            result = build_run_artifact_export(store, store.import_completed_run(root).run_id, generated_by=None)
            workbook = load_workbook(result["output"])
            try:
                _, headers, first, second = workbook["usb"].values
            finally:
                workbook.close()
            self.assertEqual(headers[:2], ("증거 경로", "시각(UTC)"))
            self.assertEqual(len(set(headers)), len(headers))
            cells = dict(zip(headers, first, strict=True))
            self.assertEqual(cells["시각(UTC)"], details["timestamp_utc"])
            self.assertEqual(cells["details.path"], details["path"])
            self.assertEqual(cells["device"], details["device"], "a device path of the evidence is no path inside the image")
            self.assertEqual(cells["command"], f'open "kim.dd › \\Users\\a.txt" {stage}2\\b.txt')
            self.assertEqual(cells["stream"], "추출 사본\\ads\\1.bin")
            self.assertEqual(json.loads(cells["volume"]), {"label": "증거", "source": "kim.dd › \\Users\\a.txt", "seen": None})
            self.assertEqual(cells["_raw"], 7)
            cells = dict(zip(headers, second, strict=True))
            self.assertEqual((cells["matched_rules"], cells["details.matched_rules"]), ('["r"]', 2))

    def test_details_past_the_column_limit_stay_together_in_one_cell(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir, patch("rapidtriage.core.artifact_export.MAX_DETAIL_COLUMNS", 2):
            root = Path(tmp_dir)
            rows = [{"details": {"rare": index, f"only{index}": index, "id": index, "name": "n"}} for index in range(3)]
            del rows[1]["details"]["rare"]
            (root / "ev.json").write_text(json.dumps({"artifacts": rows}), encoding="utf-8")
            (root / "rapidtriage-run-summary.json").write_text(
                json.dumps({"output_dir": str(root), "outputs": {"artifacts_ev": str(root / "ev.json")}}), encoding="utf-8",
            )
            store = RunJobStore()
            result = build_run_artifact_export(store, store.import_completed_run(root).run_id, generated_by=None)
            workbook = load_workbook(result["output"])
            try:
                _, headers, *values = workbook["ev"].values
            finally:
                workbook.close()
            self.assertEqual(headers, ("그 밖의 세부 항목", "id", "이름"))
            self.assertEqual([json.loads(row[0]) for row in values], [{"rare": 0, "only0": 0}, {"only1": 1}, {"rare": 2, "only2": 2}])
            self.assertEqual([row[1:] for row in values], [(0, "n"), (1, "n"), (2, "n")])

    def test_missing_and_damaged_outputs_are_named_on_the_cover_and_hide_no_other_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "rows.jsonl").write_text('{"path": "a.txt"}\n{"path": "b.t\n{"path": "c.txt"}\n', encoding="utf-8")
            (root / "damaged.json").write_text(json.dumps({"artifacts": [], "records_file": "rows.jsonl"}), encoding="utf-8")
            (root / "whole.json").write_text(json.dumps({"artifacts": [{"path": "w.txt"}]}), encoding="utf-8")
            outputs = {f"artifacts_{name}": str(root / f"{name}.json") for name in ("damaged", "gone", "whole")}
            (root / "rapidtriage-run-summary.json").write_text(
                json.dumps({"output_dir": str(root), "outputs": outputs}), encoding="utf-8",
            )
            store = RunJobStore()
            job = store.import_completed_run(root)

            result = build_run_artifact_export(store, job.run_id, generated_by=None)

            workbook = load_workbook(result["output"])
            try:
                self.assertEqual([row[0] for row in workbook["damaged"].values][2:], ["a.txt", "c.txt"])
                self.assertEqual([row[0] for row in workbook["whole"].values][2:], ["w.txt"])
                cover = {row[0]: row[1] for row in workbook["표지"].values}
            finally:
                workbook.close()
            self.assertEqual(cover["범위"], "전체 아티팩트 (3건)")
            self.assertEqual(cover["읽지 못한 산출물"], "damaged: 2행 읽음, JSONL 1행 판독 불가 (첫 위치: 2번째 줄); gone: 파일 없음")
            self.assertEqual(len(result["unread_outputs"]), 2)

    def test_export_manifest_hashes_match_every_listed_file_after_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            output, manifest = self._export(Path(tmp_dir))
            with manifest.open(encoding="utf-8-sig", newline="") as handle:
                rows = list(csv.DictReader(handle))
            self.assertEqual([row["파일명"] for row in rows], [output.name])
            data = output.read_bytes()
            self.assertEqual(int(rows[0]["크기(byte)"]), len(data))
            self.assertEqual(rows[0]["MD5"], hashlib.md5(data, usedforsecurity=False).hexdigest())
            self.assertEqual(rows[0]["SHA-1"], hashlib.sha1(data, usedforsecurity=False).hexdigest())
            self.assertEqual(rows[0]["SHA-256"], hashlib.sha256(data).hexdigest())

    def test_post_returns_before_slow_export_finishes_then_status_and_file_follow(self) -> None:
        import rapidtriage.core.artifact_export as artifact_export_module

        original_writer = artifact_export_module.build_artifact_export_workbook
        proceed = threading.Event()
        entered = threading.Event()

        def slow_writer(output_path, *, cover, type_sources, progress=None):
            entered.set()
            # WHY: a synthetic slow writer stands in for the real ~1M-row workbook stream (N18 evidence).
            proceed.wait(timeout=POLL_TIMEOUT_SECONDS)
            return original_writer(output_path, cover=cover, type_sources=type_sources, progress=progress)

        with tempfile.TemporaryDirectory() as tmp_dir:
            client = _client(RunJobStore())
            run_id = _completed_run(client, tmp_dir)

            with patch.object(artifact_export_module, "build_artifact_export_workbook", slow_writer):
                started = time.monotonic()
                response = client.post(f"/api/runs/{run_id}/artifact-export")
                elapsed = time.monotonic() - started
                self.assertEqual(response.status_code, 202, response.text)
                self.assertLess(elapsed, 5.0, "POST must return before the export finishes")
                body = response.json()
                self.assertIn(body["status"], {"queued", "running"})

                self.assertTrue(entered.wait(timeout=POLL_TIMEOUT_SECONDS), "the writer never started")
                still_building = client.get(f"/api/runs/{run_id}/artifact-export/status").json()
                self.assertIn(still_building["status"], {"queued", "running"})

                not_ready = client.get(f"/api/runs/{run_id}/artifact-export/file")
                self.assertEqual(not_ready.status_code, 409, not_ready.text)
                not_ready_manifest = client.get(f"/api/runs/{run_id}/artifact-export/manifest")
                self.assertEqual(not_ready_manifest.status_code, 409, not_ready_manifest.text)
                half_written = Path(tmp_dir) / "run-out" / artifact_export_module.ARTIFACT_EXPORT_MANIFEST_NAME
                half_written.write_text("half", encoding="utf-8")
                not_ready_manifest = client.get(f"/api/runs/{run_id}/artifact-export/manifest")
                self.assertEqual(not_ready_manifest.status_code, 409, "a hash list still being written was served")

                proceed.set()
                final_status = _poll_status(client, run_id, until={"completed", "failed"})
                self.assertEqual(final_status.get("status"), "completed", final_status)

            done = client.get(f"/api/runs/{run_id}/artifact-export/file")
            self.assertEqual(done.status_code, 200, done.text)
            self.assertGreater(len(done.content), 0)
            manifest = client.get(f"/api/runs/{run_id}/artifact-export/manifest")
            self.assertEqual(manifest.status_code, 200, manifest.text)
            self.assertGreater(len(manifest.content), 0)

    def test_export_audit_covers_downloads_when_job_checkpoint_cannot_be_saved(self) -> None:
        write_text = Path.write_text

        def reject_final_checkpoint(path, text, *args, **kwargs):
            if path.parent.parent.name == "analyses" and path.name.startswith("analysis.") and '"status": "completed"' in text:
                raise OSError(errno.ENOSPC, "synthetic exhausted analysis-state storage")
            return write_text(path, text, *args, **kwargs)

        with tempfile.TemporaryDirectory() as tmp_dir, _client(RunJobStore()) as client:
            run_id = _completed_run(client, tmp_dir)
            url = f"/api/runs/{run_id}/artifact-export"
            with patch.object(Path, "write_text", reject_final_checkpoint):
                started = client.post(url)
                self.assertEqual(started.status_code, 202, started.text)
                state = _poll_status(client, run_id, until={"completed", "failed"})
            self.assertEqual(state.get("status"), "failed", state)
            workbook = client.get(f"{url}/file")
            manifest = client.get(f"{url}/manifest")
            self.assertEqual(workbook.status_code, 200, workbook.text if not workbook.is_success else "")
            self.assertEqual(manifest.status_code, 200, manifest.text)
            audit_path = audit_path_for(Path(tmp_dir) / "run-out" / "rapidtriage-artifact-export.xlsx")
            self.assertTrue(audit_path.is_file(), "downloadable artifacts must retain the generation audit")
            audit = json.loads(audit_path.read_text(encoding="utf-8"))
            self.assertEqual(audit["command"], "artifact-export")
            self.assertEqual(
                {row["label"]: row["sha256"] for row in audit["integrity"]["generated_outputs"]},
                {
                    "artifact-export-xlsx": hashlib.sha256(workbook.content).hexdigest(),
                    "artifact-export-manifest": hashlib.sha256(manifest.content).hexdigest(),
                },
            )

    def test_an_export_that_failed_while_saving_never_replaces_or_becomes_the_download(self) -> None:
        def disk_full(_workbook, path) -> None:
            Path(path).write_bytes(b"PK\x03\x04 cut off")
            raise OSError(errno.ENOSPC, "synthetic full disk")

        with tempfile.TemporaryDirectory() as tmp_dir, _client(RunJobStore()) as client:
            run_id = _completed_run(client, tmp_dir)
            url = f"/api/runs/{run_id}/artifact-export"

            def export() -> object:
                self.assertEqual(client.post(url).status_code, 202)
                return _poll_status(client, run_id, until={"completed", "failed"})["status"]

            with patch("openpyxl.workbook.workbook.Workbook.save", disk_full):
                self.assertEqual(export(), "failed")
            self.assertEqual(client.get(f"{url}/file").status_code, 409)
            self.assertEqual(export(), "completed")
            finished = client.get(f"{url}/file").content
            with patch("openpyxl.workbook.workbook.Workbook.save", disk_full):
                self.assertEqual(export(), "failed")
            self.assertEqual(client.get(f"{url}/file").content, finished)
            run_dir = Path(tmp_dir) / "run-out"
            self.assertEqual(list(run_dir.glob(".*.part")), [])
            workbook = run_dir / "rapidtriage-artifact-export.xlsx"
            workbook.write_bytes(finished[:-1] + b"\x01")
            changed = client.get(f"{url}/file")
            self.assertEqual(changed.status_code, 409)
            self.assertIn("해시 목록과 맞지 않습니다", changed.json()["detail"])

    def test_status_is_none_before_any_export_job(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            client = _client(RunJobStore())
            run_id = _completed_run(client, tmp_dir)
            status = client.get(f"/api/runs/{run_id}/artifact-export/status").json()
            self.assertEqual(status["status"], "none")

    def test_second_post_while_running_is_rejected(self) -> None:
        import rapidtriage.core.artifact_export as artifact_export_module

        original_writer = artifact_export_module.build_artifact_export_workbook
        proceed = threading.Event()

        def slow_writer(output_path, *, cover, type_sources, progress=None):
            proceed.wait(timeout=POLL_TIMEOUT_SECONDS)
            return original_writer(output_path, cover=cover, type_sources=type_sources, progress=progress)

        with tempfile.TemporaryDirectory() as tmp_dir:
            client = _client(RunJobStore())
            run_id = _completed_run(client, tmp_dir)
            with patch.object(artifact_export_module, "build_artifact_export_workbook", slow_writer):
                first = client.post(f"/api/runs/{run_id}/artifact-export")
                self.assertEqual(first.status_code, 202, first.text)
                second = client.post(f"/api/runs/{run_id}/artifact-export")
                self.assertEqual(second.status_code, 409, second.text)
                proceed.set()
                _poll_status(client, run_id, until={"completed", "failed"})


if __name__ == "__main__":
    unittest.main()


def test_legacy_workbook_labels_actual_file_times_and_keeps_the_display_zone(tmp_path: Path) -> None:
    listing = tmp_path / "files.json"
    listing.write_text(json.dumps({"candidates": [{"path": "item.zip", "fs_modified_at": "2022-01-01T01:02:03Z"}]}))
    details = {"source_file_mtime": "2026-01-01T00:00:00Z"}
    row = {"path": "item.zip", "artifact_type": "archive-file-inventory", "details": details}
    listed = [
        {**details, "timestamp": "2022-01-01T10:02:03", "timestamp_timezone": "+0900"},
        {**details, "timestamp": "2022-01-01"},
        {**details, "timestamp": "2026-01-01T00:00:00Z", "timestamp_source": "file_modified_at"},
    ]
    output = tmp_path / "documents.json"
    output.write_text(json.dumps({"artifacts": [row, *({**row, "path": "other.zip", "details": item} for item in listed)]}))
    summary = {
        "output_dir": str(tmp_path),
        "outputs": {"files": str(listing), "artifacts_generic-documents": str(output)},
        "disclosures": {"time_origin": "acquisition-copy"},
    }
    (tmp_path / "rapidtriage-run-summary.json").write_text(json.dumps(summary))
    store = RunJobStore()
    job = store.import_completed_run(tmp_path)
    result = build_run_artifact_export(store, job.run_id, generated_by=None, tz="Asia/Seoul")
    book = load_workbook(result["output"], read_only=True)
    try:
        _, header, *sheet = book.worksheets[1].values
        cells, *others = [dict(zip(header, values, strict=True)) for values in sheet]
        assert cells["파일 수정(일부는 사본 기준)"] == "2022-01-01T01:02:03Z"
        assert cells["source_file_copy_mtime"] == details["source_file_mtime"]
        assert [item["표시 시각 (Asia/Seoul)"] for item in (cells, *others)] == [
            None, "2022-01-01T10:02:03+09:00", "2022-01-01 (날짜만 기록됨)", "2026-01-01T09:00:00+09:00 (사본의 시각)",
        ]
    finally:
        book.close()
