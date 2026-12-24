"""API and viewer defects found by the 1222 full review: evidence missed, misread, exposed or shown as complete."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError as exc:
    raise unittest.SkipTest("fastapi is required for RapidTriage API tests") from exc

from rapidtriage.api.app import create_app
from rapidtriage.api.app.case_workspace import CaseWorkspace
from rapidtriage.core.jobs import RunJobStore
from rapidtriage.core.source_reader.previews import build_source_read_preview
from rapidtriage.core.source_reader.search import search_plain_text_source_stream
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

TOKEN = "opus56-api-test-token"


def sqlite_file(path: Path, *statements: object) -> Path:
    connection = sqlite3.connect(path)
    try:
        for statement in statements:
            sql, rows = statement if isinstance(statement, tuple) else (statement, None)
            if rows is None:
                connection.execute(sql)
            else:
                connection.executemany(sql, rows)
        connection.commit()
    finally:
        connection.close()
    return path


class ApiCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name).resolve()
        self.root = self.temp / "evidence"
        self.root.mkdir()
        self.store = RunJobStore()
        self.client = TestClient(
            create_app(self.store, auth_token=TOKEN),
            headers={"X-RapidTriage-Token": TOKEN},
            raise_server_exceptions=False,
        )
        self.addCleanup(self.client.close)
        self.run_id = ""

    def import_run(self, outputs: dict[str, object] | None = None, *, name: str = "out", **extra: object) -> str:
        out = self.temp / name
        out.mkdir()
        self.out = out
        summary = {"command": "run", "root": str(self.root), "output_dir": str(out), "status": "completed", "outputs": {}, "summary": {}}
        for key, payload in (outputs or {}).items():
            path = self.output(key)
            path.write_text(json.dumps(payload), encoding="utf-8")
            summary["outputs"][key] = str(path)
        (out / "rapidtriage-run-summary.json").write_text(json.dumps({**summary, **extra}), encoding="utf-8")
        self.run_id = self.store.import_completed_run(out).run_id
        return self.run_id

    def output(self, name: str) -> Path:
        return self.out / f"{name}.json"

    def get(self, path: str, /, **params: object):
        return self.client.get(f"/api/runs/{self.run_id}/{path}", params=params)

    def read(self, path: str, /, **params: object) -> dict:
        response = self.get(path, **params)
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()


class SqliteViewerTests(ApiCase):
    def test_table_pages_show_values_as_stored(self) -> None:
        path = sqlite_file(
            self.root / "odd.db",
            "CREATE TABLE r(rowid TEXT, v REAL)", "INSERT INTO r VALUES('user value', 9e999)",
        )
        self.import_run()

        def rows(table: str, **params: object) -> list[dict]:
            return self.read("source-sqlite-table", path=str(path), table=table, **params)["rows"]

        with self.subTest("a column named rowid"):
            self.assertEqual((rows("r")[0]["rowid"], rows("r")[0]["values"]["rowid"]), (1, "user value"))
        with self.subTest("infinity"):
            self.assertEqual(rows("r")[0]["values"]["v"], "Infinity")


class TextViewerTests(ApiCase):
    def test_the_file_reader_decodes_korean_text_in_every_window(self) -> None:
        path = self.root / "memo.txt"
        path.write_bytes(("비밀번호 확인 " * 400).encode("cp949"))
        self.assertIn("비밀번호", build_source_read_preview(path, max_chars=100_000, hex_bytes=64)["text"])
        # WHY: a CP949 character is two bytes, so an odd offset starts a window inside one.
        found = search_plain_text_source_stream(
            path, ["확인"], relative_path="memo.txt", limit=5, context=10, byte_offset=3, max_search_bytes=400
        )[0]
        self.assertGreater(len(found), 0)
        self.assertIn("확인", json.dumps(found[0], ensure_ascii=False))


if __name__ == "__main__":
    unittest.main()


class EvidenceHashTests(ApiCase):
    def test_an_image_that_cannot_be_decoded_is_not_a_normal_hash(self) -> None:
        image = self.root / "broken.E01"
        image.write_bytes(b"not an ewf file")
        workspace = CaseWorkspace(self.store)
        recorded: dict[str, object] = {}
        workspace._intake = SimpleNamespace(set_evidence_hash=lambda _id, **fields: recorded.update(fields))
        payload = {
            "digests": {"sha256": "c" * 64},
            "source": {"supported_e01_extension": True},
            "media": {"available": False, "reason": "bad section"},
        }
        with (
            mock.patch("rapidtriage.api.app.case_workspace.run_e01_streaming_hash", return_value=payload),
            mock.patch.object(workspace, "hash_dir", return_value=self.temp),
        ):
            workspace._hash_worker("case", "EVID-1", image, "")
        self.assertIn("복호화할 수 없어", recorded["message"])
        self.assertIn("bad section", recorded["message"])
