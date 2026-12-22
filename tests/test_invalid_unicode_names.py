r"""File names that are not valid Unicode: a run ends normally and every output still tells them apart.

The oracle is the same tree with ASCII names, plus hashes the test takes from the files itself.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

import tests  # noqa: F401  # crash reports of the app go to the test sandbox
from rapidtriage.api.app import create_app
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.columnar_store import write_parquet_artifacts
from rapidtriage.core.evidence_text import (
    path_argument,
    path_from_argument,
    path_key,
    plain_text,
    stored_path,
)
from rapidtriage.core.jobs import RunJobStore

# WHY: NTFS stores names as unchecked UTF-16 units, and os.fsdecode gives a Linux name's bytes 0xff 0x80 as U+DCFF U+DC80.
NAMES = dict(
    zip(
        ("doc\ud800.txt", "doc\ud801.txt", "doc%ud800.txt", b"raw\xff\x80.txt".decode("utf-8", "surrogateescape")),
        ("invoice one", "invoice two", "invoice pair", "invoice bytes"),
        strict=True,
    )
)
DOCX = "report\udfff.docx"
ASCII_NAMES = {"docA.txt": "invoice one", "docB.txt": "invoice two", "docC.txt": "invoice pair", "rawD.txt": "invoice bytes"}
PAIR = ("doc\ud800.txt", "doc%ud800.txt")
MODES = ("fraud", "hacking", "recovery", "seizure")


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(root: Path, output: Path, mode: str) -> dict[str, object]:
    process = subprocess.run(
        [sys.executable, "-m", "rapidtriage", "run", str(root), "--mode", mode, "--output-dir", str(output)],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    if process.returncode:
        raise AssertionError(process.stderr[-2000:])
    return json.loads((output / "rapidtriage-run-summary.json").read_text(encoding="utf-8"))


class InvalidUnicodeRunTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        base = Path(cls.temp.name).resolve()
        cls.root, cls.ascii_root = base / "ev", base / "ascii"
        for root, names in ((cls.root, NAMES), (cls.ascii_root, ASCII_NAMES)):
            root.mkdir()
            try:
                for name, text in names.items():
                    (root / name).write_text(text, encoding="utf-8")
                with zipfile.ZipFile(root / (DOCX if root == cls.root else "report.docx"), "w") as archive:
                    archive.writestr("word/document.xml", "<w:document><w:p><w:t>invoice</w:t></w:p></w:document>")
            except (OSError, UnicodeEncodeError) as exc:
                # WHY: file systems that store names in one strict encoding (APFS) accept only valid Unicode names.
                raise unittest.SkipTest(f"the file system refuses such names: {exc}") from exc
        cls.output = base / "fraud"
        cls.summaries = {mode: run(cls.root, base / mode, mode) for mode in MODES}
        cls.ascii_summary = run(cls.ascii_root, base / "ascii-out", "fraud")

    def read(self, name: str) -> dict[str, object]:
        return json.loads((self.output / name).read_text(encoding="utf-8"))

    def test_every_mode_finds_what_it_finds_under_ascii_names(self) -> None:
        for mode, summary in self.summaries.items():
            with self.subTest(mode=mode):
                self.assertEqual(summary["summary"]["scanned_file_count"], len(NAMES) + 1)
                self.assertEqual(summary["summary"]["document_candidate_count"], len(NAMES) + 1)
        for key, value in self.ascii_summary["summary"].items():
            if isinstance(value, int) and not isinstance(value, bool):
                self.assertEqual(self.summaries["fraud"]["summary"][key], value, key)

    def test_json_rows_open_and_hash_their_own_file(self) -> None:
        rows = {row["name"]: row for row in self.read("rapidtriage-files.json")["candidates"]}
        self.assertEqual(set(rows), {*NAMES, DOCX})
        for name, row in rows.items():
            self.assertEqual(sha256(Path(row["path"])), sha256(self.root / name))
            self.assertEqual(row.get("name_invalid_unicode", False), name != "doc%ud800.txt")

    def test_artifact_rows_of_such_a_file_carry_the_mark(self) -> None:
        rows = [
            row
            for path in (self.output / "artifacts").glob("*.jsonl")
            for row in map(json.loads, path.read_text(encoding="utf-8").splitlines())
            if "docx" in str(row.get("path"))
        ]
        self.assertEqual({row["path"] for row in rows}, {str(self.root / DOCX)})
        self.assertTrue(all(row["name_invalid_unicode"] is True for row in rows))

    def test_case_database_keeps_the_pair_apart(self) -> None:
        with contextlib.closing(sqlite3.connect(self.output / "rapidtriage-case.db")) as connection:
            stored = connection.execute("SELECT path, normalized_path, hash_sha256 FROM file_record").fetchall()
        self.assertEqual({stored_path(path, key) for path, key, _ in stored}, {str(self.root / name) for name in (*NAMES, DOCX)})
        for path, key, digest in stored:
            self.assertIn(digest, (None, sha256(Path(stored_path(path, key)))))
        database = CaseDatabase(self.output / "rapidtriage-case.db")
        case_id = database.list_cases()[0].case_id
        matches = [row for row in database.search_case(case_id=case_id, keywords=["doc%ud800"])["matches"] if row["source"] == "files"]
        self.assertEqual(
            {(row["path"], row.get("name_invalid_unicode", False)) for row in matches},
            {(str(self.root / PAIR[0]), True), (str(self.root / PAIR[1]), False)},
        )

    def test_api_serves_each_file_of_the_pair(self) -> None:
        store = RunJobStore(state_path=Path(self.temp.name) / "jobs" / "runs.json")
        app = create_app(store, cases_db_path=Path(self.temp.name) / "cases.db", require_auth=False)
        with TestClient(app, base_url="http://127.0.0.1") as client:
            run_id = client.post("/api/runs/import", json={"output_dir": str(self.output)}).json()["run_id"]
            rows = client.get(f"/api/runs/{run_id}/files").json()["candidates"]
            self.assertEqual({row["path"] for row in rows}, {str(self.root / name) for name in (*NAMES, DOCX)})
            for name in PAIR:
                path = path_argument(str(self.root / name))
                served = client.get(f"/api/runs/{run_id}/source-file", params={"path": path})
                self.assertEqual(served.status_code, 200, ascii(served.json() if served.status_code != 200 else ""))
                self.assertEqual(served.content.decode(), NAMES[name])
                self.assertIn("doc%25ud800.txt", served.headers["content-disposition"])
            missing = client.get(f"/api/runs/{run_id}/source-file", params={"path": path_argument(str(self.root / "no\ud800"))})
            self.assertEqual(missing.status_code, 404)

            exported = client.post(
                f"/api/runs/{run_id}/extract",
                json={"rows": [{"path": path_argument(str(self.root / name))} for name in PAIR], "output_name": "pair"},
            ).json()
            self.assertEqual({entry["sha256"] for entry in exported["entries"]}, {sha256(self.root / name) for name in PAIR})
            archive = zipfile.ZipFile(io.BytesIO(client.get(exported["download_url"]).content))
            members = {
                (json.loads(info.comment) if info.comment else info.filename).rsplit("/", 1)[-1]: archive.read(info).decode()
                for info in archive.infolist()
                if "doc%ud800" in info.filename
            }
            self.assertEqual(members, {name: NAMES[name] for name in PAIR})

            client.post(f"/api/runs/{run_id}/search/index/build", json={})
            deadline = time.monotonic() + 60
            while client.get(f"/api/runs/{run_id}/search/index").json()["status"] not in {"ready", "stale", "failed"}:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.1)
            found = client.post(f"/api/runs/{run_id}/search/query", json={"q": "doc%ud800"}).json()["rows"]
            self.assertEqual(
                {(row["path"].rsplit("\\", 1)[-1].rsplit("/", 1)[-1], row.get("name_invalid_unicode", False)) for row in found},
                {(PAIR[0], True), (PAIR[1], False)},
            )

    def test_reports_show_the_name_and_mark_the_row(self) -> None:
        report = (self.output / "rapidtriage-run-report.md").read_text(encoding="utf-8")
        shown = [line for line in report.splitlines() if "doc%ud800.txt`" in line]
        self.assertTrue(any("doc%ud800.txt` (name_invalid_unicode)" in line for line in shown))
        self.assertTrue(any("doc%ud800.txt` (name_invalid_unicode)" not in line for line in shown))


class RustPathTests(unittest.TestCase):
    """The Rust engines take such a path; PyO3 0.22 alone panics, which no ``except Exception`` catches."""

    def test_engines_open_and_list_such_paths(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name).resolve() / "dir\udfff"
        try:
            folder.mkdir()
        except (OSError, UnicodeEncodeError) as exc:
            self.skipTest(f"the file system refuses such names: {exc}")
        file = folder / "doc\ud800.sys"
        file.write_bytes(b"residue " * 1024)
        ran = False
        for name, call, expected in (
            ("rapid_collect_native", lambda m: [row[0] for row in m.list_entries([folder], 1)[0][0]], [file.name]),
            ("rapid_memscan_native", lambda m: m.ResidueReader.raw(file, 8192, 4096).pages_read, 0),
            ("rapid_extract_native", lambda m: [row[0] for row in m.list_windows_directory(folder)], [file.name]),
        ):
            try:
                module = importlib.import_module(f"rapidtriage.native.{name}")
            except ImportError:
                continue
            if name == "rapid_extract_native" and os.name != "nt":
                continue
            with self.subTest(name):
                self.assertEqual(call(module), expected)
            ran = True
        if not ran:
            self.skipTest("no Rust engine is built")


class EvidenceTextTests(unittest.TestCase):
    def test_a_stored_path_gives_back_the_original(self) -> None:
        for name in ("doc\ud800.txt", "doc%ud800.txt", "%ud800\ud800%ud800", "\ud800%ud801\udfff", "İ%ud800\udcff", "plain", "50%.txt"):
            path = f"C:\\Users\\{name}"
            self.assertEqual(stored_path(plain_text(path), path_key(path)), path)
            self.assertEqual(path_from_argument(path_argument(path)), path)

    def test_lookup_keys_differ_for_the_pair(self) -> None:
        self.assertNotEqual(*(path_key(f"C:\\a\\{name}") for name in PAIR))
        self.assertNotEqual(path_key("C:\\a\\doc\ud800.txt"), path_key("C:\\a\\doc\\ud800.txt"))

    def test_parquet_keeps_a_record_with_such_a_path(self) -> None:
        try:
            import pyarrow.parquet as pq
        except ModuleNotFoundError:
            self.skipTest("pyarrow is not installed")
        record = {"artifact_id": "a", "source": {"source_path": "C:\\doc\ud800.txt"}, "fields": {"name": "doc\ud800.txt"}}
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "r.parquet"
            write_parquet_artifacts([record], output_path=output, reject_invalid=False)
            row = pq.read_table(output).to_pylist()[0]
        self.assertEqual(row["source_path"], "C:\\doc%ud800.txt")
        self.assertEqual(json.loads(row["fields_json"]), record["fields"])


if __name__ == "__main__":
    unittest.main()
