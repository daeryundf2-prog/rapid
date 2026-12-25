"""A re-hashing import keeps the digests the run recorded for a file it can no longer read."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path

from rapidtriage.core.case_db import CaseDatabase

MD5 = "0" * 32
SHA256 = "a" * 64


def test_unreadable_evidence_file_keeps_the_recorded_hashes(tmp_path: Path) -> None:
    gone = tmp_path / "evidence" / "gone.bin"
    files = tmp_path / "files.json"
    files.write_text(
        json.dumps({"candidates": [{"path": str(gone), "size": 3, "hashes": {"md5": MD5, "sha256": SHA256}}]}),
        encoding="utf-8",
    )
    summary = {"command": "run", "root": str(tmp_path / "evidence"), "outputs": {"files": str(files)}}
    database = CaseDatabase(tmp_path / "case.db")
    database.initialize()

    database.import_run_output(summary, case_id="C-1", hash_files=True)

    with contextlib.closing(sqlite3.connect(database.path)) as connection:
        stored = connection.execute("SELECT hash_md5, hash_sha256 FROM file_record").fetchone()
        hashes = connection.execute(
            "SELECT algorithm, value FROM hash_record WHERE target_type = 'file_record' ORDER BY algorithm"
        ).fetchall()
    assert stored == (MD5, SHA256)
    assert hashes == [("md5", MD5), ("sha256", SHA256)]
