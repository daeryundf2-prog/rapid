"""ESE row, diagnostic and consumer parity on synthetic databases.

Run `python -m tests.test_ese_rust_parity` for all 423 study cases.
"""

from __future__ import annotations

import hashlib
import os
import random
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from rapidtriage.artifacts.windows import ese_engine, ese_native
from rapidtriage.artifacts.windows.ese_native import EseDatabase
from rapidtriage.core.artifacts import run_artifact_collection
from tests.ese_study_fixture import build_rich_database, mutate
from tests.test_ese_default_and_record_containment import srum_like_database


def snapshot(blob, engine):
    """Include dictionary order, exception position, per-table diagnostics and exact float repr."""
    with patch.dict(os.environ, {ese_engine.ENGINE_ENV: engine}):
        out = []
        row_count = 0
        try:
            db = EseDatabase(blob)
            out.append((db.page_size, db.page_count, db.format_major, db.format_minor, db.errors, db.limitations))
            for table in db.tables:
                out.append((table.name, table.root_page, table.lv_root_page, table.catalog_incomplete,
                            [tuple(getattr(c, key) for key in c.__slots__) for c in table.columns]))
                for node, row, markers in db.iter_table_rows(table):
                    out.append(repr((node.page_num, node.tag_num, node.record_file_offset, node.deleted,
                                     list(row.items()), markers, row.unreadable_values)))
                    row_count += 1
                out.append((db.pages_read_count, db.page_failure_locations(), db.record_failure_locations()))
            out.append((db.catalog_anomalies, db.page_failures, db.record_failures))
        except Exception as exc:
            out.append((row_count, type(exc), str(exc)))
        return row_count, out


def corpus():
    rng = random.Random(1)
    for seed in range(10):
        page_size = (4096, 8192, 16384, 32768, 4096)[seed % 5]
        blob = build_rich_database(seed, page_size=page_size, rows=300, dirty=seed % 7 == 3)
        yield f"clean/{seed}", blob
        yield f"default/{seed}", build_rich_database(seed, page_size=page_size, rows=60, defaults=True)
        for index in range(40):
            edits = rng.choice((1, 2, 4, 16, 64))
            yield f"mutant/{seed}/{index}", mutate(blob, rng, page_size=page_size, edits=edits)
    for size in (0, 300, 12288):
        yield f"degenerate/{size}", bytes(size)


class EseSelectionTests(unittest.TestCase):
    def test_python_selection_never_imports_extension(self):
        with patch.dict(os.environ, {ese_engine.ENGINE_ENV: "python"}), patch.object(
            ese_engine, "load_ese_extension", side_effect=AssertionError
        ):
            self.assertIsNone(ese_engine.load_ese_decoder())

    def test_kernel_failure_discards_partial_values_and_retries_record(self):
        def failed(row, *_args):
            row["uncommitted"] = 99
            raise RuntimeError("synthetic decoder failure")

        module = Mock()
        module.RecordDecoder.return_value.decode_into.side_effect = failed
        blob = srum_like_database(defaults=True, corrupt=True)
        expected = snapshot(blob, "python")
        with patch.object(ese_engine, "load_ese_extension", return_value=(module, "")):
            self.assertEqual(snapshot(blob, "rust"), expected)
        self.assertEqual(module.RecordDecoder.return_value.decode_into.call_count, 1)

    def test_unavailable_requested_build_uses_reference(self):
        with patch.dict(os.environ, {ese_engine.ENGINE_ENV: "rust"}), patch.object(
            ese_engine, "load_ese_extension", return_value=(None, "abi-mismatch")
        ), self.assertLogs("rapidtriage.core.native_engines", level="WARNING") as logs:
            self.assertIsNone(ese_engine.load_ese_decoder())
        self.assertIn("abi-mismatch", logs.output[0])


class EseParityTests(unittest.TestCase):
    def setUp(self):
        module, problem = ese_engine.load_ese_extension()
        if module is None:
            if os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                self.fail(problem)
            self.skipTest(problem)

    def test_rich_records_defaults_and_corruption(self):
        for blob in (build_rich_database(2, rows=12, page_size=16384, defaults=True),
                     srum_like_database(defaults=True, corrupt=True)):
            reference = snapshot(blob, "python")
            self.assertGreater(reference[0], 0)
            self.assertEqual(snapshot(blob, "rust"), reference)

    def test_ordinary_rows_decode_without_reference_record(self):
        with patch.dict(os.environ, {ese_engine.ENGINE_ENV: "rust"}):
            db = EseDatabase(srum_like_database(defaults=True, corrupt=False))
            with patch.object(ese_native, "EseRecordData", side_effect=AssertionError("reference record")):
                rows = [row for _, row, _ in db.iter_table_rows(db.tables[0])]
        self.assertEqual([row["AutoIncId"] for row in rows], [1, 2, 3])
        self.assertEqual(rows[1]["Counter"], 7)

    def test_execution_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "tree"
            path = root / "Windows/System32/sru/SRUDB.dat"
            path.parent.mkdir(parents=True)
            path.write_bytes(srum_like_database(defaults=True, corrupt=True))
            digests = []
            for engine in ("python", "rust"):
                records = Path(tmp) / f"{engine}.jsonl"
                with patch.dict(os.environ, {ese_engine.ENGINE_ENV: engine}):
                    payload = run_artifact_collection(root, kind="windows-execution", use_cache=False, records_path=records)
                self.assertEqual(payload["summary"]["collection_status"], "completed")
                self.assertGreater(payload["record_count"], 0)
                digests.append(hashlib.sha256(records.read_bytes()).digest())
            self.assertEqual(*digests)


if __name__ == "__main__":
    module, problem = ese_engine.load_ese_extension()
    if module is None:
        raise SystemExit(problem)
    cases = rows = 0
    elapsed = {"python": 0.0, "rust": 0.0}
    for label, blob in corpus():
        results = {}
        for engine in elapsed:
            start = time.process_time()
            results[engine] = snapshot(blob, engine)
            elapsed[engine] += time.process_time() - start
        if results["rust"] != results["python"]:
            raise SystemExit(f"parity mismatch in {label}")
        cases += 1
        rows += results["python"][0]
    print(f"{cases} cases, {rows} rows, zero mismatches. Snapshot CPU seconds {elapsed}")
