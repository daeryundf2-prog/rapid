"""Collection index parity through the run, including ordered exports and SQLite bytes."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import shutil
import tempfile
import time
import unittest
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.core import files, hash_cache, run
from rapidtriage.core.native_engines import (
    ENGINES,
    engine_statuses,
    package_source_identity,
)

FIXTURES = Path(__file__).parent / "fixtures"
EPOCH = 1781524800


class FixedDatetime(dt.datetime):
    @classmethod
    def now(cls, tz=None):
        return cls.fromtimestamp(EPOCH, tz)


def file_digest(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_case(root: Path, output: Path, engine: str, mode: str = "fraud", *, cross_revision: bool = False):
    # Fix external telemetry inputs at their sources. Output row fields,
    # ordering, hashes and timestamps derived from evidence are left intact.
    env = {spec.env_var: "python" for spec in ENGINES}
    env["RAPIDTRIAGE_COLLECT_ENGINE"] = engine if engine in ("python", "rust") else "python"
    env["RAPIDTRIAGE_COLLECTION_INDEX"] = "1" if engine in ("python", "rust") else "0"
    fixed_timers = SimpleNamespace(monotonic=lambda: 1.0, perf_counter=lambda: 1.0, time=lambda: EPOCH)
    scan_calls = set()
    with ExitStack() as stack:
        stack.enter_context(patch.dict(os.environ, env))
        if engine in ("python", "rust"):
            from rapidtriage.core import collect_engine, collection_index

            backend = collect_engine.selected_module() if engine == "rust" else collection_index.index
            if backend is None:
                raise AssertionError("Rust collection pass fell back to Python")
            operations = ("list_entries", "scan_files") if engine == "rust" else ("_list_dir", "_scan_file")

            def trace(name):
                function = getattr(backend, name)

                def call(*args):
                    scan_calls.add(name)
                    return function(*args)

                return call

            for name in operations:
                stack.enter_context(patch.object(backend, name, trace(name)))
        stack.enter_context(patch.object(dt, "datetime", FixedDatetime))
        stack.enter_context(patch.object(time, "time", lambda: float(EPOCH)))
        stack.enter_context(patch.object(time, "perf_counter", lambda: 1.0))
        for module in ("derived.stage", "derived.engine", "triage_rules.stage", "triage_rules.engine"):
            stack.enter_context(patch(f"rapidtriage.core.{module}.time", fixed_timers))
        for module in ("memory", "summary.large_data_profiles"):
            stack.enter_context(patch(f"rapidtriage.core.run.{module}.current_memory_rss_bytes", lambda: 4096))
        stack.enter_context(patch("rapidtriage.core.run.plan.owner.boot_id", lambda: 1))
        stack.enter_context(patch.object(hash_cache, "_HASH_CACHE_SESSION_SEQUENCE", 0))
        for name in ("_HASH_CACHE", "_HASH_CACHE_PATH_INDEX"):
            stack.enter_context(patch.dict(getattr(hash_cache, name), clear=True))
        stack.enter_context(patch.dict(hash_cache._HASH_CACHE_STATS))
        stack.enter_context(patch.object(hash_cache, "_HASH_CACHE_EVENTS", []))
        stack.enter_context(patch.object(hash_cache, "_HASH_CACHE_SESSION_ID", ""))
        hash_cache.reset_hash_cache()
        stack.enter_context(patch.object(run.artifact_collection, "artifact_scheduler_workers", lambda _kinds: 1))
        run.run_triage_mode(root, mode=mode, output_dir=output, read_only=True, overwrite=True)
        expected_statuses = engine_statuses() if cross_revision else None
        if engine in ("python", "rust") and scan_calls != set(operations):
            raise AssertionError(f"collection did not run both {engine} index operations: {scan_calls}")

    output_hashes = {
        path.relative_to(output).as_posix(): file_digest(path)
        for path in output.rglob("*") if path.is_file()
    }
    audit_name = "rapidtriage-run-audit.json"
    audit = json.loads((output / audit_name).read_bytes())
    # A real write produces a new host mtime for each output. Verify it
    # against the file before comparing the remainder of its integrity record.
    for entry in audit["integrity"]["generated_outputs"]:
        path = Path(entry["path"])
        expected = dt.datetime.fromtimestamp(path.stat().st_mtime, tz=dt.timezone.utc).isoformat()
        if entry.pop("modified_at") != expected:
            raise AssertionError(f"incorrect audit mtime for {path.name}")
    build = audit["provenance"]["options"]["tool_build"]
    statuses = build["native_engines"]
    if cross_revision and statuses != expected_statuses:
        raise AssertionError("audit engine provenance differs from the builds used by this checkout")
    if engine == "original":
        if any(item["engine"] == "collect" for item in statuses):
            raise AssertionError("baseline checkout already contains the collection index")
    else:
        status = next(item for item in statuses if item["engine"] == "collect")
        if status["active"] != ("rust" if engine == "rust" else "python"):
            raise AssertionError(status)
        if engine == "python" and status["fallback_reason"] != "RAPIDTRIAGE_COLLECT_ENGINE=python":
            raise AssertionError(f"expected the indexed Python engine: {status}")
        statuses.remove(status)
    if cross_revision:
        # Different checkouts report their own source digest and installed builds.
        for key in ("package_source_sha256", "package_source_file_count"):
            if build.pop(key) != package_source_identity()[key]:
                raise AssertionError(f"incorrect tool build {key}")
        for status in statuses:
            for key in ("loaded", "version", "abi_version", "source_digest", "path", "sha256"):
                status.pop(key)
        name = "rapidtriage-run-progress.json"
        progress = json.loads((output / name).read_bytes())
        if progress["_owner"].pop("pid") != os.getpid():
            raise AssertionError("incorrect progress owner")
        output_hashes[name] = hashlib.sha256(json.dumps(progress).encode()).hexdigest()
    output_hashes[audit_name] = hashlib.sha256(json.dumps(audit, ensure_ascii=False).encode()).hexdigest()
    if not (output / "rapidtriage-case.db").is_file() or not any(
        path.stat().st_size for path in (output / "artifacts").glob("*.jsonl")
    ):
        raise AssertionError("run did not produce a case DB and artifact rows")
    return output_hashes


class CollectionParityTests(unittest.TestCase):
    def _assert_atime_untouched_or_updated_during(
        self, root: Path, future_ns: int, *, read_started_ns: int, read_finished_ns: int
    ) -> None:
        # WHY: some Windows configurations still update last-access-time on read (N22 evidence: a
        # Korean Windows QA machine's NtfsDisableLastAccessUpdate differed from this checkout's
        # default); such an update lands within the read's own wall-clock window, so it is told
        # apart from a real rewrite only by checking it lands there, not by requiring the
        # artificial future stamp to survive untouched.
        for path in root.rglob("*"):
            if not path.is_file():
                continue
            atime = path.stat().st_atime_ns
            if atime == future_ns:
                continue
            self.assertTrue(
                read_started_ns <= atime <= read_finished_ns,
                f"{path}: atime {atime} is neither the stamped future value nor within the read window"
                f" [{read_started_ns}, {read_finished_ns}]",
            )

    def compare_run(self, engine):
        # On macOS the desktop indexer can mmap new fixture files even when
        # this test is idle, changing their source atimes between the two runs.
        with tempfile.TemporaryDirectory(prefix=".collect-", suffix=".noindex") as tmp:
            work = Path(tmp).resolve()
            root = work / "evidence"
            shutil.copytree(FIXTURES, root)
            (root / "duplicate.zip").write_bytes(b"%PDF-synthetic")
            (root / "other.zip").write_bytes(b"%PDF-synthetic")
            # Start both scans with the same stable source atimes. A warm read
            # alone can schedule a delayed atime update on APFS.
            future_ns = time.time_ns() + 366 * 86400 * 10**9
            for path in root.rglob("*"):
                if path.is_file():
                    os.utime(path, ns=(future_ns, path.stat().st_mtime_ns))
            output = work / "run"
            read_started_ns = time.time_ns()
            expected = run_case(root, output, "legacy")
            shutil.rmtree(output)
            actual = run_case(root, output, engine)
            # WHY: one stamp and one tolerant check spanning both runs (N22 evidence: re-stamping
            # between runs perturbed the sqlite FTS optimization output); never touch the files again.
            self._assert_atime_untouched_or_updated_during(
                root, future_ns, read_started_ns=read_started_ns, read_finished_ns=time.time_ns()
            )
            self.assertEqual(expected.keys(), actual.keys())
            for name in expected:
                with self.subTest(engine=engine, output=name):
                    self.assertEqual(expected[name], actual[name])

    def test_indexed_python_run_matches_original(self):
        self.compare_run("python")

    def test_rust_run_matches_original(self):
        from rapidtriage.core import collect_engine

        with patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1", "RAPIDTRIAGE_COLLECT_ENGINE": "rust"}):
            if collect_engine.selected_module() is None and os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") != "1":
                self.skipTest("rapid-collect not built")
        self.compare_run("rust")

    def test_one_open_per_regular_file_and_shared_disk_spool(self):
        from rapidtriage.core import collection_index

        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve() / "tree"
            root.mkdir()
            files_by_path = {root / "a.bin": b"abc", root / "b.bin": b"abc", root / "empty": b""}
            for path, data in files_by_path.items():
                path.write_bytes(data)
            stack.enter_context(patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1", "RAPIDTRIAGE_COLLECT_ENGINE": "python"}))
            stack.enter_context(patch.object(collection_index.index, "MEMORY_HEAD_LIMIT", 1))
            opened = Counter()
            original = collection_index._open_nofollow

            def track(path, flags):
                if Path(path) in files_by_path:
                    self.assertEqual(flags & (os.O_WRONLY | os.O_RDWR), os.O_RDONLY)
                    opened[Path(path)] += 1
                return original(path, flags)

            stack.enter_context(patch.object(collection_index.checked_read, "_open_nofollow", track))
            files.enable_evidence_path_cache(root)
            stack.callback(files.disable_evidence_path_cache)
            for path, data in files_by_path.items():
                self.assertEqual(collection_index.read_head(path, 4096), data)
                self.assertEqual(collection_index.read_head(path, 1), data[:1])
                hashes = collection_index.indexed_hashes(path, path.stat())
                self.assertEqual(hashes["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(opened, dict.fromkeys(files_by_path, 1))

    def test_system_temp_inside_evidence(self):
        from rapidtriage.core import collection_index

        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp).resolve()
            stack.enter_context(patch.dict(os.environ, {"RAPIDTRIAGE_COLLECTION_INDEX": "1"}))
            path = root / "only-file"
            path.write_bytes(b"header")
            stack.enter_context(patch.object(collection_index.index, "MEMORY_HEAD_LIMIT", 1))
            stack.enter_context(patch.object(tempfile, "tempdir", str(root)))
            original = tempfile.TemporaryFile

            def checked_tempfile(*args, **kwargs):
                target = Path(kwargs.get("dir") or tempfile.gettempdir()).resolve()
                self.assertFalse(target.is_relative_to(root), "tempfile inside evidence")
                return original(*args, **kwargs)

            stack.enter_context(patch.object(tempfile, "TemporaryFile", checked_tempfile))
            files.enable_evidence_path_cache(root)
            stack.callback(files.disable_evidence_path_cache)
            self.assertEqual(collection_index.read_head(path, 4), b"head")
            self.assertEqual(list(root.iterdir()), [path])
