"""Same synthetic evidence through `run`, Python engines vs the default engines (Rust when built).

The synthetic Windows run fixture (EVTX, registry hives, $MFT/$J, browser SQLite, documents, ...,
and hiberfil.sys / pagefile.sys residue for the memory residue scan) is triaged twice: every native
engine pinned to ``python``, then on its default (``auto``, which picks the Rust build). Every
artifact row must be identical — values, hashes, timestamps, artifact ids and row order — apart
from the decoder-engine provenance keys the Rust run records. The NTFS and E01 extraction engines
are diffed by their own suites (test_rapid_ntfs_parity, test_e01_extract_rust_parity): the run
collector reads Python-only NTFS fields and the fixture is a folder, not an image.

A stale build (compiled from other Rust sources than the checkout's) changes nothing in the rows
either: with ``rust`` requested, the run with this checkout's builds and the run with every build
refused as stale write the Python run's rows apart from the engine keys, and why Python ran is in
the run audit (``tool_build.native_engines``) only.

Needs the Rust engines (python scripts/build-native-accel.py); skipped otherwise, and a failure
with ``RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES=1`` (CI).
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import unittest.mock
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

from rapidtriage.artifacts.windows import registry_engine
from rapidtriage.core import (
    collect_engine,
    e01_extract_engine,
    memscan,
    native_engines,
    ntfs_native,
    textdup_engine,
)
from rapidtriage.core.artifact_store import ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES
from rapidtriage.core.run import run_triage_mode
from tests.memscan_synthetic import write_case
from tests.test_rapidtriage_run import build_run_fixture

REQUIRE = os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1"
RUN_ENGINES = ("evtx", "registry", "memscan")
ENGINE_ENV_VARS = {spec.env_var for spec in native_engines.ENGINES}


def _run_engines_load() -> bool:
    return all(native_engines.load_engine(key)[0] is not None for key in RUN_ENGINES)


def run_outputs(root: Path, output_dir: Path, engine_env: dict[str, str]) -> dict[str, dict[str, object]]:
    """Per artifact output of one hacking-mode run under ``engine_env``: its JSONL rows and the
    per-type common fields factored out of them (``artifact_type_profiles``)."""
    kept = {key: value for key, value in os.environ.items() if key not in ENGINE_ENV_VARS}
    with unittest.mock.patch.dict(os.environ, {**kept, **engine_env}, clear=True):
        run_triage_mode(root, mode="hacking", output_dir=output_dir, read_only=True, overwrite=True)
    outputs: dict[str, dict[str, object]] = {}
    for path in sorted((output_dir / "artifacts").glob("*.jsonl")):
        summary = json.loads(path.with_suffix(".json").read_text(encoding="utf-8"))
        outputs[path.name] = {
            # split("\n"), not splitlines(): a value may hold U+2028 (registry fixtures do).
            "rows": [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line.strip()],
            "profiles": summary.get("artifact_type_profiles") or {},
        }
    return outputs


def without_engine_provenance(row: dict[str, object]) -> tuple[dict[str, object], dict[str, object]]:
    """(row without the engine provenance keys of its details, those keys)."""
    details = row.get("details")
    if not isinstance(details, dict):
        return row, {}
    provenance = {key: value for key, value in details.items() if key.startswith(ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES)}
    stripped = {key: value for key, value in details.items() if key not in provenance}
    return {**row, "details": stripped}, provenance


def canonical(row: dict[str, object]) -> bytes:
    """A row's JSON bytes in its own key order, to compare rows byte for byte."""
    return json.dumps(row, ensure_ascii=False).encode("utf-8")


@contextmanager
def stale_builds() -> Iterator[None]:
    """Every loader sees its build as compiled from other sources than this checkout's (stale), with
    the loaders' cached results set aside for the duration and restored after."""
    with ExitStack() as stack:
        for module in (registry_engine, e01_extract_engine, memscan):
            stack.enter_context(unittest.mock.patch.object(module, "_extension", None))
        ntfs_native.load_native_ntfs_parser.cache_clear()
        stack.callback(ntfs_native.load_native_ntfs_parser.cache_clear)
        collect_engine.load_collect_extension.cache_clear()
        stack.callback(collect_engine.load_collect_extension.cache_clear)
        textdup_engine.load_textdup_extension.cache_clear()
        stack.callback(textdup_engine.load_textdup_extension.cache_clear)
        stack.enter_context(unittest.mock.patch.object(native_engines, "checkout_source_digest", return_value="a" * 64))
        yield


@unittest.skipUnless(REQUIRE or _run_engines_load(), "Rust EVTX/registry/memscan engines not built (python scripts/build-native-accel.py)")
class RunEngineParityTests(unittest.TestCase):
    def test_default_rust_run_writes_the_rows_of_the_python_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case-root"
            build_run_fixture(root)
            write_case(root / "residue", 31, pagefile_bytes=1024 * 1024, hiberfil_pages=120, hits_per_mib=40)
            python = run_outputs(root, Path(tmp) / "python", {spec.env_var: "python" for spec in native_engines.ENGINES})
            default = run_outputs(root, Path(tmp) / "default", {})

        self.assertEqual(sorted(default), sorted(python))
        provenance_seen: set[tuple[str, str, object]] = set()
        for output, expected in python.items():
            with self.subTest(output=output):
                actual = default[output]
                self.assertEqual(list(actual["profiles"]), list(expected["profiles"]))
                pairs = [(expected["rows"], actual["rows"]), (list(expected["profiles"].values()), list(actual["profiles"].values()))]
                for python_items, default_items in pairs:
                    self.assertEqual(len(default_items), len(python_items))
                    for index, (python_item, default_item) in enumerate(zip(python_items, default_items)):
                        stripped, provenance = without_engine_provenance(default_item)
                        self.assertEqual(stripped, python_item, f"{output} item {index}")
                        self.assertEqual(without_engine_provenance(python_item)[1], {}, f"{output} item {index}")
                        provenance_seen.update((output, key, value) for key, value in provenance.items() if isinstance(value, str))
        # The default run really ran the Rust engines (the Python run recorded no engine at all).
        self.assertLessEqual(
            {
                ("rapidtriage-artifacts-eventlog.jsonl", "native_evtx_engine", "rust"),
                ("rapidtriage-artifacts-eventlog.jsonl", "native_evtx_engine_requested", "auto"),
                ("rapidtriage-artifacts-windows-registry.jsonl", "native_registry_engine", "rust"),
                ("rapidtriage-artifacts-windows-registry.jsonl", "native_registry_engine_requested", "auto"),
                # Rows other collectors decode from a hive name the engine too (Amcache, ShellBags).
                ("rapidtriage-artifacts-windows-execution.jsonl", "native_registry_engine", "rust"),
                ("rapidtriage-artifacts-windows-shellbags.jsonl", "native_registry_engine", "rust"),
                ("rapidtriage-artifacts-kakaotalk-memory.jsonl", "native_memscan_engine", "rust"),
                ("rapidtriage-artifacts-kakaotalk-memory.jsonl", "native_memscan_engine_requested", "auto"),
            },
            provenance_seen,
        )
        self.assertTrue(python["rapidtriage-artifacts-eventlog.jsonl"]["rows"])
        self.assertTrue(python["rapidtriage-artifacts-windows-registry.jsonl"]["rows"])
        self.assertGreater(len(python["rapidtriage-artifacts-kakaotalk-memory.jsonl"]["rows"]), 50)


@unittest.skipUnless(REQUIRE or _run_engines_load(), "Rust EVTX/registry/memscan engines not built (python scripts/build-native-accel.py)")
class StaleBuildRunTests(unittest.TestCase):
    def test_a_stale_build_writes_the_rows_of_a_fresh_one_and_its_notice_only_in_the_run_audit(self) -> None:
        # Also verify the collection audit when its optional build is present.
        # CI requires it. A partial local build still exercises the other engines.
        audited_engines = RUN_ENGINES
        if REQUIRE or native_engines.load_engine("collect")[0] is not None:
            audited_engines += ("collect",)
        rust = {spec.env_var: "rust" for spec in native_engines.ENGINES}
        rust["RAPIDTRIAGE_COLLECTION_INDEX"] = "1"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case-root"
            build_run_fixture(root)
            write_case(root / "residue", 31, pagefile_bytes=1024 * 1024, hiberfil_pages=120, hits_per_mib=40)
            fresh = run_outputs(root, Path(tmp) / "fresh", rust)
            with stale_builds():
                stale = run_outputs(root, Path(tmp) / "stale", rust)
            python = run_outputs(root, Path(tmp) / "python", {spec.env_var: "python" for spec in native_engines.ENGINES})
            audits = {name: json.loads((Path(tmp) / name / "rapidtriage-run-audit.json").read_text(encoding="utf-8")) for name in ("fresh", "stale")}
            # Every file of the stale run but its audit: nothing says the build was stale.
            stale_dir = Path(tmp) / "stale"
            stale_files = [path for path in stale_dir.rglob("*") if path.is_file() and path.name != "rapidtriage-run-audit.json"]
            stale_bytes = {str(path.relative_to(stale_dir)): path.read_bytes() for path in stale_files}

        self.assertEqual(sorted(fresh), sorted(python))
        self.assertEqual(sorted(stale), sorted(python))
        # (run, output, engine key) -> {(engine used, engine requested)} on the rows of that output.
        engines_seen: dict[tuple[str, str, str], set[tuple[object, object]]] = {}
        for output, expected in python.items():
            with self.subTest(output=output):
                for name, run in (("fresh", fresh), ("stale", stale)):
                    actual = run[output]
                    self.assertEqual(list(actual["profiles"]), list(expected["profiles"]), name)
                    pairs = [(expected["rows"], actual["rows"]), (list(expected["profiles"].values()), list(actual["profiles"].values()))]
                    for python_items, items in pairs:
                        stripped = [without_engine_provenance(item) for item in items]
                        self.assertEqual([canonical(item) for item, _ in stripped], [canonical(item) for item in python_items], f"{name} {output}")
                        for _, provenance in stripped:
                            self.assertFalse([key for key in provenance if key.endswith("_notice_ko")], f"{name} {output}")
                            for key in ("native_evtx_engine", "native_registry_engine", "native_memscan_engine"):
                                if key in provenance:
                                    engines_seen.setdefault((name, output, key), set()).add((provenance[key], provenance.get(f"{key}_requested")))
        # Both runs requested Rust; the fresh one ran it, the stale one fell back to Python, per collector.
        for output, key in (
            ("rapidtriage-artifacts-eventlog.jsonl", "native_evtx_engine"),
            ("rapidtriage-artifacts-windows-registry.jsonl", "native_registry_engine"),
            ("rapidtriage-artifacts-windows-execution.jsonl", "native_registry_engine"),
            ("rapidtriage-artifacts-windows-shellbags.jsonl", "native_registry_engine"),
        ):
            for name in ("fresh", "stale"):
                self.assertIn((name, output, key), engines_seen)
        # The residue scan's rows name only the Rust engine: Python rows carry no engine keys.
        residue = ("rapidtriage-artifacts-kakaotalk-memory.jsonl", "native_memscan_engine")
        self.assertIn(("fresh", *residue), engines_seen)
        self.assertNotIn(("stale", *residue), engines_seen)
        for (name, output, key), pairs in engines_seen.items():
            self.assertEqual(pairs, {("rust" if name == "fresh" else "python", "rust")}, f"{name} {output} {key}")
        for path_name, data in stale_bytes.items():
            self.assertNotIn(b"stale-build", data, path_name)
            self.assertNotIn("다시 빌드".encode(), data, path_name)

        for name, audit in audits.items():
            entries = {entry["engine"]: entry for entry in audit["provenance"]["options"]["tool_build"]["native_engines"]}
            for key in audited_engines:
                with self.subTest(audit=name, engine=key):
                    entry = entries[key]
                    if name == "fresh":
                        self.assertEqual((entry["requested"], entry["selected"], entry["fallback_reason"]), ("rust", "rust", ""))
                    else:
                        self.assertEqual((entry["requested"], entry["selected"]), ("rust", "python"))
                        self.assertTrue(str(entry["fallback_reason"]).startswith(f"stale-build: {entry['crate']} "), entry["fallback_reason"])
                        self.assertIn(native_engines.STALE_BUILD_REMEDY, str(entry["fallback_reason"]))


if __name__ == "__main__":
    unittest.main()
