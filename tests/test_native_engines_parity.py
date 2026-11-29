"""Same synthetic evidence through `run`, Python engines vs the default engines (Rust when built).

The synthetic Windows run fixture (EVTX, registry hives, $MFT/$J, browser SQLite, documents, ...)
is triaged twice: every native engine pinned to ``python``, then on its default (``auto``, which
picks the Rust build). Every artifact row must be identical — values, hashes, timestamps,
artifact ids and row order — apart from the decoder-engine provenance keys the Rust run records.
The NTFS and E01 extraction engines are diffed by their own suites (test_rapid_ntfs_parity,
test_e01_extract_rust_parity): the run collector reads Python-only NTFS fields and the fixture is a
folder, not an image.

Needs the Rust engines (python scripts/build-native-accel.py); skipped otherwise, and a failure
with ``RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES=1`` (CI).
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import unittest.mock
from pathlib import Path

from rapidtriage.core import native_engines
from rapidtriage.core.artifact_store import ARTIFACT_ID_ENGINE_PROVENANCE_PREFIXES
from rapidtriage.core.run import run_triage_mode
from tests.test_rapidtriage_run import build_run_fixture

REQUIRE = os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1"
RUN_ENGINES = ("evtx", "registry")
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


@unittest.skipUnless(REQUIRE or _run_engines_load(), "Rust EVTX/registry engines not built (python scripts/build-native-accel.py)")
class RunEngineParityTests(unittest.TestCase):
    def test_default_rust_run_writes_the_rows_of_the_python_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case-root"
            build_run_fixture(root)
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
            },
            provenance_seen,
        )
        self.assertTrue(python["rapidtriage-artifacts-eventlog.jsonl"]["rows"])
        self.assertTrue(python["rapidtriage-artifacts-windows-registry.jsonl"]["rows"])


if __name__ == "__main__":
    unittest.main()
