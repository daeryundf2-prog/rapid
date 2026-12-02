"""Which engine read the registry hive is recorded on every row decoded from it, and the run audit
names the engine (and loaded build) of each native-accelerated parser.

Build independent: the registry engine is requested as ``rust`` while the extension is reported
missing, so every hive is read by the Python engine (the provenance path a Rust read takes too;
tests/test_native_engines_parity.py checks the rows of a real Rust run and of a stale build). Why
Rust was not used is in the run audit only: the rows are the Python run's apart from the engine keys.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import unittest.mock
from datetime import datetime, timezone
from pathlib import Path

from rapidtriage.artifacts.windows import registry_engine
from rapidtriage.core import native_engines
from rapidtriage.core.run import run_triage_mode
from tests.test_native_engines_parity import canonical, without_engine_provenance
from tests.test_registry_rust_differential import build_evidence_tree, write
from tests.windows_artifact_fixtures import build_minimal_userassist_registry_hive

ENGINE_ENV_VARS = {spec.env_var for spec in native_engines.ENGINES}
# Outputs of the collectors that read hives besides registry-hive, and their rows decoded from one.
HIVE_ROW_TYPES = {
    "rapidtriage-artifacts-windows-shellbags.jsonl": {"shellbag-entry", "shellbag-hive-summary"},
    "rapidtriage-artifacts-windows-execution.jsonl": {
        "amcache-hive",
        "amcache-schema-row",
        "bam-schema-entry",
        "shimcache-schema-entry",
        "userassist-schema-entry",
    },
    "rapidtriage-artifacts-windows-os-account.jsonl": {"windows-sam-account", "windows-sam-group"},
    "rapidtriage-artifacts-media-player.jsonl": {"media-player-recent"},
}


def run_rows(root: Path, output_dir: Path, engine_env: dict[str, str]) -> tuple[dict[str, list[dict[str, object]]], dict[str, object]]:
    """Rows of one hacking run per output (details merged with the per-type common fields that the
    writer factors out into ``artifact_type_profiles``), and the run audit."""
    kept = {key: value for key, value in os.environ.items() if key not in ENGINE_ENV_VARS}
    with unittest.mock.patch.dict(os.environ, {**kept, **engine_env}, clear=True):
        run_triage_mode(root, mode="hacking", output_dir=output_dir, read_only=True, overwrite=True)
    outputs: dict[str, list[dict[str, object]]] = {}
    for path in sorted((output_dir / "artifacts").glob("*.jsonl")):
        profiles = json.loads(path.with_suffix(".json").read_text(encoding="utf-8")).get("artifact_type_profiles") or {}
        rows = []
        for line in path.read_text(encoding="utf-8").split("\n"):  # not splitlines(): U+2028 in values
            if line.strip():
                row = json.loads(line)
                common = (profiles.get(row.get("artifact_type")) or {}).get("details") or {}
                rows.append({**row, "details": {**common, **(row.get("details") or {})}})
        outputs[path.name] = rows
    audit = json.loads((output_dir / "rapidtriage-run-audit.json").read_text(encoding="utf-8"))
    return outputs, audit


class RegistryEngineProvenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        native_engines.warn_auto_fallback.cache_clear()
        self.addCleanup(native_engines.warn_auto_fallback.cache_clear)

    def test_rows_decoded_from_a_hive_name_the_engine_that_read_it(self) -> None:
        missing = unittest.mock.patch.object(registry_engine, "load_registry_extension", return_value=(None, "test-missing"))
        with tempfile.TemporaryDirectory() as tmp:
            outputs: dict[str, list[dict[str, object]]] = {}
            for variant in (0, 1):
                root = Path(tmp) / f"case-{variant}"
                build_evidence_tree(root, variant)
                if variant:
                    write(root, "Users/dave/NTUSER.DAT", build_minimal_userassist_registry_hive(datetime(2024, 5, 1, tzinfo=timezone.utc)))
                with missing:
                    rows, audit = run_rows(root, Path(tmp) / f"rust-{variant}", {"RAPIDTRIAGE_REGISTRY_ENGINE": "rust"})
                for name, items in rows.items():
                    outputs.setdefault(name, []).extend(items)
                python_rows, _ = run_rows(root, Path(tmp) / f"python-{variant}", {"RAPIDTRIAGE_REGISTRY_ENGINE": "python"})
                for name in HIVE_ROW_TYPES:
                    for row in python_rows.get(name, []):
                        # Python as requested: no provenance keys, the rows of before.
                        self.assertNotIn("native_registry_engine", row["details"], f"{name} {row['artifact_type']}")
                # Same evidence and code: the fallback run writes the Python run's rows byte for byte apart
                # from the engine keys, and the reason Rust was not used is in the run audit only.
                self.assertEqual(sorted(rows), sorted(python_rows))
                for name, items in rows.items():
                    self.assertEqual(
                        [canonical(without_engine_provenance(row)[0]) for row in items],
                        [canonical(row) for row in python_rows[name]],
                        name,
                    )
                artifact_text = "".join(path.read_text(encoding="utf-8") for path in (Path(tmp) / f"rust-{variant}" / "artifacts").iterdir())
                self.assertNotIn("test-missing", artifact_text)
                self.assertNotIn("_notice_ko", artifact_text)
                registry = next(entry for entry in audit["provenance"]["options"]["tool_build"]["native_engines"] if entry["engine"] == "registry")
                self.assertEqual((registry["requested"], registry["active"], registry["fallback_reason"]), ("rust", "python", "test-missing"))
                self.assertEqual((registry["requested"], registry["selected"], registry["fallback_reason"]), ("rust", "python", "test-missing"))

        for name, types in HIVE_ROW_TYPES.items():
            with self.subTest(output=name):
                hive_rows = [row for row in outputs.get(name, []) if row["artifact_type"] in types]
                self.assertEqual({row["artifact_type"] for row in hive_rows}, types)
                for row in hive_rows:
                    details = row["details"]
                    self.assertEqual(
                        (details.get("native_registry_engine"), details.get("native_registry_engine_requested")),
                        ("python", "rust"),
                        f"{name} {row['artifact_type']}",
                    )
                    self.assertNotIn("native_registry_engine_notice_ko", details)

    def test_run_audit_names_each_engine_and_its_build(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "case"
            build_evidence_tree(root, 1)
            _, audit = run_rows(root, Path(tmp) / "python", {var: "python" for var in ENGINE_ENV_VARS})
            _, default_audit = run_rows(root, Path(tmp) / "default", {})
            _, auto_audit = run_rows(root, Path(tmp) / "auto", {"RAPIDTRIAGE_COLLECTION_INDEX": "1", "RAPIDTRIAGE_COLLECT_ENGINE": "auto"})

        engines = {entry["engine"]: entry for entry in audit["provenance"]["options"]["tool_build"]["native_engines"]}
        self.assertEqual(set(engines), {spec.key for spec in native_engines.ENGINES})
        for key, entry in engines.items():
            self.assertEqual((entry["requested"], entry["selected"]), ("python", "python"), key)
            self.assertEqual((entry["requested"], entry["active"]), ("python", "python"), key)
        defaults = {row["engine"]: row for row in default_audit["provenance"]["options"]["tool_build"]["native_engines"]}
        auto = auto_audit["provenance"]["options"]["tool_build"]["native_engines"]
        self.assertEqual(set(defaults), {row["engine"] for row in auto})
        self.assertEqual((defaults["collect"]["requested"], defaults["collect"]["active"]), ("python", "python"))
        for entry in auto:
            if entry["engine"] != "collect":
                self.assertEqual(defaults[entry["engine"]], entry)
            with self.subTest(engine=entry["engine"]):
                self.assertEqual(entry["requested"], "auto")
                self.assertEqual(entry["active"], entry["selected"])
                if entry["loaded"]:
                    # The loaded build is identified by its bytes and the sources it was built from.
                    self.assertEqual(len(str(entry["sha256"])), 64)
                    self.assertTrue(entry["source_digest"] or native_engines.checkout_source_digest(str(entry["crate"])) is None)
                    self.assertEqual(entry["selected"], "python" if entry["engine"] == "ntfs" else "rust")
                else:
                    self.assertEqual((entry["selected"], entry["sha256"]), ("python", None))
                    self.assertTrue(entry["fallback_reason"])


if __name__ == "__main__":
    unittest.main()
