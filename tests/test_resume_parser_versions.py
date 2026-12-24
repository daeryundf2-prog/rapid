"""``--resume`` collects the rows of a corrected parser again, for every collector and without a list to maintain."""

from __future__ import annotations

import ast
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import artifact_collectors
from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.run import RUN_PROFILES, run_stage_reuse_bindings, run_triage_mode
from rapidtriage.core.run import parser_versions as versions_module
from rapidtriage.core.run.parser_versions import parser_versions
from tests.windows_artifact_fixtures import build_windows_artifact_fixture

PACKAGE_DIR = Path(versions_module.__file__).resolve().parents[2]


def bindings(kinds: list[str]) -> dict[str, dict[str, str]]:
    return run_stage_reuse_bindings(
        evidence_identity={"source_path": "fixture"}, input_fingerprint="same", mode="fraud", input_kind="windows",
        artifact_kinds=kinds, max_file_count=0, rule_set=None, collector_options=None, known_good={}, extract={},
    )


def module_name(path: Path) -> str:
    return ".".join(("rapidtriage", *path.relative_to(PACKAGE_DIR).with_suffix("").parts)).removesuffix(".__init__")


class ParserVersionReuseTests(unittest.TestCase):
    def test_every_collector_has_a_version_in_its_key(self) -> None:
        kinds = list(artifact_collectors())
        versions = parser_versions(kinds)
        self.assertEqual(sorted(versions), sorted(kinds))
        self.assertEqual([kind for kind in kinds if not versions[kind]], [])
        self.assertEqual(parser_versions(["not-a-collector"]), {})

    def test_every_declared_parser_version_is_followed(self) -> None:
        """The declarations are found here by the syntax tree, not by the way the key finds them."""
        followed = {name for declared in parser_versions(artifact_collectors()).values() for name in declared}
        missing = []
        for path in sorted((PACKAGE_DIR / "artifacts").rglob("*.py")):
            module = module_name(path)
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                    names = [target.id for target in node.targets if isinstance(target, ast.Name)]
                    missing += [f"{module}.{name}" for name in names if name.endswith("PARSER_VERSION") and f"{module}.{name}" not in followed]
                literals = []
                if isinstance(node, ast.Dict):
                    literals = [value for key, value in zip(node.keys, node.values) if isinstance(key, ast.Constant) and key.value == "parser_version"]
                elif isinstance(node, ast.keyword) and node.arg == "parser_version":
                    literals = [node.value]
                if any(isinstance(value, ast.Constant) and value.value for value in literals) and f"{module}:parser_version" not in followed:
                    missing.append(f"{module}:parser_version")
        self.assertEqual(missing, [])

    def test_imports_are_read_as_python_reads_them(self) -> None:
        for path in sorted(PACKAGE_DIR.rglob("*.py")):
            module = module_name(path)
            package = module if path.name == "__init__.py" else module.rpartition(".")[0]
            expected = set()
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Import):
                    expected.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    base = importlib.util.resolve_name("." * node.level + (node.module or ""), package) if node.level else str(node.module)
                    expected.update((base, *(f"{base}.{alias.name}" for alias in node.names)))
            expected = {
                name for name in expected
                if name.startswith(("rapidtriage.artifacts.", "rapidtriage.core.")) and versions_module._module_file(name)
            }
            self.assertLessEqual(expected, versions_module._imports(module), module)

    def test_a_new_parser_version_invalidates_its_collector_and_what_reads_it(self) -> None:
        kinds = ["eventlog", "windows-execution", "windows-prefetch", "windows-remote-access", "kakaotalk-windows", "p2p"]
        current = bindings(kinds)
        for constant, collectors in (
            ("artifacts.windows.eventlog.constants.PARSER_VERSION", {"eventlog"}),
            ("artifacts.windows.pca.PCA_PARSER_VERSION", {"windows-execution", "windows-remote-access", "kakaotalk-windows"}),
            ("artifacts.windows.prefetch.constants.PARSER_VERSION", {"windows-prefetch", "windows-remote-access"}),
            ("artifacts.kakaotalk_messages.PARSER_VERSION", {"kakaotalk-windows"}),
            ("core.kakaotalk.KAKAOTALK_DECRYPT_VERSION", {"kakaotalk-windows"}),
        ):
            with self.subTest(constant=constant), mock.patch(f"rapidtriage.{constant}", "older"):
                older = bindings(kinds)
                self.assertEqual(
                    {stage for stage in current if current[stage] != older[stage]},
                    {*(f"artifacts-{kind}" for kind in collectors), "manifest", "timeline", "indicators"},
                )

    def test_rows_carry_only_versions_of_the_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_windows_artifact_fixture(root)
            collectors = {kind: item for kind, item in artifact_collectors().items() if item.target_platform == "windows"}
            versions = parser_versions(collectors)
            seen = 0
            for kind, collector in collectors.items():
                known = {part for value in versions[kind].values() for part in value.split()}
                for row in collector.collect(root):
                    version = row.details.get("parser_version")
                    if version:
                        seen += 1
                        self.assertIn(version, known, (kind, row.artifact_type))
        self.assertGreater(seen, 100)

    def test_a_changed_plugin_file_is_a_new_version(self) -> None:
        source = (
            "class P:\n    name = 'sample'\n    collector_kind = 'sample-plugin'\n"
            "    def supported(self): return True\n    def collect(self, root): return []\n"
        )
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", {"RAPIDTRIAGE_PLUGIN_DIRS": tmp}):
            plugin = Path(tmp) / "sample_provider.py"
            plugin.write_text(source, encoding="utf-8")
            first = parser_versions(["sample-plugin"])
            self.assertEqual(parser_versions(["sample-plugin"]), first)
            plugin.write_text(source + "# corrected\n", encoding="utf-8")
            self.assertNotEqual(parser_versions(["sample-plugin"]), first)

    def test_resume_replaces_the_rows_of_an_older_parser(self) -> None:
        skip = [kind for kind in RUN_PROFILES["seizure"].artifacts_kinds if kind not in ("windows-execution", "windows-shellbags")]
        with tempfile.TemporaryDirectory() as tmp:
            root, output = Path(tmp) / "source", Path(tmp) / "out"
            log = root / "Windows/appcompat/pca/PcaGeneralDb0.txt"
            log.parent.mkdir(parents=True)
            log.write_text("2024-05-29 06:11:11.123|0|c:\\setup.exe||||| Installer failed\n", encoding="utf-8")

            def run(resume: bool) -> tuple[list[str], list[str]]:
                result = run_triage_mode(root, mode="seizure", output_dir=output, resume=resume, case_db=False, skip_tasks=skip)
                path = Path(result["outputs"]["artifacts_windows-execution"])
                rows = iter_payload_records(json.loads(path.read_text(encoding="utf-8")), payload_path=path)
                labels = [row["details"]["record_type_label"] for row in rows if row["artifact_type"] == "execution-pca"]
                return labels, [name for name in result["safety"]["reused_outputs"] if name.startswith("artifacts-")]

            with mock.patch("rapidtriage.artifacts.windows.pca.PCA_PARSER_VERSION", "pca-text-v1"):
                run(resume=False)
            # WHY: provenance: the rows as the older parser wrote them.
            records = output / "artifacts/rapidtriage-artifacts-windows-execution.jsonl"
            text = records.read_text(encoding="utf-8")
            self.assertIn("설치 프로그램 실패(Installer failed)", text)
            records.write_text(text.replace("설치 프로그램 실패(Installer failed)", "실행"), encoding="utf-8")

            self.assertEqual(run(resume=True), (["설치 프로그램 실패(Installer failed)"], ["artifacts-windows-shellbags"]))
            self.assertEqual(run(resume=True)[1], ["artifacts-windows-execution", "artifacts-windows-shellbags"])


if __name__ == "__main__":
    unittest.main()
