"""``--resume`` collects the rows of a corrected parser again, for every collector and without a list to maintain."""

from __future__ import annotations

import ast
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import artifact_collectors, p2p
from rapidtriage.core import case
from rapidtriage.core.artifact_profiles import iter_payload_records
from rapidtriage.core.case_db import CaseDatabase
from rapidtriage.core.case_db.helpers import SHARED_DETAILS_KEY
from rapidtriage.core.case_db.row_links import RowLinks
from rapidtriage.core.case_db.schema import (
    artifact_data_select_sql,
    artifact_row_data_json,
)
from rapidtriage.core.review_carryover.rows import CASE_JSON_FILE_NAME
from rapidtriage.core.run import RUN_PROFILES, run_triage_mode
from rapidtriage.core.run import parser_versions as versions_module
from rapidtriage.core.run.parser_versions import parser_versions
from rapidtriage.core.run.stage_reuse import run_stage_reuse_bindings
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
        versions = parser_versions()
        self.assertEqual(sorted(versions), sorted(kinds))
        self.assertEqual([kind for kind in kinds if not versions[kind] or "unverified" in versions[kind]], [])

    def test_every_declared_parser_version_is_followed(self) -> None:
        """The declarations are found here by the syntax tree, not by the way the key finds them."""
        followed = {name for declared in parser_versions().values() for name in declared}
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

    def test_rows_of_the_readers_before_0_2_4_are_collected_again(self) -> None:
        """Runs of these versions ended as complete although the readers left values out or read them wrong."""
        kinds = list(artifact_collectors())
        current = bindings(kinds)
        for constant, older, kind in (
            ("artifacts.android.constants.PARSER_VERSION", "android-apk-v5", "android-apk"),
            ("artifacts.cloud.constants.PARSER_VERSION", "cloud-export-v7", "cloud-export"),
            ("artifacts.cloud.constants.PARSER_VERSION", "cloud-export-v9", "cloud-export"),
            ("artifacts.cloud_sync.constants.PARSER_VERSION", "cloud-sync-clients-v3", "cloud-sync"),
            ("artifacts.email.constants.PARSER_VERSION", "email-artifacts-v6", "email"),
            ("artifacts.email.constants.PARSER_VERSION", "email-artifacts-v8", "email"),
            ("artifacts.email.constants.PARSER_VERSION", "email-artifacts-v8", "email-clients"),
            ("artifacts.email.constants.PARSER_VERSION", "email-artifacts-v8", "cloud-export"),
            ("artifacts.email.constants.PARSER_VERSION", "email-artifacts-v10", "email"),
            ("artifacts.email.constants.PARSER_VERSION", "email-artifacts-v10", "email-clients"),
            ("artifacts.email.constants.PARSER_VERSION", "email-artifacts-v10", "cloud-export"),
            ("artifacts.email_clients.constants.PARSER_VERSION", "email-clients-v6", "email-clients"),
            ("artifacts.email_pst.constants.PARSER_VERSION", "email-pst-normalizer-v3", "email"),
            ("artifacts.email_pst.constants.NATIVE_PARSER_VERSION", "email-pst-native-v2", "email"),
            ("artifacts.email_pst.constants.MSG_PARSER_VERSION", "email-msg-native-v2", "email"),
            ("artifacts.generic.constants.PARSER_VERSION", "generic-documents-v7", "generic-documents"),
            ("artifacts.kakaotalk_messages.PARSER_VERSION", "kakaotalk-windows-messages-v1", "kakaotalk-windows"),
            ("artifacts.linux.PARSER_VERSION", "linux-system-v2", "linux-system"),
            ("artifacts.macos.PARSER_VERSION", "macos-system-v6", "macos-system"),
            ("artifacts.media.constants.PARSER_VERSION", "media-image-v6", "media-image"),
            ("artifacts.memory.constants.PARSER_VERSION", "memory-volatility-v4", "memory-volatility"),
            ("artifacts.mobile.adb_backup.PARSER_VERSION", "android-adb-backup-v2", "mobile-export"),
            ("artifacts.mobile.constants.PARSER_VERSION", "mobile-export-v8", "mobile-export"),
            ("artifacts.mobile.constants.PARSER_VERSION", "mobile-export-v9", "mobile-export"),
            ("artifacts.mobile.constants.PARSER_VERSION", "mobile-export-v10", "mobile-export"),
            ("artifacts.mobile.constants.PARSER_VERSION", "mobile-export-v11", "mobile-export"),
            ("artifacts.mobile.constants.PARSER_VERSION", "mobile-export-v13", "mobile-export"),
            ("core.egg_archive.PARSER_VERSION", "egg-alz-listing-v1", "generic-documents"),
            ("core.iso9660.PARSER_VERSION", "iso9660-listing-v1", "generic-documents"),
        ):
            with self.subTest(constant=constant), mock.patch(f"rapidtriage.{constant}", older):
                self.assertNotEqual(bindings(kinds)[f"artifacts-{kind}"], current[f"artifacts-{kind}"])
        for module, older, kind in (("journald", "journald-v2", "linux-journald"), ("unified_log", "unified-log-v1", "macos-unified-log")):
            with self.subTest(module=module):
                self.assertNotIn(older, parser_versions()[kind][f"rapidtriage.artifacts.{module}:parser_version"].split())
        with mock.patch("rapidtriage.core.run.stage_reuse.OFFICE_SEARCH_TEXT_VERSION", "shared-values-and-revision-fields-v3"):
            self.assertNotEqual(bindings(kinds)["docs"], current["docs"])

    def test_resume_reads_a_linux_log_of_an_older_reader_again(self) -> None:
        skip = [kind for kind in RUN_PROFILES["recovery"].artifacts_kinds if kind != "linux-system"]
        with tempfile.TemporaryDirectory() as tmp:
            root, output = Path(tmp) / "source", Path(tmp) / "out"
            log = root / "var/log/auth.log"
            log.parent.mkdir(parents=True)
            log.write_text("May  1 10:00:00 web sudo: kim : TTY=pts/0 ; PWD=/tmp/x ; COMMAND=y ; USER=root ; COMMAND=/usr/bin/id\n", encoding="utf-8")

            def run(resume: bool) -> tuple[list[tuple[str, str]], bool]:
                result = run_triage_mode(root, mode="recovery", output_dir=output, resume=resume, case_db=False, skip_tasks=skip)
                path = Path(result["outputs"]["artifacts_linux-system"])
                rows = iter_payload_records(json.loads(path.read_text(encoding="utf-8")), payload_path=path)
                found = [(row["details"]["cwd"], row["details"]["command"]) for row in rows if row["artifact_type"] == "linux-auth-log-event"]
                return found, "artifacts-linux-system" in result["safety"]["reused_outputs"]

            with mock.patch("rapidtriage.artifacts.linux.PARSER_VERSION", "linux-system-v2"):
                run(resume=False)
            # WHY: provenance: the row as the older reader wrote it, with the folder name taken for the command.
            records = output / "artifacts/rapidtriage-artifacts-linux-system.jsonl"
            text = records.read_text(encoding="utf-8")
            self.assertIn('"/tmp/x ; COMMAND=y"', text)
            records.write_text(text.replace('"/tmp/x ; COMMAND=y"', '"/tmp/x"'), encoding="utf-8")
            corrected = [("/tmp/x ; COMMAND=y", "/usr/bin/id")]
            self.assertEqual(run(resume=True), (corrected, False))
            self.assertEqual(run(resume=True), (corrected, True))

    def test_corrected_times_are_collected_again(self) -> None:
        kinds = ["generic-documents", "media-image", "windows-filesystem", "browser", "macos-system", "email", "windows-system", "eventlog"]
        current = bindings(kinds)
        with mock.patch("rapidtriage.core.files.recorded_times.FILE_TIME_PARSER_VERSION", "older"):
            self.assertEqual([kind for kind in kinds if bindings(kinds)[f"artifacts-{kind}"] == current[f"artifacts-{kind}"]], [])
        with mock.patch("rapidtriage.core.run.stage_reuse.FILE_TIME_PARSER_VERSION", "older"):
            older = bindings(kinds)
        self.assertEqual({stage for stage in current if current[stage] == older[stage]}, {f"artifacts-{kind}" for kind in kinds})
        with mock.patch("rapidtriage.artifacts.windows.browser.values.CHROMIUM_TIME_PARSER_VERSION", "older"):
            self.assertNotEqual(bindings(kinds)["artifacts-browser"], current["artifacts-browser"])

    def test_rows_carry_only_versions_of_the_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_windows_artifact_fixture(root)
            collectors = {kind: item for kind, item in artifact_collectors().items() if item.target_platform == "windows"}
            versions = parser_versions()
            seen = 0
            for kind, collector in collectors.items():
                known = {part for value in versions[kind].values() for part in value.split()}
                for row in collector.collect(root):
                    version = row.details.get("parser_version")
                    if version:
                        seen += 1
                        self.assertIn(version, known, (kind, row.artifact_type))
        self.assertGreater(seen, 100)

    def test_a_plugin_that_only_inherits_changes_with_its_file_and_its_parent(self) -> None:
        source = (
            "from rapidtriage.artifacts.p2p import P2PArtifactsProvider\n"
            "class P(P2PArtifactsProvider):\n    collector_kind = 'sample-plugin'\n    description = 'one'\n"
        )
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict("os.environ", {"RAPIDTRIAGE_PLUGIN_DIRS": tmp}):
            plugin = Path(tmp) / "sample_provider.py"
            plugin.write_text(source, encoding="utf-8")
            first = parser_versions()["sample-plugin"]
            self.assertEqual(parser_versions()["sample-plugin"], first)
            with mock.patch("rapidtriage.artifacts.p2p.PARSER_VERSION", "older"):
                self.assertNotEqual(parser_versions()["sample-plugin"], first)
            plugin.write_text(source.replace("one", "two"), encoding="utf-8")
            self.assertNotEqual(parser_versions()["sample-plugin"], first)

    def test_a_build_without_sources_reuses_no_collector(self) -> None:
        """A byte-code-only build: no ``.py`` file of the package is there to read the versions from."""
        caches = (versions_module._reached_modules, versions_module._imports, versions_module._module_file,
                  versions_module._source, versions_module._declared_versions)
        for cached in caches:
            cached.cache_clear()
            self.addCleanup(cached.cache_clear)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(versions_module, "PACKAGE_DIR", Path(tmp)):
            with self.assertLogs(versions_module.logger, "WARNING") as logged:
                first, second = bindings(["eventlog", "mobile-export"]), bindings(["eventlog", "mobile-export"])
        self.assertIn("eventlog", logged.output[0])
        self.assertEqual(
            {stage for stage in first if first[stage] != second[stage]},
            {"artifacts-eventlog", "artifacts-mobile-export", "manifest", "timeline", "indicators"},
        )

    def resumed_manifest_rows(self, root: Path, output: Path, kind: str, *, resume: bool) -> tuple[list[dict], bool]:
        """Rows the manifest stage collected of a kind the ``recovery`` profile does not schedule."""
        self.assertNotIn(kind, RUN_PROFILES["recovery"].artifacts_kinds)
        result = run_triage_mode(root, mode="recovery", output_dir=output, resume=resume, case_db=False)
        records = output / f"artifacts/manifest-only/rapidtriage-artifacts-{kind}.jsonl"
        return [json.loads(line) for line in records.read_text(encoding="utf-8").splitlines()], "manifest" in result["safety"]["reused_outputs"]

    def test_resume_collects_a_kind_outside_the_profile_again(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, output = Path(tmp) / "source", Path(tmp) / "out"
            root.mkdir()
            (root / "a.torrent").write_bytes(b"d4:infod6:lengthi1e4:name5:a.bin12:piece lengthi16384e6:pieces20:" + b"x" * 20 + b"ee")
            with mock.patch("rapidtriage.artifacts.p2p.PARSER_VERSION", "p2p-older"):
                rows, _ = self.resumed_manifest_rows(root, output, "p2p", resume=False)
            self.assertEqual({row["details"]["parser_version"] for row in rows}, {"p2p-older"})
            rows, reused = self.resumed_manifest_rows(root, output, "p2p", resume=True)
            self.assertEqual(({row["details"]["parser_version"] for row in rows}, reused), ({p2p.PARSER_VERSION}, False))
            self.assertTrue(self.resumed_manifest_rows(root, output, "p2p", resume=True)[1])

    def test_resume_collects_a_changed_plugin_again(self) -> None:
        source = (
            "from rapidtriage.core.models import ArtifactRecord\n"
            "class P:\n    name = description = 'sample'\n    collector_kind = 'sample-plugin'\n    target_platform = 'any'\n"
            "    def supported(self): return True\n"
            "    def collect(self, root):\n"
            "        yield ArtifactRecord(provider='sample', artifact_type='sample', path=str(root), supported=True, details={'value': 'one'})\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root, output, plugins = (Path(tmp) / name for name in ("source", "out", "plugins"))
            root.mkdir()
            plugins.mkdir()
            (root / "note.txt").write_text("note", encoding="utf-8")
            with mock.patch.dict("os.environ", {"RAPIDTRIAGE_PLUGIN_DIRS": str(plugins)}):
                plugin = plugins / "sample_provider.py"
                plugin.write_text(source, encoding="utf-8")
                rows, _ = self.resumed_manifest_rows(root, output, "sample-plugin", resume=False)
                self.assertEqual([row["details"]["value"] for row in rows], ["one"])
                self.assertTrue(self.resumed_manifest_rows(root, output, "sample-plugin", resume=True)[1])
                plugin.write_text(source.replace("'one'", "'corrected'"), encoding="utf-8")
                rows, reused = self.resumed_manifest_rows(root, output, "sample-plugin", resume=True)
                self.assertEqual(([row["details"]["value"] for row in rows], reused), (["corrected"], False))

    def test_a_review_mark_keeps_its_row_when_resume_collects_again(self) -> None:
        skip = [kind for kind in RUN_PROFILES["seizure"].artifacts_kinds if kind != "windows-execution"]
        with tempfile.TemporaryDirectory() as tmp:
            root, output = Path(tmp) / "source", Path(tmp) / "out"
            log = root / "Windows/appcompat/pca/PcaGeneralDb0.txt"
            log.parent.mkdir(parents=True)
            lines = [f"2024-05-29 06:11:1{n}.123|{n}|c:\\setup{n}.exe||||| message\n" for n in range(3)]
            log.write_text("".join(lines), encoding="utf-8")

            def run(resume: bool) -> dict[str, object]:
                return run_triage_mode(root, mode="seizure", output_dir=output, resume=resume, skip_tasks=skip)

            with mock.patch("rapidtriage.artifacts.windows.pca.PCA_PARSER_VERSION", "pca-text-v1"), mock.patch.dict(
                "rapidtriage.artifacts.windows.pca.PCA_RECORD_TYPES", {str(n): f"실행 {n}" for n in range(3)}
            ):
                first = run(resume=False)
            database = CaseDatabase(Path(first["outputs"]["case_db"]))
            case_id = first["case_db"]["case_id"]

            def label(row_id: str) -> tuple[str, str]:
                with database.connect() as connection:
                    row = connection.execute(f"SELECT title, {artifact_data_select_sql(connection)} FROM artifact WHERE id = ?", (row_id,)).fetchone()
                    data = json.loads(artifact_row_data_json(row))
                return {**data.get(SHARED_DETAILS_KEY, {}), **data["details"]}["record_type_label"], json.dumps(data["details"])

            with database.connect() as connection:
                rows = [str(row[0]) for row in connection.execute("SELECT id FROM artifact WHERE artifact_type = 'execution-pca' ORDER BY id")]
            marked = next(row_id for row_id in rows if "setup1.exe" in label(row_id)[1])
            database.mark_review(case_id=case_id, target_type="artifact", target_id=marked, status="relevant")
            self.assertEqual(label(marked)[0], "실행 1")
            source = Path(first["outputs"]["artifacts_windows-execution"])

            def pca_pointers() -> dict[str, str]:
                rows = iter_payload_records(json.loads(source.read_text(encoding="utf-8")), payload_path=source)
                return {row["details"]["executable_path"][-10:]: f"/artifacts/{n}" for n, row in enumerate(rows) if row["artifact_type"] == "execution-pca"}

            case_json = output / CASE_JSON_FILE_NAME
            bookmark = case.create_or_update_case_payload(
                case_json, source_path=source, source_pointer=pca_pointers()["setup2.exe"], note="북마크", review_status="relevant"
            )
            case.save_case_payload(case_json, bookmark)

            resumed = run(resume=True)["case_db"]
            self.assertEqual(resumed["review_marks"], {"linked": 1, "not_linked": []})
            self.assertEqual(resumed.get("bookmarks", {}).get("not_moved", []), [])
            (kept,) = case.load_case_payload(case_json)["bookmarks"]
            self.assertEqual((kept["reference"]["pointer"], kept["note"]), (pca_pointers()["setup2.exe"], "북마크"))
            with database.connect() as connection:
                current = RowLinks(connection).current("artifact", marked)
            self.assertNotEqual(current, marked)
            corrected, line = label(current)
            self.assertEqual(corrected, "드라이버 차단(Driver was blocked)")
            self.assertIn("setup1.exe", line)

    def test_resume_reads_windows_records_again_after_their_readers_were_corrected(self) -> None:
        """The readers of this list were complete in their older version and gave another result for the same evidence."""
        older = {
            "browser": ("browser.constants.PARSER_VERSION", "windows-browser-v12"),
            "eventlog": ("eventlog.constants.PARSER_VERSION", "eventlog-normalized-v24"),
            "windows-execution": ("execution.constants.PARSER_VERSION", "windows-execution-v19"),
            "windows-filesystem": ("filesystem.constants.PARSER_VERSION", "windows-filesystem-v13"),
            "windows-messenger": ("messenger.app_run.PARSER_VERSION", "windows-messenger-v3"),
            "windows-phone-link": ("phone_link.PARSER_VERSION", "windows-phone-link-v2"),
            "windows-os-account": ("os_account.constants.PARSER_VERSION", "windows-os-account-v12"),
            "windows-prefetch": ("prefetch.constants.PARSER_VERSION", "prefetch-inventory-v14"),
            "recent-files": ("recent_files.constants.PARSER_VERSION", "windows-recent-files-v12"),
            "windows-registry": ("registry.constants.PARSER_VERSION", "registry-native-walk-v17"),
            "windows-remote-access": ("remote_access.PARSER_VERSION", "windows-remote-access-v5"),
            "windows-search-index": ("search_index.index_rows.ROWS_PARSER_VERSION", "windows-search-index-rows-v5"),
            "windows-shellbags": ("shellbags.constants.PARSER_VERSION", "windows-shellbags-native-v6"),
            "windows-system": ("system.constants.PARSER_VERSION", "windows-system-v10"),
        }
        current = bindings(list(older))
        for kind, (constant, version) in older.items():
            with self.subTest(kind=kind), mock.patch(f"rapidtriage.artifacts.windows.{constant}", version):
                self.assertNotEqual(bindings(list(older))[f"artifacts-{kind}"], current[f"artifacts-{kind}"])

        skip = [kind for kind in RUN_PROFILES["seizure"].artifacts_kinds if kind != "windows-system"]
        with tempfile.TemporaryDirectory() as tmp:
            root, output = Path(tmp) / "source", Path(tmp) / "out"
            log = root / "inetpub/logs/LogFiles/W3SVC1/access.log"
            log.parent.mkdir(parents=True)
            log.write_text(
                '192.0.2.1 - - [10/Oct/2024:13:55:36 +0000] "GET /a.php HTTP/1.1" 200 1 "-" "x"\n'
                '{"method": "GET", "uri": "/b.php", "status": "200"}\n', encoding="utf-8",
            )

            def run(resume: bool) -> tuple[list[int], list[str]]:
                result = run_triage_mode(root, mode="seizure", output_dir=output, resume=resume, case_db=False, skip_tasks=skip)
                path = Path(result["outputs"]["artifacts_windows-system"])
                rows = iter_payload_records(json.loads(path.read_text(encoding="utf-8")), payload_path=path)
                counts = [row["details"]["parsed_row_count"] for row in rows if row["artifact_type"] == "web-server-log"]
                return counts, [name for name in result["safety"]["reused_outputs"] if name.startswith("artifacts-")]

            with mock.patch("rapidtriage.artifacts.windows.system.constants.PARSER_VERSION", "windows-system-v9"):
                run(resume=False)
            # WHY: provenance: the count as the older reader wrote it for a log that holds two formats.
            records = output / "artifacts/rapidtriage-artifacts-windows-system.jsonl"
            text = records.read_text(encoding="utf-8")
            self.assertIn('"parsed_row_count": 2', text.replace('":2', '": 2'))
            records.write_text(text.replace('"parsed_row_count": 2', '"parsed_row_count": 1').replace('"parsed_row_count":2', '"parsed_row_count":1'), encoding="utf-8")
            self.assertEqual(run(resume=True), ([2], []))
            self.assertEqual(run(resume=True), ([2], ["artifacts-windows-system"]))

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
