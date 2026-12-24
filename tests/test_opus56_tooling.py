"""Regression tests for the release, validation and reference-diff tooling (synthetic inputs only)."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from tests import no_browser  # noqa: F401 - no test opens a real browser

REPO_ROOT = Path(__file__).resolve().parents[1]
KNOWN_ANSWER = REPO_ROOT / "tests" / "fixtures" / "known_answer" / "tier0-basic"
WINDOWS_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "rapidtriage" / "windows_artifacts"


def load_script(name: str):
    spec = importlib.util.spec_from_file_location(f"opus56_{name.replace('-', '_')}", REPO_ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def quiet(call, *args):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return call(*args)


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()


class ReleaseGateTests(TempDirTestCase):
    def release_dir(self) -> Path:
        release = self.root / "release"
        release.mkdir()
        (release / "dependency-inventory.txt").write_bytes(b"a")
        (release / "SHA256SUMS").write_text(f"{sha256(b'a')}  dependency-inventory.txt\n", encoding="utf-8")
        return release

    def test_file_rows_that_are_not_objects_fail(self) -> None:
        verify = load_script("verify-release-evidence")
        item = {
            "number": 3,
            "status": "pass",
            "required_files": ["signed.exe"],
            "checks": {"authenticode_valid": True},
            "certificate_subject": "CN=x",
        }
        self.assertNotEqual(verify.check_external_release_evidence_item(3, item, self.root)["status"], "pass")

    def test_artifact_missing_from_sha256sums_fails_every_verifier(self) -> None:
        verify, build = load_script("verify-release-evidence"), load_script("build-release")
        release = self.release_dir()
        self.assertEqual(verify.check_sha256s(release)["status"], "pass")
        self.assertEqual(quiet(build.verify_sha256s, release), 0)
        (release / "rapidtriage-portable.zip").write_bytes(b"tampered")
        self.assertEqual(verify.check_sha256s(release)["status"], "fail")
        self.assertEqual(quiet(build.verify_sha256s, release), 1)

    def test_empty_sha256sums_is_not_verified(self) -> None:
        build = load_script("build-release")
        release = self.root / "empty"
        release.mkdir()
        (release / "SHA256SUMS").write_text("\n", encoding="utf-8")
        self.assertEqual(quiet(build.verify_sha256s, release), 1)

    def test_manifest_row_with_another_hash_fails(self) -> None:
        verify = load_script("verify-release-evidence")
        release = self.release_dir()
        (release / "rapidtriage-portable.zip").write_bytes(b"new")
        rows = [
            {"name": "dependency-inventory.txt", "sha256": sha256(b"a")},
            {"name": "rapidtriage-portable.zip", "sha256": sha256(b"old")},
        ]
        manifest = release / "release-manifest.json"
        manifest.write_text(json.dumps({"artifacts": rows}), encoding="utf-8")
        self.assertEqual(verify.check_release_manifest(release)["status"], "fail")
        rows[1]["sha256"] = sha256(b"new")
        manifest.write_text(json.dumps({"artifacts": rows}), encoding="utf-8")
        self.assertEqual(verify.check_release_manifest(release)["status"], "pass")

    def test_stored_evidence_hash_is_recomputed(self) -> None:
        verify = load_script("verify-release-evidence")
        path = self.root / "review.json"
        path.write_text(json.dumps({"review_hash": "a" * 64}), encoding="utf-8")
        rows = {row["id"]: row["status"] for row in verify.check_crash_redaction_review(path)}
        self.assertEqual(rows["crash-redaction-review-hash"], "fail")
        body = {"결과": 1}
        self.assertEqual(
            verify.payload_hash({**body, "review_hash": "x"}, "review_hash"),
            sha256(json.dumps(body, ensure_ascii=False, sort_keys=True).encode()),
        )

    def test_one_smoke_folder_counts_once(self) -> None:
        verify = load_script("verify-release-evidence")
        smoke = self.root / "windows-smoke"
        smoke.mkdir()
        (smoke / "smoke-summary.json").write_text(json.dumps({"passed": True, "platform": "windows"}), encoding="utf-8")
        (smoke / "smoke-summary.md").write_text("PASS", encoding="utf-8")
        checks = verify.check_smoke_outputs([smoke, smoke], minimum_smoke_count=2, required_platforms=[])
        self.assertEqual([row["status"] for row in checks if row["id"] == "smoke-minimum-count"], ["fail"])

    def test_dependency_evidence_without_a_finished_scan_fails(self) -> None:
        verify = load_script("verify-release-evidence")
        path = self.root / "deps.json"
        for available, expected in ((False, "fail"), (True, "pass")):
            path.write_text(json.dumps({"vulnerability_scan": {"available": available}}), encoding="utf-8")
            rows = {row["id"]: row["status"] for row in verify.check_dependency_monitoring_evidence(path)}
            self.assertEqual(rows["dependency-monitoring-scan-completed"], expected)

    def test_signature_manifest_verify_reports_added_files(self) -> None:
        sign = load_script("sign-release")
        release = self.release_dir()
        self.assertEqual(quiet(sign.main, ["--release-dir", str(release)]), 0)
        self.assertEqual(quiet(sign.main, ["--release-dir", str(release), "--verify"]), 0)
        (release / "rogue-setup.exe").write_bytes(b"MZ")
        self.assertNotEqual(quiet(sign.main, ["--release-dir", str(release), "--verify"]), 0)

    def test_second_build_into_the_same_folder_verifies_and_zip_is_installable(self) -> None:
        import zipfile

        release = self.root / "out"
        command = [sys.executable, "scripts/build-release.py", "--output-dir", str(release)]
        for _attempt in range(2):
            built = subprocess.run([*command, "--skip-build"], cwd=REPO_ROOT, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(built.returncode, 0, built.stderr)
        verified = subprocess.run([*command, "--verify"], cwd=REPO_ROOT, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(verified.returncode, 0, verified.stderr)
        with zipfile.ZipFile(release / "rapidtriage-portable.zip") as archive:
            names = set(archive.namelist())
        self.assertLessEqual(
            {"pyproject.toml", "hatch_build.py", "rapidtriage/__init__.py", "dashcam_tools/__init__.py"}, names
        )
        self.assertFalse([name for name in names if "__pycache__" in name])

    def test_contract_drift_sees_files_in_subfolders(self) -> None:
        drift = load_script("check-contract-drift")
        contracts = self.root / "contracts"
        shutil.copytree(REPO_ROOT / "contracts", contracts, ignore=shutil.ignore_patterns("__pycache__"))
        self.assertEqual(drift.check_drift(contracts, contracts / "PIN.json")["unpinned"], [])
        (contracts / "v2").mkdir()
        (contracts / "v2" / "new.json").write_text("{}", encoding="utf-8")
        self.assertEqual(drift.check_drift(contracts, contracts / "PIN.json")["unpinned"], ["v2/new.json"])

    def test_pip_audit_error_text_is_not_a_scan(self) -> None:
        dependencies = load_script("check-dependencies")
        self.assertIsNone(dependencies.parse_pip_audit_rows("Traceback: connection failed"))
        report = json.dumps({"dependencies": [{"name": "x", "vulns": [{"id": "PYSEC-1"}]}]})
        self.assertEqual(len(dependencies.parse_pip_audit_rows(report)), 1)


class PackagingTests(unittest.TestCase):
    def test_wheel_carries_the_backlog_the_cli_reads(self) -> None:
        import tomllib

        from rapidtriage.core.commercial_readiness import default_backlog_path

        self.assertTrue(default_backlog_path().is_file())
        config = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        included = config["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
        self.assertEqual(
            included["docs/rapidtriage-commercial-parity-backlog.md"],
            "rapidtriage/data/rapidtriage-commercial-parity-backlog.md",
        )

    def test_ci_runs_module_level_tests_and_perf_tests(self) -> None:
        workflow = (REPO_ROOT / ".github" / "workflows" / "rapidtriage-ci.yml").read_text(encoding="utf-8")
        self.assertIn("python -m pytest -q $(git grep -lE '^(async )?def test_'", workflow)
        self.assertIn("unittest discover -s tools/perf", workflow)

    def test_doc_reference_check_covers_the_status_document(self) -> None:
        names = {path.name for path in load_script("check-doc-refs").collect_docs()}
        self.assertLessEqual({"README.md", "PROJECT_STATUS.md"}, names)


class KnownAnswerGateTests(TempDirTestCase):
    def compare(self, mutate_expected, mutate_observed=lambda item: None):
        from rapidtriage.validation.trusted_diff import compare

        documents = {
            name: json.loads((KNOWN_ANSWER / f"{name}.json").read_text(encoding="utf-8"))
            for name in ("manifest", "rapid-results", "trusted-results")
        }
        mutate_expected(documents["manifest"]["expected_items"][0])
        for name in ("rapid-results", "trusted-results"):
            items = documents[name]["items"]
            mutate_observed(items[0])
            for status in ("recovered", "error"):
                documents[name]["summary"][f"{status}_count"] = sum(row["observed_status"] == status for row in items)
        for name, document in documents.items():
            (self.root / f"{name}.json").write_text(json.dumps(document), encoding="utf-8")
        return compare(*(self.root / f"{name}.json" for name in documents)).status

    def test_two_tools_agreeing_against_the_manifest_fail(self) -> None:
        def expecting(recovery: str, mode: str):
            return lambda item: item.update(
                expected_recovery=recovery, expected_recovery_mode=mode, expected_failure_reason="r"
            )

        def errored(item) -> None:
            item.update(observed_status="error", recovery_mode="none", size_bytes=None, sha256=None)

        self.assertEqual(self.compare(expecting("must_not_recover", "none")), "FAIL")
        self.assertEqual(self.compare(expecting("expected_unsupported", "none")), "FAIL")
        self.assertEqual(self.compare(expecting("must_list_metadata", "metadata"), errored), "FAIL")

    def test_uppercase_manifest_hash_is_the_same_hash(self) -> None:
        self.assertEqual(self.compare(lambda item: item.update(sha256=item["sha256"].upper())), "PASS")

    def test_file_check_without_any_checked_file_fails(self) -> None:
        from rapidtriage.validation.known_answer import validate_manifest

        document = json.loads((KNOWN_ANSWER / "manifest.json").read_text(encoding="utf-8"))
        for item in document["expected_items"]:
            item.update(expected_recovery="must_not_recover", expected_recovery_mode="none", expected_failure_reason="r")
        path = self.root / "manifest.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        result = validate_manifest(path, check_files=True, fixture_root=self.root)
        self.assertEqual((result.status, result.file_checked_count), ("FAIL", 0))

    def test_other_encodings_are_reported_not_raised(self) -> None:
        from rapidtriage.validation.known_answer import validate_manifest
        from rapidtriage.validation.normalizers import normalize_export

        manifest = self.root / "cp949.json"
        manifest.write_bytes('{"a": "한글"}'.encode("cp949"))
        self.assertEqual(validate_manifest(manifest).status, "ERROR")
        header = "normalized_path\tobserved_status\trecovery_mode\tsize_bytes\tsha256\n"
        row = f"한글.txt\trecovered\tfilesystem\t1\t{'a' * 64}\n"
        export = self.root / "export.tsv"
        export.write_bytes((header + row).encode("cp949"))
        self.assertNotEqual(normalize_export("synthetic-tsv", export).exit_code, 0)
        export.write_text("\ufeff" + header + row, encoding="utf-8")
        result = normalize_export("synthetic-tsv", export)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual(result.document["items"][0]["normalized_path"], "한글.txt")
        export.write_text(row, encoding="utf-8")
        self.assertNotEqual(normalize_export("synthetic-tsv", export).exit_code, 0)

    def test_evidence_segments_are_forbidden_in_a_bundle(self) -> None:
        from rapidtriage.validation.evidence_bundle import (
            _artifact_type,
            _policy_issues,
        )

        for name in ("disk.E01", "disk.E02", "disk.Ex03", "files.L01", "raw.002", "vm.vmdk", "x.ad1", "x.aff4"):
            path = self.root / name
            path.write_bytes(b"x")
            with self.subTest(name=name):
                self.assertTrue(_policy_issues(path, name))
        self.assertEqual(_artifact_type(Path("x.schema.json")), "schema")


class ReferenceScriptTests(TempDirTestCase):
    def test_reference_diff_without_inputs_is_not_success(self) -> None:
        for name, option in (("lnk", "--lnk-root"), ("evtx", "--evtx-root"), ("prefetch", "--pf-root")):
            with self.subTest(name=name):
                script = REPO_ROOT / "scripts" / f"{name}-reference-diff.py"
                result = subprocess.run(
                    [sys.executable, str(script), option, str(self.root), "--output", str(self.root / f"{name}.json")],
                    cwd=REPO_ROOT, capture_output=True, text=True, encoding="utf-8",
                )
                self.assertEqual(result.returncode, 1, result.stderr)

    def test_fls_listing_in_either_console_encoding(self) -> None:
        mft = load_script("mft-reference-diff")
        listing = self.root / "fls.txt"
        for encoding in ("utf-8", "cp949"):
            listing.write_bytes("r/r 41-128-1:\t문서/보고서.hwp\n".encode(encoding))
            with self.subTest(encoding=encoding):
                self.assertIn("보고서.hwp", json.dumps(mft.parse_fls(listing), ensure_ascii=False))

    def test_truncated_plant_reported_complete_is_wrong(self) -> None:
        carve = load_script("carve-known-answer")
        truth = [{"item_id": "p", "kind": "jpeg", "offset": 512, "size_bytes": 10, "sha256": "x", "expected_status": "partial"}]
        entry = {"offset": 512, "kind": "jpeg", "status": "footer-validated", "end_offset": 99, "sha256": "y"}
        self.assertNotEqual(carve.measure(truth, [entry]), carve.measure(truth, [{**entry, "status": "partial"}]))

    def test_completed_run_streams_every_row_not_the_preview(self) -> None:
        from rapidtriage.core.artifact_profiles import iter_payload_records

        complete = load_script("complete-run")
        rows = [{"artifact_type": "t", "path": str(number), "details": {}} for number in range(5)]
        (self.root / "rows.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        output = self.root / "rapidtriage-artifacts-x.json"
        output.write_text(
            json.dumps({"kind": "x", "records_path": str(self.root / "rows.jsonl"), "artifacts": rows[:2]}), encoding="utf-8"
        )
        payload = complete.artifact_streaming_payload(output, "x")
        self.assertEqual(len(list(iter_payload_records(payload, payload_path=output))), 5)

    def test_equal_expectations_need_as_many_rows(self) -> None:
        sample = load_script("sample-check")
        expect = {"match": {"name": "a"}, "fields": {}}
        known = {"expect": [expect, expect], "counts": {}}
        result = json.dumps(sample.check_rows([{"name": "a"}], known, show_values=False))
        self.assertIn('"missing"', result)
        empty = self.root / "known.json"
        empty.write_text("{}", encoding="utf-8")
        with self.assertRaises(sample.InputError):
            sample.load_known_answer(empty, "x")

    def test_run_comparison_needs_a_baseline_with_outputs(self) -> None:
        compare = load_script("compare-runs")
        for name in ("base", "cand"):
            folder = self.root / name
            (folder / "artifacts").mkdir(parents=True)
            (folder / "rapidtriage-run-summary.json").write_text(json.dumps({"outputs": {}}), encoding="utf-8")
        self.assertEqual(quiet(compare.main, ["--baseline", str(self.root / "base"), "--candidate", str(self.root / "cand")]), 2)

    @unittest.skipIf(os.name == "nt", "POSIX shell script")
    def test_smoke_script_reports_a_failing_step(self) -> None:
        text = (REPO_ROOT / "scripts" / "smoke-test-rapidtriage.sh").read_text(encoding="utf-8")
        function = text[text.index("checked_python() {") : text.index('cd "$REPO_ROOT"')]
        failing = self.root / "python"
        failing.write_text("#!/bin/sh\necho partial\nexit 7\n", encoding="utf-8")
        failing.chmod(0o755)
        output = self.root / "out.txt"
        probe = f'set -eu\nstep() {{ :; }}\nVENV_PYTHON="{failing}"\n{function}\nchecked_python --output "{output}" x\necho reached\n'
        flag = next(line.split('"')[-2] for line in function.splitlines() if "--" in line and '= "' in line)
        result = subprocess.run(["sh", "-c", probe.replace("--output", flag)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 7, result.stdout + result.stderr)
        self.assertNotIn("reached", result.stdout)


class KakaoReportScriptTests(TempDirTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.script = load_script("kakaotalk_zip_to_report")

    def test_staging_never_links_the_evidence_file(self) -> None:
        source = self.root / "evidence.edb"
        source.write_bytes(b"chat")
        before = source.stat()
        self.script.stage_single_evidence_file(source, self.root / "staged.edb")
        after = source.stat()
        self.assertEqual((after.st_nlink, after.st_ctime_ns), (before.st_nlink, before.st_ctime_ns))
        self.assertEqual((self.root / "staged.edb").read_bytes(), b"chat")

    def test_a_failed_report_leaves_no_decrypted_databases(self) -> None:
        source, plain = self.root / "evidence.edb", self.root / "plain"
        source.write_bytes(b"chat")

        def make_plain(prefix: str = "", **_options: object) -> str:
            plain.mkdir()
            (plain / "opened.sqlite").write_bytes(b"decrypted")
            return str(plain)

        argv = ["kakaotalk_zip_to_report.py", str(source), "--output-dir", str(self.root / "out")]
        with (
            mock.patch.object(sys, "argv", argv),
            mock.patch.object(self.script, "resolve_source_root", return_value=self.root),
            mock.patch.object(self.script.tempfile, "mkdtemp", make_plain),
            mock.patch.object(self.script, "run_kakaotalk_sqlcipher_probe", side_effect=RuntimeError("synthetic")),
            self.assertRaises(RuntimeError),
        ):
            self.script.main()
        self.assertFalse(plain.exists())

    def test_message_text_stays_text_in_csv_and_xlsx(self) -> None:
        try:
            from openpyxl import Workbook
        except ImportError:
            self.skipTest("openpyxl is not installed")
        self.script.write_csv(self.root / "m.csv", [{"message": '=HYPERLINK("http://x")'}])
        self.assertNotIn("\n=", (self.root / "m.csv").read_text(encoding="utf-8-sig").replace('"', ""))
        sheet = Workbook().active
        self.script.append_text_row(sheet, ["=1+1", "a\x01b", "가" * 40_000])
        formula, control, long_text = sheet[1]
        self.assertEqual((formula.data_type, formula.value), ("s", "=1+1"))
        self.assertEqual(control.value, "a\\x01b")
        self.assertTrue(long_text.value.endswith(self.script.XLSX_CUT_NOTE))
        self.assertEqual(len(long_text.value), self.script.XLSX_CELL_CHARS)


class CoreGuardTests(TempDirTestCase):
    @unittest.skipIf(os.name == "nt", "POSIX resource limits")
    def test_tools_start_below_a_lower_hard_limit(self) -> None:
        code = (
            "import resource, sys\n"
            "resource.setrlimit(resource.RLIMIT_NOFILE, (1024, 1024))\n"
            "from rapidtriage.core.process_bounds import run_bounded_command\n"
            "print(run_bounded_command(['/bin/echo', 'hi']).stdout)\n"
        )
        result = subprocess.run([sys.executable, "-c", code], cwd=REPO_ROOT, capture_output=True, text=True)
        self.assertEqual(result.stdout.strip(), "hi", result.stderr)

    @unittest.skipIf(os.name == "nt", "POSIX resource limits and signals")
    def test_timeout_output_cpu_cap_and_signal_are_reported(self) -> None:
        from rapidtriage.core import process_bounds

        timed_out = process_bounds.run_bounded_command(["/bin/sh", "-c", "echo partial; exec sleep 5"], timeout_seconds=1)
        self.assertIn("partial", timed_out.stdout)
        limits: list[int] = []
        real = process_bounds._posix_limiter

        def recording(cpu: int, size: int, files: int):
            limits.append(cpu)
            return real(cpu, size, files)

        with mock.patch.object(process_bounds, "_posix_limiter", recording):
            os.environ.pop("RAPIDTRIAGE_CHILD_CPU_SECONDS", None)
            process_bounds.run_bounded_command(["/bin/echo"], timeout_seconds=95_964)
            process_bounds.run_bounded_command(["/bin/echo"], timeout_seconds=60)
        self.assertEqual(limits, [95_964, process_bounds.DEFAULT_CHILD_CPU_LIMIT_SECONDS])
        killed = process_bounds.run_bounded_command(["/bin/sh", "-c", "kill -9 $$"], timeout_seconds=30)
        self.assertIn("killed by signal 9", killed.stderr)

    def test_undecodable_settings_and_plugin_manifests_are_reported(self) -> None:
        from rapidtriage.core.plugins import load_plugin_registry
        from rapidtriage.core.telemetry import recorder

        (self.root / "settings.json").write_bytes('{"enabled": true}'.encode("utf-16"))
        with self.assertLogs(recorder.LOGGER, "WARNING"):
            self.assertEqual(recorder.read_settings(self.root), {"enabled": False})
        plugin = self.root / "plugin"
        plugin.mkdir()
        (plugin / "plugin.json").write_bytes('{"id": "한글"}'.encode("cp949"))
        self.assertTrue(load_plugin_registry([plugin])["errors"])

    @unittest.skipIf(os.name == "nt", "POSIX script stub")
    def test_doctor_survives_undecodable_tool_output(self) -> None:
        from rapidtriage.core.doctor import tool_version

        tool = self.root / "tool"
        tool.write_bytes(b'#!/bin/sh\nprintf "tool \\377\\n"\n')
        tool.chmod(0o755)
        self.assertIn("tool", tool_version([str(tool)]) or "")

    def test_paths_that_do_not_exist_are_not_attached_evidence(self) -> None:
        from rapidtriage.core.validation_final_qc import (
            build_final_qc_execution_report,
        )

        missing = [self.root / "nope"]
        report = build_final_qc_execution_report(
            performance_runs=missing, browser_traces=missing, reviewer_signoffs=missing
        )
        self.assertLessEqual(
            {"performance-run-attached", "browser-trace-attached", "reviewer-signoff-attached"},
            set(report["final_qc_checklist"]["failed_check_ids"]),
        )
        self.assertEqual(set(report["final_report_contract"]["attached_evidence_counts"].values()), {0})

    def test_mismatch_dashboard_reads_every_field_comparison(self) -> None:
        from rapidtriage.core.validation_qc_controls import build_mismatch_dashboard

        row = {
            "reference_name": "x",
            "status": "failed",
            "email_field_comparison": {"mismatch_count": 7},
            "chat_app_field_comparison": {"mismatch_count": 2},
        }
        dashboard = json.dumps(build_mismatch_dashboard([row])["rows"][0])
        self.assertIn("9", dashboard)

    def test_validation_receipts_replace_and_stay_with_a_copied_run(self) -> None:
        from rapidtriage.core.run_validation import attach_validation_diff_outputs

        run = self.root / "run"
        run.mkdir()
        (run / "rapidtriage-run-summary.json").write_text(
            json.dumps({"outputs": {}, "output_dir": str(run)}), encoding="utf-8"
        )
        diff = self.root / "diff.json"
        diff.write_text('{"status": "fail"}', encoding="utf-8")
        attach_validation_diff_outputs(run, {"evtx": diff})
        diff.write_text('{"status": "pass"}', encoding="utf-8")
        summary = attach_validation_diff_outputs(run, {"evtx": diff}, overwrite=True)
        self.assertEqual([row["source_status"] for row in summary["validation_diff_attachments"]["items"]], ["pass"])
        copied = self.root / "copied"
        shutil.copytree(run, copied)
        attached = attach_validation_diff_outputs(copied, {"mft": diff})["attached_outputs"][0]["attached_path"]
        self.assertTrue(Path(attached).is_relative_to(copied))

    def test_silent_failure_inventory_reads_names_not_substrings(self) -> None:
        from rapidtriage.core.silent_failure import inventory_target_files

        evidence = self.root / "sample-system-case"
        (evidence / "Samsung").mkdir(parents=True)
        (evidence / "Samsung" / "a.jpg").write_bytes(b"x")
        self.assertFalse([value for value in inventory_target_files(evidence)["target_counts"].values() if value])
        (evidence / "config").mkdir()
        (evidence / "config" / "SAM").write_bytes(b"regf")
        self.assertEqual(inventory_target_files(evidence)["target_counts"]["windows-registry"], 1)


class ResumeDeltaTests(TempDirTestCase):
    def test_scope_never_links_evidence(self) -> None:
        from rapidtriage.core.incremental import materialize_delta_scope

        evidence = self.root / "evidence"
        evidence.mkdir()
        source = evidence / "a.txt"
        source.write_text("a", encoding="utf-8")
        before = source.stat()
        manifest = materialize_delta_scope(evidence, self.root / "out" / "scope", ["a.txt"])
        after = source.stat()
        self.assertEqual((after.st_nlink, after.st_ctime_ns), (before.st_nlink, before.st_ctime_ns))
        self.assertEqual([row["link_kind"] for row in manifest["entries"]], ["copy"])

    def delta(self, **sets):
        from rapidtriage.core.incremental import EvidenceDeltaContext

        names = {key: frozenset(sets.get(key, ())) for key in ("added", "removed", "changed", "unchanged")}
        return EvidenceDeltaContext(
            scope_root=self.root / "scope", source_root=self.root, scope_file_count=1, files_delta_enabled=True,
            artifacts_delta_enabled=True, blockers=(), scope_manifest={}, **names,
        )

    def test_errors_of_changed_files_are_replaced_and_scope_paths_restored(self) -> None:
        from rapidtriage.core.incremental import merge_delta_artifact_payload

        delta = self.delta(changed=["a.txt"], removed=["gone.txt"], unchanged=["b.txt"])
        previous = [{"path": str(self.root / name), "message": name} for name in ("a.txt", "gone.txt", "b.txt")]
        merged = merge_delta_artifact_payload(
            {"artifacts": [], "parser_errors": previous},
            {"artifacts": [], "parser_errors": [{"path": str(self.root / "scope" / "a.txt"), "message": "new"}]},
            delta=delta,
        )
        self.assertEqual([row["message"] for row in merged["parser_errors"]], ["b.txt", "new"])
        self.assertEqual(merged["parser_errors"][1]["path"], str(self.root / "a.txt"))

    def test_rows_of_folders_survive_and_archive_members_follow_their_file(self) -> None:
        from rapidtriage.core.incremental import (
            delta_needs_full_collection,
            merge_delta_artifact_payload,
        )

        delta = self.delta(changed=["b.zip"], unchanged=["a.zip"])
        rows = [
            {"artifact_type": "folder", "path": str(self.root / "Users" / "alice")},
            {"artifact_type": "member", "path": f"{self.root / 'a.zip'}!/x"},
            {"artifact_type": "member", "path": f"{self.root / 'b.zip'}!/x"},
        ]
        merged = merge_delta_artifact_payload({"artifacts": rows[:2]}, {"artifacts": []}, delta=delta)
        self.assertEqual([row["artifact_type"] for row in merged["artifacts"]], ["member", "folder"])
        self.assertFalse(delta_needs_full_collection({"artifacts": rows[:2]}, {"artifacts": []}, delta))
        self.assertTrue(delta_needs_full_collection({"artifacts": rows}, None, delta))
        self.assertTrue(delta_needs_full_collection({"artifacts": rows[:1]}, {"artifacts": rows[1:2]}, delta))
        self.assertFalse(delta_needs_full_collection({"artifacts": rows[1:]}, None, delta))

    def test_resume_after_an_unrelated_change_keeps_every_row(self) -> None:
        import rapidtriage.core.run as run_module

        evidence, output = self.root / "evidence", self.root / "out"
        shutil.copytree(WINDOWS_FIXTURE, evidence)
        package = evidence / "Users" / "alice" / "AppData" / "Local" / "Packages" / "Contoso.App_8wekyb"
        package.mkdir(parents=True)
        (package / "x.dat").write_text("x", encoding="utf-8")
        note = evidence / "note.txt"
        note.write_text("one", encoding="utf-8")

        def collect(resume: bool) -> dict[str, int]:
            quiet(lambda: run_module.run_triage_mode(
                evidence, mode="seizure", output_dir=output, case_db=False, resume=resume
            ))
            counts: dict[str, int] = {}
            for path in (output / "artifacts").glob("rapidtriage-artifacts-*.jsonl"):
                for line in path.read_text(encoding="utf-8").splitlines():
                    kind = f"{path.stem}:{json.loads(line)['artifact_type']}"
                    counts[kind] = counts.get(kind, 0) + 1
            return counts

        first = collect(False)
        self.assertEqual(first["rapidtriage-artifacts-windows-system:uwp-package"], 1)
        self.assertEqual(first["rapidtriage-artifacts-eventlog:eventlog-logon-session"], 1)
        time.sleep(0.01)
        note.write_text("two!", encoding="utf-8")
        self.assertEqual(collect(True), first)


if __name__ == "__main__":
    unittest.main()
