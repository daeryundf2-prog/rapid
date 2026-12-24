from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.cli import build_parser, main
from rapidtriage.core.worker import RustWorkerClient, WorkerError, parse_jsonl_records


class RapidTriageWorkerClientTests(unittest.TestCase):
    def test_parser_exposes_worker_parse_command(self) -> None:
        commands = build_parser()._subparsers._group_actions[0].choices

        self.assertIn("worker-parse", commands)
        self.assertIn("--kind", commands["worker-parse"].format_help())
        self.assertIn("--worker", commands["worker-parse"].format_help())

    def test_parse_jsonl_records_separates_records_and_malformed_lines(self) -> None:
        records, errors = parse_jsonl_records('{"schema":"ArtifactRecordV1"}\nnot-json\n[]\n')

        self.assertEqual(records, [{"schema": "ArtifactRecordV1"}])
        self.assertEqual(errors[0]["type"], "malformed-jsonl")
        self.assertEqual(errors[1]["type"], "non-object-jsonl")

    def test_worker_client_reads_successful_jsonl_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            worker = write_worker_script(
                Path(tmp_dir),
                """
                import json
                print(json.dumps({
                    "schema": "ArtifactRecordV1",
                    "artifact_id": "CASE:SRC:noop:0",
                    "artifact_family": "worker-health",
                    "artifact_type": "noop-worker-record",
                    "parser": "fake-worker",
                    "parser_version": "0.1",
                    "source": {
                        "case_id": "CASE",
                        "source_id": "SRC",
                        "source_path": "source.bin",
                        "offset": None,
                        "length": None,
                        "hashes": {}
                    },
                    "confidence": 1.0,
                    "validation_required": False,
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": ["contract-test"],
                    "legal_limitations": ["not evidence"],
                    "fields": {}
                }))
                """,
            )
            client = RustWorkerClient(executable=worker, timeout_seconds=3)

            result = client.parse(kind="noop", source=Path("source.bin"), case_id="CASE", source_id="SRC")

            self.assertTrue(result.ok)
            self.assertEqual(result.records[0]["schema"], "ArtifactRecordV1")
            self.assertIn("--kind", result.command)

    def test_worker_client_reports_nonzero_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            worker = write_worker_script(
                Path(tmp_dir),
                """
                import sys
                print("bad stdout")
                print("boom", file=sys.stderr)
                raise SystemExit(7)
                """,
            )
            client = RustWorkerClient(executable=worker, timeout_seconds=3)

            result = client.parse(kind="noop", source=Path("source.bin"))

            self.assertFalse(result.ok)
            self.assertEqual(result.return_code, 7)
            self.assertTrue(any(error["type"] == "worker-nonzero-exit" for error in result.errors))

    def test_worker_client_reports_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            worker = write_worker_script(
                Path(tmp_dir),
                """
                import time
                time.sleep(2)
                """,
            )
            client = RustWorkerClient(executable=worker, timeout_seconds=0.1)

            result = client.parse(kind="noop", source=Path("source.bin"))

            self.assertTrue(result.timed_out)
            self.assertEqual(result.errors[0]["type"], "worker-timeout")

    def test_worker_client_can_stream_output_to_jsonl_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            output_path = root / "worker-artifacts.jsonl"
            worker = write_worker_script(
                root,
                """
                import json
                for index in range(2):
                    print(json.dumps({
                        "schema": "ArtifactRecordV1",
                        "artifact_id": f"CASE:SRC:file:{index}",
                        "artifact_family": "file-system",
                        "artifact_type": "file-inventory-record",
                        "parser": "fake-worker",
                        "parser_version": "0.1",
                        "source": {
                            "case_id": "CASE",
                            "source_id": "SRC",
                            "source_path": "source.bin",
                            "offset": None,
                            "length": 10,
                            "hashes": {}
                        },
                        "confidence": 0.9,
                        "validation_required": False,
                        "commercial_grade_ready": False,
                        "commercial_grade_blockers": ["contract-test"],
                        "legal_limitations": ["not evidence"],
                        "fields": {"index": index}
                    }))
                """,
            )
            client = RustWorkerClient(executable=worker, timeout_seconds=3)

            payload = client.parse_to_jsonl(
                kind="file-inventory",
                source=Path("source.bin"),
                output_path=output_path,
                case_id="CASE",
                source_id="SRC",
            )

            self.assertEqual(payload["pipeline_status"], "ok")
            self.assertEqual(payload["worker"]["record_count"], 2)
            self.assertEqual(payload["artifact_store"]["record_count"], 2)
            self.assertTrue(output_path.is_file())
            self.assertFalse(output_path.with_name(output_path.name + ".partial").exists())

    def test_worker_parse_to_jsonl_quarantines_failed_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            output_path = root / "worker-artifacts.jsonl"
            worker = write_worker_script(
                root,
                """
                import json
                import sys
                print(json.dumps({
                    "schema": "ArtifactRecordV1",
                    "artifact_id": "CASE:SRC:file:1",
                    "artifact_family": "file-system",
                    "artifact_type": "file-inventory-record",
                    "parser": "fake-worker",
                    "parser_version": "0.1",
                    "source": {
                        "case_id": "CASE",
                        "source_id": "SRC",
                        "source_path": "source.bin",
                        "offset": None,
                        "length": 10,
                        "hashes": {}
                    },
                    "confidence": 0.9,
                    "validation_required": False,
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": ["contract-test"],
                    "legal_limitations": ["not evidence"],
                    "fields": {}
                }))
                print("boom", file=sys.stderr)
                raise SystemExit(9)
                """,
            )
            client = RustWorkerClient(executable=worker, timeout_seconds=3)

            payload = client.parse_to_jsonl(
                kind="file-inventory",
                source=Path("source.bin"),
                output_path=output_path,
                case_id="CASE",
                source_id="SRC",
            )

            self.assertEqual(payload["pipeline_status"], "review-required")
            self.assertFalse(output_path.exists())
            self.assertTrue(output_path.with_name(output_path.name + ".partial").is_file())
            self.assertEqual(payload["artifact_store"]["record_count"], 1)
            self.assertEqual(payload["worker"]["return_code"], 9)

    def test_worker_parse_cli_writes_jsonl_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            output_path = root / "worker-artifacts.jsonl"
            worker = write_worker_script(
                root,
                """
                import json
                print(json.dumps({
                    "schema": "ArtifactRecordV1",
                    "artifact_id": "CASE:SRC:file:1",
                    "artifact_family": "file-system",
                    "artifact_type": "file-inventory-record",
                    "parser": "fake-worker",
                    "parser_version": "0.1",
                    "source": {
                        "case_id": "CASE",
                        "source_id": "SRC",
                        "source_path": "source.bin",
                        "offset": None,
                        "length": 10,
                        "hashes": {}
                    },
                    "confidence": 0.9,
                    "validation_required": False,
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": ["contract-test"],
                    "legal_limitations": ["not evidence"],
                    "fields": {}
                }))
                """,
            )
            stdout = io.StringIO()

            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "worker-parse",
                        "source.bin",
                        "--kind",
                        "file-inventory",
                        "--worker",
                        str(worker),
                        "--output",
                        str(output_path),
                        "--json",
                    ]
                )

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["pipeline_status"], "ok")
            self.assertTrue(output_path.is_file())
            self.assertTrue(output_path.with_suffix(".jsonl.manifest.json").is_file())

    def test_worker_parse_cli_reads_worker_from_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            output_path = root / "worker-artifacts.jsonl"
            worker = write_worker_script(
                root,
                """
                import json
                print(json.dumps({
                    "schema": "ArtifactRecordV1",
                    "artifact_id": "CASE:SRC:noop:1",
                    "artifact_family": "worker-health",
                    "artifact_type": "noop-worker-record",
                    "parser": "fake-worker",
                    "parser_version": "0.1",
                    "source": {
                        "case_id": "CASE",
                        "source_id": "SRC",
                        "source_path": "source.bin",
                        "offset": None,
                        "length": None,
                        "hashes": {}
                    },
                    "confidence": 1.0,
                    "validation_required": False,
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": ["contract-test"],
                    "legal_limitations": ["not evidence"],
                    "fields": {}
                }))
                """,
            )
            stdout = io.StringIO()
            previous = os.environ.get("RAPIDTRIAGE_RUST_WORKER")
            os.environ["RAPIDTRIAGE_RUST_WORKER"] = str(worker)
            try:
                with contextlib.redirect_stdout(stdout):
                    exit_code = main(
                        [
                            "worker-parse",
                            "source.bin",
                            "--kind",
                            "noop",
                            "--output",
                            str(output_path),
                            "--json",
                        ]
                    )
            finally:
                if previous is None:
                    os.environ.pop("RAPIDTRIAGE_RUST_WORKER", None)
                else:
                    os.environ["RAPIDTRIAGE_RUST_WORKER"] = previous

            self.assertEqual(exit_code, 0)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["pipeline_status"], "ok")
            self.assertTrue(output_path.is_file())

    def test_missing_worker_is_clear_error(self) -> None:
        client = RustWorkerClient(executable=Path("/definitely/missing/rapid-worker"))

        with self.assertRaises(WorkerError):
            client.parse(kind="noop", source=Path("source.bin"))

    def test_worker_output_is_read_as_utf8_and_a_bad_line_is_reported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            worker = write_worker_script(
                Path(tmp_dir),
                """
                sys.stdout.buffer.write(b'\\xff\\xfe{"bad": 1}\\n')
                sys.stdout.buffer.write('{"name": "홍길동"}\\n'.encode("utf-8"))
                sys.stderr.buffer.write('경고\\n'.encode("utf-8"))
                """,
            )
            result = RustWorkerClient(executable=worker, timeout_seconds=5).parse(kind="noop", source=Path("source.bin"))

        self.assertEqual(result.records, [{"name": "홍길동"}])
        self.assertEqual([(error["type"], error["line_number"]) for error in result.errors], [("invalid-utf8-jsonl", 1)])
        self.assertEqual(result.stderr, "경고\n")

    @unittest.skipIf(os.name == "nt", "the host code page is set by Windows itself, not by LC_ALL")
    def test_cp949_host_reads_every_utf8_record(self) -> None:
        # A Korean Windows default (CP949) used to decode the worker's UTF-8 output: the reader thread died on
        # the first Hangul line and the run ended "ok" with 0 records. A CP949 locale reproduces it here.
        probe = subprocess.run(
            [sys.executable, "-X", "utf8=0", "-c", "import locale; print(locale.getencoding())"],
            env={**os.environ, "LC_ALL": "ko_KR.CP949", "PYTHONUTF8": "0"},
            capture_output=True,
            text=True,
            check=False,
        )
        if probe.stdout.strip().upper() != "CP949":
            self.skipTest("no ko_KR.CP949 locale on this host")
        with tempfile.TemporaryDirectory() as tmp_dir:
            worker = write_worker_script(
                Path(tmp_dir),
                """
                for name in ("가나다", "홍길동", "한글 이름"):
                    sys.stdout.buffer.write(('{"name": "' + name + '"}\\n').encode("utf-8"))
                """,
            )
            child = (
                "import json, sys; from pathlib import Path; from rapidtriage.core.worker import RustWorkerClient; "
                "result = RustWorkerClient(executable=Path(sys.argv[1]), timeout_seconds=10).parse(kind='noop', source=Path('s')); "
                "print(json.dumps({'ok': result.ok, 'names': [r['name'] for r in result.records]}, ensure_ascii=True))"
            )
            completed = subprocess.run(
                [sys.executable, "-X", "utf8=0", "-c", child, str(worker)],
                env={**os.environ, "LC_ALL": "ko_KR.CP949", "PYTHONUTF8": "0", "PYTHONPATH": str(Path(__file__).resolve().parents[1])},
                capture_output=True,
                check=False,
            )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout), {"ok": True, "names": ["가나다", "홍길동", "한글 이름"]})

    def test_reader_failure_ends_the_run_as_failed(self) -> None:
        class FailingStdout:
            def __init__(self, stream):
                self.stream = stream

            def __iter__(self):
                yield self.stream.readline()
                raise OSError("synthetic pipe read failure")

            def close(self):
                self.stream.close()

        real_popen = subprocess.Popen

        def popen_with_failing_stdout(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            process.stdout = FailingStdout(process.stdout)
            return process

        with tempfile.TemporaryDirectory() as tmp_dir:
            worker = write_worker_script(Path(tmp_dir), 'print(\'{"n": 1}\')\nprint(\'{"n": 2}\')')
            with mock.patch.object(subprocess, "Popen", popen_with_failing_stdout):
                result = RustWorkerClient(executable=worker, timeout_seconds=10).parse(kind="noop", source=Path("source.bin"))

        self.assertFalse(result.ok)
        self.assertEqual(result.records, [{"n": 1}])
        self.assertEqual([error["type"] for error in result.errors], ["worker-stream-read-failed"])

    @unittest.skipIf(os.name == "nt", "the fake worker runs behind a .bat launcher whose pid differs")
    def test_failing_record_callback_kills_and_reaps_the_worker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            pid_file = Path(tmp_dir) / "worker.pid"
            worker = write_worker_script(
                Path(tmp_dir),
                f"""
                import os, time
                open({str(pid_file)!r}, "w").write(str(os.getpid()))
                print('{{"n": 1}}', flush=True)
                time.sleep(60)
                """,
            )
            client = RustWorkerClient(executable=worker, timeout_seconds=60)

            def reject(_record):
                raise ValueError("synthetic rejected record")

            with self.assertRaisesRegex(ValueError, "synthetic rejected record"):
                client._run_worker(
                    kind="noop", source=Path("source.bin"), case_id="CASE", source_id="SRC", extra_args=(), on_record=reject
                )
            pid = int(pid_file.read_text(encoding="utf-8"))
        with self.assertRaises(ProcessLookupError):  # killed and reaped, not a zombie left behind
            os.kill(pid, 0)


def write_worker_script(root: Path, body: str) -> Path:
    path = root / "fake_worker.py"
    path.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "_args = sys.argv[1:]\n"
        + textwrap.dedent(body).strip()
        + "\n",
        encoding="utf-8",
    )
    path.chmod(path.stat().st_mode | 0o111)
    if os.name == "nt":
        # Windows cannot execute shebang scripts directly; launch them through
        # a batch wrapper so the fake worker behaves like a compiled binary.
        # cmd.exe reads .bat text in the console code page (CP949 on Korean
        # Windows), so a non-ASCII interpreter path is passed through the
        # inherited environment instead of the file text.
        os.environ["RAPIDTRIAGE_FAKE_WORKER_PYTHON"] = sys.executable
        launcher = root / "fake_worker.bat"
        launcher.write_text(
            '@"%RAPIDTRIAGE_FAKE_WORKER_PYTHON%" "%~dp0fake_worker.py" %*\r\n',
            encoding="ascii",
        )
        return launcher
    return path


if __name__ == "__main__":
    unittest.main()
