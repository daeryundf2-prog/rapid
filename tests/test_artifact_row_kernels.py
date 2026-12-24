"""Selection and byte parity for the rapidcore kernels in the streaming row writer."""

import json
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.artifacts.windows.recent_files import RECENT_ROOT
from rapidtriage.core import artifacts, native_accel
from rapidtriage.core.schema_validation import load_schema, validate
from tests.ntfs_r3_fixtures import mft_record_times
from tests.windows_artifact_fixtures import (
    _write_execution_fixtures,
    _write_prefetch_fixture,
    _write_srum_database_fixture,
    build_minimal_lnk,
    build_minimal_shellbags_registry_hive,
)

KINDS = (
    "windows-prefetch", "windows-registry", "recent-files", "windows-shellbags",
    "windows-execution", "windows-filesystem", "email",
)


class RowKernelSelectionTests(unittest.TestCase):
    def test_only_verified_collectors_select_the_shared_kernels(self):
        module = object()
        with (
            patch.dict(os.environ, {native_accel.ROW_ENGINE_ENV: "auto", "RAPIDTRIAGE_EVTX_ENGINE": "python"}),
            patch.object(native_accel, "load_row_kernels", return_value=(module, "")),
        ):
            for kind in KINDS:
                with self.subTest(kind=kind):
                    self.assertIs(artifacts._native_row_kernels(object(), kind), module)
            self.assertIsNone(artifacts._native_row_kernels(object(), "eventlog"))
            self.assertIsNone(artifacts._native_row_kernels(object(), "browser"))

    def test_python_pin_and_broken_builds_use_reference_writer(self):
        with patch.dict(os.environ, {native_accel.ROW_ENGINE_ENV: "python"}), patch.object(native_accel, "extension") as load:
            self.assertIsNone(native_accel.selected_row_kernels())
            load.assert_not_called()
        with (
            patch.dict(os.environ, {native_accel.ROW_ENGINE_ENV: "rust"}),
            patch.object(native_accel, "extension", return_value=SimpleNamespace(dump_json_row=str)),
        ):
            module, reason = native_accel.load_row_kernels()
            self.assertIsNone(module)
            self.assertIn("profile_observe_details", reason)
            self.assertIsNone(native_accel.selected_row_kernels())


class RowWriterParityTests(unittest.TestCase):
    def test_collector_jsonl_and_profile_bytes(self):
        module, reason = native_accel.load_row_kernels()
        if module is None:
            if os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1":
                self.fail(reason)
            self.skipTest(reason)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            stamp = datetime(2024, 1, 1, tzinfo=timezone.utc)
            _write_prefetch_fixture(root / "Windows/Prefetch/SAMPLE.EXE-12345678.pf")
            recent = (root / "Users/test").joinpath(*RECENT_ROOT)
            recent.mkdir(parents=True)
            for name in ("one", "two"):
                (recent / f"{name}.lnk").write_bytes(build_minimal_lnk(rf"C:\data\{name}.txt", stamp))
            hive = root / "Users/test/UsrClass.dat"
            hive.write_bytes(build_minimal_shellbags_registry_hive(stamp))
            _write_execution_fixtures(root / "exports/execution.reg", root / "history.txt", root / "Amcache.hve")
            srum = root / "exports/srum-network.csv"
            srum.write_text(
                "Timestamp,Application,User,BytesSent,BytesReceived,EnergyUsage\n"
                "2024-04-01T05:06:07Z,한글 앱.exe,홍길동,9007199254740993,1,0.1\n"
                "2024-04-01T05:06:08Z,\"a\"\"b\\c.exe\",alice,abc,,1e-7\n",
                encoding="utf-8",
            )
            _write_srum_database_fixture(root / "Windows/System32/sru/SRUDB.dat")
            times = (stamp.isoformat(),) * 4
            names = ("보고서.docx", "a.txt", "image.jpg")
            (root / "$MFT").write_bytes(
                b"".join(mft_record_times(name=name, parent=5, si=times, fn=times, in_use=name != "a.txt") for name in names)
            )
            (root / "image.jpg").write_text("not a jpeg", encoding="utf-8")
            (root / "mail.eml").write_bytes(
                "From: 홍길동 <a@example.invalid>\r\nTo: b@example.invalid\r\nSubject: =?utf-8?b?6rOE7JW9?=\r\n"
                "Date: Mon, 01 Apr 2024 05:06:07 +0900\r\nMessage-ID: <1@example.invalid>\r\n\r\n본문\t\x01끝\r\n".encode()
            )
            (root / "reply.eml").write_bytes(
                b"From: b@example.invalid\r\nIn-Reply-To: <1@example.invalid>\r\nSubject: Re\r\n\r\n\xff\xfe body\r\n"
            )

            for kind in KINDS:
                with self.subTest(kind=kind):
                    outputs = []
                    for engine in ("python", "rust"):
                        records = Path(tmp) / f"{kind}-{engine}.jsonl"
                        with (
                            patch.dict(os.environ, {native_accel.ROW_ENGINE_ENV: engine}),
                            patch.object(module, "dump_json_row", wraps=module.dump_json_row) as dump,
                            patch.object(module, "profile_observe_details", wraps=module.profile_observe_details) as observe,
                        ):
                            payload = artifacts.run_artifact_collection(root, kind=kind, records_path=records, use_cache=False)
                        self.assertEqual(dump.called, engine == "rust")
                        self.assertEqual(observe.called, engine == "rust")
                        self.assertEqual(payload["summary"]["collection_status"], "completed", payload["parser_errors"])
                        self.assertGreater(payload["record_count"], 1)
                        profiles = json.dumps(payload[artifacts.PROFILES_PAYLOAD_KEY], ensure_ascii=False)
                        outputs.append((records.read_bytes(), profiles.encode("utf-8")))
                    self.assertEqual(outputs[0], outputs[1])

    def test_runtime_failures_preserve_rows_and_profiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "synthetic"
            recent = (root / "Users/test").joinpath(*RECENT_ROOT)
            recent.mkdir(parents=True)
            for name in ("one", "two", "three"):
                stamp = datetime(2024, 1, 1, tzinfo=timezone.utc)
                (recent / f"{name}.lnk").write_bytes(build_minimal_lnk(rf"C:\data\{name}.txt", stamp))

            def collect(module):
                records = Path(tmp) / "rows.jsonl"
                with patch.object(native_accel, "selected_row_kernels", return_value=module):
                    result = artifacts.run_artifact_collection(root, kind="recent-files", records_path=records)
                self.assertEqual(result["summary"]["collection_status"], "completed")
                self.assertGreaterEqual(result["record_count"], 3)
                # WHY: a case bookmark accepts the artifact output only when it matches its schema.
                validate(result, load_schema("artifacts.schema.json"))
                return records.read_bytes(), result[artifacts.PROFILES_PAYLOAD_KEY], result["summary"]

            rows, profiles, _ = collect(None)
            for kernel in native_accel.ROW_KERNEL_FUNCTIONS:
                with self.subTest(kernel=kernel):
                    # WHY: the other kernels decline, so the Python reference writes those bytes.
                    module = SimpleNamespace(**dict.fromkeys(native_accel.ROW_KERNEL_FUNCTIONS, lambda *_: None))
                    calls = 0

                    def fail(*args, kernel=kernel):
                        nonlocal calls
                        calls += 1
                        if calls == 1 and kernel == "dump_json_row":
                            return  # WHY: an earlier row's bytes are already on disk.
                        if kernel == "profile_observe_details":
                            args[0].clear()
                        elif kernel == "profile_strip_level":
                            args[0]["details"].clear()
                            args[0].pop("artifact_record", None)
                        raise RuntimeError("synthetic kernel failure")

                    setattr(module, kernel, fail)
                    actual, actual_profiles, summary = collect(module)
                    self.assertEqual((actual, actual_profiles), (rows, profiles))
                    self.assertEqual(summary["row_kernel_fallback_reason"], f"{kernel}: RuntimeError")
