"""Default (``auto``) Rust engine selection, and proof that the installed engines are the ones used.

``AutoSelectionTests`` run everywhere (the engine loaders are replaced). ``InstalledEnginesTests``
need the Rust engines of this installation: with ``RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES=1`` (CI: the
Windows test job on a checkout build, and the native-wheels job on each installed platform wheel)
a missing or unusable engine fails them; otherwise they skip unless every engine is built.

Self-contained (no ``tests.*`` imports): the native-wheels job runs this file from outside the
checkout so that ``rapidtriage`` is the installed wheel.
"""

from __future__ import annotations

import logging
import os
import struct
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import rapidtriage
from rapidtriage.artifacts.windows import evtx_engine, registry_engine
from rapidtriage.core import (
    e01_extract_engine,
    native_accel,
    native_engines,
    ntfs_native,
)

REQUIRE = os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1"
ENGINE_ENV_VARS = {spec.env_var for spec in native_engines.ENGINES}
NATIVE_DIR = Path(rapidtriage.__file__).resolve().parent / "native"
WARN_LOGGER = native_engines.LOGGER.name


def default_engine_env() -> unittest.mock._patch_dict:  # type: ignore[name-defined]
    """No RAPIDTRIAGE_*_ENGINE variable set: every engine on its default (auto)."""
    kept = {key: value for key, value in os.environ.items() if key not in ENGINE_ENV_VARS}
    return unittest.mock.patch.dict(os.environ, kept, clear=True)


class AutoSelectionTests(unittest.TestCase):
    def setUp(self) -> None:
        native_engines.warn_auto_fallback.cache_clear()
        self.addCleanup(native_engines.warn_auto_fallback.cache_clear)
        patcher = default_engine_env()
        patcher.start()
        self.addCleanup(patcher.stop)

    def assert_one_warning(self, logs: unittest._AssertLogsContext, label: str, reason: str) -> None:  # type: ignore[name-defined]
        messages = [record.getMessage() for record in logs.records]
        self.assertEqual(len(messages), 1, messages)
        self.assertIn(f"Rust {label} 엔진을 쓸 수 없어 Python 엔진으로 처리합니다", messages[0])
        self.assertIn(reason, messages[0])
        self.assertIn("rapidtriage doctor", messages[0])

    def test_auto_without_a_build_runs_python_warns_once_and_writes_python_rows(self) -> None:
        with unittest.mock.patch.object(evtx_engine, "load_native_evtx_decoder", return_value=(None, "no-evtx")):
            with self.assertLogs(WARN_LOGGER, logging.WARNING) as logs:
                selections = [evtx_engine.resolve_evtx_engine(None) for _ in range(2)]
            self.assertEqual(evtx_engine.native_row_kernels(None), None)
        self.assert_one_warning(logs, "EVTX", "no-evtx")
        self.assertEqual([(s.requested, s.active, s.file_row_fields({})) for s in selections], [("auto", "python", {})] * 2)

        with unittest.mock.patch.object(registry_engine, "load_registry_extension", return_value=(None, "no-registry")):
            with self.assertLogs(WARN_LOGGER, logging.WARNING) as logs:
                statuses = [registry_engine.registry_engine_status() for _ in range(2)]
        self.assert_one_warning(logs, "레지스트리", "no-registry")
        self.assertEqual({(s["active"], s["notice_ko"]) for s in statuses}, {("python", "")})
        self.assertEqual(registry_engine.registry_engine_row_fields(statuses[0]), {})

        with unittest.mock.patch.object(ntfs_native, "load_native_ntfs_parser", return_value=(None, "no-ntfs")):
            with self.assertLogs(WARN_LOGGER, logging.WARNING) as logs:
                engines = [ntfs_native.resolve_ntfs_engine() for _ in range(2)]
        self.assert_one_warning(logs, "NTFS", "no-ntfs")
        self.assertEqual({(e.active, tuple(e.provenance("mft"))) for e in engines}, {("python", ())})

        with unittest.mock.patch.object(e01_extract_engine, "load_extract_extension", return_value=(None, "no-extract")):
            with self.assertLogs(WARN_LOGGER, logging.WARNING) as logs:
                statuses = [e01_extract_engine.e01_extract_engine_status() for _ in range(2)]
        self.assert_one_warning(logs, "E01 추출", "no-extract")
        self.assertEqual({(s["requested"], s["active"], s["notice_ko"]) for s in statuses}, {("auto", "python", "")})

    def test_auto_with_a_build_uses_rust_and_records_it(self) -> None:
        module = object()
        with unittest.mock.patch.object(evtx_engine, "load_native_evtx_decoder", return_value=(module, "")):
            selection = evtx_engine.resolve_evtx_engine(None)
        self.assertIs(selection.native_module, module)
        fields = selection.file_row_fields({})
        self.assertEqual((fields["native_evtx_engine"], fields["native_evtx_engine_requested"]), ("rust", "auto"))

        with unittest.mock.patch.object(registry_engine, "load_registry_extension", return_value=(module, "")):
            status = registry_engine.registry_engine_status()
        self.assertEqual(
            registry_engine.registry_engine_row_fields(status),
            {"native_registry_engine": "rust", "native_registry_engine_requested": "auto", "native_registry_engine_notice_ko": ""},
        )

        with unittest.mock.patch.object(ntfs_native, "load_native_ntfs_parser", return_value=(module, "")):
            engine = ntfs_native.resolve_ntfs_engine()
            python_only_consumer = ntfs_native.resolve_ntfs_engine(reads_python_only=["hashes"])
        self.assertEqual((engine.active, engine.provenance("mft")["native_mft_engine_requested"]), ("rust", "auto"))
        # auto keeps Python for a consumer of Python-only fields, as expected: nothing to record.
        self.assertEqual((python_only_consumer.active, python_only_consumer.provenance("mft")), ("python", {}))

        with unittest.mock.patch.object(e01_extract_engine, "load_extract_extension", return_value=(module, "")):
            status = e01_extract_engine.e01_extract_engine_status()
        self.assertEqual((status["requested"], status["active"]), ("auto", "rust"))
        metadata = e01_extract_engine.extract_engine_metadata(status)
        self.assertEqual((metadata["native_e01_extract_engine"], metadata["native_e01_extract_engine_version"]), ("rust", e01_extract_engine.E01_EXTRACT_NATIVE_VERSION))

    def test_explicit_rust_without_a_build_still_records_a_notice(self) -> None:
        with unittest.mock.patch.dict(os.environ, {spec.env_var: "rust" for spec in native_engines.ENGINES}):
            with unittest.mock.patch.object(evtx_engine, "load_native_evtx_decoder", return_value=(None, "no-evtx")):
                selection = evtx_engine.resolve_evtx_engine(None)
            with unittest.mock.patch.object(registry_engine, "load_registry_extension", return_value=(None, "no-registry")):
                status = registry_engine.registry_engine_status()
        self.assertIn("no-evtx", selection.file_row_fields({})["native_evtx_engine_notice_ko"])
        self.assertIn("no-registry", registry_engine.registry_engine_row_fields(status)["native_registry_engine_notice_ko"])

    def test_engine_statuses_report_why_python_runs(self) -> None:
        loaded = unittest.mock.Mock(engine_version=lambda: "9.9.9", __file__=str(NATIVE_DIR / "x.so"))

        def fake_load(key: str) -> tuple[object, str]:
            return (loaded, "") if key == "registry" else (None, f"{key}-missing")

        with unittest.mock.patch.object(native_engines, "load_engine", side_effect=fake_load), unittest.mock.patch.dict(
            os.environ, {"RAPIDTRIAGE_NTFS_ENGINE": "python", "RAPIDTRIAGE_E01_EXTRACT_ENGINE": "fortran"}
        ):
            statuses = {status["engine"]: status for status in native_engines.engine_statuses()}
        self.assertEqual(
            {key: (s["requested"], s["active"], s["fallback_reason"]) for key, s in statuses.items()},
            {
                "evtx": ("auto", "python", "evtx-missing"),
                "registry": ("auto", "rust", ""),
                "ntfs": ("python", "python", "RAPIDTRIAGE_NTFS_ENGINE=python"),
                "e01-extract": ("fortran", "python", "알 수 없는 값 RAPIDTRIAGE_E01_EXTRACT_ENGINE='fortran'"),
            },
        )
        self.assertEqual((statuses["registry"]["version"], statuses["registry"]["path"]), ("9.9.9", str(NATIVE_DIR / "x.so")))


def _all_engines_load() -> bool:
    return all(native_engines.load_engine(spec.key)[0] is not None for spec in native_engines.ENGINES)


def _write_one_record_evtx(path: Path) -> None:
    """File header, one chunk (libyal libevtx layout) with one live record and one slack record."""
    blob = bytearray(4096 + 65536)
    blob[0:8] = native_accel.EVTX_FILE_SIGNATURE
    struct.pack_into("<Q", blob, 24, 3)
    chunk = 4096
    blob[chunk : chunk + 8] = native_accel.EVTX_CHUNK_SIGNATURE
    struct.pack_into("<QQQQ", blob, chunk + 8, 1, 1, 1, 1)
    struct.pack_into("<III", blob, chunk + 40, 128, 512, 576)
    for relative, record_id in ((512, 1), (1024, 9)):
        record = chunk + relative
        blob[record : record + 4] = native_accel.EVTX_RECORD_MAGIC
        struct.pack_into("<IQQ", blob, record + 4, 64, record_id, 0x01D9_0000_0000_0000 + record_id)
        struct.pack_into("<I", blob, record + 60, 64)
    path.write_bytes(bytes(blob))


@unittest.skipUnless(REQUIRE or _all_engines_load(), "Rust engines not built (python scripts/build-native-accel.py)")
class InstalledEnginesTests(unittest.TestCase):
    def setUp(self) -> None:
        patcher = default_engine_env()
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_every_engine_loads_from_this_package_and_is_the_default(self) -> None:
        for status in native_engines.engine_statuses():
            with self.subTest(engine=status["engine"]):
                self.assertTrue(status["loaded"], f"{status['module']} did not load: {status['fallback_reason']}")
                self.assertEqual((status["requested"], status["active"]), ("auto", "rust"))
                self.assertEqual(Path(str(status["path"])).resolve().parent, NATIVE_DIR)
                self.assertTrue(status["version"] or status["abi_version"])

    def test_default_selection_hands_each_parser_its_rust_engine(self) -> None:
        self.assertIsNotNone(evtx_engine.resolve_evtx_engine(None).native_module)
        self.assertEqual(registry_engine.registry_engine_status()["active"], "rust")
        self.assertEqual(ntfs_native.resolve_ntfs_engine().active, "rust")
        self.assertEqual(e01_extract_engine.e01_extract_engine_status()["active"], "rust")

    def test_rust_evtx_scan_runs_and_matches_python(self) -> None:
        self.assertEqual(native_accel.engine(), "pyo3-rapidcore")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "one.evtx"
            _write_one_record_evtx(path)
            native = native_accel.scan_evtx(path)
            python = native_accel._scan_evtx_python(path, 100_000)
        self.assertEqual(native, python)
        self.assertEqual([(r["record_id"], r["allocation_status"]) for r in native["records"]], [(1, "allocated"), (9, "slack")])


if __name__ == "__main__":
    unittest.main()
