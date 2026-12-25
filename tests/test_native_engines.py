"""Default (``auto``) Rust engine selection, and proof that the installed engines are the ones used.

``AutoSelectionTests`` run everywhere (the engine loaders are replaced). ``InstalledEnginesTests``
need the Rust engines of this installation: with ``RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES=1`` (CI: the
Windows test job on a checkout build, and the native-wheels job on each installed platform wheel)
a missing or unusable engine fails them; otherwise they skip unless every engine is built.

Self-contained (no ``tests.*`` imports): the native-wheels job runs this file from outside the
checkout so that ``rapidtriage`` is the installed wheel.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import struct
import sys
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path

import rapidtriage
from rapidtriage.artifacts.windows import evtx_engine, registry_engine
from rapidtriage.artifacts.windows.eventlog import EVTX_NATIVE_DECODER_VERSION
from rapidtriage.core import (
    collect_engine,
    doctor,
    e01_extract_engine,
    mediascan_engine,
    memscan,
    native_accel,
    native_engines,
    ntfs_native,
    textdup_engine,
)

REQUIRE = os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES") == "1"
ENGINE_ENV_VARS = {spec.env_var for spec in native_engines.ENGINES}
NATIVE_DIR = Path(rapidtriage.__file__).resolve().parent / "native"
WARN_LOGGER = native_engines.LOGGER.name


def auto_engine_env() -> unittest.mock._patch_dict:  # type: ignore[name-defined]
    """Exercise auto selection for each engine, including the opt-in collector."""
    kept = {key: value for key, value in os.environ.items() if key not in ENGINE_ENV_VARS}
    kept["RAPIDTRIAGE_COLLECTION_INDEX"] = "1"
    kept[collect_engine.ENGINE_ENV] = "auto"
    return unittest.mock.patch.dict(os.environ, kept, clear=True)


class AutoSelectionTests(unittest.TestCase):
    def setUp(self) -> None:
        native_engines.warn_auto_fallback.cache_clear()
        self.addCleanup(native_engines.warn_auto_fallback.cache_clear)
        native_engines.warn_fallback_notice.cache_clear()
        self.addCleanup(native_engines.warn_fallback_notice.cache_clear)
        patcher = auto_engine_env()
        patcher.start()
        self.addCleanup(patcher.stop)

    def assert_one_warning(self, logs: unittest._AssertLogsContext, label: str, reason: str) -> None:  # type: ignore[name-defined]
        messages = [record.getMessage() for record in logs.records]
        self.assertEqual(len(messages), 1, messages)
        self.assertIn(f"Rust {label} 엔진을 쓸 수 없어 Python 엔진으로 처리합니다", messages[0])
        self.assertIn(reason, messages[0])
        self.assertIn("rapidtriage doctor", messages[0])

    def test_memscan_rejects_legacy_abi_without_checkout_sources(self) -> None:
        module = types.ModuleType(memscan.MEMSCAN_NATIVE_MODULE)
        module.ABI_VERSION = 3
        module.engine_version = lambda: memscan.MEMSCAN_NATIVE_VERSION
        spec = next(spec for spec in native_engines.ENGINES if spec.key == "memscan")
        with (
            unittest.mock.patch.dict(sys.modules, {spec.module: module}),
            unittest.mock.patch.object(memscan, "_extension", None),
            unittest.mock.patch.object(native_engines, "checkout_source_digest", return_value=None),
            unittest.mock.patch.object(native_engines, "ENGINES", (spec,)),
        ):
            self.assertEqual(memscan.resolve_memscan_engine().active, "python")
            status, = native_engines.engine_statuses()
        self.assertFalse(status["loaded"])
        self.assertEqual(status["fallback_reason"], "abi-mismatch: built 3, expected 4")

    def test_collect_receipt_keeps_the_first_loaded_build_digest(self) -> None:
        name = "fixture_collect_build"
        collect_engine.load_collect_extension.cache_clear()
        self.addCleanup(collect_engine.load_collect_extension.cache_clear)
        self.addCleanup(sys.modules.pop, name, None)
        spec = next(spec for spec in native_engines.ENGINES if spec.key == "collect")
        with (
            tempfile.TemporaryDirectory() as directory,
            unittest.mock.patch.object(sys, "path", [directory, *sys.path]),
            unittest.mock.patch.object(collect_engine, "NATIVE_MODULE", name),
            unittest.mock.patch.object(native_engines, "ENGINES", (spec,)),
        ):
            path = Path(directory) / f"{name}.py"
            build = (
                f"ABI_VERSION = {collect_engine.ABI_VERSION}\n"
                f"SOURCE_DIGEST = {native_engines.checkout_source_digest('rapid-collect')!r}\n"
                f"def engine_version(): return {collect_engine.ENGINE_VERSION!r}\n"
                "def list_entries(*args): return []\n"
                "def scan_files(*args): return []\n"
            ).encode()
            path.write_bytes(build)
            self.assertIsNotNone(collect_engine.selected_module())
            replacement = path.with_suffix(".staging")
            replacement.write_bytes(build + b"# replacement\n")
            replacement.replace(path)
            status, = native_engines.engine_statuses()
            self.assertEqual((status["active"], status["loaded"]), ("rust", True))
            self.assertEqual(status["sha256"], hashlib.sha256(build).hexdigest())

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

        with unittest.mock.patch.object(memscan, "load_memscan_extension", return_value=(None, "no-memscan")):
            with self.assertLogs(WARN_LOGGER, logging.WARNING) as logs:
                memscan_engines = [memscan.resolve_memscan_engine() for _ in range(2)]
        self.assert_one_warning(logs, "메모리 잔재 스캔", "no-memscan")
        self.assertEqual({(e.requested, e.active, tuple(e.row_fields())) for e in memscan_engines}, {("auto", "python", ())})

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
            {"native_registry_engine": "rust", "native_registry_engine_requested": "auto"},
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

        with unittest.mock.patch.object(memscan, "load_memscan_extension", return_value=(module, "")):
            memscan_engine = memscan.resolve_memscan_engine()
        self.assertIs(memscan_engine.module, module)
        self.assertEqual(memscan_engine.row_fields(), {"native_memscan_engine": "rust", "native_memscan_engine_requested": "auto"})

    def test_rows_of_the_residue_scan_carry_no_notice_when_python_runs(self) -> None:
        # Why the Rust residue scan is not used is reported by doctor and the run audit, not in rows.
        with unittest.mock.patch.dict(os.environ, {"RAPIDTRIAGE_MEMSCAN_ENGINE": "rust"}):
            with unittest.mock.patch.object(memscan, "load_memscan_extension", return_value=(None, "no-memscan")):
                with self.assertLogs(memscan.LOGGER.name, logging.WARNING):
                    engine = memscan.resolve_memscan_engine()
        self.assertEqual((engine.requested, engine.active, engine.row_fields()), ("rust", "python", {}))

    def test_collect_backend_follows_the_reported_selection(self) -> None:
        module = types.ModuleType("rapid_collect_native")
        for requested in ("auto", "rust", "python", "unknown"):
            for build in (module, None):
                reason = "" if build else "import-failed"
                with self.subTest(requested=requested, installed=bool(build)), unittest.mock.patch.dict(
                    os.environ, {collect_engine.ENGINE_ENV: requested}
                ), unittest.mock.patch.object(collect_engine, "load_collect_extension", return_value=(build, reason)):
                    selected = collect_engine.selected_module()
                    status = next(entry for entry in native_engines.engine_statuses() if entry["engine"] == "collect")
                    expected = build if requested in ("auto", "rust") else None
                    self.assertIs(selected, expected)
                    self.assertEqual(status["active"], "rust" if selected else "python")
                    if requested in ("auto", "rust"):
                        self.assertEqual(status["fallback_reason"], reason)

    def test_explicit_rust_without_a_build_logs_the_notice_and_keeps_it_out_of_the_rows(self) -> None:
        ntfs_native._warn_once.cache_clear()
        self.addCleanup(ntfs_native._warn_once.cache_clear)
        fresh_registry_log = unittest.mock.patch.object(registry_engine, "_logged_notices", set())
        with fresh_registry_log, unittest.mock.patch.dict(os.environ, {spec.env_var: "rust" for spec in native_engines.ENGINES}):
            with unittest.mock.patch.object(evtx_engine, "load_native_evtx_decoder", return_value=(None, "no-evtx")):
                # Row readers resolve the EVTX engine too (profile expansion behind GET routes): quiet.
                # The eventlog collector logs the notice (tests/test_evtx_engine_diff.py).
                with self.assertNoLogs(WARN_LOGGER, logging.WARNING):
                    selection = evtx_engine.resolve_evtx_engine(None)
                    self.assertIsNone(evtx_engine.native_row_kernels(None))
            with unittest.mock.patch.object(registry_engine, "load_registry_extension", return_value=(None, "no-registry")):
                with self.assertLogs(registry_engine.LOGGER.name, logging.WARNING) as registry_logs:
                    status = registry_engine.registry_engine_status()
            with unittest.mock.patch.object(ntfs_native, "load_native_ntfs_parser", return_value=(None, "no-ntfs")):
                with self.assertLogs(ntfs_native._LOG.name, logging.WARNING) as ntfs_logs:
                    engine = ntfs_native.resolve_ntfs_engine()
        # The console sees why Python runs ...
        self.assertIn("no-evtx", selection.notice_ko)
        self.assertIn("no-registry", registry_logs.records[0].getMessage())
        self.assertIn("no-ntfs", ntfs_logs.records[0].getMessage())
        # ... the rows only which engine decoded them and which was requested: the same evidence and
        # code give the same rows whatever builds this installation has (the run audit keeps why).
        self.assertEqual(selection.file_row_fields({}), {"native_evtx_engine": "python", "native_evtx_engine_requested": "rust"})
        self.assertEqual(
            registry_engine.registry_engine_row_fields(status),
            {"native_registry_engine": "python", "native_registry_engine_requested": "rust"},
        )
        self.assertEqual(engine.provenance("mft"), {"native_mft_engine": "python", "native_mft_engine_requested": "rust"})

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
                "row-pipeline": ("auto", "python", "row-pipeline-missing"),
                "registry": ("auto", "rust", ""),
                "ntfs": ("python", "python", "RAPIDTRIAGE_NTFS_ENGINE=python"),
                "e01-extract": ("fortran", "python", "알 수 없는 값 RAPIDTRIAGE_E01_EXTRACT_ENGINE='fortran'"),
                "memscan": ("auto", "python", "memscan-missing"),
                "collect": ("auto", "python", "collect-missing"),
                "textdup": ("auto", "python", "textdup-missing"),
                "mediascan": ("auto", "python", "mediascan-missing"),
            },
        )
        self.assertEqual((statuses["registry"]["version"], statuses["registry"]["path"]), ("9.9.9", str(NATIVE_DIR / "x.so")))

    def test_the_eventlog_option_overrides_the_environment_for_the_evtx_entry(self) -> None:
        # The run audit and the replay comparison name the selection the EVTX rows got: the collector
        # option (--eventlog-evtx-engine) wins over RAPIDTRIAGE_EVTX_ENGINE, as in resolve_evtx_engine.
        def fake_load(key: str) -> tuple[object, str]:
            return None, f"stale-build: {key}"

        with unittest.mock.patch.object(native_engines, "load_engine", side_effect=fake_load), unittest.mock.patch.dict(
            os.environ, {"RAPIDTRIAGE_EVTX_ENGINE": "python"}
        ):
            by_env = next(s for s in native_engines.engine_statuses() if s["engine"] == "evtx")
            by_option = next(s for s in native_engines.engine_statuses("rust") if s["engine"] == "evtx")
            pinned = next(s for s in native_engines.engine_statuses("python") if s["engine"] == "evtx")
            registry = next(s for s in native_engines.engine_statuses("python") if s["engine"] == "registry")
        self.assertEqual((by_env["requested"], by_env["fallback_reason"]), ("python", "RAPIDTRIAGE_EVTX_ENGINE=python"))
        # A stale build behind a requested rust is recorded even when the environment says python.
        self.assertEqual((by_option["requested"], by_option["active"], by_option["fallback_reason"]), ("rust", "python", "stale-build: evtx"))
        self.assertEqual((pinned["requested"], pinned["fallback_reason"]), ("python", "--eventlog-evtx-engine=python"))
        self.assertEqual(registry["requested"], "auto")  # the option is the eventlog collector's only

    def test_doctor_reports_ntfs_rows_as_python_with_where_rust_runs(self) -> None:
        def fake_load(key: str) -> tuple[object, str]:
            return types.SimpleNamespace(engine_version=lambda: "0.1.0", __file__=str(NATIVE_DIR / f"{key}.so")), ""

        with unittest.mock.patch.object(native_engines, "load_engine", side_effect=fake_load):
            statuses = {status["engine"]: status for status in native_engines.engine_statuses()}
            check = doctor.check_native_engines()
        # The run's $MFT/$J collector reads Python-only fields: its rows are Python's, whatever loads.
        ntfs = statuses["ntfs"]
        self.assertEqual((ntfs["loaded"], ntfs["active"], ntfs["fallback_reason"], ntfs["note"]), (True, "python", "", native_engines.NTFS_RUN_NOTE))
        self.assertEqual(
            {key: s["active"] for key, s in statuses.items() if key != "ntfs"},
            {"evtx": "rust", "row-pipeline": "rust", "registry": "rust", "e01-extract": "rust", "memscan": "rust", "collect": "rust", "textdup": "rust", "mediascan": "rust"},
        )
        self.assertEqual(check.status, doctor.OK)
        self.assertIn("Rust 엔진 8/9 사용 중", check.summary)
        self.assertIn(f"NTFS: {native_engines.NTFS_RUN_NOTE}", check.summary)
        text = doctor.format_doctor_text(
            {
                "status": "ok",
                "version": "",
                "summary": {"ok": 1, "warn": 0, "error": 0},
                "platform": {"system": "", "release": "", "machine": "", "python": "", "executable": ""},
                "paths": {"app_data_dir": "", "static_dir": ""},
                "checks": [check.to_dict()],
            }
        )
        self.assertIn(f"NTFS (rapid_ntfs_native): python — {native_engines.NTFS_RUN_NOTE} ({NATIVE_DIR / 'ntfs.so'})", text)


class StaleBuildTests(unittest.TestCase):
    """A build compiled from other Rust sources than the checkout's is refused, whatever its version."""

    CHECKOUT_DIGEST = "a" * 64

    def setUp(self) -> None:
        native_engines.warn_auto_fallback.cache_clear()
        self.addCleanup(native_engines.warn_auto_fallback.cache_clear)
        patcher = auto_engine_env()
        patcher.start()
        self.addCleanup(patcher.stop)
        # engine_statuses() under a patched checkout digest loads the real NTFS and E01 builds as
        # stale; their loaders cache that result, so keep it from leaking into later tests.
        ntfs_native.load_native_ntfs_parser.cache_clear()
        self.addCleanup(ntfs_native.load_native_ntfs_parser.cache_clear)
        collect_engine.load_collect_extension.cache_clear()
        self.addCleanup(collect_engine.load_collect_extension.cache_clear)
        textdup_engine.load_textdup_extension.cache_clear()
        self.addCleanup(textdup_engine.load_textdup_extension.cache_clear)
        e01_cache = unittest.mock.patch.object(e01_extract_engine, "_extension", None)
        e01_cache.start()
        self.addCleanup(e01_cache.stop)

    def test_source_digest_covers_what_cargo_compiles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            crate = workspace / "crates" / "demo"
            (crate / "src" / "nested").mkdir(parents=True)
            (workspace / "Cargo.toml").write_bytes(b"[workspace]\n")
            (workspace / "Cargo.lock").write_bytes(b"version = 4\n")
            (crate / "Cargo.toml").write_bytes(b"[package]\nname = 'demo'\n")
            (crate / "build.rs").write_bytes(b"fn main() {}\n")
            module = crate / "src" / "nested" / "mod.rs"
            module.write_bytes(b"pub const TIE: f64 = 0.25;\n")
            digest = native_engines.crate_source_digest("demo", workspace)
            self.assertRegex(str(digest), "^[0-9a-f]{64}$")

            module.write_bytes(b"pub const TIE: f64 = 0.25;\r\n")  # a CRLF (Windows) checkout of the same source
            (crate / "src" / ".mod.rs.swp").write_bytes(b"editor state")
            self.assertEqual(native_engines.crate_source_digest("demo", workspace), digest)

            changed = []
            for path, edit in (
                (module, b"pub const TIE: f64 = 0.2;\n"),
                (workspace / "Cargo.lock", b"version = 3\n"),
                (crate / "build.rs", b"fn main() { }\n"),
            ):
                before = path.read_bytes()
                path.write_bytes(edit)
                changed.append(native_engines.crate_source_digest("demo", workspace))
                path.write_bytes(before)
            self.assertNotIn(digest, changed)
            self.assertEqual(native_engines.crate_source_digest("demo", workspace), digest)
            self.assertIsNone(native_engines.crate_source_digest("absent", workspace))

    def install_build(self, key: str, digest: str | None) -> types.SimpleNamespace:
        """A loadable build of engine ``key`` that passes its version/ABI gate, carrying ``digest``."""
        module = types.SimpleNamespace(engine_version=lambda: "0.1.0", __file__=str(NATIVE_DIR / f"{key}.so"))
        if digest is not None:
            module.SOURCE_DIGEST = digest
        if key == "evtx":
            for name in ("EvtxChunkDecoder", *evtx_engine.NATIVE_ENGINE_FUNCTIONS):
                setattr(module, name, object())
            module.evtx_decoder_version = lambda: EVTX_NATIVE_DECODER_VERSION
            patchers = [unittest.mock.patch.object(native_accel, "_EXTENSION", module)]
        elif key == "row-pipeline":
            for name in native_accel.ROW_KERNEL_FUNCTIONS:
                setattr(module, name, unittest.mock.Mock())
            patchers = [unittest.mock.patch.object(native_accel, "_EXTENSION", module)]
        elif key == "registry":
            module.ABI_VERSION = registry_engine.REGISTRY_NATIVE_ABI_VERSION
            patchers = [
                unittest.mock.patch.dict(sys.modules, {registry_engine.REGISTRY_NATIVE_MODULE: module}),
                unittest.mock.patch.object(registry_engine, "_extension", None),
            ]
        elif key == "ntfs":
            module.engine_version = lambda: ntfs_native.RAPID_NTFS_VERSION
            ntfs_native.load_native_ntfs_parser.cache_clear()
            self.addCleanup(ntfs_native.load_native_ntfs_parser.cache_clear)
            patchers = [unittest.mock.patch.dict(sys.modules, {"rapid_ntfs_native": module})]
        elif key == "memscan":
            module.ABI_VERSION = memscan.MEMSCAN_NATIVE_ABI_VERSION
            module.engine_version = lambda: memscan.MEMSCAN_NATIVE_VERSION
            patchers = [
                unittest.mock.patch.dict(sys.modules, {memscan.MEMSCAN_NATIVE_MODULE: module}),
                unittest.mock.patch.object(memscan, "_extension", None),
            ]
        elif key in ("collect", "mediascan"):
            module.ABI_VERSION = collect_engine.ABI_VERSION
            module.list_entries = module.scan_files = module.MediaScanner = unittest.mock.Mock()
            collect_engine.load_collect_extension.cache_clear()
            self.addCleanup(collect_engine.load_collect_extension.cache_clear)
            patchers = [unittest.mock.patch.dict(sys.modules, {collect_engine.NATIVE_MODULE: module})]
        elif key == "textdup":
            module.ABI_VERSION = textdup_engine.ABI_VERSION
            module.engine_version = lambda: textdup_engine.ENGINE_VERSION
            module.near_duplicate_pairs = module.sequence_ratios = unittest.mock.Mock()
            textdup_engine.load_textdup_extension.cache_clear()
            self.addCleanup(textdup_engine.load_textdup_extension.cache_clear)
            patchers = [unittest.mock.patch.dict(sys.modules, {textdup_engine.NATIVE_MODULE: module})]
        else:
            module.ABI_VERSION = e01_extract_engine.E01_EXTRACT_NATIVE_ABI_VERSION
            module.engine_version = lambda: e01_extract_engine.E01_EXTRACT_NATIVE_VERSION
            patchers = [
                unittest.mock.patch.dict(sys.modules, {e01_extract_engine.E01_EXTRACT_NATIVE_MODULE: module}),
                unittest.mock.patch.object(e01_extract_engine, "_extension", None),
            ]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)
        return module

    def test_every_loader_refuses_a_build_of_other_sources_with_the_same_version(self) -> None:
        checkout = unittest.mock.patch.object(native_engines, "checkout_source_digest", return_value=self.CHECKOUT_DIGEST)
        for spec in native_engines.ENGINES:
            for digest, expected in (
                (self.CHECKOUT_DIGEST, ""),
                ("b" * 64, f"stale-build: {spec.crate} 빌드의 소스(bbbbbbbbbbbb)가 이 체크아웃의 소스(aaaaaaaaaaaa)와 다릅니다"),
                (None, f"stale-build: {spec.crate} 빌드에 소스 다이제스트가 없어"),
            ):
                with self.subTest(engine=spec.key, digest=digest), checkout:
                    module = self.install_build(spec.key, digest)
                    loaded, problem = native_engines.load_engine(spec.key)
                    if expected:
                        self.assertIsNone(loaded)
                        self.assertTrue(problem.startswith(expected), problem)
                        # Rebuild, or without cargo the CI wheel of the checked-out commit (not any CI run).
                        self.assertIn("`python scripts/build-native-accel.py`로 다시 빌드", problem)
                        self.assertIn("cargo가 없으면 체크아웃한 커밋과 같은 커밋의 CI 실행", problem)
                    else:
                        self.assertEqual((loaded, problem), (module, ""))
                    self.doCleanups()

    def test_auto_runs_python_and_warns_on_a_stale_build(self) -> None:
        self.install_build("registry", "b" * 64)
        # engine_statuses() loads every engine under the patched checkout digest: keep the other
        # loaders' caches from holding those "stale" results for later tests.
        ntfs_native.load_native_ntfs_parser.cache_clear()
        self.addCleanup(ntfs_native.load_native_ntfs_parser.cache_clear)
        for module, attribute in ((e01_extract_engine, "_extension"), (memscan, "_extension")):
            cache = unittest.mock.patch.object(module, attribute, None)
            cache.start()
            self.addCleanup(cache.stop)
        with unittest.mock.patch.object(native_engines, "checkout_source_digest", return_value=self.CHECKOUT_DIGEST):
            with self.assertLogs(WARN_LOGGER, logging.WARNING) as logs:
                status = registry_engine.registry_engine_status()
            registry = next(entry for entry in native_engines.engine_statuses() if entry["engine"] == "registry")
        self.assertEqual((status["active"], registry["loaded"], registry["active"]), ("python", False, "python"))
        self.assertIn("stale-build: rapid-registry", logs.records[0].getMessage())
        self.assertTrue(str(registry["fallback_reason"]).startswith("stale-build: rapid-registry"))

    def test_a_stale_memscan_build_runs_python_and_doctor_reports_it(self) -> None:
        self.install_build("memscan", "b" * 64)
        ntfs_native.load_native_ntfs_parser.cache_clear()
        self.addCleanup(ntfs_native.load_native_ntfs_parser.cache_clear)
        memscan._warn_once.cache_clear()
        self.addCleanup(memscan._warn_once.cache_clear)
        with unittest.mock.patch.dict(os.environ, {"RAPIDTRIAGE_MEMSCAN_ENGINE": "rust"}):
            with unittest.mock.patch.object(native_engines, "checkout_source_digest", return_value=self.CHECKOUT_DIGEST):
                with self.assertLogs(memscan.LOGGER.name, logging.WARNING) as logs:
                    engine = memscan.resolve_memscan_engine()
                entry = next(entry for entry in native_engines.engine_statuses() if entry["engine"] == "memscan")
                check = doctor.check_native_engines()
        self.assertEqual((engine.requested, engine.active, engine.row_fields()), ("rust", "python", {}))
        self.assertIn("stale-build: rapid-memscan", logs.records[0].getMessage())
        self.assertEqual((entry["loaded"], entry["requested"], entry["active"]), (False, "rust", "python"))
        self.assertTrue(str(entry["fallback_reason"]).startswith("stale-build: rapid-memscan "), entry["fallback_reason"])
        self.assertEqual(check.status, doctor.WARN)
        self.assertIn(entry["label"], check.summary.partition("Python으로 처리: ")[2].split(", "))

    def test_an_installed_wheel_without_sources_keeps_its_engines(self) -> None:
        module = self.install_build("registry", "b" * 64)
        with unittest.mock.patch.object(native_engines, "checkout_source_digest", return_value=None):
            self.assertEqual(native_engines.load_engine("registry"), (module, ""))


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
        patcher = auto_engine_env()
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_every_engine_loads_from_this_package_in_auto_mode(self) -> None:
        for status in native_engines.engine_statuses():
            with self.subTest(engine=status["engine"]):
                self.assertTrue(status["loaded"], f"{status['module']} did not load: {status['fallback_reason']}")
                # NTFS: the run collector stays on Python (Python-only fields); NTFS-meta analysis uses Rust.
                self.assertEqual((status["requested"], status["active"]), ("auto", "python" if status["engine"] == "ntfs" else "rust"))
                self.assertEqual(Path(str(status["path"])).resolve().parent, NATIVE_DIR)
                self.assertTrue(status["version"] or status["abi_version"])
                # The build is identified by its bytes and by the sources it was compiled from (the
                # checkout's when this is one; an installed wheel ships no sources to compare).
                self.assertEqual(status["sha256"], hashlib.sha256(Path(str(status["path"])).read_bytes()).hexdigest())
                self.assertRegex(str(status["source_digest"]), "^[0-9a-f]{64}$")
                checkout = native_engines.checkout_source_digest(str(status["crate"]))
                self.assertIn(checkout, (None, status["source_digest"]))

    def test_auto_selection_hands_each_parser_its_rust_engine(self) -> None:
        self.assertIsNotNone(collect_engine.selected_module())
        self.assertIsNotNone(mediascan_engine.selected_module())
        self.assertIsNotNone(evtx_engine.resolve_evtx_engine(None).native_module)
        self.assertEqual(registry_engine.registry_engine_status()["active"], "rust")
        self.assertEqual(ntfs_native.resolve_ntfs_engine().active, "rust")
        self.assertEqual(e01_extract_engine.e01_extract_engine_status()["active"], "rust")
        self.assertEqual(memscan.resolve_memscan_engine().active, "rust")
        self.assertEqual(textdup_engine.resolve_textdup_engine().active, "rust")

    def test_rust_evtx_scan_runs_and_matches_python(self) -> None:
        self.assertIsNotNone(native_accel.extension())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "one.evtx"
            _write_one_record_evtx(path)
            native = json.loads(native_accel.extension().scan_evtx(str(path), 100_000))
            python = native_accel._scan_evtx_python(path, 100_000)
        self.assertEqual(native, python)
        self.assertEqual([(r["record_id"], r["allocation_status"]) for r in native["records"]], [(1, "allocated"), (9, "slack")])

    def test_installed_collect_engine_reads_a_head_and_full_hashes(self) -> None:
        module = collect_engine.selected_module()
        self.assertIsNotNone(module)
        payload = bytes(range(256)) * 17
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "sample.bin"
            path.write_bytes(payload)
            [(entries, directory_error)] = module.list_entries([root], 2)
            [(name, info, stat_error)] = entries
            self.assertEqual((name, stat_error, directory_error), (path.name, None, None))
            # stat_result equality compares only ten tuple fields. Include the platform's
            # named fields (e.g. nanoseconds, birth time and Windows reparse attributes).
            self.assertIsInstance(info, os.stat_result)
            self.assertEqual(info.__reduce__()[1], path.lstat().__reduce__()[1])
            hashes = tuple(hashlib.new(algo, payload).hexdigest() for algo in ("md5", "sha1", "sha256"))
            self.assertEqual(module.scan_files([(path, True)], 2), [(payload[:4096], hashes, None, None)])


class FileIdentityTests(unittest.TestCase):
    """The identity a path and an open handle agree on.

    ``_file_sha256`` hashes through a handle and refuses the digest when the handle is not the
    file the caller stat'ed. Any field the two stat calls disagree on therefore throws every
    digest away — on Windows that is ``st_ctime_ns`` (``os.stat`` gives the creation time,
    ``os.fstat`` the NTFS change time), and the engine audit loses the bytes it attests.
    """

    @staticmethod
    def _rebuilt_engine(directory: str) -> Path:
        """A built engine file, written the way the builder leaves one.

        **The second write matters.** On Windows a file written once has its creation time and
        its change time equal, so ``os.stat`` and ``os.fstat`` agree by accident and the bug
        hides. Writing again (or changing attributes) moves the change time alone — that is the
        state an installed or rebuilt engine is in.
        """
        path = Path(directory) / "engine.bin"
        path.write_bytes(b"first build")
        path.write_bytes(b"native")
        return path

    def test_a_path_and_a_handle_to_one_file_have_one_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._rebuilt_engine(tmp)
            from_path = native_engines._file_identity(os.stat(path))
            with open(path, "rb") as handle:
                from_handle = native_engines._file_identity(os.fstat(handle.fileno()))
        self.assertEqual(from_path, from_handle)

    def test_the_digest_survives_the_handle_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = self._rebuilt_engine(tmp)
            identity = native_engines._file_identity(os.stat(path))
            digest = native_engines._file_sha256(str(path), expected_identity=identity)
        self.assertEqual(digest, hashlib.sha256(b"native").hexdigest())

    def test_replaced_bytes_are_a_different_file(self) -> None:
        # Why the check exists: the builder stages by atomic replacement.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "engine.bin"
            path.write_bytes(b"native")
            identity = native_engines._file_identity(os.stat(path))
            replacement = Path(tmp) / "engine.new"
            replacement.write_bytes(b"rebuilt")
            os.replace(replacement, path)
            self.assertIsNone(native_engines._file_sha256(str(path), expected_identity=identity))


if __name__ == "__main__":
    unittest.main()
