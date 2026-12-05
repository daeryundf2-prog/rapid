"""Rust memory residue scan (``rapid_memscan_native``) against the Python reference.

Differential, on synthetic evidence only (tests/memscan_synthetic.py): the XPRESS decompressors on
valid and fuzzed streams (same bytes or the same error message, never a panic), the segment
readers on pagefiles, hiberfils and damaged or fuzzed hiberfils at many segment sizes and thread
counts (same segments, page maps, owned ranges and source statuses), the pattern scanner (same
offsets, counts and SQLCipher key literals as ``bytes.find`` / ``bytes.count`` / the regex), and
the KakaoTalk memory provider rows of both engines. A failure of the Rust engine mid-pass makes
the Python engine redo the pass, with the same rows and the reason recorded.

Needs the Rust build (``python scripts/build-native-accel.py --crate rapid-memscan``): skipped
without it, a failure with ``RAPIDTRIAGE_REQUIRE_RUST_MEMSCAN=1`` or
``RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES=1`` (CI). ``RAPIDTRIAGE_MEMSCAN_FUZZ_CASES`` sets the number
of fuzzed inputs per fuzz test (default 1500).
"""

from __future__ import annotations

import os
import random
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path
from typing import Any, BinaryIO

from rapidtriage.artifacts import kakaotalk_memory
from rapidtriage.artifacts.windows import xpress_huffman, xpress_lz77
from rapidtriage.core import memscan
from rapidtriage.core.kakaotalk import CHAT_MESSAGE_MARKERS, reverse_indicator_patterns
from rapidtriage.core.kakaotalk_residue_memory import (
    ResidueSourceStatus,
    iter_residue_segments,
    run_residue_pass,
)
from tests import memscan_synthetic as synthetic
from tests.test_kakaotalk_residue_memory import lz77_compress
from tests.xpress_huffman_encoder import compress as huffman_compress

REQUIRE = "1" in (os.environ.get("RAPIDTRIAGE_REQUIRE_RUST_MEMSCAN"), os.environ.get("RAPIDTRIAGE_REQUIRE_NATIVE_ENGINES"))
MODULE, PROBLEM = memscan.load_memscan_extension()
FUZZ_CASES = int(os.environ.get("RAPIDTRIAGE_MEMSCAN_FUZZ_CASES", "1500"))


def rust(threads: int = 4) -> memscan.MemscanEngine:
    return memscan.MemscanEngine(memscan.RUST, memscan.RUST, module=MODULE, threads=threads)


def outcome(decompress: object, data: bytes, size: int) -> tuple[str, object]:
    try:
        return ("ok", decompress(data, size))  # type: ignore[operator]
    except ValueError as exc:
        return ("error", str(exc))


def mutate(rng: random.Random, blob: bytes) -> bytes:
    data = bytearray(blob)
    choice = rng.randrange(5)
    if choice == 0 and data:
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
    elif choice == 1:
        del data[rng.randrange(len(data) + 1) :]
    elif choice == 2:
        data += rng.randbytes(rng.randint(1, 64))
    elif choice == 3 and data:
        at = rng.randrange(len(data))
        data[at : at + 16] = rng.randbytes(16)
    else:
        data = bytearray(rng.randbytes(rng.randint(0, 600)))
    return bytes(data)


def segments(source: Path, engine: memscan.MemscanEngine, segment_bytes: int) -> tuple[list[object], list[dict[str, object]]]:
    statuses: list[ResidueSourceStatus] = []
    found = [
        (segment.name, segment.data, segment.pages, segment.owned_start, segment.owned_end)
        for segment in iter_residue_segments([source], statuses=statuses, segment_bytes=segment_bytes, engine=engine)
    ]
    return found, [status.to_dict() for status in statuses]


class MemscanThreadSettingsTests(unittest.TestCase):
    def test_invalid_thread_counts_use_the_cpu_default(self) -> None:
        for setting in ("", "0", "²", str(2**128), "9" * 5000):
            with self.subTest(setting_length=len(setting)), unittest.mock.patch.dict(
                os.environ, {memscan.MEMSCAN_THREADS_ENV: setting}
            ), unittest.mock.patch.object(memscan.os, "cpu_count", return_value=12):
                self.assertEqual(memscan.memscan_thread_settings(rust_selected=True)["applied"], 8)

    def test_positive_decimal_override_is_not_capped_by_the_default(self) -> None:
        with unittest.mock.patch.dict(os.environ, {memscan.MEMSCAN_THREADS_ENV: " ١٦ "}):
            self.assertEqual(memscan.memscan_thread_settings(rust_selected=True)["applied"], 16)


@unittest.skipUnless(REQUIRE or MODULE is not None, f"rapid_memscan_native not usable: {PROBLEM}")
class DecompressorParityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.assertIsNotNone(MODULE, PROBLEM)

    def test_streams_decompress_alike_and_fuzzed_streams_fail_alike(self) -> None:
        rng = random.Random(113)
        plains = [
            synthetic.residue_bytes(size, seed, hits_per_mib=200)
            for seed, size in enumerate((1, 300, 4096, 3 * 4096 + 17, 16 * 4096))
        ]
        plains.append(b"ab" * 40000)
        codecs = (
            (huffman_compress, xpress_huffman.decompress, MODULE.xpress_huffman_decompress),
            (lz77_compress, xpress_lz77.decompress, MODULE.xpress_lz77_decompress),
        )
        streams = [(encode(plain), len(plain), python, native) for plain in plains for encode, python, native in codecs]
        for stream, size, python, native in streams:
            self.assertEqual(native(stream, size), python(stream, size))
        errors: set[str] = set()
        for case in range(FUZZ_CASES):
            stream, size, python, native = rng.choice(streams)
            data = mutate(rng, stream)
            size = rng.choice((size, size, rng.randint(-2, size + 70000), 17 * 1024 * 1024))
            expected = outcome(python, data, size)
            with self.subTest(case=case):
                self.assertEqual(outcome(native, data, size), expected)
            if expected[0] == "error":
                errors.add(str(expected[1]))
        # The fuzzing reached the decoders' error paths, not just the happy path.
        self.assertGreaterEqual(len(errors), 6, errors)


@unittest.skipUnless(REQUIRE or MODULE is not None, f"rapid_memscan_native not usable: {PROBLEM}")
class SegmentReaderParityTests(unittest.TestCase):
    def test_segments_and_statuses_match_on_intact_damaged_and_fuzzed_sources(self) -> None:
        rng = random.Random(29)
        hiberfil = synthetic.hiberfil_bytes(200, 4, hits_per_mib=30)
        every_size = (1, 4096, 5000, 2 * 4096 + 123, 65536, 256 * 1024, 64 * 1024 * 1024)
        some_sizes = (5000, 65536, 64 * 1024 * 1024)
        sources = {
            "pagefile.sys": (synthetic.residue_bytes(700 * 1024 + 123, 3, hits_per_mib=30), every_size[1:]),
            "swapfile.sys": (b"", every_size),
            "kakaotalk_7.dmp": (synthetic.residue_bytes(64 * 1024, 5, hits_per_mib=30), every_size[1:]),
            "hiberfil.sys": (hiberfil, every_size),
            **{f"{name}/hiberfil.sys": (blob, every_size) for name, blob in synthetic.corrupted_hiberfils(hiberfil, 8).items()},
        }
        for index in range(max(20, FUZZ_CASES // 50)):
            blob = mutate(rng, hiberfil) if index % 3 else hiberfil[: rng.randrange(len(hiberfil))]
            sources[f"fuzz-{index}/hiberfil.sys"] = (blob, some_sizes)
        with tempfile.TemporaryDirectory() as tmp:
            for relative, (blob, sizes) in sources.items():
                path = Path(tmp) / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(blob)
                for segment_bytes in sizes:
                    expected = segments(path, memscan.python_engine(), segment_bytes)
                    for threads in (1, 3):
                        with self.subTest(source=relative, segment_bytes=segment_bytes, threads=threads):
                            self.assertEqual(segments(path, rust(threads), segment_bytes), expected)

    @unittest.skipIf(os.name == "nt" or getattr(os, "geteuid", lambda: 0)() == 0, "mode 000 does not block reads here")
    def test_an_unreadable_source_gets_the_same_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("pagefile.sys", "hiberfil.sys"):
                path = Path(tmp) / name
                path.write_bytes(bytes(8192))
                path.chmod(0)
                try:
                    expected = segments(path, memscan.python_engine(), 4096)
                    with self.subTest(source=name):
                        self.assertEqual(expected[1][0]["status"], "error")
                        self.assertEqual(segments(path, rust(), 4096), expected)
                finally:
                    path.chmod(0o600)


@unittest.skipUnless(REQUIRE or MODULE is not None, f"rapid_memscan_native not usable: {PROBLEM}")
class ScannerParityTests(unittest.TestCase):
    def test_offsets_counts_and_key_literals_match_python(self) -> None:
        rng = random.Random(7)
        long_pattern = random.Random(3).randbytes(memscan.MAX_SCANNER_PATTERN_BYTES + 1)
        data = (
            synthetic.residue_bytes(3 * 1024 * 1024 + 5, 12, hits_per_mib=120)
            + b"aaaa ikm-wrap" + b"x'" + b"a" * 64 + b"'" + long_pattern * 2
        )
        plan = memscan.PatternPlan()
        for marker in CHAT_MESSAGE_MARKERS:
            plan.find(marker, 4)
        for _, _, pattern in reverse_indicator_patterns():
            plan.find(pattern, rng.choice((0, 1, 3, 300)))
        for pattern in (b"aa", b"a", b"SQLite format 3", *synthetic.key_store()[1]):
            plan.find(pattern, rng.choice((0, 1, 2)))
            plan.count(pattern)
        plan.find(b"", 5)
        plan.count(b"\0" * 9)
        # Kept out of the automaton (searched by Python), and caps a limit can produce.
        plan.find(long_pattern, 1)
        plan.count(long_pattern)
        plan.find(b"text", 2**63)
        plan.find(b"page", -4)
        plan.find_key_literals()
        python = memscan.segment_scanner(memscan.python_engine(), plan)(data)
        expected = (
            {pattern: list(python.offsets(pattern)) for pattern in plan.caps},
            {pattern: python.count(pattern) for pattern in plan.counted},
            list(python.key_literals()),
        )
        self.assertGreater(len(expected[2]), 10)
        for threads in (1, 3, 8):
            native = memscan.segment_scanner(rust(threads), plan)(data)
            with self.subTest(threads=threads):
                self.assertEqual(
                    (
                        {pattern: list(native.offsets(pattern)) for pattern in plan.caps},
                        {pattern: native.count(pattern) for pattern in plan.counted},
                        list(native.key_literals()),
                    ),
                    expected,
                )

    def test_key_literal_check_matches_the_regex(self) -> None:
        rng = random.Random(5)
        plan = memscan.PatternPlan()
        plan.find_key_literals()
        scan = memscan.segment_scanner(rust(2), plan)
        for case in range(FUZZ_CASES):
            pieces = [rng.choice((b"x'", b"'", b"x", b"g", b"0" * rng.choice((1, 32, 63, 64, 65, 95, 96, 97)), b"aF9"))]
            data = b"".join(rng.choice(pieces + [b"x'", b"'", b"f" * 64]) for _ in range(rng.randint(1, 12)))
            with self.subTest(case=case, data=data):
                self.assertEqual(list(scan(data).key_literals()), list(memscan.python_key_literals(data)()))


@unittest.skipUnless(REQUIRE or MODULE is not None, f"rapid_memscan_native not usable: {PROBLEM}")
class AnalysisParityTests(unittest.TestCase):
    def provider_rows(self, root: Path, engine: str) -> list[dict[str, object]]:
        with unittest.mock.patch.dict(os.environ, {memscan.MEMSCAN_ENGINE_ENV: engine}):
            return [record.to_dict() for record in kakaotalk_memory.KakaoTalkMemoryProvider().collect(root)]

    def test_provider_rows_match_and_name_the_engine(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            synthetic.write_case(root, 21, pagefile_bytes=2 * 1024 * 1024, hiberfil_pages=200, hits_per_mib=40)
            python = self.provider_rows(root, "python")
            native = self.provider_rows(root, "rust")
        self.assertGreater(len(python), 50)
        stripped = []
        for row in native:
            details = dict(row["details"])  # type: ignore[arg-type]
            provenance = {key: details.pop(key) for key in list(details) if key.startswith(memscan.MEMSCAN_ROW_PREFIX)}
            self.assertEqual(provenance, {"native_memscan_engine": "rust", "native_memscan_engine_requested": "rust"})
            stripped.append({**row, "details": details})
        self.assertEqual(stripped, python)

    def test_invalid_thread_settings_do_not_disable_native_scan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            synthetic.write_case(root, 21, pagefile_bytes=1024 * 1024, hiberfil_pages=20, hits_per_mib=40)
            for setting in ("²", str(2**128), "9" * 5000):
                with self.subTest(setting_length=len(setting)), unittest.mock.patch.dict(
                    os.environ, {memscan.MEMSCAN_ENGINE_ENV: "rust", memscan.MEMSCAN_THREADS_ENV: setting}
                ):
                    rows = kakaotalk_memory.KakaoTalkMemoryProvider().collect(root)
                    self.assertEqual({row.details.get("native_memscan_engine") for row in rows}, {"rust"})

    def test_a_native_failure_redoes_the_pass_on_python_and_records_why(self) -> None:
        from rapidtriage.core.kakaotalk import ResidueCarveAnalysis

        options = {
            "carve_dir": None,
            "max_hits": 50,
            "max_carve_bytes": 1 << 20,
            "include_row_preview": False,
            "max_rows_per_table": 0,
            "max_message_residues": 100,
            "include_message_preview": True,
            "write_carves": False,
        }

        class Failing:
            def __init__(self, *args: object) -> None:
                pass

            def scan(self, data: bytes) -> object:
                raise RuntimeError("rapid-memscan panicked: boom")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "evidence"
            synthetic.write_case(root, 22, pagefile_bytes=512 * 1024, hiberfil_pages=60, hits_per_mib=40)
            sources = [root / "hiberfil.sys", root / "pagefile.sys"]
            reference = ResidueCarveAnalysis(**options)
            run_residue_pass(sources, [reference], engine=memscan.python_engine())
            failing = ResidueCarveAnalysis(**options)
            engine = rust()
            engine.module = unittest.mock.Mock(ResidueReader=MODULE.ResidueReader, PatternScanner=Failing)
            with self.assertLogs(memscan.LOGGER.name, "WARNING"):
                returned = run_residue_pass(sources, [failing], engine=engine)
        self.assertEqual(failing.result(), reference.result())
        self.assertGreater(len(reference.result()["entries"]), 0)
        fields = returned.row_fields() if returned else {}
        self.assertEqual(fields["native_memscan_engine"], "python")
        self.assertIn("panicked: boom", fields["native_memscan_engine_fallback_reason"])


class NativeReadErrorTests(unittest.TestCase):
    """A read the Rust engine fails is reported with the error of Python's own read (no build needed)."""

    def status_after_failed_read(self, python_read_fails: bool) -> ResidueSourceStatus:
        class FailingReader:
            pages_read = 0
            failed_read = (4096, 8192)

            def __iter__(self) -> FailingReader:
                return self

            def __next__(self) -> object:
                raise OSError(1117, "native wording")

        module = types.SimpleNamespace(ResidueReader=types.SimpleNamespace(raw=lambda *args: FailingReader()))
        engine = memscan.MemscanEngine(memscan.RUST, memscan.RUST, module=module)
        real_open = Path.open
        replayed: list[tuple[int, int]] = []
        opens: list[Path] = []

        class DeviceErrorHandle:
            """An open file whose reads fail like a device error."""

            def __init__(self, handle: BinaryIO) -> None:
                self.handle = handle

            def __enter__(self) -> DeviceErrorHandle:
                return self

            def __exit__(self, *exc: object) -> None:
                self.handle.close()

            def seek(self, offset: int) -> None:
                self.handle.seek(offset)

            def read(self, length: int) -> bytes:
                replayed.append((self.handle.tell(), length))
                raise OSError(5, os.strerror(5))

        def open_path(path: Path, *args: Any, **kwargs: Any) -> object:
            opens.append(path)
            handle = real_open(path, *args, **kwargs)
            # Python keeps the source open while Rust reads it and repeats a failed read on it.
            return DeviceErrorHandle(handle) if python_read_fails else handle

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "pagefile.sys"
            source.write_bytes(bytes(3 * 4096))
            statuses: list[ResidueSourceStatus] = []
            with unittest.mock.patch.object(Path, "open", open_path):
                self.assertEqual(list(iter_residue_segments([source], statuses=statuses, engine=engine)), [])
        self.assertEqual(len(opens), 1)
        self.assertEqual(replayed, [(4096, 8192)] if python_read_fails else [])
        return statuses[0]

    def test_the_status_carries_the_python_read_error(self) -> None:
        status = self.status_after_failed_read(python_read_fails=True)
        self.assertEqual((status.status, status.errors), ("error", [str(OSError(5, os.strerror(5)))]))

    def test_the_native_error_stays_when_python_reads_the_range(self) -> None:
        status = self.status_after_failed_read(python_read_fails=False)
        self.assertEqual((status.status, status.errors), ("error", [str(OSError(1117, "native wording"))]))


class ProbeKeyLimitTests(unittest.TestCase):
    """The probe keeps at most ``key_limit`` key candidates during the pass and still returns the keys
    it would return keeping all of them (no build needed)."""

    def test_a_bounded_probe_returns_the_keys_of_an_unbounded_one(self) -> None:
        from rapidtriage.core.kakaotalk import ResidueProbeAnalysis

        rng = random.Random(4)
        literals = [b"x'" + bytes(rng.choice(b"0123456789abcdef") for _ in range(64)) + b"'" for _ in range(40)]
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "pagefile.sys"
            source.write_bytes(b" ".join(literals * 2) + bytes(4096))
            unbounded = ResidueProbeAnalysis(max_messages=0, include_message_preview=False, key_limit=0)
            run_residue_pass([source], [unbounded], engine=memscan.python_engine())
            digests = [str(candidate["candidate_sha256"]) for candidate in unbounded.key_candidates]
            self.assertEqual(len(digests), 40)
            for max_keys, known in ((5, set()), (5, set(digests[:3])), (5, set(digests[1:9:2])), (1, set(digests[:4]))):
                bounded = ResidueProbeAnalysis(max_messages=0, include_message_preview=False, key_limit=max_keys + len(known))
                run_residue_pass([source], [bounded], engine=memscan.python_engine())
                with self.subTest(max_keys=max_keys, known=len(known)):
                    self.assertLessEqual(len(bounded.key_candidates), max_keys + len(known))
                    self.assertEqual(
                        bounded.result(collect_keys=True, max_keys=max_keys, known_digests=known)[0],
                        unbounded.result(collect_keys=True, max_keys=max_keys, known_digests=known)[0],
                    )


if __name__ == "__main__":
    unittest.main()
