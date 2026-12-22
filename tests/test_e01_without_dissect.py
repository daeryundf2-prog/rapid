"""In-process E01 extraction with dissect.ntfs absent, as the product is distributed.

The extraction runs in a child process whose ``sys.modules`` blocks ``dissect``, on an E01 written
by ``tests/ewf_writer.py`` and opened by pyewf. Its tree, stats, ``$MFT`` dump, volume facts and
progress must equal what the dissect.ntfs reference engine gives for the same image.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

from rapidtriage.core import (
    doctor,
    e01_extract_engine,
    e01_lazy,
    e01_native,
    native_engines,
)
from rapidtriage.core.e01 import E01ExtractionError, extract_e01_to_directory
from rapidtriage.core.e01_native import NtfsVolumeFacts
from rapidtriage.core.e01_native.ntfs_walk import _record_times_ns
from rapidtriage.core.evidence import identify_evidence
from tests import ntfs_volume_gen as gen
from tests.ewf_writer import write_e01
from tests.test_e01_extract_rust_parity import REQUIRE, engine_stats, tree_manifest

ROOT = Path(__file__).resolve().parents[1]
PARTITION_BYTES = gen.PARTITION_SECTOR * gen.SECTOR
CHILD = """
import json, sys
from pathlib import Path

sys.modules["dissect"] = None
from rapidtriage.core import e01_native
from rapidtriage.core.e01 import extract_e01_to_directory

image, out = Path(sys.argv[1]), Path(sys.argv[2])
progress = []
result = e01_native.extract_e01_native(
    image, [image], out / "tree", system_dir=out / "_system", on_progress=lambda stats: progress.append(dict(stats))
)
run = extract_e01_to_directory(image, out / "stage", tool_resolver=lambda _name: None)
print(json.dumps({
    "ntfs_module_loaded": e01_native.NTFS is not None or any(name.startswith("dissect.") for name in sys.modules),
    "status": e01_native.native_e01_status(),
    "result": result,
    "last_progress": progress[-1],
    "manifest_engine": run.recovered_root_manifest["engine"],
    "recovery_scope": run.recovery_scope,
    "warnings": list(run.warnings),
    "history": [entry.get("engine") for entry in run.command_history],
    "checkpoint": json.loads((out / "stage" / "rapidtriage-e01-stage-status.json").read_text(encoding="utf-8")),
}))
"""


def _missing(*, reference: bool = False, pyewf: bool = False) -> str:
    module, problem = e01_extract_engine.load_extract_extension()
    if module is None:
        return f"rapid_extract_native unavailable: {problem}"
    if reference and e01_native.NTFS is None:
        return "dissect.ntfs is not installed"
    if pyewf and e01_native.pyewf is None:
        return "pyewf is not installed"
    return ""


def _require(missing: str) -> None:
    if missing and REQUIRE:
        raise AssertionError(missing)
    if missing:
        raise unittest.SkipTest(missing)


@contextlib.contextmanager
def without_reference_engine():
    with (
        patch.object(e01_native, "NTFS", None),
        patch.object(e01_native.media, "NTFS", None),
        patch.object(e01_native.extraction, "NTFS", None),
    ):
        yield


def no_rust_engine():
    return patch.multiple(
        e01_native.media, load_extract_extension=lambda: (None, "import-failed: synthetic")
    )


class WithoutDissectProcessTests(unittest.TestCase):
    temp: tempfile.TemporaryDirectory
    image: Path
    child: dict[str, Any]
    child_out: Path

    @classmethod
    def setUpClass(cls) -> None:
        _require(_missing(reference=True, pyewf=True))
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        base = Path(cls.temp.name)
        raw = base / "disk.raw"
        gen.build_disk_image(raw, bulk_files=60, bulk_dirs=3, seed=7)
        cls.image = base / "disk.E01"
        write_e01(cls.image, raw.read_bytes())
        cls.child_out = base / "c"
        env = {key: value for key, value in os.environ.items() if not key.startswith("RAPIDTRIAGE_")}
        completed = subprocess.run(
            [sys.executable, "-c", CHILD, str(cls.image), str(cls.child_out)],
            cwd=ROOT, env={**env, "PYTHONPATH": str(ROOT)}, capture_output=True, encoding="utf-8", timeout=300, check=False,
        )
        if completed.returncode:
            raise AssertionError(completed.stderr)
        cls.child = json.loads(completed.stdout)

    def reference(self) -> tuple[dict[str, Any], Path]:
        out = Path(tempfile.mkdtemp(dir=self.temp.name))
        with patch.dict(os.environ, {e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "python"}):
            result = e01_native.extract_e01_native(self.image, [self.image], out / "tree", system_dir=out / "_system")
        return result, out

    def test_extraction_equals_the_reference_engine(self) -> None:
        result = self.child["result"]
        reference, out = self.reference()
        self.assertFalse(self.child["ntfs_module_loaded"])
        self.assertEqual((result["extract_engine"]["active"], result["extract_engine"]["media_reader"]), ("rust", "rust-ewf"))
        self.assertNotIn("extract_engine", reference)
        self.assertEqual(tree_manifest(self.child_out / "tree"), tree_manifest(out / "tree"))
        self.assertGreater(result["stats"]["deleted_files"], 0)
        self.assertEqual(engine_stats(result["stats"]), engine_stats(reference["stats"]))
        self.assertEqual(
            {key: value for key, value in self.child["last_progress"].items() if key != "free_bytes_at_start"},
            {key: value for key, value in result["stats"].items() if key != "free_bytes_at_start"},
        )
        for key in ("partition_table", "selected_partition", "output_name_collisions", "volume_name", "serial", "media_size_bytes"):
            self.assertEqual(result[key], reference[key], key)

    def test_mft_dump_and_volume_facts_equal_what_dissect_reads(self) -> None:
        dumped = self.child_out / "_system" / "MFT.bin"
        with contextlib.closing(e01_native.open_ewf_segments([self.image])) as handle:
            reader = e01_native.EwfSectorReader(handle, base=PARTITION_BYTES)
            volume = e01_native.NTFS(reader)
            record = volume.mft.get(0)
            self.assertEqual(dumped.read_bytes(), record.open().read())
            self.assertEqual(self.child["result"]["volume_name"], volume.volume_name)
            self.assertEqual(self.child["result"]["serial"], volume.serial)
            self.assertEqual(self.child["result"]["stats"]["mft_record_count"], volume.mft.fh.size // gen.RECORD)
            self.assertEqual(dumped.stat().st_mtime_ns, _record_times_ns(record)[1])
        self.assertEqual(self.child["result"]["system_artifacts"], {"mft": str(dumped)})
        self.assertEqual(self.child["result"]["volume_name"], "SYNTHETIC")

    def test_every_record_names_the_engine_that_ran(self) -> None:
        label = "pyewf+rapid-extract(rust)"
        self.assertEqual((self.child["status"]["available"], self.child["status"]["engine"]), (True, "rust"))
        self.assertIsNone(self.child["status"]["versions"]["dissect.ntfs"])
        self.assertEqual(self.child["manifest_engine"], label)
        self.assertEqual(self.child["recovery_scope"]["tool"], label)
        self.assertEqual(self.child["checkpoint"]["tool_inputs"]["recovery_tool"], "rapid-extract")
        self.assertIn(label, self.child["history"])
        self.assertTrue(self.child["warnings"][0].startswith("pyewf + rapid-extract decoded"))
        self.assertNotIn("dissect", json.dumps([self.child["checkpoint"], self.child["warnings"]]))


class WithoutDissectRawTests(unittest.TestCase):
    temp: tempfile.TemporaryDirectory
    image: Path

    @classmethod
    def setUpClass(cls) -> None:
        _require(_missing())
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.image = Path(cls.temp.name) / "disk.raw"
        gen.build_disk_image(cls.image, bulk_files=40, bulk_dirs=2, seed=9)

    def extract(self, **env: str) -> tuple[dict[str, Any], Path]:
        out = Path(tempfile.mkdtemp(dir=self.temp.name)) / "t"
        with (
            without_reference_engine(),
            patch.dict(os.environ, env),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda segments: e01_native.RawMediaHandle(segments[0])),
        ):
            return e01_native.extract_e01_native(self.image, [self.image], out), out

    def test_a_failing_rust_engine_is_an_error_with_a_remedy_not_a_partial_tree(self) -> None:
        def broken(*args: Any, **_kwargs: Any) -> None:
            (Path(args[3]) / "partial").mkdir(parents=True)
            raise RuntimeError("unsupported-input: synthetic")

        module, _problem = e01_extract_engine.load_extract_extension()
        failing = SimpleNamespace(ABI_VERSION=module.ABI_VERSION, extract_tree=broken)
        with patch.object(e01_extract_engine, "load_extract_extension", return_value=(failing, "")):
            with self.assertRaisesRegex(e01_extract_engine.E01ExtractEngineError, "unsupported-input: synthetic.*Sleuth Kit"):
                self.extract()
        self.assertEqual([path for path in Path(self.temp.name).rglob("partial")], [])

    def test_a_reached_space_reserve_keeps_the_forensic_sources_and_counts_the_rest(self) -> None:
        full, full_out = self.extract()
        capped, _out = self.extract(**{e01_native.NATIVE_MAX_EXTRACT_FILES_ENV: "1"})
        priority_files = capped["stats"]["files"] - capped["stats"]["deleted_files"]
        needed = capped["stats"]["bytes"] + capped["stats"]["files"] * 4096
        margin = 1 << 30
        with patch.object(e01_native.ExtractSpaceGuard, "_probe", lambda _guard: margin + needed):
            result, out = self.extract(**{e01_native.NATIVE_MIN_FREE_GB_ENV: "0"})
        stats, engine = result["stats"], result["extract_engine"]
        self.assertEqual(engine["active"], "rust")
        self.assertTrue(engine["fallback_reason"].startswith(e01_extract_engine.E01_EXTRACT_SPACE_RESERVE_ERROR))
        self.assertIn("우선 자료만 추출했습니다", engine["notice_ko"])
        self.assertEqual((stats["files"], stats["truncated"]), (priority_files, 0))
        self.assertGreaterEqual(
            stats["files"] + stats["disk_space_skips"], full["stats"]["files"], "a file is neither written nor counted"
        )
        self.assertEqual(stats["file_limit"], full["stats"]["file_limit"])
        kept, everything = tree_manifest(out)["files"], tree_manifest(full_out)["files"]
        self.assertIn("Windows/System32/config/SYSTEM", kept)
        self.assertLess(len(kept), len(everything))
        self.assertEqual(kept, {path: everything[path] for path in kept})

    def test_the_on_demand_plan_needs_no_reference_engine(self) -> None:
        """Only Windows' Projected File System itself is replaced: the catalog, the planned tree and
        the ``$MFT`` dump are the real ones."""
        full, _out = self.extract()
        server = SimpleNamespace(stdin=io.BytesIO(), stdout=None, poll=lambda: 0)
        out = Path(tempfile.mkdtemp(dir=self.temp.name))
        with (
            without_reference_engine(),
            patch.dict(os.environ, {native_engines.E01_MATERIALIZE_ENV: "lazy"}),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda segments: e01_native.RawMediaHandle(segments[0])),
            patch.object(e01_native.extraction, "lazy_materialization_choice", return_value=(True, "synthetic")),
            patch.object(e01_lazy, "_launch", return_value=server),
            patch.object(e01_lazy, "_await_ready"),
            patch.object(e01_lazy, "mark_root", return_value=0),
        ):
            lazy = e01_native.extract_e01_native(self.image, [self.image], out / "t", system_dir=out / "_system")
        self.assertEqual(lazy["materialization"]["mode"], "lazy", lazy["materialization"])
        self.assertEqual(lazy["extract_engine"]["active"], "rust")
        for key in ("files", "bytes", "deleted_files", "mft_record_count", "file_limit"):
            self.assertEqual(lazy["stats"][key], full["stats"][key], key)
        self.assertEqual((lazy["volume_name"], lazy["serial"]), (full["volume_name"], full["serial"]))
        dumped = Path(lazy["system_artifacts"]["mft"])
        with contextlib.closing(e01_native.RawMediaHandle(self.image)) as handle:
            facts = NtfsVolumeFacts(e01_native.EwfSectorReader(handle, base=PARTITION_BYTES))
            self.assertEqual(dumped.read_bytes(), facts.read_mft(0, facts.mft_size))
            assert facts.mft_times is not None
            self.assertEqual(dumped.stat().st_mtime_ns, facts.mft_times[1])

    def test_no_engine_names_the_cause_and_what_to_install(self) -> None:
        with no_rust_engine(), self.assertRaises(e01_native.NativeImageError) as caught:
            self.extract()
        message = str(caught.exception)
        for part in ("import-failed: synthetic", "dissect.ntfs is not importable", "build-native-accel.py", "native-e01-reference", "AGPL"):
            self.assertIn(part, message)

    def test_the_reference_engine_cannot_be_requested_when_absent(self) -> None:
        with self.assertRaisesRegex(e01_native.NativeImageError, "RAPIDTRIAGE_E01_EXTRACT_ENGINE=python"):
            self.extract(RAPIDTRIAGE_E01_EXTRACT_ENGINE="python")

    def test_status_doctor_adapter_and_run_agree_when_nothing_can_read_ntfs(self) -> None:
        working = SimpleNamespace(get_version=lambda: "20240506", handle=object)
        source = Path(self.temp.name) / "case.E01"
        source.write_bytes(b"EVF")
        with without_reference_engine(), no_rust_engine(), patch.object(e01_native, "pyewf", working), patch.object(
            e01_native.media, "pyewf", working
        ):
            status = e01_native.native_e01_status()
            check = doctor.check_e01_tools(lambda _name: None)
            with patch("rapidtriage.core.evidence.ewf.missing_e01_tools", return_value=["ewfmount", "mmls", "tsk_recover"]):
                adapter = identify_evidence(source).to_dict()
            with self.assertRaises(E01ExtractionError) as caught:
                extract_e01_to_directory(source, Path(self.temp.name) / "s", tool_resolver=lambda _name: None)
        self.assertEqual((status["available"], status["engine"]), (False, None))
        self.assertEqual(check.status, doctor.WARN)
        self.assertIn("rapid_extract_native is unavailable", check.summary)
        self.assertIn("build-native-accel.py", str(check.remediation))
        self.assertFalse(adapter["can_extract"])
        self.assertIn("rapid_extract_native is unavailable", str(caught.exception))
        self.assertIn("native-e01", str(caught.exception))

    def test_a_mft_continued_in_an_attribute_list_is_dumped_whole(self) -> None:
        image = bytearray(self.image.read_bytes())
        with contextlib.closing(e01_native.RawMediaHandle(self.image)) as handle:
            facts = NtfsVolumeFacts(e01_native.EwfSectorReader(handle, base=PARTITION_BYTES))
            size, (first, second) = facts.mft_size, facts._runs
            original = facts.read_mft(0, size)
        extension = 13
        times = (gen.BASE_TIME,) * 4

        def listed(type_code: int, vcn: int, record: int) -> bytes:
            return struct.pack("<IHBBQQH", type_code, 0x20, 0, 0x1A, vcn, gen.file_ref(record), 0) + bytes(6)

        listing = listed(0x10, 0, 0) + listed(0x80, 0, 0) + listed(0x80, first[1], extension)
        records = {
            0: gen.mft_record(0, [
                gen.resident_attr(0x10, gen.standard_information(times)),
                gen.resident_attr(0x20, listing, instance=1),
                gen.nonresident_attr(0x80, [first], size, instance=2),
            ], flags=1),
            extension: gen.mft_record(
                extension, [gen.nonresident_attr(0x80, [second], size, lowest_vcn=first[1])], flags=1, base=gen.file_ref(0)
            ),
        }
        expected = bytearray(original)
        for number, record in records.items():
            start = PARTITION_BYTES + first[0] * gen.CLUSTER + number * gen.RECORD
            image[start : start + gen.RECORD] = record
            expected[number * gen.RECORD : (number + 1) * gen.RECORD] = record
        split = Path(self.temp.name) / "split.raw"
        split.write_bytes(image)
        dumped = Path(self.temp.name) / "split" / "MFT.bin"
        with contextlib.closing(e01_native.RawMediaHandle(split)) as handle:
            reader = e01_native.EwfSectorReader(handle, base=PARTITION_BYTES)
            facts = NtfsVolumeFacts(reader)
            self.assertTrue(facts.dump_mft(dumped))
            self.assertEqual(facts.volume_name, "SYNTHETIC")
            if e01_native.NTFS is not None:
                stream = e01_native.NTFS(reader).mft.fh
                stream.seek(0)
                self.assertEqual(stream.read(), bytes(expected))
        self.assertEqual(dumped.read_bytes(), bytes(expected))

    def test_a_truncated_image_is_reported_not_padded(self) -> None:
        with contextlib.closing(e01_native.RawMediaHandle(self.image)) as handle:
            facts = NtfsVolumeFacts(e01_native.EwfSectorReader(handle, base=PARTITION_BYTES))
            second = facts._runs[1][0]
            cut = NtfsVolumeFacts(e01_native.EwfSectorReader(handle, base=PARTITION_BYTES, size=second * gen.CLUSTER + 512))
            out = Path(self.temp.name) / "cut.bin"
            self.assertFalse(cut.dump_mft(out))
            self.assertEqual(out.stat().st_size, facts._runs[0][1] * gen.CLUSTER + 512)


if __name__ == "__main__":
    unittest.main()
