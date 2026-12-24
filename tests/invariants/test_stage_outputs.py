"""Follow a synthetic image through native extraction, a neutral scanner and run receipts."""

import hashlib
import os
import struct
import tempfile
import unittest
from contextlib import contextmanager
from dataclasses import replace
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from rapidtriage.core import (
    artifacts,
    e01,
    e01_extract_engine,
    e01_native,
    memscan,
    native_engines,
    run,
)
from rapidtriage.core.artifact_profiles import iter_artifact_output_rows
from rapidtriage.core.models import ArtifactRecord
from tests.invariants.build_fixture import installed_test_module
from tests.invariants.test_provenance import json_file, run_fixture


class MarkerScan:
    """Use the core scanner via an ordinary checkpointed collector with synthetic patterns."""

    name = "fixture-marker-scan"
    description = "Count a marker in a synthetic byte string"
    target_platform = "any"

    @staticmethod
    def supported():
        return True

    def collect(self, root):
        source = root / "pattern.txt"
        engine = memscan.resolve_memscan_engine()
        plan = memscan.PatternPlan()
        plan.count(b"x")
        hits = memscan.segment_scanner(engine, plan)(source.read_bytes())
        yield ArtifactRecord(self.name, "marker-count", str(source), True, {
            "count": hits.count(b"x"), **engine.row_fields(),
        })


def synthetic_image(path):
    # One MBR partition with one sector. The payload is outside the boot marker.
    disk = bytearray(1024)
    disk[450] = 7
    struct.pack_into("<II", disk, 454, 1, 1)
    disk[510:512] = b"\x55\xaa"
    disk[515:523] = b"NTFS    "
    disk[600:604] = b".x.x"
    path.write_bytes(disk)


@contextmanager
def stage_builds(base, revision):
    # Two independently attested modules, so a warning for just one cannot
    # satisfy both checks. Only the external ABI calls are substituted.
    with (
        installed_test_module(base, f"fixture_extract_{revision}", f"EXTRACT_BUILD = {revision!r}\n") as (extract, extract_hash),
        installed_test_module(base, f"fixture_scan_{revision}", f"SCAN_BUILD = {revision!r}\n") as (scanner, scan_hash),
        patch.object(e01_extract_engine, "load_extract_extension", return_value=(extract, "")),
        patch.object(memscan, "load_memscan_extension", return_value=(scanner, "")),
    ):
        def extract_tree(handle, offset, size, directory, *args, **kwargs):
            handle.seek(offset + 88)
            data = handle.read(4)
            path = Path(directory) / "pattern.txt"
            path.write_bytes(data)
            # Simulate a restored evidence timestamp, including on re-extraction.
            os.utime(path, (1_700_000_000, 1_700_000_000))
            return {
                "stats": {"files": 1, "bytes": len(data)}, "output_name_collisions": [], "uninitialized_tails": [],
                "undecoded_compressed": [],
                "media_reader": "python-handle", "python_reads": 1, "rerun_reason": "",
                "walk_seconds": 0, "copy_seconds": 0,
            }

        extract.extract_tree = Mock(side_effect=extract_tree)
        scanner_instance = Mock()
        scanner_instance.scan.side_effect = lambda data: ([[]], [data.count(b"x")], None)
        scanner.PatternScanner = Mock(return_value=scanner_instance)
        yield extract.extract_tree, scanner.PatternScanner, scanner_instance.scan, {
            "e01-extract": extract_hash, "memscan": scan_hash,
        }


class ImageAndScanContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        base = Path(temp.name)
        source, output, replay = base / "synthetic.E01", base / "run", base / "replay"
        synthetic_image(source)
        provider = MarkerScan()
        profile = replace(run.RUN_PROFILES["seizure"], artifacts_kinds=(provider.name,))
        env = {spec.env_var: "python" for spec in native_engines.ENGINES}
        env.update({
            e01.E01_ENGINE_ENV_VAR: "native", e01_extract_engine.E01_EXTRACT_ENGINE_ENV: "rust",
            memscan.MEMSCAN_ENGINE_ENV: "rust", memscan.MEMSCAN_THREADS_ENV: "2",
        })
        options = ("--mode", "seizure", "--read-only", "--no-case-db")
        stage = f"artifacts-{provider.name}"

        def read_receipt(destination):
            audit = json_file(destination / "rapidtriage-run-audit.json")
            opts = audit["provenance"]["options"]
            engines = {row["engine"]: row for row in opts["tool_build"]["native_engines"]}
            summary = destination / "artifacts" / f"rapidtriage-{stage}.json"
            rows = list(iter_artifact_output_rows(summary))
            receipt = next(item for item in audit["integrity"]["generated_outputs"] if item["label"] == stage + "-jsonl")
            if hashlib.sha256(summary.with_suffix(".jsonl").read_bytes()).hexdigest() != receipt["sha256"]:
                raise AssertionError("scan row bytes differ from the audit receipt")
            checkpoint = json_file(destination / "_e01" / e01.E01_STAGE_CHECKPOINT_NAME)
            manifest = checkpoint["recovered_root_manifest"]
            return engines, rows, manifest, stage in opts["reused_outputs"]

        volume = SimpleNamespace(
            mft_record_count=0, volume_name="", serial=None, dump_mft=Mock(side_effect=KeyError("no system records")),
            iter_records=lambda: iter(()), open_stream=lambda _record: None,
        )
        with (
            patch.dict(os.environ, env), patch.dict(run.RUN_PROFILES, {"seizure": profile}),
            patch("rapidtriage.core.docs.manifest.all_providers", return_value=[provider]),
            patch.object(artifacts.collection, "get_artifact_collector", {provider.name: provider}.__getitem__),
            patch.object(e01.extraction, "native_e01_available", return_value=True),
            patch.object(e01.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
            patch.object(e01_native.extraction, "open_ewf_segments", lambda parts: e01_native.RawMediaHandle(parts[0])),
            patch.object(e01_native.extraction, "NtfsMetadataStreams", return_value=volume),
            patch.object(run.input_preparation, "extract_e01_to_directory", partial(e01.extract_e01_to_directory, tool_resolver=lambda _: None)),
        ):
            with stage_builds(base, "first") as (extract, factory, scan, cls.first_hashes):
                # Interrupt the real extraction after its initial checkpoint.
                write_payload = extract.side_effect
                extract.side_effect = KeyboardInterrupt
                try:
                    run_fixture(source, output, *options)
                except KeyboardInterrupt:
                    pass
                else:
                    raise AssertionError("image extraction never interrupted")
                finally:
                    extract.side_effect = write_payload
                cls.interrupted = json_file(output / "_e01" / e01.E01_STAGE_CHECKPOINT_NAME)
                run_fixture(source, output, *options, "--resume")
                scan.assert_called_once_with(b".x.x")
                cls.original_threads = factory.call_args.args[-1]
                cls.original = read_receipt(output)
                scan.reset_mock()
                with patch.dict(os.environ, {memscan.MEMSCAN_THREADS_ENV: "7"}):
                    run_fixture(source, output, *options, "--resume")
                cls.reuse_calls = scan.call_count
                cls.reused = read_receipt(output)
            with stage_builds(base, "second") as (extract, _, scan, cls.second_hashes):
                cls.warning = run_fixture(source, replay, "--replay-audit", str(output / "rapidtriage-run-audit.json"))
                extract.assert_called_once()
                scan.assert_called_once_with(b".x.x")
                cls.replayed = read_receipt(replay)

    def test_image_manifest_rows_and_audit_identify_the_producers(self):
        self.assertIs(self.interrupted["completed"], False)
        self.assertEqual(self.original_threads, 2)
        for (engines, rows, manifest, reused), hashes, expected_reuse in (
            (self.original, self.first_hashes, False),
            (self.reused, self.first_hashes, True),
            (self.replayed, self.second_hashes, False),
        ):
            self.assertEqual(reused, expected_reuse)
            self.assertEqual(manifest["native_e01_extract_engine"], "rust")
            self.assertEqual(engines["e01-extract"]["executed"], "rust")
            self.assertEqual(
                [(row["relative_path"], row["sha256"]) for row in manifest["files"]],
                [("pattern.txt", hashlib.sha256(b".x.x").hexdigest())],
            )
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["details"]["count"], 2)
            self.assertEqual(rows[0]["details"]["native_memscan_engine"], "rust")
            for key, digest in hashes.items():
                self.assertEqual(engines[key]["sha256"], digest, key)
        self.assertEqual(self.reuse_calls, 0)
        self.assertEqual(self.reused[1], self.original[1])

    def test_replay_flags_each_changed_producer_build(self):
        for key, previous in self.first_hashes.items():
            current = self.second_hashes[key]
            self.assertNotEqual(previous, current)
            self.assertTrue(any(previous[:12] in line and current[:12] in line for line in self.warning.splitlines()), key)

    def test_original_audit_records_the_applied_scan_thread_limit(self):
        engines = self.original[0]
        self.assertEqual((engines["memscan"].get("threads") or {}).get("applied"), self.original_threads)

    @unittest.expectedFailure  # After #220, reuse records the resume setting even though no scanner ran.
    def test_audit_keeps_the_thread_limit_from_the_completed_scan(self):
        engines = self.reused[0]
        self.assertEqual((engines["memscan"].get("threads") or {}).get("applied"), self.original_threads)
