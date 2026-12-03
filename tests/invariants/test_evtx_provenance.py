"""Observe the native chunk-decoder ABI for the EVTX rows of a run and its replay."""

import os
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.windows import eventlog
from rapidtriage.core import native_accel, native_engines
from rapidtriage.core.artifact_profiles import iter_artifact_output_rows
from tests.invariants.build_fixture import installed_test_module
from tests.invariants.engine_stages import producer_rows
from tests.invariants.test_provenance import (
    OPTIONS,
    digest,
    folder_profile,
    json_file,
    run_fixture,
)
from tests.windows_artifact_fixtures import build_chunk_template_evtx


@contextmanager
def evtx_build(base, revision):
    # The optional row kernels defer to their ordinary Python paths. Only the
    # chunk decoder consumes records, via the same ABI as the extension.
    source = f"""
from rapidtriage.artifacts.windows.eventlog import EvtxChunkDecoder as ReferenceDecoder

REVISION = {revision!r}
SOURCE_DIGEST = {native_engines.checkout_source_digest("rapidcore")!r}
def evtx_decoder_version(): return {eventlog.EVTX_NATIVE_DECODER_VERSION!r}

decoded = []
class EvtxChunkDecoder(ReferenceDecoder):
    def __init__(self, chunk, render_xml):
        super().__init__(chunk)
    def decode_record(self, offset, size):
        payload = super().decode_record(offset, size)
        decoded.append(int.from_bytes(self.chunk[offset + 8:offset + 16], 'little'))
        return 0, payload

def EventlogTriageProjector(**options): return None
def redact_recovery_passwords_in(details, redact, walk): return walk(details)
def profile_observe_details(*args): return False
def profile_common(*args): return None
def profile_strip_level(*args): return False
def profile_merge(template, residue, missing, merge): return merge(template, residue)
def dump_json_row(row, default): return None
"""
    with (
        installed_test_module(base, f"fixture_evtx_{revision}", source) as (module, build_hash),
        patch.object(native_accel, "extension", return_value=module),
    ):
        yield module.decoded, build_hash


class EvtxBuildContract(unittest.TestCase):
    def verify_receipt(self, destination, observed_ids, build_hash):
        self.assertEqual(observed_ids, [42])
        output = destination / "artifacts" / "rapidtriage-artifacts-eventlog.json"
        events = [row for row in iter_artifact_output_rows(output) if row["artifact_type"] == "eventlog-event"]
        self.assertEqual([int(row["details"]["record_id"]) for row in events], observed_ids)
        event = events[0]["details"]
        self.assertEqual(event["event_id"], "4104")
        self.assertEqual(event.get("event_data", {}).get("CommandLine"), "fixture")
        rows = producer_rows(destination, "evtx")
        self.assertEqual(len(rows), 1)
        details = rows[0]["details"]
        self.assertEqual(details["native_evtx_engine"], "rust")
        self.assertEqual(details["native_evtx_engine_requested"], "rust")
        self.assertEqual(details["native_evtx_engine_python_fallback_chunk_count"], 0)
        audit = json_file(destination / "rapidtriage-run-audit.json")
        engines = audit["provenance"]["options"]["tool_build"]["native_engines"]
        evtx = next(row for row in engines if row["engine"] == "evtx")
        self.assertEqual((evtx["selected"], evtx["sha256"]), ("rust", build_hash))
        receipt = next(row for row in audit["integrity"]["generated_outputs"] if row["label"] == "artifacts-eventlog-jsonl")
        self.assertEqual(receipt["sha256"], digest(output.with_suffix(".jsonl")))
        return receipt["sha256"]

    def test_replay_names_the_native_build_that_decoded_the_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "source"
            log = root / "Windows/System32/winevt/Logs/Example.evtx"
            log.parent.mkdir(parents=True)
            log.write_bytes(build_chunk_template_evtx(42, datetime(2024, 1, 1, tzinfo=timezone.utc), "fixture"))
            original, replay = base / "original", base / "replay"
            env = {spec.env_var: "python" for spec in native_engines.ENGINES}
            env.update(RAPIDTRIAGE_EVTX_ENGINE="rust", RAPIDTRIAGE_COLLECTION_INDEX="0", RAPIDTRIAGE_RUST_INDICATORS="0")
            with folder_profile(), patch.dict(os.environ, env):
                with evtx_build(base, "first") as (decoded, old):
                    run_fixture(root, original, *OPTIONS)
                    row_hash = self.verify_receipt(original, decoded, old)
                with evtx_build(base, "second") as (decoded, new):
                    warning = run_fixture(root, replay, "--replay-audit", str(original / "rapidtriage-run-audit.json"))
                    self.assertEqual(self.verify_receipt(replay, decoded, new), row_hash)
            self.assertNotEqual(old, new)
            self.assertTrue(any(old[:12] in line and new[:12] in line for line in warning.splitlines()), warning)
