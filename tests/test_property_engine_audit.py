"""The run audit tracks engine choice and per-input execution (#119, #128)."""

import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hypothesis import given, settings
from hypothesis import strategies as st

from rapidtriage.artifacts.windows import evtx_engine
from rapidtriage.core import e01_extract_engine, native_engines, run
from rapidtriage.core.e01 import E01ExtractionResult

CHOICES = st.sampled_from(("auto", "python", "rust"))


class EngineAuditProperties(unittest.TestCase):
    @settings(max_examples=24, derandomize=True, database=None, deadline=None)
    @given(option=st.one_of(st.none(), CHOICES), env=CHOICES, installed=st.booleans())
    def test_evtx_audit_agrees_with_the_collector_for_each_request(self, option, env, installed):
        build = (SimpleNamespace(), "") if installed else (None, "unavailable")
        with (
            patch.dict(os.environ, {"RAPIDTRIAGE_EVTX_ENGINE": env}),
            patch.object(native_engines, "load_engine", return_value=build),
            patch.object(evtx_engine, "load_native_evtx_decoder", return_value=build),
        ):
            decoder = evtx_engine.resolve_evtx_engine(option)
            audit = run.run_tool_build_identity(evtx_engine=option)["native_engines"]
        row = next(entry for entry in audit if entry["engine"] == "evtx")
        selected = row.get("selected", row.get("active"))
        self.assertEqual((row["requested"], selected), (decoder.requested, decoder.active))
        self.assertEqual(decoder.requested, option or env)
        self.assertEqual(decoder.active, "rust" if installed and (option or env) != "python" else "python")

    @settings(max_examples=22, derandomize=True, database=None, deadline=None)
    @given(
        installed=st.booleans(),
        request=CHOICES,
        fallback=st.booleans(),
        reason=st.text("abc가", min_size=1, max_size=12),
    )
    def test_loaded_engine_and_runtime_fallback_have_distinct_audit_fields(
        self, installed, request, fallback, reason
    ):
        selected = "rust" if installed and request != "python" else "python"
        used_fallback = selected == "rust" and fallback
        actual = "python" if used_fallback else selected
        manifest = {"native_e01_extract_engine": actual, "native_e01_extract_engine_requested": request}
        if used_fallback:
            manifest["native_e01_extract_engine_fallback_reason"] = reason
        build = (SimpleNamespace(), "") if installed else (None, "unavailable")
        with (
            patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": request}),
            patch.object(native_engines, "load_engine", return_value=build),
        ):
            entries = run.run_tool_build_identity(executed=run.receipt.native_engine_executions(manifest))[
                "native_engines"
            ]
        by_engine = {entry["engine"]: entry for entry in entries}
        audit = by_engine.pop("e01-extract")
        self.assertEqual((audit["selected"], audit["executed"]), (selected, actual))
        self.assertEqual(audit["executed_fallback_reason"], reason if used_fallback else "")
        self.assertTrue(all(entry["executed"] is None for entry in by_engine.values()))

    def test_run_audit_persists_the_extractor_fallback(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            source = base / "sample.E01"
            source.write_bytes(b"synthetic")
            recovered = base / "recovered"
            recovered.mkdir()
            output = base / "run"
            reason = "synthetic read error"
            result = E01ExtractionResult(
                source_path=source, stage_dir=base, mount_dir=base / "mount",
                raw_image_path=base / "raw", extract_dir=recovered, partition_start_sector=0,
                recovered_root_manifest={
                    "native_e01_extract_engine": "python",
                    "native_e01_extract_engine_requested": "rust",
                    "native_e01_extract_engine_fallback_reason": reason,
                },
            )
            with (
                patch.dict(os.environ, {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "rust"}),
                patch.object(e01_extract_engine, "load_extract_extension", return_value=(SimpleNamespace(), "")),
                patch.object(run.input_preparation, "extract_e01_to_directory", return_value=result),
            ):
                run.run_triage_mode(source, mode="fraud", output_dir=output, case_db=False)
            receipt = json.loads((output / "rapidtriage-run-audit.json").read_text(encoding="utf-8"))
            engines = receipt["provenance"]["options"]["tool_build"]["native_engines"]
            extract, = (entry for entry in engines if entry["engine"] == "e01-extract")
            self.assertEqual((extract["selected"], extract["executed"], extract["executed_fallback_reason"]),
                             ("rust", "python", reason))
