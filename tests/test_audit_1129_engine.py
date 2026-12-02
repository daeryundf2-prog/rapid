"""Merge audit 2026-11-29, group B: artifact id scheme, engine audit, 16-bit colour signature.

#10 ids computed without decoder-engine provenance carry their own scheme (content-sha256-v3)
and the v2 id of any stored row can be recomputed. #11 the run audit separates the engine
selection from the engine that processed the input. #12 a 16-bit grayscale image is scaled to
8 bits before its colour signature, on every decoder.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import media
from rapidtriage.cli import main
from rapidtriage.cli.runops import replay_engine_differences
from rapidtriage.core import artifact_store, native_engines
from rapidtriage.core.run import (
    native_engine_executions,
    package_source_identity,
    run_tool_build_identity,
)

try:
    from PIL import Image
except ModuleNotFoundError:
    Image = None  # type: ignore[assignment]

EVTX_ROW = {
    "artifact_type": "eventlog-file",
    "path": "logs/sample.evtx",
    "details": {"native_evtx_engine": "rust", "native_evtx_engine_requested": "rust"},
}
# build_artifact_record_v1_from_legacy(EVTX_ROW, kind="eventlog", provider_name="eventlog", root=".",
# index=0) on 69d3473c, before engine provenance left the id material (audit finding #10).
V2_ID = "artifact-73a21a67e3b6898ba7399296"


class ArtifactIdSchemeTests(unittest.TestCase):
    def stored_rows(self, rows: list[dict[str, object]]) -> list[dict[str, object]]:
        payload = artifact_store.attach_artifact_record_contracts(
            {"provider": {"name": "eventlog"}, "artifacts": rows}, kind="eventlog", root=".", include_fields=False
        )
        return payload["artifacts"]

    def test_engine_free_ids_have_their_own_scheme(self) -> None:
        (row,) = self.stored_rows([dict(EVTX_ROW)])
        self.assertEqual(artifact_store.ARTIFACT_ID_SCHEME, "content-sha256-v3")
        self.assertNotEqual(row["artifact_record"]["artifact_id"], V2_ID)
        python_row = {**EVTX_ROW, "details": {"native_evtx_engine": "python", "native_evtx_engine_requested": "auto"}}
        self.assertEqual(self.stored_rows([python_row])[0]["artifact_record"]["artifact_id"], row["artifact_record"]["artifact_id"])

    def test_rekey_maps_each_stored_row_to_its_v2_and_v3_ids(self) -> None:
        plain = {"artifact_type": "eventlog-file", "path": "logs/other.evtx", "details": {"channel": "System"}}
        rows = self.stored_rows([dict(EVTX_ROW), dict(EVTX_ROW), plain])
        v3 = [row["artifact_record"]["artifact_id"] for row in rows]
        entries = list(artifact_store.rekey_artifact_ids(rows))
        self.assertEqual(
            [(e["row_index"], e["stored_artifact_id"], e["content-sha256-v2"], e["content-sha256-v3"]) for e in entries],
            [
                (0, v3[0], V2_ID, v3[0]),
                (1, v3[1], V2_ID + "-2", v3[0] + "-2"),
                (2, v3[2], v3[2], v3[2]),  # no engine provenance: both schemes give one id
            ],
        )
        self.assertEqual([e["stored_matches"] for e in entries], [["content-sha256-v3"]] * 2 + [["content-sha256-v2", "content-sha256-v3"]])
        # A row written by a v2 build (id over the engine keys) is recognised as such.
        old = [dict(rows[0], artifact_record=dict(rows[0]["artifact_record"], artifact_id=V2_ID))]
        self.assertEqual(next(artifact_store.rekey_artifact_ids(old))["stored_matches"], ["content-sha256-v2"])


class EngineAuditTests(unittest.TestCase):
    def build(self, executed: dict[str, dict[str, str]]) -> dict[str, dict[str, object]]:
        module = type("Build", (), {"engine_version": staticmethod(lambda: "0.1.0"), "__file__": None})()
        with patch.object(native_engines, "load_engine", return_value=(module, "")), patch.dict(
            "os.environ", {"RAPIDTRIAGE_E01_EXTRACT_ENGINE": "rust"}
        ):
            identity = run_tool_build_identity(executed=executed)
        return {entry["engine"]: entry for entry in identity["native_engines"]}

    def test_a_runtime_fallback_is_recorded_as_the_engine_that_ran(self) -> None:
        manifest = {
            "engine": "pyewf+dissect.ntfs",
            "native_e01_extract_engine": "python",
            "native_e01_extract_engine_requested": "rust",
            "native_e01_extract_engine_fallback_reason": "engine-error: RuntimeError: synthetic read error",
        }
        entries = self.build(native_engine_executions(manifest))
        extract = entries["e01-extract"]
        self.assertNotIn("active", extract)
        self.assertEqual(
            (extract["selected"], extract["executed"], extract["executed_fallback_reason"]),
            ("rust", "python", "engine-error: RuntimeError: synthetic read error"),
        )
        # No run-level input for the other engines: their rows name the engine that decoded them.
        self.assertEqual((entries["evtx"]["selected"], entries["evtx"]["executed"]), ("rust", None))

    def test_executions_come_from_the_extraction_manifest(self) -> None:
        self.assertEqual(native_engine_executions(None), {})
        self.assertEqual(native_engine_executions({"engine": "tsk_recover"}), {})
        self.assertEqual(
            native_engine_executions({"engine": "pyewf+dissect.ntfs"}),
            {"e01-extract": {"engine": "python", "fallback_reason": ""}},
        )
        self.assertEqual(
            native_engine_executions({"engine": "pyewf+rapid-extract(rust)", "native_e01_extract_engine": "rust"}),
            {"e01-extract": {"engine": "rust", "fallback_reason": ""}},
        )

    def test_replay_compares_the_engine_that_ran(self) -> None:
        current = [{"engine": "e01-extract", "label": "E01 추출", "selected": "rust", "executed": None, "sha256": "1" * 64}]
        recorded = [{"engine": "e01-extract", "label": "E01 추출", "selected": "rust", "executed": "python", "sha256": "1" * 64}]
        self.assertEqual(replay_engine_differences(recorded, current), ["E01 추출: 사용 엔진 기록 python, 현재 rust"])
        # Audits written before the split name the selection "active".
        legacy = [{"engine": "e01-extract", "label": "E01 추출", "active": "python", "sha256": "1" * 64}]
        self.assertEqual(replay_engine_differences(legacy, current), ["E01 추출: 사용 엔진 기록 python, 현재 rust"])
        self.assertEqual(replay_engine_differences(current, current), [])

    def test_replay_build_warning_uses_the_engine_in_the_generated_audit(self) -> None:
        for engine in ("rust", "python"):
            with self.subTest(executed=engine):
                entry = self.build({"e01-extract": {"engine": engine, "fallback_reason": ""}})["e01-extract"]
                recorded = dict(entry, sha256="1" * 64)
                current = dict(entry, sha256="2" * 64)
                expected = ["E01 추출: 빌드 SHA-256 기록 111111111111, 현재 222222222222"] if engine == "rust" else []
                self.assertEqual(replay_engine_differences([recorded], [current]), expected)

    def test_replay_does_not_attribute_untracked_carving_to_a_selected_engine(self) -> None:
        entry = self.build({})["carve"]
        recorded = dict(entry, selected="rust", active="rust", sha256="1" * 64)
        current = dict(entry, selected="python", active="python", sha256=None)
        self.assertEqual(replay_engine_differences([recorded], [current]), [])

    def test_standalone_carve_audits_the_engine_even_if_package_hash_cannot_be_read(self) -> None:
        read_bytes = Path.read_bytes
        package_source_identity.cache_clear()
        self.addCleanup(package_source_identity.cache_clear)

        def unreadable_package_data(path: Path) -> bytes:
            if path.name == "url_classes.yaml":
                raise PermissionError("synthetic package data denial")
            return read_bytes(path)

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "file.bin"
            source.write_bytes(b"%PDF-1.4\n%%EOF")
            output = Path(tmp) / "out"
            stdout = io.StringIO()
            with (
                patch.object(Path, "read_bytes", unreadable_package_data),
                patch.dict(os.environ, {"RAPIDTRIAGE_CARVE_ENGINE": "python"}),
                contextlib.redirect_stdout(stdout),
            ):
                self.assertEqual(main(["carve", str(source), "--output-dir", str(output), "--json"]), 0)
            self.assertEqual(json.loads(stdout.getvalue())["summary"]["candidate_count"], 1)
            audit = json.loads((output / "rapidtriage-carve.audit.json").read_text())
            build = audit["provenance"]["options"]["tool_build"]
            self.assertIsNone(build["package_source_sha256"])
            self.assertEqual(build["package_source_identity_error"], "PermissionError")
            self.assertEqual([(entry["engine"], entry["executed"]) for entry in build["native_engines"]], [("carve", "python")])


@unittest.skipIf(Image is None, "Pillow is required")
class SixteenBitColourTests(unittest.TestCase):
    def test_16_bit_modes_respect_sample_byte_order(self) -> None:
        for mode, order in (("I;16", "little"), ("I;16L", "little"), ("I;16B", "big"), ("I;16N", sys.byteorder)):
            with self.subTest(mode=mode):
                data = b"".join(sample.to_bytes(2, order) for sample in (0x1234, 0xABCD))
                image = Image.frombytes(mode, (2, 1), data)
                self.assertEqual(media.pillow_8bit_gray(image).tobytes(), bytes([18, 171]))

    def test_mode_i_png_scales_16_bit_samples_before_conversion(self) -> None:
        # Pillow 10.0–10.2 exposes 16-bit grayscale PNGs in its 32-bit integer container.
        image = Image.new("I", (4, 1))
        image.format = "PNG"
        image.putdata([0, 16448, 49344, 65535])
        gray = media.pillow_8bit_gray(image)
        self.assertEqual(gray.convert("L").tobytes(), bytes([0, 64, 192, 255]))

    def test_16_bit_gray_is_scaled_before_the_signature_on_every_decoder(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "neutral.png"
            Image.new("I;16", (16, 16), 16448).save(path)  # 16448 / 257 = 64 = 0x40
            signatures = {"default": media.build_image_record(path).details["color_signature"]}
            with patch.object(media, "cv2", media.PillowCv2Compat()):
                signatures["pillow-shim"] = media.build_image_record(path).details["color_signature"]
            image, error = media.pillow_decode_as_bgr(path)
            self.assertEqual(error, "")
            signatures["pillow-fallback"] = media.color_signature(image)
        self.assertEqual(signatures, dict.fromkeys(signatures, "40" * 12))


if __name__ == "__main__":
    unittest.main()
