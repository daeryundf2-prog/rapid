"""Local speech: explicit model install, provenance, fallback and failure isolation."""
from __future__ import annotations

import errno
import gzip
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dashcam_tools import offline_stt as stt

try:
    from fastapi.testclient import TestClient
except ModuleNotFoundError as exc:
    if exc.name != "fastapi":
        raise
    TestClient = None

TOKEN = "rapidtriage-transcript-test-token"
KOREAN_LINE = "오늘 회의는 세 시입니다."
SEGMENT = stt.Segment(start=0.4, end=1.8, text=KOREAN_LINE, low_confidence=True)


def asset(name: str, data: bytes) -> tuple[stt.ModelAsset, bytes]:
    compressed = gzip.compress(data, mtime=0)
    return (
        stt.ModelAsset(name, len(compressed), hashlib.sha256(compressed).hexdigest(), len(data), hashlib.sha256(data).hexdigest()),
        compressed,
    )


class OfflineSpeechTests(unittest.TestCase):
    def test_download_rejects_corrupt_asset_before_publishing_either_model(self) -> None:
        asr, asr_archive = asset("ko.tzf", b"synthetic asr data")
        vad, vad_archive = asset("silero_vad.onnx", b"synthetic vad data")
        corrupted = bytes([vad_archive[0] ^ 1]) + vad_archive[1:]
        with tempfile.TemporaryDirectory() as temp, patch.object(stt, "ASSETS", (asr, vad)), patch.object(
            stt, "_runtime", return_value="installed-runtime",
        ):
            target = Path(temp) / "model-cache"
            with patch.object(stt.urllib.request, "urlopen", side_effect=[io.BytesIO(asr_archive), io.BytesIO(corrupted)]):
                with self.assertRaises(stt.SpeechError) as raised:
                    stt.install_tinyasr_models(target)
            self.assertEqual(raised.exception.status, 502)
            self.assertEqual(list(target.iterdir()), [])
            with patch.object(stt.urllib.request, "urlopen", side_effect=[io.BytesIO(asr_archive), io.BytesIO(vad_archive)]):
                stt.install_tinyasr_models(target)
            self.assertEqual((target / vad.filename).read_bytes(), b"synthetic vad data")
            self.assertEqual((target / asr.filename).read_bytes(), b"synthetic asr data")
            with patch.object(stt, "model_dir", return_value=target):
                self.assertEqual(stt.tinyasr_status(), "ready")
                (target / asr.filename).write_bytes(b"synthEtic asr data")
                self.assertEqual(stt.tinyasr_status(), "model-missing")

    def test_disk_full_keeps_previous_report_and_does_not_leave_partial_output(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "통화.wav"
            source.write_bytes(b"synthetic audio")
            report = Path(temp) / "out" / "transcript.json"
            report.parent.mkdir()
            report.write_bytes(b"old complete result")
            with patch.object(stt, "_runtime", return_value=None), patch.object(
                stt, "_transcribe_whisper", return_value=("test-version", "ko", [SEGMENT]),
            ), patch.object(Path, "write_text", side_effect=OSError(errno.ENOSPC, "disk full")):
                with self.assertRaises(stt.SpeechError) as raised:
                    stt.transcribe(source, report, "ko")
            self.assertEqual(raised.exception.status, 507)
            self.assertEqual(report.read_bytes(), b"old complete result")
            self.assertEqual(list(report.parent.iterdir()), [report])
            self.assertEqual(source.read_bytes(), b"synthetic audio")

    def test_tinyasr_decoder_rejects_non_monotonic_or_non_finite_timings(self) -> None:
        first = json.dumps(SEGMENT).encode()
        for bad in (
            b'{"start":0,"end":1,"text":"early","low_confidence":false}',
            b'{"start":3,"end":Infinity,"text":"infinite","low_confidence":false}',
        ):
            with self.subTest(bad=bad), self.assertRaises(stt.SpeechError):
                stt._tinyasr_segments(first + b"\n" + bad)


@unittest.skipIf(TestClient is None, "FastAPI required for media transcript API tests")
class TranscriptRouteTests(unittest.TestCase):
    def setUp(self) -> None:
        from rapidtriage.api.app import create_app
        from rapidtriage.core.jobs import RunJobStore

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.source = base / "evidence" / "공개 녹음.wav"
        self.source.parent.mkdir()
        self.source.write_bytes(b"synthetic audio")
        self.output = base / "output"
        self.output.mkdir()
        summary_path = self.output / "rapidtriage-run-summary.json"
        summary_path.write_text(json.dumps({
            "profile_version": "rapidtriage-run-summary-v1", "mode": "fraud",
            "root": str(self.source.parent), "output_dir": str(self.output),
            "source": {"type": "folder", "source_path": str(self.source.parent), "analysis_root": str(self.source.parent)},
            "outputs": {"summary": str(summary_path)},
        }), encoding="utf-8")
        store = RunJobStore()
        self.base_url = f"/api/runs/{store.import_completed_run(self.output).run_id}"
        self.client = TestClient(create_app(store, auth_token=TOKEN), headers={"X-RapidTriage-Token": TOKEN})
        self.addCleanup(self.client.close)
        self.params = {"path": str(self.source)}

    def test_missing_model_never_downloads_and_keeps_whisper_and_report_provenance(self) -> None:
        url = self.base_url + "/source-transcript"
        report_url = url + "-report"
        with patch.object(stt, "_runtime", return_value="installed-runtime"), patch.object(
            stt, "model_dir", return_value=self.output / "missing-model",
        ), patch.object(stt.urllib.request, "urlopen", side_effect=AssertionError("must not download")), patch.object(
            stt, "_transcribe_whisper", return_value=("local-version", "en", [SEGMENT]),
        ) as whisper:
            self.assertEqual(self.client.get(url, params=self.params).json(), {"tinyasr": "model-missing", "transcript": None})
            response = self.client.post(url, params={**self.params, "language": "auto"})
            self.assertEqual(response.status_code, 200, response.text)
            self.assertEqual(whisper.call_args.args[2], "auto")
            transcript = response.json()
            self.assertEqual(transcript["language"], "en")
            self.assertEqual(transcript["engine"], "whisper")
            self.assertEqual(transcript["source_sha256"], hashlib.sha256(self.source.read_bytes()).hexdigest())
            self.assertEqual(self.client.get(url, params=self.params).json()["transcript"], transcript)
            report = self.client.get(report_url, params=self.params)
            self.assertEqual(report.status_code, 200, report.text)
            self.assertEqual(report.headers["x-rapidtriage-sha256"], hashlib.sha256(report.content).hexdigest())
            self.assertIn(stt.REVIEW_NOTE, report.text)
            self.assertIn(f"[0.400–1.800초] [낮은 확신] {KOREAN_LINE}", report.text)
            self.assertEqual(list(self.source.parent.iterdir()), [self.source])
            self.source.write_bytes(b"replacement synthetic audio")
            self.assertIsNone(self.client.get(url, params=self.params).json()["transcript"])
            self.assertEqual(self.client.get(report_url, params=self.params).status_code, 404)

    def test_outside_media_and_install_inside_evidence_are_refused_before_work(self) -> None:
        outside = self.source.parent.parent / "outside.wav"
        outside.write_bytes(b"unscoped synthetic file")
        with patch.object(stt, "transcribe", side_effect=AssertionError("outside source reached the decoder")), patch.object(
            stt, "model_dir", return_value=self.source.parent / "cache",
        ), patch.object(stt, "install_tinyasr_models", side_effect=AssertionError("would write inside evidence")):
            response = self.client.post(self.base_url + "/source-transcript", params={"path": str(outside)})
            self.assertEqual(response.status_code, 403, response.text)
            response = self.client.post(self.base_url + "/source-transcript-model")
            self.assertEqual(response.status_code, 403, response.text)
