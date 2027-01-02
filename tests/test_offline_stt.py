"""Local speech: explicit model install, provenance, fallback and failure isolation."""
from __future__ import annotations

import errno
import gzip
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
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
                stt, "_transcribe_whisper", return_value=("test-version", "ko", False, [SEGMENT]),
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
            b'{"start":0,"end":1,"text":"early"}',
            b'{"start":3,"end":Infinity,"text":"infinite"}',
        ):
            with self.subTest(bad=bad), self.assertRaises(stt.SpeechError):
                stt._tinyasr_segments([first, bad], stt.Running(Path("call.wav")))


@unittest.skipUnless(os.environ.get("RAPIDTRIAGE_REQUIRE_TINYASR") == "1", "downloads the published models")
class PublishedModelTests(unittest.TestCase):
    def test_the_staged_helper_runs_the_pinned_models_and_hears_nothing_in_silence(self) -> None:
        helper = stt._runtime()
        self.assertIsNotNone(helper, "scripts/build-tinyasr.py did not stage the helper")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "모델"
            stt.install_tinyasr_models(root)
            heard = subprocess.run(
                [str(helper), *(str(root / asset.filename) for asset in stt.ASSETS)],
                input=bytes(4 * 16_000 * 5), capture_output=True, check=False,
            )
        self.assertEqual((heard.returncode, heard.stdout), (0, b""), heard.stderr)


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
            stt, "ffmpeg_ready", return_value=False), patch.object(
            stt, "_transcribe_whisper", return_value=("local-version", "en", False, [SEGMENT]),
        ) as whisper:
            self.assertEqual(self.client.get(url, params=self.params).json(), {
                "tinyasr": "model-missing", "ffmpeg": False, "running": None, "transcript": None,
            })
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

    def fake_engines(self, decoder: str, engine: str):
        """Python children in the places of FFmpeg and of the helper, whose first argument is the model file."""
        root = self.output / "models"
        root.mkdir()
        (root / stt.KO_MODEL.filename).write_text(engine, encoding="utf-8")
        patches = (
            patch.object(stt, "_runtime", return_value=sys.executable), patch.object(stt, "TINYASR_REVISION", "Python"),
            patch.object(stt, "model_dir", return_value=root), patch.object(stt, "_verified", return_value=True),
            patch.object(stt, "_present", return_value=True),
            patch.object(stt, "_ffmpeg", return_value=[sys.executable, "-c", decoder]),
        )
        for each in patches:
            each.start()
            self.addCleanup(each.stop)

    def test_a_running_job_tells_how_far_it_is_and_stops_on_request(self) -> None:
        line = json.dumps({"start": 0.4, "end": 1.8, "text": "first"})
        self.fake_engines("", f"import time\nprint({line!r}, flush=True)\ntime.sleep(60)")
        url = self.base_url + "/source-transcript"
        other = self.source.with_name("other.wav")
        other.write_bytes(b"another recording")
        with ThreadPoolExecutor(1) as pool:
            began = time.monotonic()
            job = pool.submit(self.client.post, url, params=self.params)
            while (self.client.get(url, params=self.params).json()["running"] or {}).get("seconds") != 1.8:
                self.assertLess(time.monotonic() - began, 30)
                time.sleep(0.05)
            self.assertFalse(self.client.get(url, params={"path": str(other)}).json()["running"]["here"])
            self.assertEqual(self.client.post(url, params={"path": str(other)}).status_code, 409)
            self.assertFalse(self.client.post(url + "-cancel", params={"path": str(other)}).json()["stopping"])
            self.assertTrue(self.client.post(url + "-cancel", params=self.params).json()["stopping"])
            stopped = job.result(timeout=30)
        self.assertEqual(stopped.status_code, 409, stopped.text)
        self.assertIn("멈췄습니다", stopped.text)
        after = self.client.get(url, params=self.params).json()
        self.assertIsNone(after["running"])
        self.assertIsNone(after["transcript"])

    def test_damaged_audio_and_voice_without_words_are_told(self) -> None:
        line = json.dumps({"start": 0.4, "end": 1.8, "text": "readable part"}) + "\n" + json.dumps({"start": 2, "end": 5, "text": ""})
        self.fake_engines("import sys; sys.stderr.write('Header missing')", f"print({line!r})")
        url = self.base_url + "/source-transcript"
        answer = self.client.post(url, params=self.params)
        self.assertEqual(answer.status_code, 200, answer.text)
        self.assertTrue(answer.json()["source_damaged"])
        report = self.client.get(url + "-report", params=self.params).text
        self.assertIn(stt.DAMAGE_NOTE, report)
        self.assertIn(f"[2.000–5.000초] {stt.MISSED_NOTE}", report)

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


if __name__ == "__main__":
    unittest.main()
