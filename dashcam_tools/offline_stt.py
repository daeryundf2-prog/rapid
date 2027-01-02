"""Offline transcription for the Rapid media viewer; downloads are a separate explicit action."""
from __future__ import annotations

import datetime as dt
import errno
import gzip
import hashlib
import json
import math
import os
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.request
import wave
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from threading import Lock, Timer
from typing import BinaryIO, Literal, TypedDict

from .stt import load_whisper

REVIEW_NOTE = "기계가 받아 적은 글, 사람이 들어 확인해야 함"
GAP_NOTE = "틀린 말은 표시되지 않고, 빠진 말도 다 표시되지는 않습니다. 시각이 비는 곳도 들어 보세요."
MISSED_NOTE = "(말소리가 있지만 적지 못함. 들어 보세요)"
DAMAGE_NOTE = "원본의 소리 일부가 손상되어 읽은 부분만 받아 적었습니다. 손상된 곳 뒤의 시각은 어긋날 수 있습니다."
TINYASR_REVISION = "82df8aaa266baacd80f54f80459028dd24e55b31"
MODEL_ORIGIN = f"https://raw.githubusercontent.com/dkaraush/tinyasr/{TINYASR_REVISION}/models/"
WHISPER_SMALL_SHA256 = "9ecf779972d90ba49c06d968637d720dd632c55bbf19d441fb42bf17a411e794"
BLOCK_SIZE = 1024 * 1024
PROCESS_TIMEOUT_S = 2 * 60 * 60
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
# WHY: evidence files may be content-sniffed regardless of extension. No playlists, network protocols or concat demuxer.
MEDIA_FORMATS = "aac,ac3,aiff,amr,ape,asf,au,avi,caf,eac3,flac,flv,matroska,mov,mp3,mpeg,mpegts,ogg,rm,w64,wav,wv"
_INSTALL_LOCK = Lock()
_TRANSCRIBE_LOCK = Lock()
ModelStatus = Literal["ready", "model-missing", "runtime-missing"]


class SpeechError(Exception):
    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.status = status


class Running:
    """The one transcription of this server: whose it is, how far it got, and how to stop it."""

    def __init__(self, source: Path):
        self.source = source
        self.seconds = 0.0
        self._cancelled = False
        self._process: subprocess.Popen[bytes] | None = None
        self._lock = Lock()

    def watch(self, process: subprocess.Popen[bytes]) -> None:
        with self._lock:
            self._process = process
            if self._cancelled:
                process.kill()

    def cancel(self) -> None:
        with self._lock:
            self._cancelled = True
            if self._process and self._process.poll() is None:
                self._process.kill()

    def check(self) -> None:
        if self._cancelled:
            raise SpeechError("받아쓰기를 멈췄습니다. 새 결과는 저장하지 않았습니다", 409)


_running: Running | None = None


def running() -> Running | None:
    return _running


class Segment(TypedDict):
    start: float
    end: float
    # WHY: format: empty where TinyASR heard a voice and wrote no word.
    text: str
    # WHY: format: from Whisper's own scores; None from TinyASR, which gives none.
    low_confidence: bool | None


class Transcript(TypedDict):
    machine_generated: bool
    note: str
    source_name: str
    source_sha256: str
    source_revision: tuple[int, int, int, int, int]
    source_damaged: bool
    engine: Literal["tinyasr", "whisper"]
    engine_version: str
    language: str
    model: str
    model_sha256: str
    vad_sha256: str | None
    generated_at: str
    segments: list[Segment]


@dataclass(frozen=True)
class ModelAsset:
    filename: str
    compressed_size: int
    compressed_sha256: str
    size: int
    sha256: str


KO_MODEL = ModelAsset(
    "ko.tzf",
    37_771_646,
    "90628502ceb88b0d06f7d47a0d01f2a2c5be7ff5df940050c8a58837396a24f0",
    42_241_406,
    "e35c44fd5da9f41daed7a7a2f18ef5cf3c00946a828de698258a28dce367dc4b",
)
VAD_MODEL = ModelAsset(
    "silero_vad.onnx",
    1_936_861,
    "4f4fd094f7d05a852d037c5c190c91fd2c0b87047f4f788da63ad7322e7fbc13",
    2_204_103,
    "f6f4407b41e05e277e7f5cfd9b9ae957b1dfe763c6076a934734c0b448e09b31",
)
ASSETS = (KO_MODEL, VAD_MODEL)


def model_dir() -> Path:
    if directory := os.environ.get("RAPIDTRIAGE_TINYASR_MODEL_DIR"):
        return Path(directory).expanduser().resolve()
    windows_cache = os.environ.get("LOCALAPPDATA") if os.name == "nt" else None
    cache = Path(windows_cache or os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return (cache / "rapidtriage" / "tinyasr-v10").resolve()


def _runtime() -> str | None:
    name = "rapid-tinyasr.exe" if os.name == "nt" else "rapid-tinyasr"
    staged = Path(__file__).resolve().parent.parent / "rapidtriage" / "native" / name
    return shutil.which(str(staged)) or shutil.which(name)


def _present(path: Path, asset: ModelAsset) -> bool:
    try:
        return path.is_file() and path.stat().st_size == asset.size
    except OSError:
        return False


def tinyasr_status() -> ModelStatus:
    if not _runtime():
        return "runtime-missing"
    root = model_dir()
    # WHY: a running job has checked the digest of each model, and the viewer asks every few seconds while it waits.
    if _running:
        return "ready" if all(_present(root / asset.filename, asset) for asset in ASSETS) else "model-missing"
    return "ready" if all(_verified(root, asset) for asset in ASSETS) else "model-missing"


def ffmpeg_ready() -> bool:
    return shutil.which("ffmpeg") is not None


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        while block := source.read(BLOCK_SIZE):
            digest.update(block)
    return digest.hexdigest()


def source_revision(path: Path) -> tuple[int, int, int, int, int]:
    info = path.stat()
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _verified(root: Path, asset: ModelAsset) -> bool:
    path = root / asset.filename
    try:
        return _present(path, asset) and _sha256(path) == asset.sha256
    except OSError:
        return False


def _copy_verified(source: BinaryIO, target: Path, size: int, sha256: str) -> None:
    digest = hashlib.sha256()
    remaining = size
    with target.open("wb") as dest:
        while block := source.read(min(BLOCK_SIZE, remaining + 1)):
            remaining -= len(block)
            if remaining < 0:
                raise SpeechError("TinyASR 모델 크기가 배포본과 다릅니다", 502)
            digest.update(block)
            dest.write(block)
    if remaining or digest.hexdigest() != sha256:
        raise SpeechError("TinyASR 모델 해시 또는 크기가 배포본과 다릅니다", 502)


def install_tinyasr_models(root: Path) -> None:
    """Only the explicit model-download action may call this; neither request has evidence bytes."""
    if not _runtime():
        raise SpeechError("이 Rapid에 TinyASR 실행 파일이 없습니다", 503)
    with _INSTALL_LOCK:
        try:
            missing = [asset for asset in ASSETS if not _verified(root, asset)]
            if not missing:
                return
            root.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix="model-", dir=root) as temp:
                staging = Path(temp)
                for asset in missing:
                    archive = staging / f"{asset.filename}.gz"
                    request = urllib.request.Request(MODEL_ORIGIN + archive.name, headers={"User-Agent": "RapidTriage"})
                    with urllib.request.urlopen(request, timeout=30) as response:
                        _copy_verified(response, archive, asset.compressed_size, asset.compressed_sha256)
                    with gzip.open(archive, "rb") as compressed:
                        _copy_verified(compressed, staging / asset.filename, asset.size, asset.sha256)
                    archive.unlink()
                for asset in missing:
                    (staging / asset.filename).replace(root / asset.filename)
        except (urllib.error.URLError, TimeoutError) as exc:
            raise SpeechError("TinyASR 모델을 내려받지 못했습니다. 연결을 확인하고 다시 누르세요", 502) from exc
        except OSError as exc:
            raise _storage_error(exc) from exc


def _storage_error(exc: OSError) -> SpeechError:
    if exc.errno in {errno.ENOSPC, getattr(errno, "EDQUOT", -1)}:
        return SpeechError("디스크 공간이 부족해 파일을 저장하지 못했습니다", 507)
    return SpeechError("받아쓰기에 필요한 로컬 파일을 읽거나 쓰지 못했습니다", 422)


def _ffmpeg(path: Path) -> list[str]:
    executable = shutil.which("ffmpeg")
    if not executable:
        raise SpeechError("받아쓰려면 로컬 FFmpeg가 필요합니다", 503)
    return [
        executable, "-nostdin", "-hide_banner", "-v", "error",
        "-protocol_whitelist", "file,pipe", "-format_whitelist", MEDIA_FORMATS,
        "-i", str(path), "-map", "0:a:0", "-vn",
        # WHY: format: raw PCM cannot otherwise represent a video track that starts before its audio.
        "-af", "aresample=async=1:first_pts=0", "-ac", "1", "-ar", "16000",
    ]


def _tinyasr_segments(output: Iterable[bytes], job: Running) -> list[Segment]:
    segments: list[Segment] = []
    end = 0.0
    try:
        for line in output:
            row = json.loads(line)
            start, stop = float(row["start"]), float(row["end"])
            text = row["text"]
            if (
                not math.isfinite(stop) or not end <= start <= stop
                or not isinstance(text, str)
            ):
                raise ValueError("invalid transcript segment")
            segments.append(Segment(start=start, end=stop, text=text, low_confidence=None))
            job.seconds = end = stop
    except (KeyError, TypeError, ValueError) as exc:
        raise SpeechError("TinyASR가 올바른 구간을 반환하지 않았습니다", 500) from exc
    return segments


def _transcribe_tinyasr(path: Path, executable: str, root: Path, job: Running) -> tuple[str, bool, list[Segment]]:
    for asset in ASSETS:
        if not _verified(root, asset):
            raise SpeechError("TinyASR 모델 해시가 배포본과 다릅니다. 모델 내려받기로 복구하세요", 409)
    version = subprocess.run(
        [executable, "--version"], capture_output=True, check=False, timeout=10, creationflags=CREATE_NO_WINDOW,
    )
    if version.returncode or TINYASR_REVISION.encode() not in version.stdout:
        raise SpeechError("지원하지 않는 TinyASR 실행 파일입니다", 503)
    decoder = _ffmpeg(path) + ["-c:a", "pcm_f32le", "-f", "f32le", "pipe:1"]
    with tempfile.TemporaryFile() as problems, subprocess.Popen(
        decoder, stdout=subprocess.PIPE, stderr=problems, creationflags=CREATE_NO_WINDOW,
    ) as audio:
        try:
            assert audio.stdout is not None
            with subprocess.Popen(
                [executable, str(root / KO_MODEL.filename), str(root / VAD_MODEL.filename)],
                stdin=audio.stdout, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW,
            ) as engine:
                audio.stdout.close()
                deadline = Timer(PROCESS_TIMEOUT_S, engine.kill)
                deadline.daemon = True
                deadline.start()
                try:
                    job.watch(engine)
                    assert engine.stdout is not None
                    segments = _tinyasr_segments(engine.stdout, job)
                    engine.wait()
                except SpeechError:
                    # WHY: format: an engine that was stopped may leave half a JSONL row, which is no fault to report.
                    job.check()
                    raise
                finally:
                    expired = not deadline.is_alive()
                    deadline.cancel()
                    engine.kill()
            job.check()
            if expired:
                raise subprocess.TimeoutExpired(executable, PROCESS_TIMEOUT_S)
            if engine.returncode:
                raise SpeechError("TinyASR가 녹음을 처리하지 못했습니다")
            if audio.wait(timeout=5):
                raise SpeechError("원본에서 첫 번째 오디오 트랙을 읽지 못했습니다")
            damaged = os.fstat(problems.fileno()).st_size > 0
        finally:
            if audio.poll() is None:
                audio.kill()
    return version.stdout.decode("utf-8").strip(), damaged, segments


def _whisper_weights() -> Path:
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return cache / "whisper" / "small.pt"


def _transcribe_whisper(path: Path, output: Path, language: str, job: Running) -> tuple[str, str, bool, list[Segment]]:
    weights = _whisper_weights()
    if not weights.is_file() or _sha256(weights) != WHISPER_SMALL_SHA256:
        raise SpeechError("로컬 Whisper small 모델이 없습니다. 먼저 설치하거나 한국어 TinyASR 모델을 내려받으세요", 503)
    whisper = load_whisper()
    if whisper is None:
        raise SpeechError("로컬 openai-whisper 패키지가 설치되어 있지 않습니다", 503)
    # WHY: evidence PCs stay offline: a model named by its path is never fetched, one named "small" is.
    model = whisper.load_model(str(weights))
    with tempfile.TemporaryDirectory(prefix="whisper-", dir=output) as temp:
        wav_path = Path(temp) / "audio.wav"
        proc = subprocess.run(
            _ffmpeg(path) + ["-c:a", "pcm_s16le", str(wav_path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False,
            timeout=PROCESS_TIMEOUT_S, creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode:
            if b"No space left on device" in proc.stderr or b"Disk quota exceeded" in proc.stderr:
                raise SpeechError("디스크 공간이 부족해 음성 임시 파일을 저장하지 못했습니다", 507)
            raise SpeechError("원본에서 첫 번째 오디오 트랙을 읽지 못했습니다")
        with wave.open(str(wav_path), "rb") as decoded:
            duration = decoded.getnframes() / decoded.getframerate()
        job.check()
        result = model.transcribe(str(wav_path), **({} if language == "auto" else {"language": language}))
    segments = []
    for row in result.get("segments") or []:
        start, end = float(row["start"]), float(row["end"])
        if not math.isfinite(end) or not 0 <= start <= end or start >= duration:
            continue
        text = str(row["text"]).strip()
        if text:
            low = row["avg_logprob"] < -1 or row["no_speech_prob"] > 0.6 or end > duration
            segments.append(Segment(start=start, end=min(end, duration), text=text, low_confidence=low))
    return str(whisper.__version__), str(result.get("language") or language), bool(proc.stderr), segments


def transcribe(source: Path, report: Path, language: str) -> Transcript:
    """Read evidence; publish only a complete transcript, with an identity check around inference."""
    global _running
    if not _TRANSCRIBE_LOCK.acquire(blocking=False):
        raise SpeechError("다른 녹음을 받아쓰는 중입니다. 끝난 뒤 다시 시도하세요", 409)
    job = _running = Running(source)
    try:
        revision = source_revision(source)
        source_hash = _sha256(source)
        job.check()
        report.parent.mkdir(parents=True, exist_ok=True)
        root = model_dir()
        executable = _runtime() if language == "ko" else None
        engine: Literal["tinyasr", "whisper"]
        if executable and all(_present(root / asset.filename, asset) for asset in ASSETS):
            version, damaged, segments = _transcribe_tinyasr(source, executable, root, job)
            engine, model, model_hash, vad_hash = "tinyasr", "ko.tzf", KO_MODEL.sha256, VAD_MODEL.sha256
        else:
            version, language, damaged, segments = _transcribe_whisper(source, report.parent, language, job)
            engine, model, model_hash, vad_hash = "whisper", "small.pt", WHISPER_SMALL_SHA256, None
        job.check()
        if revision != source_revision(source):
            raise SpeechError("받아쓰는 동안 원본 파일 상태가 바뀌었습니다. 결과를 저장하지 않았습니다", 409)
        transcript = Transcript(
            machine_generated=True, note=REVIEW_NOTE, source_name=source.name, source_sha256=source_hash,
            source_revision=revision, source_damaged=damaged, engine=engine, engine_version=version, language=language,
            model=model, model_sha256=model_hash, vad_sha256=vad_hash,
            generated_at=dt.datetime.now(dt.timezone.utc).isoformat(), segments=segments,
        )
        # WHY: evidence: a failed decode, an error on close or disk-full never replaces the previous complete result.
        with tempfile.TemporaryDirectory(prefix="transcript-", dir=report.parent) as temp:
            staging = Path(temp) / "transcript.json"
            staging.write_text(json.dumps(transcript, ensure_ascii=False) + "\n", encoding="utf-8")
            staging.replace(report)
    except subprocess.TimeoutExpired as exc:
        raise SpeechError("받아쓰기 제한 시간을 넘겼습니다. 결과를 저장하지 않았습니다", 504) from exc
    except OSError as exc:
        raise _storage_error(exc) from exc
    finally:
        _running = None
        _TRANSCRIBE_LOCK.release()
    return transcript


def render_transcript_report(transcript: Transcript) -> str:
    """Plain text only. Automatic transcription must never look like a verified quotation."""
    lines = [
        REVIEW_NOTE,
        GAP_NOTE,
        f"원본: {transcript['source_name']}",
        f"원본 SHA-256: {transcript['source_sha256']}",
        f"엔진: {transcript['engine']} / {transcript['engine_version']}",
        f"모델: {transcript['model']} / SHA-256 {transcript['model_sha256']}",
        f"언어: {transcript['language']}",
        f"생성 시간(UTC): {transcript['generated_at']}",
    ]
    if transcript["vad_sha256"]:
        lines.append(f"음성 감지 모델 SHA-256: {transcript['vad_sha256']}")
    if transcript["source_damaged"]:
        lines.append(DAMAGE_NOTE)
    lines.append("")
    if not transcript["segments"]:
        lines.append("인식된 음성이 없습니다.")
    for segment in transcript["segments"]:
        caution = "[낮은 확신] " if segment["low_confidence"] else ""
        lines.append(f"[{segment['start']:.3f}–{segment['end']:.3f}초] {caution}{segment['text'] or MISSED_NOTE}")
    return "\n".join(lines) + "\n"
