"""Regressions of the hunt5 findings in the CLI, the dashcam tools and the shipped scripts."""

from __future__ import annotations

import contextlib
import csv
import datetime as dt
import importlib.util
import io
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from dashcam_tools import _rename_impl as rename_impl
from dashcam_tools import ingest, report
from dashcam_tools import stt as dc_stt
from rapidtriage import __version__
from rapidtriage.cli import main, runops
from rapidtriage.core.incremental import (
    EvidenceDeltaContext,
    materialize_delta_scope,
    remove_delta_scope,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CAMERA_TIME = dt.datetime(2026, 1, 1, 10, 10, 10)


class CliTests(unittest.TestCase):
    def test_version_flag_prints_the_version(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), self.assertRaises(SystemExit) as stop:
            main(["--version"])
        self.assertEqual((stop.exception.code, stdout.getvalue()), (0, f"rapidtriage {__version__}\n"))

    def test_source_read_and_search_json_print_only_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            payload = {"path": str(root / "a.txt"), "summary": {"match_count": 0}, "matches": []}
            for command, reader, extra in (
                ("source-read", "run_source_read", []),
                ("source-search", "run_source_search", ["-k", "invoice"]),
            ):
                stdout = io.StringIO()
                with (
                    self.subTest(command=command),
                    patch(f"rapidtriage.cli.analyze.{reader}", return_value=payload),
                    patch("rapidtriage.cli.analyze.write_audit_record"),
                    contextlib.redirect_stdout(stdout),
                ):
                    code = main([command, str(root), "--path", "a.txt", *extra, "--output", str(root / "o.json"), "--json"])
                    self.assertEqual((code, json.loads(stdout.getvalue())), (0, payload))

    def test_ctrl_c_before_the_run_registers_is_applied_once_it_does(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            handlers = runops._CancelHandlers(Path(tmp_dir))
            self.addCleanup(handlers.restore)
            with contextlib.redirect_stderr(io.StringIO()):
                handlers._on_signal(signal.SIGINT, None)
            progress = MagicMock()
            progress.plan_snapshot.return_value = {"groups": []}
            with patch.object(runops, "active_run_progress", return_value=None):
                handlers.apply_pending()
            with patch.object(runops, "active_run_progress", return_value=progress):
                handlers.apply_pending()
                handlers.apply_pending()
        progress.request_cancel_all.assert_called_once_with(actor="cli")


class DashcamRenameTests(unittest.TestCase):
    def rename(self, root: Path, *argv: str) -> int:
        return rename_impl.main(["--dir", str(root / "clips"), "--state", str(root / "state.sqlite"), "--workers", "1", *argv])

    def test_strict_ocr_reads_the_overlay_of_a_clip_with_container_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "clips").mkdir()
            (root / "clips" / "0001.mp4").write_bytes(b"video")
            with (
                patch.object(rename_impl, "ffprobe_creation_time", return_value=dt.datetime(2025, 5, 5, tzinfo=dt.timezone.utc)),
                patch.object(rename_impl, "detect_overlay_start_time", return_value=CAMERA_TIME),
                patch.object(rename_impl, "get_duration_ffprobe", return_value=0),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(self.rename(root, "--strict-ocr"), 0)
            self.assertEqual([path.name for path in (root / "clips").iterdir()], ["20260101_101010.mp4"])

    def test_a_correctly_named_clip_keeps_its_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "clips").mkdir()
            (root / "clips" / "20260101_101010.mp4").write_bytes(b"video")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.rename(root, "--no-meta", "--no-ocr"), 0)
            self.assertEqual([path.name for path in (root / "clips").iterdir()], ["20260101_101010.mp4"])


class DashcamReportTests(unittest.TestCase):
    def timeline(self, video: Path, *argv: str) -> list[dict[str, object]]:
        output_json = video.parent / "timeline.json"
        with patch.object(report, "tool_version", return_value=""), contextlib.redirect_stdout(io.StringIO()):
            report.main(["--dir", str(video), "--csv", str(video.parent / "t.csv"), "--json", str(output_json), *argv])
        return json.loads(output_json.read_text(encoding="utf-8"))["timeline"]

    def test_overlay_row_is_written_for_a_clip_with_a_dated_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            video = Path(tmp_dir) / "20260101_101010_NF.mp4"
            video.write_bytes(b"video")
            with (
                patch.object(rename_impl, "ffprobe_creation_time", return_value=None),
                patch.object(rename_impl, "get_duration_ffprobe", return_value=0),
                patch.object(rename_impl, "detect_overlay_start_time", return_value=CAMERA_TIME),
            ):
                rows = self.timeline(video)
        self.assertIn(("overlay_start", CAMERA_TIME.isoformat()), [(row["event"], row["time"]) for row in rows])

    @unittest.skipIf(os.name == "nt", "time.tzset is POSIX only")
    def test_file_times_carry_their_zone_and_sort_with_utc_metadata(self) -> None:
        self.addCleanup(time.tzset)
        with tempfile.TemporaryDirectory() as tmp_dir, patch.dict(os.environ, {"TZ": "Asia/Seoul"}):
            time.tzset()
            video = Path(tmp_dir) / "clip.mp4"
            video.write_bytes(b"video")
            modified = dt.datetime(2026, 1, 1, 3, 0, tzinfo=dt.timezone.utc).timestamp()
            os.utime(video, (modified, modified))
            created = dt.datetime(2026, 1, 1, 5, 0, tzinfo=dt.timezone.utc)
            with patch.object(rename_impl, "ffprobe_creation_time", return_value=created):
                rows = self.timeline(video, "--no-ocr")
        events = [row["event"] for row in rows]
        self.assertLess(events.index("file_mtime"), events.index("container_creation"))
        self.assertIn({"event": "file_mtime", "time": "2026-01-01T12:00:00+09:00"}, [{k: row[k] for k in ("event", "time")} for row in rows])


class DashcamSttTests(unittest.TestCase):
    def test_videos_with_the_same_name_keep_their_own_transcripts(self) -> None:
        class FakeModel:
            def transcribe(self, wav: str, **_options: object) -> dict[str, object]:
                return {"language": "ko", "text": Path(wav).read_text(encoding="utf-8"), "segments": []}

        def extract(video: Path, wav: Path) -> bool:
            wav.parent.mkdir(parents=True, exist_ok=True)
            wav.write_text(video.read_text(encoding="utf-8"), encoding="utf-8")
            return True

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            for card in ("CARD", "CARD-2"):
                (root / "in" / card / "DCIM").mkdir(parents=True)
                (root / "in" / card / "DCIM" / "0001.mp4").write_text(card, encoding="utf-8")
            with (
                patch.object(dc_stt, "load_whisper", return_value=SimpleNamespace(load_model=lambda _name: FakeModel())),
                patch.object(dc_stt, "ffmpeg_available", return_value=True),
                patch.object(dc_stt, "audio_streams", return_value=[{"index": 1}]),
                patch.object(dc_stt, "extract_audio_wav", side_effect=extract),
                patch.object(dc_stt, "tool_version", return_value=""),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(dc_stt.cli(["--dir", str(root / "in"), "--output-dir", str(root / "out")]), 0)
            rows = json.loads((root / "out" / "dashcam-stt-audit.json").read_text(encoding="utf-8"))["rows"]
            transcripts = {row["path"]: json.loads(Path(row["transcript_json"]).read_text(encoding="utf-8")) for row in rows}
        self.assertEqual(len({row["transcript_json"] for row in rows}), 2)
        for row in rows:
            self.assertEqual(transcripts[row["path"]]["source_sha256"], row["sha256"])
            self.assertEqual(transcripts[row["path"]]["source_path"], row["path"])


class DashcamIngestTests(unittest.TestCase):
    def test_a_second_ingest_of_the_same_card_adds_no_duplicate(self) -> None:
        def copy(src: Path, dst: Path) -> None:
            """What ``rsync -a --ignore-existing`` does."""
            for path in src.rglob("*"):
                target = dst / path.relative_to(src)
                if path.is_file() and not target.exists():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(path, target)

        def renamer(dest_root: Path, *_args: object) -> int:
            audit = dest_root / "ingest_audit_20260101.csv"
            argv = ["--dir", str(dest_root), "--only-unnamed", "--no-meta", "--no-ocr", "--audit", str(audit)]
            with patch.object(rename_impl, "best_guess_time", return_value=(CAMERA_TIME, "ocr")):
                return rename_impl.main(argv)

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            card = root / "front" / "DCIM"
            card.mkdir(parents=True)
            (card / "0001.mp4").write_bytes(b"front")
            argv = ["--src", str(card), "--dest", str(root / "out")]
            with (
                patch.object(ingest, "rsync_copy", copy),
                patch.object(ingest, "run_renamer", side_effect=renamer),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.assertEqual(ingest.cli(argv), 0)
                self.assertEqual(ingest.cli(argv), 0)
            videos = sorted(path.name for path in (root / "out").rglob("*.mp4"))
            with next((root / "out").glob("ingest_audit_*.csv")).open(newline="") as handle:
                renamed = [row for row in csv.reader(handle) if row[1]]
        self.assertEqual(videos, ["20260101_101010.mp4"])
        self.assertEqual(len(renamed), 1)


def load_kakaotalk_script():
    spec = importlib.util.spec_from_file_location("kakaotalk_zip_to_report", REPO_ROOT / "scripts" / "kakaotalk_zip_to_report.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def delta_context(scope_root: Path, source_root: Path) -> EvidenceDeltaContext:
    empty: frozenset[str] = frozenset()
    return EvidenceDeltaContext(scope_root, source_root, 0, empty, empty, empty, empty, True, True, (), {})


class EvidenceStagingTests(unittest.TestCase):
    def test_kakaotalk_single_file_staging_never_links_the_evidence(self) -> None:
        module = load_kakaotalk_script()
        with tempfile.TemporaryDirectory() as tmp_dir:
            evidence = Path(tmp_dir) / "NTUSER.DAT"
            evidence.write_bytes(b"regf")
            (Path(tmp_dir) / "stage").mkdir()
            staged = Path(tmp_dir) / "stage" / evidence.name
            module.stage_single_evidence_file(evidence, staged)
            self.assertEqual((evidence.stat().st_nlink, staged.read_bytes()), (1, b"regf"))

    def test_kakaotalk_single_file_over_the_copy_limit_is_reported_as_not_analyzed(self) -> None:
        module = load_kakaotalk_script()
        with tempfile.TemporaryDirectory() as tmp_dir:
            evidence = Path(tmp_dir) / "chatLogs_1.edb"
            evidence.write_bytes(b"0123456789")
            errors = io.StringIO()
            argv = ["kakaotalk_zip_to_report.py", str(evidence), "--output-dir", str(Path(tmp_dir) / "out")]
            with (
                patch.object(module, "SINGLE_FILE_COPY_LIMIT_BYTES", 4),
                patch("sys.argv", argv),
                contextlib.redirect_stderr(errors),
                self.assertRaises(SystemExit) as stop,
            ):
                module.main()
            self.assertFalse((Path(tmp_dir) / "out").exists())
        self.assertEqual(stop.exception.code, 2)
        self.assertIn("was NOT analyzed", errors.getvalue())
        self.assertIn("Pass the folder that holds it", errors.getvalue())

    def test_a_copy_that_fails_midway_leaves_nothing_in_the_delta_scope(self) -> None:
        def broken_copy(source: Path, destination: Path) -> None:
            Path(destination).write_bytes(Path(source).read_bytes()[:2])
            raise OSError("disk full")

        with tempfile.TemporaryDirectory() as tmp_dir:
            source_root = Path(tmp_dir) / "evidence"
            source_root.mkdir()
            (source_root / "note.txt").write_text("evidence bytes", encoding="utf-8")
            scope = Path(tmp_dir) / "out" / "incremental-delta-scope"
            with patch("rapidtriage.core.incremental.shutil.copy2", side_effect=broken_copy):
                manifest = materialize_delta_scope(source_root, scope, ["note.txt"])
            self.assertFalse((scope / "note.txt").exists())
        self.assertEqual((manifest["file_count"], manifest["skipped"]), (0, [{"relative_path": "note.txt", "reason": "copy-failed"}]))

    def test_an_interrupted_copy_removes_the_delta_scope(self) -> None:
        def interrupted_copy(source: Path, destination: Path) -> None:
            Path(destination).write_bytes(Path(source).read_bytes()[:2])
            raise KeyboardInterrupt

        with tempfile.TemporaryDirectory() as tmp_dir:
            source_root = Path(tmp_dir) / "evidence"
            source_root.mkdir()
            for name in ("a.txt", "b.txt"):
                (source_root / name).write_text("evidence bytes", encoding="utf-8")
            scope = Path(tmp_dir) / "out" / "incremental-delta-scope"
            copies = [shutil.copy2, interrupted_copy]
            with (
                patch("rapidtriage.core.incremental.shutil.copy2", side_effect=lambda *a: copies.pop(0)(*a)),
                self.assertRaises(KeyboardInterrupt),
            ):
                materialize_delta_scope(source_root, scope, ["a.txt", "b.txt"])
            self.assertFalse(scope.exists())
            self.assertEqual(sorted(path.name for path in source_root.iterdir()), ["a.txt", "b.txt"])

    def test_a_scope_folder_holding_the_evidence_is_never_deleted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            scope = Path(tmp_dir) / "out" / "incremental-delta-scope"
            evidence = scope / "case"
            evidence.mkdir(parents=True)
            (evidence / "note.txt").write_text("evidence", encoding="utf-8")
            with self.assertRaises(ValueError):
                materialize_delta_scope(evidence, scope, ["note.txt"])
            remove_delta_scope(delta_context(scope, evidence))
            self.assertTrue((evidence / "note.txt").is_file())

    def test_a_run_without_a_delta_leaves_the_scope_folder_alone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir) / "case-root"
            root.mkdir()
            (root / "note.txt").write_text("invoice evidence", encoding="utf-8")
            output_dir = Path(tmp_dir) / "run-out"
            argv = ["run", str(root), "--mode", "fraud", "--output-dir", str(output_dir)]
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(argv), 0)
                kept = output_dir / "incremental-delta-scope" / "kept.txt"
                kept.parent.mkdir()
                kept.write_text("not this run's scope", encoding="utf-8")
                self.assertEqual(main([*argv, "--resume"]), 0)
            self.assertTrue(kept.is_file())


@unittest.skipIf(os.name == "nt" or shutil.which("sh") is None, "the POSIX start script")
class StartScriptTests(unittest.TestCase):
    def test_an_error_level_doctor_stops_the_start(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            (root / "scripts").mkdir()
            shutil.copyfile(REPO_ROOT / "scripts" / "start-rapidtriage.sh", root / "scripts" / "start-rapidtriage.sh")
            python = root / ".venv" / "bin" / "python"
            python.parent.mkdir(parents=True)
            # WHY: this stand-in follows the handle_doctor exit-code specification: an error-level result exits nonzero only with --strict.
            python.write_text(
                '#!/bin/sh\ncase "$*" in\n  *doctor*--strict*) exit 1 ;;\nesac\nexit 0\n', encoding="utf-8"
            )
            python.chmod(0o755)
            result = subprocess.run(
                ["sh", str(root / "scripts" / "start-rapidtriage.sh"), "--doctor-only"],
                capture_output=True, text=True, timeout=60, check=False,
            )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("Doctor reported a fatal error", result.stderr)


if __name__ == "__main__":
    unittest.main()
