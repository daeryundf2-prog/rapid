"""Dashcam tools: wrong dates, renamed or overwritten clips, and failures reported as "nothing there"."""
from __future__ import annotations

import csv
import datetime as dt
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dashcam_tools import _rename_impl as rename_impl
from dashcam_tools import audio, ingest, report, stt


class TemporaryRootCase(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve()

    def clip(self, relative: str, data: bytes = b"video") -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path


class FilenameTimeTests(unittest.TestCase):
    def test_digits_inside_a_longer_number_are_not_a_two_digit_year(self) -> None:
        for name in ("20090101120304", "1612101112131", "REC1612101112131"):
            with self.subTest(name=name):
                self.assertIsNone(rename_impl.parse_dt_from_filename(name))
        self.assertEqual(rename_impl.parse_dt_from_filename("REC240701_120304"), dt.datetime(2024, 7, 1, 12, 3, 4))
        self.assertEqual(rename_impl.parse_dt_from_filename("VID_20240701_120304"), dt.datetime(2024, 7, 1, 12, 3, 4))

    def test_offset_with_an_unknown_part_is_refused(self) -> None:
        self.assertEqual(rename_impl.parse_offset_spec("-5m30s"), dt.timedelta(minutes=-5, seconds=-30))
        self.assertEqual(rename_impl.parse_offset_spec("+9h"), dt.timedelta(hours=9))
        for spec in ("1d2h", "9h30", "+9hours"):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                rename_impl.parse_offset_spec(spec)

    def test_unset_camera_clock_in_metadata_is_not_a_date(self) -> None:
        def payload(value: str) -> bytes:
            return json.dumps({"format": {"tags": {"creation_time": value}}}).encode()

        for value, expected in (("1970-01-01T00:00:00.000000Z", None), ("1904-01-01T00:00:00.000000Z", None), ("2024-07-01T03:03:04.000000Z", 2024)):
            with self.subTest(value=value), mock.patch.object(rename_impl.subprocess, "check_output", return_value=payload(value)):
                found = rename_impl.ffprobe_creation_time(Path("clip.mp4"))
                self.assertEqual(found.year if found else None, expected)


class RenameTests(TemporaryRootCase):
    def rename(self, *extra: str) -> int:
        return rename_impl.main(["--dir", str(self.root), "--state", str(self.root / "state.sqlite"), "--workers", "1", *extra])

    def names(self) -> set[str]:
        return {path.name for path in self.root.iterdir() if path.suffix.lower() == ".mp4"}

    def test_correctly_named_clip_keeps_its_name(self) -> None:
        self.clip("20240701_120304.mp4")
        self.clip("sub/20240701_120304-1.mp4", b"second")
        self.clip("sub/20240701_120304.mp4", b"first")
        self.assertEqual(self.rename("--no-meta", "--no-ocr"), 0)
        self.assertEqual(self.names(), {"20240701_120304.mp4"})
        self.assertEqual({path.name for path in (self.root / "sub").iterdir()}, {"20240701_120304.mp4", "20240701_120304-1.mp4"})
        self.assertEqual((self.root / "sub" / "20240701_120304-1.mp4").read_bytes(), b"second")

    def test_dry_run_writes_nothing_beside_the_clips(self) -> None:
        self.clip("clip.mp4")
        rename_impl.main(["--dir", str(self.root), "--dry-run", "--no-meta", "--no-ocr", "--workers", "1"])
        self.assertEqual([path.name for path in self.root.iterdir()], ["clip.mp4"])

    def test_overlay_time_is_read_before_the_file_date_is_used(self) -> None:
        self.clip("clip.mp4")
        overlay = dt.datetime(2024, 7, 1, 12, 3, 4)
        with (
            mock.patch.object(rename_impl, "ffprobe_creation_time", return_value=None),
            mock.patch.object(rename_impl, "get_duration_ffprobe", return_value=0.0),
            mock.patch.object(rename_impl, "detect_overlay_start_time", return_value=overlay),
        ):
            self.rename()
        self.assertEqual(self.names(), {"20240701_120304.mp4"})

    def test_anchor_calibrates_clips_with_zoned_metadata(self) -> None:
        clip = self.clip("clip.mp4")
        utc = dt.datetime(2024, 7, 1, 3, 3, 4, tzinfo=dt.timezone.utc)
        with mock.patch.object(rename_impl, "ffprobe_creation_time", return_value=utc):
            code = self.rename(
                "--no-ocr",
                "--auto-offset-apply",
                "metadata",
                "--anchor-file",
                str(clip),
                "--anchor-time",
                "2024-07-01 12:03:04",
            )
        self.assertEqual(code, 0)
        self.assertEqual(self.names(), {"20240701_120304.mp4"})


    def test_extra_roi_does_not_leak_into_the_next_run(self) -> None:
        before = len(rename_impl.VENDOR_PROFILES["generic"].rois)
        self.rename("--no-meta", "--no-ocr", "--roi", "0,0,1,1")
        self.assertEqual(len(rename_impl.VENDOR_PROFILES["generic"].rois), before)

    def test_videos_are_visited_in_path_order(self) -> None:
        for name in ("c", "a", "b"):
            self.clip(f"{name}/x.mp4")
            self.clip(f"{name}/w.mp4")
        real_scandir = os.scandir

        class Reversed:
            def __init__(self, path) -> None:
                self.entries = iter(sorted(real_scandir(path), key=lambda entry: entry.name, reverse=True))

            def __iter__(self):
                return self.entries

            def __next__(self):
                return next(self.entries)

            def __enter__(self):
                return self

            def __exit__(self, *_exc) -> None:
                pass

        with mock.patch.object(os, "scandir", Reversed):
            found = [path.relative_to(self.root).as_posix() for path in rename_impl.iter_videos(self.root)]
        self.assertEqual(found, sorted(found))

    def test_audit_says_which_clock_a_name_comes_from(self) -> None:
        self.clip("clip.mp4")
        self.clip("20240701_120305.mp4")
        utc = dt.datetime(2024, 7, 1, 3, 3, 4, tzinfo=dt.timezone.utc)
        with mock.patch.object(rename_impl, "ffprobe_creation_time", side_effect=lambda path: utc if path.name == "clip.mp4" else None):
            self.rename("--no-ocr", "--audit", str(self.root / "audit.csv"))
        with (self.root / "audit.csv").open(encoding="utf-8", newline="") as handle:
            rows = {Path(row[0]).name: row[2:] for row in csv.reader(handle)}
        self.assertEqual(rows["clip.mp4"], ["metadata", "container-zone UTC"])
        self.assertEqual(rows["20240701_120305.mp4"], ["filename", "local-wall-clock"])


class IngestTests(TemporaryRootCase):
    def ingest(self, *sources: Path) -> int:
        def copy(cmd, **_kwargs):
            source, target = Path(cmd[-2]), Path(cmd[-1])
            for path in sorted(source.rglob("*")):
                goal = target / path.relative_to(source)
                if path.is_dir():
                    goal.mkdir(parents=True, exist_ok=True)
                elif not goal.exists():
                    shutil.copy2(path, goal)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        arguments = [item for source in sources for item in ("--src", str(source))]
        with mock.patch.object(ingest.subprocess, "run", side_effect=copy), mock.patch.object(ingest, "run_renamer", return_value=0):
            return ingest.cli([*arguments, "--dest", str(self.root / "dest")])

    def copies(self) -> list[bytes]:
        return sorted(path.read_bytes() for path in (self.root / "dest").rglob("*.mp4"))

    def test_two_cards_with_the_same_folder_name_are_both_kept(self) -> None:
        self.clip("card1/DCIM/REC0001.mp4", b"card one")
        self.clip("card2/DCIM/REC0001.mp4", b"card two")
        self.assertEqual(self.ingest(self.root / "card1" / "DCIM", self.root / "card2" / "DCIM"), 0)
        self.assertEqual(self.copies(), [b"card one", b"card two"])

    def test_clip_skipped_because_another_file_has_its_name_is_a_failure(self) -> None:
        clip = self.clip("card/DCIM/REC0001.mp4", b"first card")
        self.assertEqual(self.ingest(clip.parent), 0)
        self.assertEqual(self.ingest(clip.parent), 0)
        clip.write_bytes(b"a second, different card")
        self.assertEqual(self.ingest(clip.parent), 1)

    def test_failed_copy_from_an_image_is_a_failure(self) -> None:
        extracted = self.clip("extract/REC0001.mp4").parent
        with mock.patch.object(ingest.shutil, "move", side_effect=OSError("disk full")):
            moved, failures = ingest.collect_videos(extracted, self.root / "dest")
        self.assertEqual((moved, failures), (0, 1))

    def test_clip_of_an_image_is_not_left_twice_for_the_renamer(self) -> None:
        image = self.root / "card.E01"
        image.write_bytes(b"EVF")

        def extract(_image: Path, stage: Path) -> Path:
            clip = stage / "_extract" / "DCIM" / "REC0001.mp4"
            clip.parent.mkdir(parents=True)
            clip.write_bytes(b"clip")
            (stage / "_extract" / "gps.log").write_bytes(b"other recovered file")
            return stage / "_extract"

        with mock.patch.object(ingest, "extract_from_e01", side_effect=extract), mock.patch.object(ingest, "run_renamer", return_value=0):
            self.assertEqual(ingest.cli(["--src", str(image), "--dest", str(self.root / "dest")]), 0)
        self.assertEqual(self.copies(), [b"clip"])
        self.assertEqual(len(list((self.root / "dest").rglob("gps.log"))), 1)


class SpeechTests(TemporaryRootCase):
    class Model:
        def transcribe(self, wav: str, **_options):
            text = Path(wav).read_text(encoding="utf-8")
            if text == "broken":
                raise RuntimeError("decoder failed")
            return {"language": "ko", "text": text, "segments": []}

    def run_cli(self, *extra: str) -> dict:
        def extract(src: Path, dst: Path, **_kwargs) -> bool:
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            return True

        whisper = mock.Mock()
        whisper.load_model.return_value = self.Model()
        with (
            mock.patch.object(stt, "load_whisper", return_value=whisper),
            mock.patch.object(stt, "ffmpeg_available", return_value=True),
            mock.patch.object(stt, "extract_audio_wav", side_effect=extract),
            mock.patch.object(audio, "probe_media_streams", return_value={"streams": [{"codec_type": "audio"}]}),
        ):
            stt.cli(["--dir", str(self.root / "clips"), "--output-dir", str(self.root / "out"), *extra])
        return json.loads((self.root / "out" / "dashcam-stt-audit.json").read_text(encoding="utf-8"))

    def test_same_named_clips_keep_their_own_transcripts(self) -> None:
        self.clip("clips/Normal/REC0001.mp4", b"front talk")
        self.clip("clips/Event/REC0001.mp4", b"crash talk")
        rows = self.run_cli("--keep-wav")["rows"]
        self.assertEqual(len({row["transcript_json"] for row in rows}), 2)
        for row in rows:
            transcript = json.loads(Path(row["transcript_json"]).read_text(encoding="utf-8"))
            self.assertEqual((transcript["source_path"], transcript["source_sha256"]), (row["path"], row["sha256"]))
        self.assertEqual(len(list((self.root / "out" / "_wav").iterdir())), 2)

    def test_one_failed_transcription_keeps_the_other_clips(self) -> None:
        self.clip("clips/a.mp4", b"broken")
        self.clip("clips/b.mp4", b"fine")
        audit = self.run_cli()
        self.assertEqual(audit["status_counts"], {"transcribe-failed": 1, "transcribed": 1})

    def test_unprobed_clip_is_not_reported_as_silent(self) -> None:
        clip = self.clip("clips/a.mp4")
        with mock.patch.object(audio, "probe_media_streams", return_value=None):
            row = stt.transcribe_video(clip, self.root / "out", self.Model())
            self.assertEqual(row["status"], "probe-failed")
            stt.cli(["--dir", str(clip), "--output-dir", str(self.root / "out"), "--probe-only"])
        audit = json.loads((self.root / "out" / "dashcam-stt-audit.json").read_text(encoding="utf-8"))
        self.assertEqual(audit["status_counts"], {"probe-failed": 1})


class ReportTests(TemporaryRootCase):
    def test_overlay_time_is_reported_next_to_a_dated_file_name(self) -> None:
        clip = self.clip("20240701_120304.mp4")
        overlay = dt.datetime(2024, 7, 1, 12, 3, 9)
        with (
            mock.patch.object(rename_impl, "ffprobe_creation_time", return_value=None),
            mock.patch.object(report, "detect_overlay_start_time", return_value=overlay, create=True),
            mock.patch.object(report, "tool_version", return_value=""),
        ):
            report.main(["--dir", str(clip), "--csv", str(self.root / "t.csv"), "--json", str(self.root / "t.json")])
        timeline = json.loads((self.root / "t.json").read_text(encoding="utf-8"))["timeline"]
        self.assertEqual([row["time"] for row in timeline if row["event"] == "overlay_start"], [overlay.isoformat()])

    def test_failed_overlay_reading_is_an_error_not_a_missing_overlay(self) -> None:
        clip = self.clip("20240701_120304.mp4")
        with (
            mock.patch.object(rename_impl, "ffprobe_creation_time", return_value=None),
            mock.patch.object(report, "detect_overlay_start_time", side_effect=RuntimeError("no tesseract"), create=True),
            mock.patch.object(report, "tool_version", return_value=""),
        ):
            report.main(["--dir", str(clip), "--csv", str(self.root / "t.csv"), "--json", str(self.root / "t.json")])
        errors = json.loads((self.root / "t.json").read_text(encoding="utf-8"))["errors"]
        self.assertEqual([error["stage"] for error in errors], ["overlay"])

    def test_timeline_orders_utc_metadata_with_local_file_times(self) -> None:
        clip = self.clip("clip.mp4")
        local = dt.datetime(2024, 7, 1, 12, 0, 0)
        utc_later = (local + dt.timedelta(minutes=5)).astimezone(dt.timezone(dt.timedelta(hours=-11)))
        with (
            mock.patch.object(rename_impl, "ffprobe_creation_time", return_value=utc_later),
            mock.patch.object(report, "get_file_times", return_value=(None, local)),
            mock.patch.object(report, "tool_version", return_value=""),
        ):
            report.main(["--dir", str(clip), "--no-ocr", "--csv", str(self.root / "t.csv"), "--json", str(self.root / "t.json")])
        with (self.root / "t.csv").open(encoding="utf-8", newline="") as handle:
            events = [row["event"] for row in csv.DictReader(handle)]
        self.assertEqual(events, ["file_mtime", "container_creation"])

    def test_korean_path_does_not_depend_on_the_system_code_page(self) -> None:
        clip = self.clip("블랙박스/클립.mp4")
        code = "from dashcam_tools.report import main; import sys; sys.exit(main(sys.argv[1:]))"
        completed = subprocess.run(
            [os.sys.executable, "-X", "utf8=0", "-c", code, "--dir", str(clip), "--no-ocr", "--csv", str(self.root / "t.csv"),
             "--json", str(self.root / "t.json")],
            cwd=Path(__file__).resolve().parents[1],
            env={**os.environ, "LC_ALL": "en_US.ISO8859-1", "PYTHONCOERCECLOCALE": "0"},
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr.decode("utf-8", "replace"))
        timeline = json.loads((self.root / "t.json").read_text(encoding="utf-8"))["timeline"]
        self.assertTrue(all("클립.mp4" in row["path"] for row in timeline))


if __name__ == "__main__":
    unittest.main()
