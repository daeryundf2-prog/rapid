"""Every row of one evidence file gives the time the evidence gives, whatever the time zone of the PC.

A FAT volume stores a wall clock without a zone and the extracted copy holds it as read in the zone of this PC;
exFAT stores the offset, NTFS stores UTC, and the copy of a folder has only the time of the copy."""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import struct
import tempfile
import unittest
import zipfile
import zlib
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.case import source_row_zone
from rapidtriage.core.derived import engine as derived_engine
from rapidtriage.core.disk_image import extract_raw_image_to_directory
from rapidtriage.core.docs.document_search import scan_document_candidates
from rapidtriage.core.e01_extract_engine import load_extract_extension
from rapidtriage.core.e01_native import reference_engine_problem
from rapidtriage.core.e01_native.fat_volume import FatTime
from rapidtriage.core.evidence_display import EvidenceDisplay
from rapidtriage.core.evidence_zone import field_time_zone
from rapidtriage.core.files import run_files_scan
from rapidtriage.core.files.recorded_times import file_modified, folder_modified
from rapidtriage.core.input_root import InputRoot
from rapidtriage.core.report_items import ReportItem, _fill_record
from rapidtriage.core.review_carryover.rows import _Rows
from rapidtriage.core.run import run_triage_mode
from rapidtriage.core.timeline import run_timeline
from rapidtriage.core.timeline.stats import TimelineStats
from rapidtriage.core.timeline.times import normalize_event_time
from tests import ntfs_volume_gen as ntfs
from tests.fat_volume_gen import STAMP, ExfatBuilder, FatBuilder, dos
from tests.triage_cases import run_case
from tests.triage_cases.archives import archive, usb_device
from tests.triage_cases.media import camera

SKIPPED_GROUPS = (
    "os-account", "execution", "eventlog", "filesystem", "web", "messaging", "cloud", "media-docs", "remote-system", "memory",
    "mobile", "cross-platform",
)
CREATED = dt.datetime(2024, 9, 1, 8, 0)
HOSTS = b"127.0.0.1 blocked.example\n"
KINDS = {
    "generic-documents": "archive-file-inventory",
    "media-image": "media-image",
    "windows-filesystem": "file-signature-mismatch",
}


def zipped() -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr(zipfile.ZipInfo("memo.txt", (2020, 1, 2, 3, 4, 6)), "memo")
    return data.getvalue()


def png() -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    head = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", head) + chunk(b"IDAT", zlib.compress(b"\0\xff\0\0")) + chunk(b"IEND", b"")


FILES = {"data.zip": zipped(), "photo.png": png(), "fake.txt": zipped()}


@contextmanager
def pc_in_zone(hours: int) -> Iterator[None]:
    """This PC reads a wall clock without a zone as one of UTC+``hours``."""

    def unix_ns(time: FatTime) -> int:
        minutes = 60 * hours if time.utc_offset_minutes is None else time.utc_offset_minutes
        moment = time.local.replace(microsecond=0, tzinfo=dt.timezone(dt.timedelta(minutes=minutes)))
        return int(moment.timestamp()) * 10**9 + time.local.microsecond * 1000

    with patch.object(FatTime, "unix_ns", unix_ns):
        yield


def fat_image(files: dict[str, bytes] | None = None) -> bytes:
    volume = FatBuilder(16, 5000)
    for name, data in (files or FILES).items():
        placed = volume.add(volume.root, name, data)
        date, time = dos(CREATED)
        placed.patch(13, "<BHHH", 0, time, date, date)
    return volume.image()


def exfat_image() -> bytes:
    volume = ExfatBuilder(200)
    for name, data in FILES.items():
        volume.add(volume.root, name, data, offset_minutes=-240)
    return volume.image()


class EvidenceTimeCase(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()

    def extract(self, image: Path, name: str) -> Path:
        return extract_raw_image_to_directory(image, self.base / name, tool_resolver=lambda _tool: None).extract_dir

    def collect(self, root: Path, input_kind: str, kind: str, *, streamed: bool = False) -> list[dict]:
        records = self.base / "rows.jsonl" if streamed else None
        payload = run_artifact_collection(
            InputRoot(str(root), root, input_kind), kind=kind, use_cache=False, records_path=records,
            check_cancel=(lambda: False) if streamed else None,
        )
        return payload["artifacts"]

    def rows(self, root: Path, input_kind: str, *, streamed: bool = False) -> dict[str, dict[str, object]]:
        """What the row of each file says about its modification time, by collector."""
        found = {}
        for kind, artifact_type in KINDS.items():
            for row in self.collect(root, input_kind, kind, streamed=streamed):
                if row["artifact_type"] == artifact_type and Path(row["path"]).name in FILES:
                    times = {key: value for key, value in row["details"].items() if key.startswith("source_file_mtime")}
                    found[f"{artifact_type}:{Path(row['path']).name}"] = times
        return found

    def listed(self, root: Path, input_kind: str) -> dict[str, tuple[object, object, object]]:
        payload = run_files_scan(InputRoot(str(root), root, input_kind), inventory_all_files=True)
        rows = (*payload["candidates"], *payload["inventory"])
        return {row["name"]: (row["fs_modified_at"], row.get("fs_timezone"), row["source_file_mtime"]) for row in rows}


ROWS = {"archive-file-inventory:data.zip", "media-image:photo.png", "file-signature-mismatch:fake.txt"}


class RowTimeTests(EvidenceTimeCase):
    def test_a_fat_time_is_the_recorded_wall_clock_on_every_pc(self) -> None:
        source = self.base / "stick.raw"
        source.write_bytes(fat_image())
        copies = set()
        for hours in (9, -5):
            with self.subTest(pc=hours), pc_in_zone(hours):
                root = self.extract(source, f"fat{hours}")
                copies.add((root / "data.zip").stat().st_mtime)
                rows = self.rows(root, "disk-image-derived")
                self.assertEqual(set(rows), ROWS)
                for times in rows.values():
                    self.assertEqual(times, {"source_file_mtime": STAMP.isoformat(), "source_file_mtime_timezone": "local-unknown"})
                for recorded, zone, _copy in self.listed(root, "disk-image-derived").values():
                    self.assertEqual((recorded, zone), (STAMP.isoformat(), "local-unknown"))
        self.assertEqual(len(copies), 2, "the copies hold the time as each PC reads it")

    def test_an_exfat_time_keeps_its_offset_on_every_pc(self) -> None:
        source = self.base / "stick.raw"
        source.write_bytes(exfat_image())
        for hours in (9, -5):
            with self.subTest(pc=hours), pc_in_zone(hours):
                root = self.extract(source, f"exfat{hours}")
                rows = self.rows(root, "disk-image-derived")
                self.assertEqual(set(rows), ROWS)
                for times in rows.values():
                    self.assertEqual(times, {"source_file_mtime": "2024-05-01T16:34:56.500000+00:00"})
                self.assertEqual(
                    {row[:2] for row in self.listed(root, "disk-image-derived").values()}, {("2024-05-01T16:34:56.500000+00:00", None)}
                )

    @unittest.skipUnless(load_extract_extension()[0] is not None or not reference_engine_problem(), "no NTFS engine in this environment")
    def test_an_ntfs_time_is_that_of_the_record_also_when_the_copy_did_not_get_it(self) -> None:
        builder = ntfs.VolumeBuilder(seed=5)
        docs = builder.makedirs("Users", "kim", "Documents")
        recorded = ntfs.BASE_TIME // 10_000_000 * 10_000_000
        for name, data in FILES.items():
            builder.entries[builder.add_file(docs, name, data)].times = (recorded,) * 4
        source = self.base / "disk.raw"
        ntfs.build_disk_image(source, bulk_files=2, bulk_dirs=1, builder=builder)
        root = self.extract(source, "ntfs")
        expected = (dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=recorded // 10)).isoformat()
        folder = root / "Users" / "kim" / "Documents"
        for restored in (True, False):
            if not restored:
                for name in FILES:
                    os.utime(folder / name)
            with self.subTest(copy_has_the_time=restored):
                rows = self.rows(root, "disk-image-derived")
                self.assertEqual(set(rows), ROWS)
                self.assertEqual([times for times in rows.values()], [{"source_file_mtime": expected}] * 3)
                listed = self.listed(root, "disk-image-derived")
                self.assertEqual({listed[name][0] for name in FILES}, {expected})

    def folder(self) -> tuple[Path, str]:
        root = self.base / "folder"
        root.mkdir()
        for name, data in FILES.items():
            (root / name).write_bytes(data)
            os.utime(root / name, (1_700_000_000, 1_700_000_000))
        return root, "2023-11-14T22:13:20+00:00"

    def test_a_document_out_of_an_image_has_the_time_of_the_file_list(self) -> None:
        for name, image in (("fat", fat_image()), ("exfat", exfat_image())):
            with self.subTest(name), pc_in_zone(-5):
                source = self.base / f"{name}.raw"
                source.write_bytes(image)
                root = self.extract(source, name)
                os.utime(root / "fake.txt", (1_700_000_000, 1_700_000_000))
                listed = self.listed(root, "disk-image-derived")["fake.txt"][0]
                document = {}
                for kind in ("disk-image-derived", "folder"):
                    rows = scan_document_candidates(InputRoot(str(root), root, kind))
                    row = next(row.to_dict() for row in rows if Path(row.path).name == "fake.txt")
                    document[kind] = row["modified_at"], row["modified_at_origin"], source_row_zone(row)
                self.assertEqual(document, dict.fromkeys(document, (listed, "listing", "local-unknown" if name == "fat" else None)))
        plain = self.base / "plain"
        plain.mkdir()
        (plain / "fake.txt").write_bytes(b"text")
        (row,) = scan_document_candidates(InputRoot(str(plain), plain, "folder"))
        self.assertEqual(row.modified_at_origin, "acquisition-copy")

    def test_the_time_of_a_copied_folder_is_named_as_that_of_the_copy(self) -> None:
        root, copied = self.folder()
        for input_kind, marks in (("folder", {"source_file_mtime_origin": "acquisition-copy"}), ("mounted-image", {})):
            for streamed in (False, True):
                with self.subTest(input_kind=input_kind, streamed=streamed):
                    rows = self.rows(root, input_kind, streamed=streamed)
                    self.assertEqual(set(rows), ROWS)
                    self.assertEqual([times for times in rows.values()], [{"source_file_mtime": copied, **marks}] * 3)

    def test_the_report_calls_the_time_of_the_copy_that(self) -> None:
        root, _copied = self.folder()
        for input_kind, label in (("folder", "분석한 사본의 수정 시각"), ("mounted-image", "파일 수정 시각")):
            with self.subTest(input_kind=input_kind):
                (row,) = [row for row in self.collect(root, input_kind, "generic-documents") if row["path"].endswith("data.zip")]
                item = ReportItem(citation="", title="", place="", step="artifacts-generic-documents")
                _fill_record(item, row, "artifacts", EvidenceDisplay("", ()), "", recorded_times=True)
                self.assertEqual((item.time_label, item.copy_time), (label, input_kind == "folder"))

    def test_a_recorded_file_without_a_time_is_said_to_have_none(self) -> None:
        volume = FatBuilder(16, 5000)
        volume.add(volume.root, "undated.zip", zipped()).patch(22, "<HH", 0, 0)
        source = self.base / "stick.raw"
        source.write_bytes(volume.image())
        path = self.extract(source, "undated") / "undated.zip"
        self.assertEqual(
            file_modified(path).fields("modified_at"), {"modified_at": None, "modified_at_status": "이미지에서 확인하지 못함"}
        )

    def test_a_folder_out_of_an_image_never_has_the_time_of_the_extraction(self) -> None:
        source = self.base / "stick.raw"
        volume = FatBuilder(16, 5000)
        volume.add(volume.mkdir(volume.root, "docs"), "data.zip", zipped())
        source.write_bytes(volume.image())
        self.assertEqual(folder_modified(self.extract(source, "stick") / "docs").text, "")

    def test_new_records_beside_the_same_tree_are_read_again(self) -> None:
        source = self.base / "stick.raw"
        source.write_bytes(fat_image())
        path = self.extract(source, "stick") / "data.zip"
        self.assertEqual(file_modified(path).text, STAMP.isoformat())
        log = path.parent.parent / "_system" / "fat_entries.jsonl"
        rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        log.write_text("".join(json.dumps({**row, "modified": "2011-02-03T04:05:06.500000"}) + "\n" for row in rows), encoding="utf-8")
        self.assertEqual(file_modified(path).text, "2011-02-03T04:05:06.500000")


class ReaderTests(unittest.TestCase):
    """What the rules and the later run of the same evidence make of a time without a zone or of a copy."""

    def flagged(self, rule: str, rows: list[dict], **params: object) -> list[int]:
        return sorted(index for _kind, index in run_case({"rows": rows, "flagged": [], "params": params}, rule)[0])

    def test_a_card_time_is_compared_on_the_clock_of_the_camera(self) -> None:
        zone = {"source_file_mtime_timezone": "local-unknown"}
        same = camera(exif_offset_time_original="+09:00", source_file_mtime="2024-03-01T10:00:02", **zone)
        self.assertEqual(self.flagged("media.exif_vs_fs_time", [same]), [])
        self.assertEqual(self.flagged("media.exif_vs_fs_time", [same], max_gap_hours=1), [], "9 hours lie only between the clock and UTC")
        later = camera(exif_datetime_original="2024:06:10 12:00:00", source_file_mtime="2024-06-01T00:00:00", **zone)
        self.assertEqual(self.flagged("media.exif_future_or_pre_device", [later]), [0])

    def test_an_archive_time_without_a_zone_is_not_said_to_precede_a_usb_connection(self) -> None:
        for zone, expected in (({}, [0]), ({"source_file_mtime_timezone": "local-unknown"}, [])):
            row = archive("handover.7z", fmt="7z", encrypted=1, mtime="2024-05-01T09:00:00" + ("" if zone else "+00:00"))
            row["row"]["details"].update(zone)  # type: ignore[index]
            with self.subTest(zone=zone):
                self.assertEqual(self.flagged("archives.enc_archive_with_exfil", [row, usb_device("2024-05-01T11:00:00+00:00")]), expected)

    def test_a_decision_of_an_earlier_version_finds_its_row(self) -> None:
        old = {"artifact_type": "archive-file-inventory", "path": "C:/e/a.zip", "details": {"source_file_mtime": "2024-05-01T03:34:56+00:00"}}
        new_details = (
            {"source_file_mtime": "2024-05-01T12:34:56", "source_file_mtime_timezone": "local-unknown"},
            {"source_file_mtime": "2024-05-01T03:34:56+00:00", "source_file_mtime_origin": "acquisition-copy"},
        )
        with tempfile.TemporaryDirectory() as temp:
            run = _Rows(Path(temp), temp, "C:/e")
            for details in new_details:
                with self.subTest(details=details):
                    self.assertEqual(run.identity(old), run.identity({**old, "details": details}, like=old))
            other = {**old, "details": {**new_details[0], "entry_count": 3}}
            self.assertNotEqual(run.identity(old), run.identity(other, like=old))

    def test_a_decision_on_a_document_out_of_an_image_finds_its_row(self) -> None:
        old = {
            "path": "C:/e/a.docx", "size": 9, "text_status": "ok", "modified_at": "2024-05-01T03:34:56+00:00",
            "modified_at_origin": "acquisition-copy",
        }
        new = {**old, "modified_at": "2024-05-01T12:34:56", "modified_at_origin": "listing", "fs_timezone": "local-unknown"}
        with tempfile.TemporaryDirectory() as temp:
            run = _Rows(Path(temp), temp, "C:/e")
            self.assertEqual(run.identity(old), run.identity(new, like=old))
            self.assertNotEqual(run.identity(old), run.identity({**new, "size": 8}, like=old))
            connected = {**new, "modified_at_origin": "filesystem"}
            del connected["fs_timezone"]
            zoned = {**connected, "fs_timezone": "local-unknown"}
            self.assertEqual(run.comparison_digest(run.normalized(connected)), run.comparison_digest(run.normalized(zoned)))
            self.assertEqual(run.identity(connected), run.identity(zoned, like=connected))
            self.assertNotEqual(run.identity(new), run.identity({**new, "modified_at": "2024-05-01T12:34:58"}, like=new))


class TimelineTimeTests(EvidenceTimeCase):
    def hosts(self, root: Path) -> Path:
        path = root / "Windows" / "System32" / "drivers" / "etc" / "hosts"
        path.parent.mkdir(parents=True)
        path.write_bytes(HOSTS)
        os.utime(path, (1_700_000_000, 1_700_000_000))
        return path

    def events(self, root: Path, input_kind: str) -> list[tuple[str, str]]:
        rows = self.base / "artifacts.json"
        artifacts = self.collect(root, input_kind, "windows-system")
        rows.write_text(json.dumps({"command": "artifacts", "kind": "windows-system", "artifacts": artifacts}), encoding="utf-8")
        files = self.base / "files.json"
        files.write_text(json.dumps({"command": "files", "candidates": [], "summary": {}}), encoding="utf-8")
        payload = run_timeline(root=root, files_inputs=[files], artifacts_inputs=[rows])
        return [(event["timestamp"], event["timezone"]) for event in payload["events"] if event["path"].endswith("hosts")]

    def test_a_row_gives_an_event_with_the_time_of_the_evidence_and_none_with_that_of_a_copy(self) -> None:
        volume = FatBuilder(16, 5000)
        folder = volume.root
        for name in ("Windows", "System32", "drivers", "etc"):
            folder = volume.mkdir(folder, name)
        volume.add(folder, "hosts", HOSTS)
        source = self.base / "stick.raw"
        source.write_bytes(volume.image())
        with pc_in_zone(-5):
            root = self.extract(source, "stick")
        self.assertEqual(set(self.events(root, "disk-image-derived")), {(STAMP.isoformat(), "local-unknown")})
        plain = self.base / "folder"
        self.hosts(plain)
        self.assertEqual(self.events(plain, "folder"), [])
        self.assertEqual(set(self.events(plain, "mounted-image")), {("2023-11-14T22:13:20+00:00", "UTC")})

    def run_events(self, evidence: Path, name: str, **options: str) -> tuple[dict, dict]:
        output = self.base / name
        run_triage_mode(evidence, mode="fraud", output_dir=output, case_db=False, skip_groups=SKIPPED_GROUPS, **options)
        payload = json.loads((output / "rapidtriage-timeline.json").read_text(encoding="utf-8"))
        kinds: dict[str, set[str]] = {}
        for event in payload["events"]:
            if event["source"] == "files":
                # Creation and modification can share one instant and one row.
                for kind in event.get("labels") or [event["timestamp_kind"]]:
                    kinds.setdefault(kind, set()).add(event["timestamp"])
        return kinds, payload["summary"]

    def test_files_copied_onto_a_stick_keep_the_day_they_were_copied(self) -> None:
        source = self.base / "stick.raw"
        source.write_bytes(fat_image({"plan.txt": b"plan", "note.txt": b"note"}))
        kinds, summary = self.run_events(source, "stick-run")
        self.assertEqual(
            kinds, {"modified": {STAMP.isoformat()}, "created": {CREATED.isoformat()}, "accessed": {CREATED.date().isoformat() + "T00:00:00"}}
        )
        self.assertEqual(summary["out_of_range_excluded_count"], 0)

    def test_old_files_of_a_mounted_folder_keep_their_later_times(self) -> None:
        root = self.base / "mounted"
        root.mkdir()
        for name in ("plan.txt", "note.txt"):
            (root / name).write_bytes(b"plan")
            os.utime(root / name, (1_600_000_000, 1_417_424_400))
        kinds, summary = self.run_events(root, "folder-run", input_kind="mounted-image")
        self.assertEqual(kinds["modified"], {"2014-12-01T09:00:00+00:00"})
        self.assertIn("created" if os.name == "nt" else "mft-changed", kinds)
        self.assertEqual(summary["out_of_range_excluded_count"], 0)

    def test_a_time_before_1970_is_given_as_the_file_list_gives_it(self) -> None:
        for epoch, text in ((-11_644_473_600, "1601-01-01T00:00:00+00:00"), (-631_152_000, "1950-01-01T00:00:00+00:00"), (0, "1970-01-01T00:00:00+00:00")):
            self.assertEqual(file_modified(self.base / "any", SimpleNamespace(st_dev=0, st_mtime=epoch)).text, text)  # type: ignore[arg-type]

    def test_the_wall_clock_of_a_file_row_is_no_utc_time(self) -> None:
        row = {"modified_at": "2015-01-08T17:08:24", "fs_modified_at": "2015-01-08T17:08:24", "fs_timezone": "local-unknown"}
        self.assertEqual(field_time_zone("", row, "modified_at"), "local-unknown")
        plan = SimpleNamespace(time_keys=[["modified_at"]])
        with patch.object(derived_engine, "read_column", lambda details, keys: next(((details[key], key) for key in keys if key in details), None)):
            self.assertIsNone(derived_engine._row_time(row, plan))  # type: ignore[arg-type]
            self.assertIsNotNone(derived_engine._row_time({"modified_at": "2015-01-08T17:08:24+00:00", "fs_timezone": ""}, plan))  # type: ignore[arg-type]

    def test_what_is_no_date_is_still_left_out(self) -> None:
        start = dt.datetime(2026, 12, 27, tzinfo=dt.timezone.utc)
        stats = TimelineStats(now=start, reference_basis="run-start")

        def kept(value: str, zone: str = "UTC") -> bool:
            return normalize_event_time(value, stats=stats, event_type="t", field_path="f", timezone=zone) is not None

        self.assertTrue(kept("2026-12-26T23:59:59+00:00"))
        for value in ("1601-01-01T00:00:00+00:00", "1980-01-01T00:00:00+00:00", "2027-01-01T00:00:00+00:00", "9999-12-31T00:00:00+00:00"):
            self.assertFalse(kept(value), value)
        self.assertFalse(kept("2107-12-31T23:59:58", "local-unknown"))
        summary = stats.as_dict()
        self.assertEqual((summary["out_of_range_excluded_count"], len(summary["out_of_range_samples"])), (5, 5))
        self.assertEqual(summary["out_of_range_reason_counts"]["after-run-start-plus-1d"], 3)


if __name__ == "__main__":
    unittest.main()
