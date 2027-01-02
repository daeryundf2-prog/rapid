"""Media hash and completeness of EWF segment sets, read by libewf from files made by ``tests/ewf_writer.py``."""

from __future__ import annotations

import hashlib
import random
import struct
import tempfile
import unicodedata
import unittest
import zlib
from pathlib import Path
from unittest import mock

from rapidtriage.core import e01_hash
from rapidtriage.core.e01 import (
    build_e01_intake_profile,
    build_e01_segment_set_profile,
    describe_source_integrity,
    discover_e01_segments,
)
from rapidtriage.core.e01 import segments as e01_segments
from rapidtriage.core.e01.segments import e01_source_signature
from rapidtriage.core.image_parts import ewf_image_parts
from tests.ewf_writer import CHUNK, ewf_segments

MEDIA = random.Random(1).randbytes(CHUNK * 9 + 512 * 7)


class SegmentSetCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def write(self, segments: list[bytes], missing: tuple[int, ...] = ()) -> Path:
        for number, data in enumerate(segments, start=1):
            if number not in missing:
                (self.root / f"disk.E{number:02d}").write_bytes(data)
        return self.root / "disk.E01"


@unittest.skipIf(e01_hash.pyewf is None, "pyewf is not installed")
class MediaHashTests(SegmentSetCase):
    def media(self, source: Path) -> dict[str, object]:
        self.payload = e01_hash.run_e01_streaming_hash(source_path=source, output_dir=self.root / "out")
        return self.payload["media"]

    def test_media_digest_equals_the_stored_acquisition_hash(self) -> None:
        for chunks in (100, 3):
            with self.subTest(chunks_per_segment=chunks):
                media = self.media(self.write(ewf_segments(MEDIA, chunks_per_segment=chunks)))
                self.assertEqual(media["media_size_bytes"], len(MEDIA))
                self.assertEqual(media["digests"]["sha256"], hashlib.sha256(MEDIA).hexdigest())
                for name in ("md5", "sha1"):
                    self.assertEqual(media["embedded_hashes"][name], hashlib.new(name, MEDIA).hexdigest())
                    self.assertEqual(media["digests"][name], media["embedded_hashes"][name])
                for path in (self.root / "out").iterdir():
                    path.unlink()

    def test_a_part_of_another_image_makes_the_hashes_differ(self) -> None:
        other = random.Random(2).randbytes(len(MEDIA))
        parts, foreign = (ewf_segments(media, chunks_per_segment=3) for media in (MEDIA, other))
        for mixed, status in (([*parts[:1], foreign[1], *parts[2:]], "mismatched"), (parts, "matched")):
            with self.subTest(status), tempfile.TemporaryDirectory(dir=self.root) as out:
                self.payload = e01_hash.run_e01_streaming_hash(source_path=self.write(mixed), output_dir=Path(out))
                check = self.payload["media"]["stored_hash_check"]
                self.assertEqual((check["status"], check["algorithms"]), (status, {"md5": status, "sha1": status}))
                self.assertIn(f"`{status}`", (Path(out) / "e01-streaming-hash.md").read_text(encoding="utf-8"))

    def test_a_run_records_the_stored_acquisition_hash(self) -> None:
        source = self.write(ewf_segments(MEDIA, chunks_per_segment=3))
        self.assertEqual(
            describe_source_integrity(source)["stored_acquisition_hashes"],
            {name: hashlib.new(name, MEDIA).hexdigest() for name in ("md5", "sha1")},
        )
        with mock.patch.object(e01_segments, "pyewf", None):
            self.assertNotIn("stored_acquisition_hashes", describe_source_integrity(source))
        (self.root / "disk.E04").unlink()
        self.assertNotIn("stored_acquisition_hashes", describe_source_integrity(source))

    def test_missing_segment_leaves_the_container_hashes(self) -> None:
        segments = ewf_segments(MEDIA, chunks_per_segment=3)
        source = self.write(segments, missing=(4,))
        media = self.media(source)
        self.assertEqual((media["available"], media["digests"], media["bytes_hashed"]), (False, {}, 0))
        self.assertEqual(media["embedded_hashes"], {})
        self.assertIn("\ub9e4\uccb4", media["reason"])
        self.assertEqual(self.payload["digests"]["sha256"], hashlib.sha256(b"".join(segments[:3])).hexdigest())
        self.assertEqual(len(self.payload["segment_digests"]), 3)


class SegmentSetProfileTests(SegmentSetCase):
    def test_segment_discovery_follows_the_filesystems_spelling_of_the_selected_file(self) -> None:
        parts = ewf_segments(MEDIA, chunks_per_segment=5)
        first = self.root / "한글Disk.E01"
        first.write_bytes(parts[0])
        first.with_suffix(".E02").write_bytes(parts[1])
        for name in ("한글disk.e01", unicodedata.normalize("NFD", first.name)):
            alias = self.root / name
            with self.subTest(name=name):
                if alias.exists():
                    profile = build_e01_segment_set_profile(alias)
                    self.assertTrue(profile["selected_is_first_segment"])
                    self.assertEqual(profile["segment_numbers"], [1, 2])
                    self.assertEqual(profile["validation_status"], "sequence-contiguous")
                else:
                    alias.write_bytes(ewf_segments(MEDIA)[0])
                    self.assertEqual(discover_e01_segments(alias), [alias.resolve()])

    def test_preflight_hash_covers_only_the_selected_file_even_when_the_next_one_is_missing(self) -> None:
        parts = ewf_segments(MEDIA, chunks_per_segment=5)
        for missing in ((2,), ()):
            with self.subTest(missing=missing):
                source = self.write(parts, missing)
                facts = build_e01_intake_profile(source)["hash_feasibility"]
                self.assertEqual(facts["preflight_sha256"], hashlib.sha256(parts[0]).hexdigest())
                self.assertEqual(facts["preflight_hash_status"], "selected-segment-only")
                self.assertFalse(facts["full_hash_feasible_in_preflight"])
                self.assertIn("Only the selected segment", facts["acquisition_hash_warning"])

    def test_preflight_uses_the_requested_hash_limit(self) -> None:
        source = self.write(ewf_segments(MEDIA))
        facts = build_e01_intake_profile(source, max_hash_bytes=1)["hash_feasibility"]
        self.assertEqual(facts["preflight_hash_status"], "deferred-large-source")
        self.assertIsNone(facts["preflight_sha256"])

    def test_absent_last_segment_is_noticed(self) -> None:
        """A segment that is not the last ends with a "next" section, the last one with "done"."""
        segments = ewf_segments(MEDIA, chunks_per_segment=3)
        whole = build_e01_segment_set_profile(self.write(segments))
        self.assertEqual((whole["contiguous"], whole["validation_status"]), (True, "sequence-contiguous"))
        (self.root / "disk.E04").unlink()
        cut = build_e01_segment_set_profile(self.root / "disk.E01")
        self.assertEqual((cut["contiguous"], cut["validation_status"], cut["segment_count"]), (False, "review-required", 3))
        self.assertIn("disk.E04", " ".join(cut["warnings"]))

    def test_a_whole_image_with_a_stale_tail_is_read_and_can_go_to_the_external_tools(self) -> None:
        first = ewf_segments(b"N" * 32768)[0]
        stale = ewf_segments(b"O" * 98304, chunks_per_segment=1)
        for left in ((2,), (2, 3), (3,)):
            with self.subTest(left), tempfile.TemporaryDirectory(dir=self.root) as folder:
                source = Path(folder) / "disk.E01"
                source.write_bytes(first)
                for number in left:
                    source.with_suffix(f".E{number:02d}").write_bytes(stale[number - 1])
                parts = ewf_image_parts(discover_e01_segments(source))
                self.assertEqual([path.name for path in parts.readable], ["disk.E01"])
                self.assertEqual(parts.fault, "")
                # WHY: provenance: a copy that an earlier version made with the stale parts has no such mark in its checkpoint.
                self.assertEqual(e01_source_signature(source)["segments"][0]["files_behind_the_end"], len(left))
                self.assertIn("조각이 더 있습니다", parts.problem)

    def test_an_end_mark_before_the_stated_data_leaves_nothing_out(self) -> None:
        one, two = ewf_segments(b"N" * 65536, chunks_per_segment=1)
        at = one.rindex(b"next")
        section = one[at : at + 72].replace(b"next", b"done")
        ended = one[:at] + section + struct.pack("<I", zlib.adler32(section))
        parts = ewf_image_parts(discover_e01_segments(self.write([ended, two])))
        self.assertEqual(len(parts.readable), 2)
        self.assertEqual(parts.trailing, 0)
        self.assertIn("조각이 더 있습니다", parts.problem)

    def test_done_separates_the_error_map_and_digest_from_a_stale_tail(self) -> None:
        first = ewf_segments(b"N" * 32768, read_errors=[(5, 2)])[0]
        stale = ewf_segments(b"O" * 65536, chunks_per_segment=1, read_errors=[(90, 3)])[1]
        source = self.write([first, stale])
        profile = build_e01_segment_set_profile(source)
        self.assertEqual(profile["acquisition_error_ranges"], [{"start_sector": 5, "sector_count": 2}])
        self.assertTrue(profile["warnings"])
        result = e01_hash.run_e01_streaming_hash(source_path=source, output_dir=self.root / "out")
        self.assertEqual(result["digests"]["sha256"], hashlib.sha256(first).hexdigest())


if __name__ == "__main__":
    unittest.main()
