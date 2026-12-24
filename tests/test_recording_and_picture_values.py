"""Recording times, durations and picture sizes that a writer left unusual.

ISO/IEC 14496-12 8.2.2.3: movie times count from 1904-01-01 UTC. Writers that store Unix time give a value below
2082844800, the seconds from 1904 to 1970. RIFF: a streamed or unfinished WAV has 0 or 0xFFFFFFFF as its data size.
TIFF 6.0: ImageWidth and ImageLength are the stored size; Orientation 6 says how to turn it for display.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.media import pixels
from rapidtriage.artifacts.media.bmff import parse_mvhd_payload
from rapidtriage.artifacts.media.records import (
    build_image_record,
    build_media_av_record,
)

UNIX_S = 1_705_282_200
MP4_S = UNIX_S + 2_082_844_800


def box(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I4s", len(payload) + 8, kind) + payload


class RecordingAndPictureValueTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def test_movie_time_on_the_unix_epoch(self) -> None:
        path = self.root / "a.mp4"
        for seconds, expected, assumed in ((MP4_S, "2024-01-15T01:30:00Z", False), (UNIX_S, "2024-01-15T01:30:00Z", True), (2_082_844_800, "1970-01-01T00:00:00Z", False)):
            with self.subTest(seconds):
                header = struct.pack(">B3x4I", 0, seconds, seconds, 1000, 5000) + bytes(80)
                path.write_bytes(box(b"ftyp", b"isom" + bytes(4)) + box(b"moov", box(b"mvhd", header)))
                details = build_media_av_record(path, media_kind="video").details
                self.assertEqual((details["timestamp"], details["container_modified_time"]), (expected, expected))
                mvhd = details["container_profile"]["mvhd_profile"]  # type: ignore[index]
                self.assertEqual((mvhd["creation_time_raw"], mvhd["time_basis"].startswith("unix-1970")), (seconds, assumed))
                self.assertEqual(str(UNIX_S) in str(details["timestamp_note"]), assumed)

    def test_the_epoch_of_a_movie_without_a_creation_time_is_that_of_its_modification(self) -> None:
        unix, mp4 = "unix-1970-epoch-assumed-from-value", "mp4-1904-epoch-utc-by-spec"
        for creation, modification, expected in (
            (0, UNIX_S, (unix, None)), (0, MP4_S, (mp4, None)), (0, 0, (mp4, None)),
            (UNIX_S, 0, (unix, None)), (MP4_S, UNIX_S, (mp4, unix)), (UNIX_S, MP4_S, (unix, mp4)),
        ):  # fmt: skip
            with self.subTest(creation=creation, modification=modification):
                payload = struct.pack(">B3x4I", 0, creation, modification, 1000, 5000) + bytes(80)
                profile = parse_mvhd_payload(payload, box_offset=0, box_size=len(payload) + 8)
                self.assertEqual((profile["time_basis"], profile.get("modification_time_basis")), expected)

    def test_wav_duration_is_the_sound_that_is_there(self) -> None:
        path = self.root / "a.wav"
        one_second_at_16_khz = 16_000
        sound = b"\x01\x00" * one_second_at_16_khz
        for declared, data, seconds, basis in ((32_000, sound, 1.0, None), (0xFFFFFFFF, sound, 1.0, "data-present-in-file"), (64_000, sound, 1.0, "data-present-in-file"), (0, sound, 0.0, "data-size-unset"), (0, b"", 0.0, None), (16_000, sound, 0.5, None)):
            with self.subTest(declared=declared, size=len(data)):
                fmt = struct.pack("<HHIIHH", 1, 1, 16_000, 32_000, 2, 16)
                path.write_bytes(b"RIFF" + struct.pack("<I", 0) + b"WAVEfmt " + struct.pack("<I", 16) + fmt + b"data" + struct.pack("<I", declared) + data)
                details = build_media_av_record(path, media_kind="audio").details
                profile = details["container_profile"]
                self.assertEqual((profile["data_size"], profile["estimated_duration_seconds"], profile.get("duration_basis")), (declared, seconds, basis))  # type: ignore[index]

    def test_an_xmp_date_without_an_offset_names_its_open_zone(self) -> None:
        path = self.root / "a.jpg"
        for written, zone in (("2024-01-15T10:30:00", "local-unknown"), ("2024-01-15T10:30:00+09:00", None)):
            packet = f'http://ns.adobe.com/xap/1.0/\0<rdf:Description xmp:CreateDate="{written}"/>'.encode()
            path.write_bytes(b"\xff\xd8\xff\xe1" + struct.pack(">H", len(packet) + 2) + packet + b"\xff\xd9")
            details = build_image_record(path).details
            self.assertEqual((details["xmp_create_date"], details.get("xmp_create_date_timezone")), (written, zone))

    @unittest.skipIf(pixels.pillow_image() is None, "Pillow is not installed")
    def test_the_size_of_a_turned_tiff_is_the_stored_one(self) -> None:
        from PIL import Image

        path = self.root / "a.tif"
        for orientation in range(1, 9):
            with self.subTest(orientation), patch.object(pixels, "imread_unicode_safe", side_effect=RuntimeError):
                exif = Image.Exif()
                exif[0x0112] = orientation
                Image.new("L", (64, 48)).save(path, exif=exif)
                details = build_image_record(path).details
                self.assertEqual((details["width"], details["height"]), (64, 48))


if __name__ == "__main__":
    unittest.main()
