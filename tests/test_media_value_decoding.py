"""TIFF/EXIF values, ISO base media boxes, pixels, WAV peaks and end-of-image offsets on odd and damaged files.

Sources: TIFF 6.0 section 2 (types, inline values), Exif 2.32 (CIPA DC-008) 4.6.5/4.6.6, ISO/IEC 14496-12 4.2, 4.3 and
8.2.2 (boxes, ftyp, mvhd: seconds since 1904-01-01 UTC), ITU-T T.81 B.1 (JPEG markers), GIF89a, PNG (RFC 2083),
WebP container specification, Adobe Photoshop File Formats, RIFF/WAVE.
2082844800 s lie between 1904-01-01 and 1970-01-01, so 1700000000 (2023-11-14T22:13:20Z) is 3782844800.
"""

from __future__ import annotations

import datetime as dt
import struct
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts import _shared, media
from rapidtriage.artifacts.media import (
    av_container,
    bmff,
    byte_scan,
    exif_profile,
    pixels,
    psd,
    structure,
    tiff,
)
from tests.test_parser_quality_apps_media import (
    TINY_JPEG,
    bmff_box,
    build_tiff,
    camera_tiff,
    jpeg_with_exif,
)

MP4_S = 3_782_844_800
HAS_PILLOW = pixels.pillow_image() is not None
HAS_OPENCV = not isinstance(media.cv2, media.PillowCv2Compat)


class TiffValueTests(unittest.TestCase):
    def read(self, endian: str, kind: int, count: int, raw: bytes) -> object:
        """One IFD entry; a value of up to four bytes sits in the entry, a longer one at offset 26."""
        header = (b"II*\x00" if endian == "<" else b"MM\x00*") + struct.pack(endian + "I", 8)
        field = raw.ljust(4, b"\x00") if len(raw) <= 4 else struct.pack(endian + "I", 26)
        data = b"pad" + header + struct.pack(endian + "HHHI", 1, 0x9999, kind, count) + field + bytes(4) + (raw if len(raw) > 4 else b"")
        reader = tiff.TiffReader(data, 3, len(data))
        return reader.value(reader.read_ifd(8, "ifd0")[0x9999])

    def test_every_type_in_both_byte_orders(self) -> None:
        for endian in "<>":
            for kind, code, numbers in (
                (1, "B", [1, 255]), (3, "H", [1, 65535]), (3, "H", [1, 2, 65535]), (4, "I", [4_000_000_000]), (4, "I", [1, 4_000_000_000]),
                (6, "b", [-1, 127]), (8, "h", [-2, 300]), (9, "i", [-70000]), (9, "i", [-70000, 5]), (11, "f", [0.5]), (11, "f", [0.5, -2.0]), (12, "d", [0.1]),
            ):
                with self.subTest(endian=endian, kind=kind, numbers=numbers):
                    self.assertEqual(self.read(endian, kind, len(numbers), struct.pack(f"{endian}{len(numbers)}{code}", *numbers)), numbers)
            self.assertEqual(self.read(endian, 5, 2, struct.pack(endian + "4I", 1, 2, 3, 4_000_000_000)), [(1, 2), (3, 4_000_000_000)])
            self.assertEqual(self.read(endian, 10, 1, struct.pack(endian + "2i", -7, 2)), [(-7, 2)])
            self.assertEqual(self.read(endian, 2, 3, b"R98"), "R98")
            self.assertEqual(self.read(endian, 7, 4, b"0232"), b"0232")

    def test_text_encodings(self) -> None:
        """Exif ASCII is 7-bit by the standard; Korean cameras and editors write UTF-8 or CP949 there."""
        self.assertEqual(self.read("<", 2, 9, "카메라".encode()), "카메라")
        self.assertEqual(self.read("<", 2, 6, "카메라".encode("cp949")), "카메라")
        self.assertEqual(self.read("<", 2, 8, b"abc\x00junk"), "abc")

    def test_unusable_entries_are_absent_not_guessed(self) -> None:
        self.assertIsNone(self.read("<", 99, 1, b"\x01"))
        self.assertIsNone(self.read("<", 4, 0, b"\x01"))
        header = b"II*\x00" + struct.pack("<I", 8)
        far = header + struct.pack("<HHHII", 1, 0x0110, 2, 100, 5_000) + bytes(4)
        parsed = tiff.parse_tiff_exif(far, 0, len(far))
        self.assertEqual((parsed["fields"], parsed["notes"]), ({}, ["value-offset-out-of-range"]))
        huge = header + struct.pack("<HHHII", 1, 0x0110, 2, 0x7FFFFFFF, 26) + bytes(4)
        self.assertEqual(tiff.parse_tiff_exif(huge, 0, len(huge))["notes"], ["value-too-large"])
        self.assertEqual(tiff.parse_tiff_exif(b"II+\x00" + bytes(20), 0, 24)["status"], "invalid-tiff-header")

    def test_cut_directory_keeps_the_entries_that_are_there(self) -> None:
        data = build_tiff("<", [(0x010F, 2, "ABC"), (0x0110, 2, "XYZ"), (0x0112, 3, [6])])
        cut = data[: 8 + 2 + 12 * 2 + 11]
        parsed = tiff.parse_tiff_exif(cut, 0, len(cut))
        self.assertEqual((parsed["fields"], parsed["notes"]), ({"make": "ABC", "model": "XYZ"}, ["ifd0-entries-truncated"]))

    def test_capture_time_in_the_wrong_directory_and_a_looping_pointer(self) -> None:
        """DateTimeOriginal (0x9003) belongs to the Exif IFD; some writers leave it in IFD0. An Exif pointer to
        IFD0 itself must not be followed."""
        parsed = tiff.parse_tiff_exif(data := build_tiff(">", [(0x9003, 2, "2023:11:14 22:13:20"), (0x8769, 4, [8])]), 0, len(data))
        self.assertEqual((parsed["fields"], parsed["exif_ifd_present"]), ({"datetime_original": "2023:11:14 22:13:20"}, False))
        self.assertEqual(parsed["notes"], ["datetime_original-found-in-ifd0"])


class ExifMeaningTests(unittest.TestCase):
    def test_capture_time_text(self) -> None:
        """Exif 4.6.5: ``YYYY:MM:DD HH:MM:SS``, blanks or zeros when unknown; OffsetTimeOriginal ``±HH:MM``."""
        iso = exif_profile.exif_datetime_iso
        self.assertEqual(iso("2023:11:14 22:13:20", subsec="05", offset="+09:00"), "2023-11-14T22:13:20.05+09:00")
        self.assertEqual(iso("2023:11:14 22:13:20", offset="   :  "), "2023-11-14T22:13:20")
        for value in ("0000:00:00 00:00:00", "    :  :     :  :  ", "2023:02:30 10:00:00", "1601:01:01 00:00:00", "2023:11:14", None):
            with self.subTest(value=value):
                self.assertEqual(iso(value), "")

    def test_gps_time_is_utc_from_two_tags(self) -> None:
        """GPSDateStamp and GPSTimeStamp (three rationals) are UTC; the seconds may have a fraction."""
        gps = exif_profile.gps_iso_timestamp
        self.assertEqual(gps("2023:11:14", [(22, 1), (13, 1), (2025, 100)]), "2023-11-14T22:13:20.250000Z")
        for date, time in (("", [(1, 1)] * 3), ("2023:11:14", [(22, 1), (13, 1)]), ("2023:11:14", [(22, 1), (13, 1), (0, 0)]), ("2023:13:14", [(1, 1)] * 3), ("2023:11:14", [(25, 1), (0, 1), (0, 1)]), ("2023:11:14", None)):
            with self.subTest(date=date, time=time):
                self.assertEqual(gps(date, time), "")
        self.assertEqual(exif_profile.gps_timestamp_to_text([(1, 1), (2, 1), (10, 1)]), "01:02:10")

    def test_damaged_gps_time_is_unread_and_the_next_photos_stay(self) -> None:
        """An hour of 4294967295/1 is no time of day; the photo keeps its row and so do the photos after it."""
        damaged = [(4294967295, 1), (22, 1), (33, 1)]
        self.assertEqual((exif_profile.gps_iso_timestamp("2024:01:15", damaged), exif_profile.gps_timestamp_to_text(damaged)), ("", ""))
        gps = [(1, 2, "N"), (2, 5, [(37, 1), (30, 1), (0, 1)]), (3, 2, "E"), (4, 5, [(127, 1), (0, 1), (0, 1)]), (7, 5, damaged), (29, 2, "2024:01:15")]
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, tiff_bytes in (("a.jpg", camera_tiff()), ("b_gps.jpg", build_tiff("<", [(0x010F, 2, "Cam")], None, gps)), ("c.jpg", camera_tiff())):
                (root / name).write_bytes(jpeg_with_exif(tiff_bytes))
            rows = {Path(row.path).name: row.details for row in media.MediaImageProvider().collect(root)}
        self.assertEqual(sorted(rows), ["a.jpg", "b_gps.jpg", "c.jpg"])
        profile = rows["b_gps.jpg"]["exif_gps_profile"]
        self.assertEqual((profile["latitude"], profile["gps_time_of_day"], profile["gps_timestamp"]), (37.5, "", ""))
        self.assertIn("gps-timestamp-unreadable", profile["parse_notes"])
        self.assertIn("4294967295", profile["gps_timestamp_raw"])

    def test_coordinates(self) -> None:
        """Degrees, minutes, seconds as rationals; S and W are negative; 0/0 means unknown (Exif 4.6.6)."""
        convert = exif_profile.gps_coordinate_to_decimal
        self.assertEqual(convert([(37, 1), (3399, 100), (0, 1)], "N", axis="latitude"), 37.5665)
        self.assertEqual(convert([(126, 1), (58, 1), (4068, 100)], "W", axis="longitude"), -126.9779667)
        for value, axis in (([(91, 1), (0, 1), (0, 1)], "latitude"), ([(181, 1), (0, 1), (0, 1)], "longitude"), ([(0, 0)] * 3, "latitude"), ([(1, 1), (2, 1)], "latitude"), ("37.5", "latitude")):
            with self.subTest(value=value):
                self.assertIsNone(convert(value, "N", axis=axis))
        self.assertEqual(exif_profile.gps_altitude_to_meters((255, 10), 1), -25.5)
        self.assertEqual(exif_profile.gps_altitude_to_meters((255, 10), 0), 25.5)

    def test_altitude_reference_is_a_byte(self) -> None:
        """GPSAltitudeRef (tag 5) is one BYTE; Pillow returns it as ``bytes``. Exif 3.0 (CIPA DC-008-2023): 0 and 2
        are at or above, 1 and 3 below the reference surface."""
        for ref, expected in ((b"\x00", 25.0), (b"\x01", -25.0), (b"\x02", 25.0), (b"\x03", -25.0), (3, -25.0), (b"", 25.0), (None, 25.0)):
            with self.subTest(ref=ref):
                self.assertEqual(exif_profile.gps_altitude_to_meters(25.0, ref), expected)

    def test_half_a_position_is_not_a_map_marker(self) -> None:
        data = build_tiff("<", [], None, [(1, 2, "N"), (2, 5, [(37, 1), (0, 1), (0, 1)])])
        profile = exif_profile.build_native_exif_profile({"exif": tiff.parse_tiff_exif(data, 0, len(data))}, label="x")
        self.assertEqual((profile["status"], profile["has_gps"], profile["latitude"], profile["longitude"], profile["map_marker"]["status"]),
                         ("gps-ifd-without-complete-coordinate", False, 37.0, None, "not-ready"))

    @unittest.skipUnless(HAS_PILLOW, "Pillow is not installed")
    def test_png_text_profile_is_read_when_there_is_no_exif_chunk(self) -> None:
        """ImageMagick stores EXIF in a ``Raw profile type exif`` text chunk: name, byte count, hex lines."""
        raw = b"Exif\x00\x00" + camera_tiff()
        text = b"Raw profile type exif\x00\nexif\n%8d\n" % len(raw) + b"\n".join(raw.hex().encode()[n : n + 72] for n in range(0, 2 * len(raw), 72)) + b"\n"
        data = png(2, 2, 8, 2, bytes(12), extra=png_chunk(b"tEXt", text))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "a.png"
            path.write_bytes(data)
            profile = exif_profile.extract_exif_gps_profile(path)
        self.assertEqual((profile["make"], profile["datetime_original_iso"], profile["latitude"], profile["longitude"]), ("Apple", "2024-08-21T22:55:34+09:00", -37.5583333, -127.0))
        self.assertEqual(profile["gps_timestamp"], "2026-05-14T10:20:30.500000Z")

    def test_a_position_without_its_hemisphere_is_no_place(self) -> None:
        """Exif 4.6.6: GPSLatitudeRef (N/S) and GPSLongitudeRef (E/W) give the sign; without them Sydney (33°52'S,
        151°12'E) could be anywhere of four places, so there is no map marker, only the stored degrees."""
        position = [(2, 5, [(33, 1), (52, 1), (0, 1)]), (4, 5, [(151, 1), (12, 1), (0, 1)])]
        for refs, expected in (
            ([(1, 2, "S"), (3, 2, "E")], ("parsed", True, -33.8666667, 151.2, "ready", None)),
            ([], ("gps-hemisphere-unknown", False, None, None, "not-ready", {"latitude": 33.8666667, "longitude": 151.2})),
            ([(1, 2, "X"), (3, 2, "E")], ("gps-hemisphere-unknown", False, None, 151.2, "not-ready", {"latitude": 33.8666667})),
        ):
            with self.subTest(refs=refs):
                data = build_tiff("<", [], None, refs + position)
                profile = exif_profile.build_native_exif_profile({"exif": tiff.parse_tiff_exif(data, 0, len(data))}, label="x")
                self.assertEqual(
                    (profile["status"], profile["has_gps"], profile["latitude"], profile["longitude"], profile["map_marker"]["status"],
                     profile.get("coordinate_degrees_without_hemisphere")),
                    expected,
                )
                self.assertEqual("gps_latitude" in exif_profile.image_exif_top_level_fields(profile), expected[1])


class BaseMediaBoxTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "darwin", "APFS private copies")
    def test_a_small_movie_needs_no_clone_and_a_locked_copy_does_not_hide_a_large_one(self) -> None:
        header = bmff_box(b"ftyp", b"isom" + bytes(4))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "movie.mp4"
            path.write_bytes(header)
            with patch.object(_shared, "_clone", side_effect=AssertionError("unexpected clone")):
                self.assertEqual(bmff.mp4_file_profile(path, media_kind="video")["major_brand"], "isom")
            path.write_bytes(header + bmff_box(b"mdat", bytes(_shared.BUFFER_BYTES)))
            original_open = Path.open

            def locked_copy(file: Path, *args, **kwargs):
                if file.name == "view":
                    raise PermissionError("busy")
                return original_open(file, *args, **kwargs)

            with patch.object(_shared, "_clone", return_value=0) as clone, patch.object(Path, "open", locked_copy):
                self.assertEqual(bmff.mp4_file_profile(path, media_kind="video")["major_brand"], "isom")
                clone.assert_called_once()

    def test_ftyp_sizes(self) -> None:
        """4.2: size 1 means a 64-bit size follows the type, size 0 means up to the end of the file."""
        brands = b"heic" + struct.pack(">I", 7) + b"mif1" + b"heic"
        large = struct.pack(">I4sQ", 1, b"ftyp", 16 + len(brands)) + brands + b"next box"
        parsed = bmff.parse_ftyp_box(large)
        self.assertEqual((parsed["box_size"], parsed["major_brand"], parsed["minor_version"], parsed["compatible_brands"]), (32, "heic", 7, ["mif1", "heic"]))
        self.assertEqual(bmff.parse_ftyp_box(struct.pack(">I4s", 0, b"ftyp") + brands)["compatible_brands"], ["mif1", "heic"])
        self.assertEqual(bmff.parse_ftyp_box(struct.pack(">I4s", 12, b"ftyp") + brands)["status"], "truncated-or-invalid")
        self.assertEqual(bmff.parse_ftyp_box(struct.pack(">I4s", 400, b"ftyp") + brands)["status"], "truncated-in-scan-window")
        self.assertIsNone(bmff.parse_ftyp_box(struct.pack(">I4s", 24, b"moov") + brands))

    def test_still_image_format_from_brands(self) -> None:
        """ISO/IEC 23008-12 B.4 (heic, mif1) and AV1 Image File Format (avif): a generic major brand is settled
        by the compatible list."""
        for major, compatible, expected in (
            ("avif", ["mif1"], "avif"), ("heix", [], "heic"), ("mif1", ["avif"], "avif"), ("mif1", ["heic"], "heic"),
            ("mif1", ["miaf"], "heif"), ("isom", ["avif"], "avif"), ("abcd", ["heic"], "heic"), ("isom", ["mp42"], ""),
        ):
            with self.subTest(major=major, compatible=compatible):
                self.assertEqual(bmff.heif_brand_format({"major_brand": major, "compatible_brands": compatible}), expected)

    def test_movie_header_versions(self) -> None:
        """8.2.2.2: version 0 has 32-bit times, version 1 64-bit times and duration around a 32-bit timescale."""
        v0 = struct.pack(">B3x4I", 0, MP4_S, MP4_S + 1, 600, 900)
        v1 = struct.pack(">B3xQQIQ", 1, MP4_S, MP4_S + 1, 600, 900)
        for payload in (v0, v1):
            parsed = bmff.parse_mvhd_payload(payload, box_offset=40, box_size=108)
            self.assertEqual((parsed["creation_time"], parsed["modification_time"], parsed["estimated_duration_seconds"]), ("2023-11-14T22:13:20Z", "2023-11-14T22:13:21Z", 1.5))
        self.assertEqual(bmff.parse_mvhd_payload(v1[:-1], box_offset=0, box_size=0)["status"], "unsupported-version")
        self.assertEqual(bmff.parse_mvhd_payload(b"\x00", box_offset=0, box_size=0)["status"], "truncated-or-invalid")
        still = bmff.parse_mvhd_payload(struct.pack(">B3x4I", 0, 0, 0, 0, 5), box_offset=0, box_size=0)
        self.assertEqual((still["status"], still["creation_time"], still["estimated_duration_seconds"]), ("timescale-zero", "", None))

    def test_movie_duration_of_all_ones_is_unknown(self) -> None:
        """8.2.2.3: "If the duration of the longest track cannot be determined then duration is set to all 1s"."""
        for payload, expected in (
            (struct.pack(">B3x4I", 0, 0, 0, 1000, 0xFFFFFFFF), None),
            (struct.pack(">B3xQQIQ", 1, 0, 0, 1000, 0xFFFFFFFFFFFFFFFF), None),
            (struct.pack(">B3xQQIQ", 1, 0, 0, 1000, 0xFFFFFFFF), 4294967.295),
        ):
            with self.subTest(payload=payload):
                parsed = bmff.parse_mvhd_payload(payload, box_offset=0, box_size=0)
                self.assertEqual((parsed["status"], parsed["estimated_duration_seconds"]), ("parsed", expected))
                self.assertEqual("duration_seconds" in av_container.media_container_timestamp_fields({"mvhd_profile": parsed}), expected is not None)

    def test_unset_and_future_creation_times_are_not_dates(self) -> None:
        future = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=400)
        seconds = int((future - dt.datetime(1904, 1, 1, tzinfo=dt.timezone.utc)).total_seconds())
        for value in (0, -1, seconds, 2**63):
            with self.subTest(value=value):
                self.assertEqual(bmff.mp4_time_iso(value), "")

    def test_movie_box_with_damaged_children(self) -> None:
        ftyp = bmff_box(b"ftyp", b"isom" + bytes(4) + b"mp42")
        moov = bmff_box(b"moov", struct.pack(">I4s", 5000, b"mvhd") + bytes(40))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "a.mp4"
            path.write_bytes(ftyp + moov)
            damaged = bmff.mp4_file_profile(path, media_kind="video")
            path.write_bytes(ftyp + struct.pack(">I4sI", 1, b"mdat", 0))
            cut = bmff.mp4_file_profile(path, media_kind="video")
        self.assertEqual((damaged["mvhd_profile"]["status"], damaged["box_walk_status"]), ("moov-children-truncated", "complete"))
        self.assertEqual((cut["mvhd_profile"]["status"], cut["box_walk_status"]), ("not-found", "truncated-or-invalid-box"))


def png_chunk(kind: bytes, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", zlib.crc32(kind + payload))


def png(width: int, height: int, depth: int, colour: int, samples: bytes, *, extra: bytes = b"") -> bytes:
    stride = len(samples) // height
    rows = b"".join(b"\x00" + samples[n * stride : (n + 1) * stride] for n in range(height))
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, depth, colour, 0, 0, 0)) + extra + png_chunk(b"IDAT", zlib.compress(rows)) + png_chunk(b"IEND", b"")


def quadrants(*pixels_: tuple[int, ...]) -> bytes:
    """16x16 samples whose four 8x8 quadrants have the four given pixels (row-major)."""
    rows = [bytes(pixels_[0]) * 8 + bytes(pixels_[1]) * 8] * 8 + [bytes(pixels_[2]) * 8 + bytes(pixels_[3]) * 8] * 8
    return b"".join(rows)


@unittest.skipUnless(HAS_PILLOW, "Pillow is not installed")
class PixelTests(unittest.TestCase):
    """The colour hint is the mean R, G, B of each quadrant: red, green / blue, grey 0x20."""

    RGB = png(16, 16, 8, 2, quadrants((255, 0, 0), (0, 255, 0), (0, 0, 255), (32, 32, 32)))

    def decoders(self):
        yield "shim", patch.object(pixels, "cv2", pixels.PillowCv2Compat()), "pillow"
        if HAS_OPENCV:
            yield "opencv", patch.object(pixels, "cv2", pixels.cv2), "opencv"
            yield "opencv fails, Pillow reads", patch.object(pixels.cv2, "imdecode", side_effect=RuntimeError("codec")), "pillow"

    def test_channel_order_is_the_same_for_every_decoder(self) -> None:
        """PNG stores R, G, B(, A); OpenCV arrays are B, G, R(, A). A swap would exchange red and blue evidence."""
        rgb = png(16, 16, 8, 2, bytes((200, 100, 50)) * 256)
        rgba = png(16, 16, 8, 6, bytes((200, 100, 50, 255)) * 256)
        for name, context, decoder in self.decoders():
            for label, blob in (("rgb", rgb), ("rgba", rgba)):
                with self.subTest(decoder=name, image=label), context:
                    image, used, error = pixels.decode_image_bytes(blob, "png")
                    self.assertEqual((used, error), (decoder, ""))
                    self.assertEqual(pixels.color_signature(image), "c86432" * 4)

    def test_quadrants_are_top_left_top_right_bottom_left_bottom_right(self) -> None:
        """OpenCV INTER_AREA averages the pixels under each of the 8x8 cells; no colour crosses a quadrant, and
        the alpha of a pixel does not change its colour."""
        colours = ((255, 0, 0), (0, 255, 0), (0, 0, 255), (32, 32, 32))
        rgba = png(16, 16, 8, 6, quadrants(*((*colour, alpha) for colour, alpha in zip(colours, (0, 80, 255, 1)))))
        for name, context, _decoder in self.decoders():
            for label, blob in (("rgb", self.RGB), ("rgba", rgba)):
                with self.subTest(decoder=name, image=label), context:
                    image, _used, _error = pixels.decode_image_bytes(blob, "png")
                    self.assertEqual(pixels.color_signature(image), "ff0000" "00ff00" "0000ff" "202020")

    def test_sixteen_bit_grey_is_scaled_not_clipped(self) -> None:
        """PNG 16-bit samples are 0..65535: 0x8080 is mid grey (0x80), not white."""
        for name, context, _decoder in self.decoders():
            for sample in (0x20, 0x80, 0xFF):
                with self.subTest(decoder=name, sample=sample), context:
                    image, _used, _error = pixels.decode_image_bytes(png(16, 16, 16, 0, bytes((sample, sample)) * 256), "png")
                    self.assertEqual(pixels.color_signature(image), f"{sample:02x}" * 12)

    def test_average_hash_bits(self) -> None:
        """64 bits, row-major, 1 where the pixel is at or above the mean: a white right half gives 00001111 per row."""
        half = png(16, 16, 8, 0, quadrants((0,), (255,), (0,), (255,)))
        for name, context, _decoder in self.decoders():
            with self.subTest(decoder=name), context:
                image, _used, _error = pixels.decode_image_bytes(half, "png")
                self.assertEqual(pixels.average_hash(image), "0f" * 8)

    def test_damaged_and_foreign_bytes_give_no_pixels(self) -> None:
        for name, context, _decoder in self.decoders():
            with self.subTest(decoder=name), context:
                image, used, error = pixels.decode_image_bytes(self.RGB[:30], "png")
                self.assertEqual((image, used, bool(error)), (None, "", True))
        self.assertEqual(pixels.decode_image_bytes(self.RGB, "heic"), (None, "", ""))


class ImageStructureTests(unittest.TestCase):
    def scan(self, data: bytes) -> dict:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "image.bin"
            path.write_bytes(data)
            return structure.scan_image_structure(path)

    def test_jpeg_markers_without_length_and_damage(self) -> None:
        """T.81 B.1.1.2: any number of FF fill bytes may precede a marker; RSTn and TEM have no length field."""
        filled = TINY_JPEG[:2] + b"\xff\xff\x01\xff\xff\xff\xd3" + TINY_JPEG[2:]
        result = structure.jpeg_structure(filled + b"tail")
        self.assertEqual((result["status"], result["image_end_offset"]), ("parsed", len(filled)))
        self.assertEqual(structure.jpeg_structure(TINY_JPEG[:2] + b"\x00\x00\x00\x00")["status"], "marker-sync-lost")
        self.assertEqual(structure.jpeg_structure(TINY_JPEG[:2] + b"\xff\xe0\x7f\xff" + bytes(20))["status"], "segment-truncated")
        self.assertEqual(structure.jpeg_structure(TINY_JPEG[:-2])["image_end_offset"], None)
        self.assertEqual(structure.jpeg_structure(b"\xff\xd8\xff\xe0\x00\x04ab\xff\xd9zz")["image_end_offset"], 10)

    def test_bytes_behind_the_image_are_named(self) -> None:
        for tail, signature in ((TINY_JPEG, "appended-jpeg"), (b"PK\x03\x04rest", "zip-local-file-header"), (bytes(5000), "zero-padding"), (b"x" + bytes(20) + b"SEFT", "samsung-seft"), (bytes(9000) + b"x", "unknown"), (b"", "")):
            with self.subTest(signature=signature):
                result = self.scan(TINY_JPEG + tail)
                self.assertEqual((result["trailing_data_bytes"], result["trailer_signature"]), (len(tail), signature))

    def test_gif_blocks(self) -> None:
        """GIF89a: global and local colour tables of 3 * 2**(n+1) bytes, extensions and image data as sub-blocks."""
        head = b"GIF89a" + struct.pack("<HHBBB", 1, 1, 0x81, 0, 0) + b"\x3b" * 12
        extension = b"\x21\xf9\x04\x3b\x3b\x3b\x3b\x00"
        frame = b"\x2c" + struct.pack("<4HB", 0, 0, 1, 1, 0x80) + b"\x3b" * 6 + b"\x02" + b"\x02\x3b\x3b\x00"
        whole = head + extension + frame + frame + b"\x3b"
        result = self.scan(whole + b"hidden")
        self.assertEqual((result["structure_status"], result["image_end_offset"], result["frame_count"], result["trailing_data_bytes"]), ("parsed", len(whole), 2, 6))
        self.assertEqual(structure.gif_structure(whole[:-1])["status"], "trailer-missing")
        self.assertEqual(structure.gif_structure(whole[: len(head) + 5])["status"], "trailer-missing")
        self.assertEqual(structure.gif_structure(head + b"\x99")["status"], "block-sync-lost")
        self.assertEqual(structure.gif_structure(whole[:12])["status"], "header-truncated")

    def test_webp_exif_chunk(self) -> None:
        """Chunks are padded to even size and the padding is not in their length; some writers keep ``Exif\\0\\0``."""
        exif = build_tiff("<", [(0x010F, 2, "Maker")])
        for prefix in (b"", b"Exif\x00\x00"):
            chunks = b"VP8 " + struct.pack("<I", 3) + b"abc\x00" + b"EXIF" + struct.pack("<I", len(prefix + exif)) + prefix + exif
            data = b"RIFF" + struct.pack("<I", 4 + len(chunks)) + b"WEBP" + chunks
            with self.subTest(prefix=prefix):
                result = self.scan(data + b"xy")
                self.assertEqual((result["structure_status"], result["exif"]["fields"], result["trailing_data_bytes"]), ("parsed", {"make": "Maker"}, 2))
        self.assertEqual(self.scan(data[:-4])["structure_status"], "riff-truncated")

    def test_bmp_size_field(self) -> None:
        body = b"BM" + struct.pack("<I4xI", 60, 54) + bytes(46)
        self.assertEqual((self.scan(body + b"tail")["image_end_offset"], self.scan(body + b"tail")["trailing_data_bytes"]), (60, 4))
        self.assertEqual(self.scan(body[:50])["structure_status"], "size-field-mismatch")

    def test_empty_and_foreign_files(self) -> None:
        self.assertEqual(self.scan(b"")["structure_status"], "empty-or-unreadable")
        self.assertEqual(self.scan(b"plain text, no image")["structure_status"], "content-not-image")

    def test_psd_resources(self) -> None:
        """Image resource block: signature, id, Pascal name padded to even, 32-bit size, data padded to even.
        Resource 0x0422 is EXIF data 1."""
        exif = build_tiff(">", [(0x010F, 2, "Maker")])

        def resource(identifier: int, name: bytes, data: bytes) -> bytes:
            pascal = bytes([len(name)]) + name
            return b"8BIM" + struct.pack(">H", identifier) + pascal + bytes(len(pascal) % 2) + struct.pack(">I", len(data)) + data + bytes(len(data) % 2)

        header = b"8BPS" + struct.pack(">H6xHIIHH", 2, 4, 20, 30, 16, 4)
        resources = resource(0x03ED, b"odd", b"xyz") + resource(0x03EE, b"ab", b"") + resource(0x0422, b"", exif)

        def document(colours: bytes, declared: int) -> bytes:
            return header + struct.pack(">I", len(colours)) + colours + struct.pack(">I", declared) + resources

        result = self.scan(document(b"\x01" * 6, len(resources)))
        self.assertEqual((result["structure_status"], result["exif"]["fields"]), ("parsed", {"make": "Maker"}))
        fields = result["psd"]
        self.assertEqual((fields["variant"], fields["width"], fields["height"], fields["bit_depth"], fields["color_mode"], fields["resource_ids"]), ("psb", 30, 20, 16, "CMYK", ["0x03ED", "0x03EE", "0x0422"]))
        self.assertEqual(self.scan(document(b"", len(resources) + 1))["structure_status"], "truncated-resources")
        self.assertEqual(psd.psd_structure(header + struct.pack(">I", 0) + struct.pack(">I", 16) + b"JUNK" + bytes(12))["status"], "resource-signature-mismatch")
        self.assertEqual(psd.psd_structure(header + b"\x00")["status"], "truncated-color-mode")

    def test_xmp_attribute_and_element_forms(self) -> None:
        """XMP part 1, 7.9.2.2: a simple property may be an attribute or an element; entities are XML escapes."""
        text = """<rdf:Description xmp:CreateDate="2023-11-14T22:13:20+09:00"><xmp:CreatorTool>A &amp; B &lt;1&gt;</xmp:CreatorTool>
        <xmpMM:History><rdf:Seq><rdf:lighter/><rdf:li stEvt:action="created" stEvt:when="2023-11-14T22:13:20Z"/><rdf:li rdf:parseType="Resource"><stEvt:action>saved</stEvt:action></rdf:li>
        <rdf:li stEvt:action="cut" </xmpMM:History>"""
        parsed = psd.parse_psd_xmp(text)
        self.assertEqual((parsed["create_date"], parsed["creator_tool"], parsed["modify_date"]), ("2023-11-14T22:13:20+09:00", "A & B <1>", ""))
        self.assertEqual(parsed["history"], [{"action": "created", "when": "2023-11-14T22:13:20Z"}, {"action": "saved"}])


class AudioAndByteScanTests(unittest.TestCase):
    def test_wave_peaks_are_signed_little_endian(self) -> None:
        """WAVE PCM: 16-bit samples are signed little-endian; -32768 is full scale. 64 samples in 32 buckets."""
        samples = [0, -32768] + [256, 1] * 31
        pcm = struct.pack("<64h", *samples)
        fmt = struct.pack("<HHIIHH", 1, 1, 8000, 16000, 2, 16)
        body = b"WAVE" + b"LIST" + struct.pack("<I", 3) + b"abc\x00" + b"fmt " + struct.pack("<I", 16) + fmt + b"data" + struct.pack("<I", len(pcm)) + pcm + b"junk" + struct.pack("<I", 2) + b"\xff\x7f"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "a.wav"
            path.write_bytes(b"RIFF" + struct.pack("<I", len(body)) + body)
            profile = av_container.media_container_profile(path, media_kind="audio")
            preview = av_container.build_waveform_preview(path, profile)
            other = av_container.build_waveform_preview(path, {**profile, "bits_per_sample": 24})
        self.assertEqual((profile["sample_rate"], profile["bits_per_sample"], profile["estimated_duration_seconds"]), (8000, 16, 0.008))
        self.assertEqual((preview["bucket_count"], preview["sample_count_scanned"]), (32, 64))
        self.assertEqual([(p["sample_start"], p["sample_end"], p["peak"], p["normalized_peak"]) for p in preview["peaks"][:2]], [(0, 1, 32768, 1.0), (2, 3, 256, 0.007812)])
        self.assertEqual(other["status"], "unsupported-pcm-format")

    def test_entropy(self) -> None:
        """Shannon entropy in bits per byte: 0 for one symbol, 1 for two equal ones, 8 for all 256."""
        self.assertEqual([byte_scan.shannon_entropy(blob) for blob in (b"", b"aaaa", b"abab", bytes(range(256)))], [0.0, 0.0, 1.0, 8.0])

    def test_program_behind_an_image_needs_a_real_pe_pointer(self) -> None:
        """PE format: e_lfanew at 0x3C points to ``PE\\0\\0``. Two bytes ``MZ`` alone are chance."""
        program = bytearray(b"MZ" + bytes(0x90))
        struct.pack_into("<I", program, 0x3C, 0x80)
        program[0x80:0x84] = b"PE\x00\x00"
        prefix = bytes(40) + b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + bytes(38) + bytes(program)
        found = byte_scan.embedded_payload_signature_candidates(prefix=prefix, tail=b"", tail_offset=0, image_end_offset=40)
        self.assertEqual([(c["signature"], c["absolute_offset"]) for c in found], [("portable-executable-header", 142)])
        self.assertEqual(byte_scan.embedded_payload_signature_candidates(prefix=prefix, tail=b"", tail_offset=0, image_end_offset=200), [])
        tail = byte_scan.embedded_payload_signature_candidates(prefix=b"", tail=prefix, tail_offset=1_000_000, image_end_offset=40)
        self.assertEqual([(c["absolute_offset"], c["scan_window"]) for c in tail], [(1_000_142, "tail")])


if __name__ == "__main__":
    unittest.main()
