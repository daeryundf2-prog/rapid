"""Windows Explorer thumbnail cache (``thumbcache_*.db``) entry decoding.

Synthetic cache files are built from the libyal ``libwtcdb`` format
specification (file header 24 bytes; cache entry header 48 bytes for format
version 21 and 56 bytes for versions 20 and 30+).
"""

from __future__ import annotations

import io
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from PIL import Image

from rapidtriage.artifacts import media
from rapidtriage.artifacts.windows.system import collect_explorer_cache_artifacts
from rapidtriage.artifacts.windows.thumbcache import (
    ENTRY_HEADER_SIZES,
    FILE_HEADER_SIZE,
    parse_thumbcache_file,
    parse_thumbcache_header,
)

CACHE_TYPE_256_V32 = 4


def png_bytes(color: tuple[int, int, int], size: tuple[int, int]) -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", size, color).save(buffer, format="PNG")
    return buffer.getvalue()


def build_cache_entry(
    *,
    entry_hash: int,
    identifier: str,
    data: bytes,
    format_version: int = 32,
    declared_data_size: int | None = None,
) -> bytes:
    header_size = ENTRY_HEADER_SIZES[format_version]
    identifier_blob = identifier.encode("utf-16-le")
    padding = (8 - (header_size + len(identifier_blob)) % 8) % 8
    data_size = len(data) if declared_data_size is None else declared_data_size
    entry_size = header_size + len(identifier_blob) + padding + len(data)
    entry = b"CMMM" + struct.pack("<I", entry_size) + struct.pack("<Q", entry_hash)
    if format_version == 20:
        entry += "jpg".encode("utf-16-le") + b"\x00\x00"
    entry += struct.pack("<3I", len(identifier_blob), padding, data_size)
    entry += struct.pack("<I", 0)
    if format_version >= 30:
        entry += struct.pack("<Q", 0)
    entry += struct.pack("<Q", 0x1122334455667788) + struct.pack("<Q", 0x99AABBCCDDEEFF00)
    assert len(entry) == header_size, (len(entry), header_size)
    return entry + identifier_blob + b"\x00" * padding + data


def build_cache_file(entries: list[bytes], *, format_version: int = 32, cache_type: int = CACHE_TYPE_256_V32) -> bytes:
    body = b"".join(entries)
    first_available = FILE_HEADER_SIZE + len(body)
    if format_version >= 30:
        fields = (0, FILE_HEADER_SIZE, first_available)
    else:
        fields = (FILE_HEADER_SIZE, first_available, len(entries))
    header = b"CMMM" + struct.pack("<5I", format_version, cache_type, *fields)
    return header + body


def sample_cache_bytes(format_version: int = 32) -> bytes:
    """Two decodable PNG entries plus one entry whose PNG data is corrupt."""
    return build_cache_file(
        [
            build_cache_entry(
                entry_hash=0x1A2B3C4D5E6F7081,
                identifier="1a2b3c4d5e6f7081",
                data=png_bytes((200, 10, 10), (8, 6)),
                format_version=format_version,
            ),
            build_cache_entry(
                entry_hash=0x00FF00FF00FF00FF,
                identifier="ff00ff00ff00ff",
                data=png_bytes((10, 200, 10), (10, 4)),
                format_version=format_version,
            ),
            build_cache_entry(
                entry_hash=0xDEADBEEFDEADBEEF,
                identifier="deadbeefdeadbeef",
                data=b"\x89PNG\r\n\x1a\n" + b"\x00" * 40,
                format_version=format_version,
            ),
        ],
        format_version=format_version,
    )


class ThumbcacheParserTests(unittest.TestCase):
    def test_counts_only_entries_before_first_available_offset(self) -> None:
        png = png_bytes((1, 2, 3), (2, 2))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_256.db"
            for version in (20, 21, 30, 31, 32):
                live = build_cache_entry(entry_hash=1, identifier="live", data=png, format_version=version)
                stale = build_cache_entry(entry_hash=2, identifier="free", data=png, format_version=version)
                for entries in ([], [live]):
                    with self.subTest(version=version, live=len(entries)):
                        allocated = build_cache_file(entries, format_version=version)
                        path.write_bytes(allocated + stale)
                        profile = parse_thumbcache_file(path)
                        self.assertEqual(profile["entry_count"], len(entries))
                        self.assertEqual(profile["decoded_image_count"], len(entries))
                        self.assertEqual([row["identifier_string"] for row in profile["entries"]], ["live"] if entries else [])
                        capped = parse_thumbcache_file(path, scan_limit=len(allocated))
                        self.assertTrue(capped["scan_truncated"])
                        self.assertFalse(capped["entries_truncated"])

    def test_pictures_behind_the_first_two_hundred_entries_are_listed(self) -> None:
        """CFReDS 2015 PC image, thumbcache_256.db of the suspect: 370 entries, the first 200 without data and all 170 pictures
        behind them. A limit of 200 entries showed no picture of this cache."""
        empty = build_cache_entry(entry_hash=1, identifier="1", data=b"", format_version=21)
        picture = build_cache_entry(entry_hash=2, identifier="2", data=png_bytes((1, 2, 3), (2, 2)), format_version=21)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_256.db"
            path.write_bytes(build_cache_file([empty] * 200 + [picture] * 170, format_version=21, cache_type=2))
            profile = parse_thumbcache_file(path)
        self.assertEqual((profile["entry_count"], profile["decoded_image_count"], profile["entries_truncated"]), (370, 170, False))

    def test_entries_below_the_first_entry_offset_are_read(self) -> None:
        """libwtcdb "Cache file": the 24-byte file header, then the array of cache entries. In a used Windows 10
        ``thumbcache_96.db`` the header named offset 1,241,262,568 while ``thumbcache_idx.db`` pointed, with equal
        hashes, at 51,794 entries below it; Thumbcache Viewer starts at offset 24 as well."""
        png = png_bytes((1, 2, 3), (2, 2))
        entries = [build_cache_entry(entry_hash=index, identifier=f"{index:x}", data=png) for index in (1, 2)]
        end = FILE_HEADER_SIZE + sum(map(len, entries))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_256.db"
            for first, available in ((FILE_HEADER_SIZE + len(entries[0]), end), (0, end), (end - 8, FILE_HEADER_SIZE + 8)):
                with self.subTest(first=first, available=available):
                    path.write_bytes(b"CMMM" + struct.pack("<5I", 32, 4, 0, first, available) + b"".join(entries))
                    profile = parse_thumbcache_file(path)
                    self.assertEqual(profile["header_status"], "parsed")
                    self.assertEqual([row["identifier_string"] for row in profile["entries"]], ["1", "2"])
                    self.assertFalse(profile["entries_truncated"])
                    capped = parse_thumbcache_file(path, scan_limit=FILE_HEADER_SIZE + len(entries[0]))
                    self.assertEqual([row["identifier_string"] for row in capped["entries"]], ["1"])
                    self.assertTrue(capped["entries_truncated"])

    def test_entry_straddling_free_space_is_diagnosed_without_decoding(self) -> None:
        entry = build_cache_entry(entry_hash=1, identifier="demo", data=png_bytes((1, 2, 3), (2, 2)))
        available = FILE_HEADER_SIZE + len(entry) - 1
        header = b"CMMM" + struct.pack("<5I", 32, 4, 0, FILE_HEADER_SIZE, available)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_256.db"
            path.write_bytes(header + entry + bytes(16))
            profile = parse_thumbcache_file(path, scan_limit=available + 1)
            self.assertEqual(profile["decoded_image_count"], 0)
            self.assertEqual(profile["entries"][0]["decode_status"], "entry-size-out-of-range")
            self.assertNotIn("data_sha256", profile["entries"][0])

    def test_invalid_range_does_not_fall_back_to_a_sequential_scan(self) -> None:
        entry = build_cache_entry(entry_hash=1, identifier="demo", data=png_bytes((1, 2, 3), (2, 2)))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_256.db"
            for start, end in ((0, 0), (FILE_HEADER_SIZE, 0)):
                with self.subTest(start=start, end=end):
                    path.write_bytes(b"CMMM" + struct.pack("<5I", 32, 4, 0, start, end) + entry)
                    profile = parse_thumbcache_file(path)
                    self.assertEqual(profile["header_status"], "invalid-entry-range")
                    self.assertEqual(profile["entries"], [])

    def test_unsupported_header_leaves_version_specific_fields_unknown(self) -> None:
        for version in (26, 28, 99):
            with self.subTest(version=version):
                header = parse_thumbcache_header(b"CMMM" + struct.pack("<6I", version, 4, 0, 28, 128, 2))
                self.assertEqual(header["header_status"], "unsupported-format-version")
                self.assertIsNone(header["first_entry_offset"])
                self.assertIsNone(header["first_available_entry_offset"])
                self.assertIsNone(header["reported_entry_count"])

    def test_modern_header_has_offsets_and_no_entry_count(self) -> None:
        for version in (30, 31, 32):
            with self.subTest(version=version):
                blob = b"CMMM" + struct.pack("<5I", version, 4, 0, 24, 256) + bytes(232)
                header = parse_thumbcache_header(blob)
                self.assertEqual(header["first_entry_offset"], 24)
                self.assertEqual(header["first_available_entry_offset"], 256)
                self.assertIsNone(header["reported_entry_count"])
                with tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    (root / "thumbcache_256.db").write_bytes(blob)
                    inventory = next(collect_explorer_cache_artifacts(root))
                    self.assertIsNone(inventory.details["thumbcache_entry_profile"]["reported_entry_count"])

    def test_pixel_limit_preserves_metadata_without_decoding_embedded_image(self) -> None:
        data = png_bytes((1, 2, 3), (3, 3))
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(media.pixels, "IMAGE_MAX_PIXELS", 4):
            path = Path(temp) / "thumbcache_256.db"
            path.write_bytes(build_cache_file([build_cache_entry(entry_hash=1, identifier="demo", data=data)]))
            with mock.patch("rapidtriage.artifacts.windows.thumbcache.decode_image_bytes", wraps=media.decode_image_bytes) as decoder:
                entry = parse_thumbcache_file(path)["entries"][0]
                decoder.assert_not_called()
            self.assertEqual(entry["decode_status"], "decoder-pixel-limit")
            self.assertEqual((entry["width"], entry["height"]), (3, 3))
            self.assertEqual(entry["data_size"], len(data))
            self.assertNotIn("thumbnail_preview", entry)

    def test_parses_header_and_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_256.db"
            path.write_bytes(sample_cache_bytes())
            profile = parse_thumbcache_file(path)
            self.assertEqual(profile["header_status"], "parsed")
            self.assertEqual(profile["format_version"], 32)
            self.assertEqual(profile["format_version_label"], "Windows 10/11")
            self.assertEqual(profile["cache_type_name"], "thumbcache_256.db")
            self.assertEqual(profile["size_class"], "256")
            self.assertEqual(profile["entry_count"], 3)
            self.assertEqual(profile["decoded_image_count"], 2)
            self.assertFalse(profile["scan_truncated"])
            self.assertFalse(profile["entries_truncated"])

            first, second, broken = profile["entries"]
            self.assertEqual(first["entry_hash"], "1a2b3c4d5e6f7081")
            self.assertEqual(first["identifier_string"], "1a2b3c4d5e6f7081")
            self.assertEqual(first["thumbnail_cache_id"], "1a2b3c4d5e6f7081")
            self.assertEqual(first["data_format"], "png")
            self.assertEqual(first["decode_status"], "decoded")
            self.assertEqual((first["width"], first["height"]), (8, 6))
            self.assertEqual(first["data_checksum"], "1122334455667788")
            self.assertEqual(first["header_checksum"], "99aabbccddeeff00")
            self.assertTrue(first["thumbnail_preview"]["available"])
            self.assertTrue(str(first["thumbnail_preview"]["data_uri"]).startswith("data:image/png;base64,"))
            self.assertEqual(len(first["data_sha256"]), 64)

            self.assertEqual(second["entry_hash"], "00ff00ff00ff00ff")
            self.assertEqual((second["width"], second["height"]), (10, 4))
            self.assertTrue(second["thumbnail_preview"]["available"])

            self.assertEqual(broken["entry_hash"], "deadbeefdeadbeef")
            self.assertEqual(broken["data_format"], "png")
            self.assertEqual(broken["decode_status"], "image-decode-failed")
            self.assertIn("디코더", str(broken["decode_reason"]))
            self.assertNotIn("thumbnail_preview", broken)

    def test_parses_windows_7_and_vista_entry_layouts(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            for version, label in ((21, "Windows 7"), (20, "Windows Vista")):
                path = Path(temp) / f"thumbcache_96_{version}.db"
                path.write_bytes(
                    build_cache_file(
                        [
                            build_cache_entry(
                                entry_hash=0x0123456789ABCDEF,
                                identifier="123456789abcdef",
                                data=png_bytes((5, 5, 200), (6, 6)),
                                format_version=version,
                            )
                        ],
                        format_version=version,
                        cache_type=1,
                    )
                )
                profile = parse_thumbcache_file(path)
                self.assertEqual(profile["format_version_label"], label)
                self.assertEqual(profile["cache_type_name"], "thumbcache_96.db")
                entry = profile["entries"][0]
                self.assertEqual(entry["decode_status"], "decoded")
                self.assertEqual(entry["entry_hash"], "0123456789abcdef")
                if version == 20:
                    self.assertEqual(entry["file_extension"], "jpg")

    def test_truncated_data_and_broken_signature_report_reasons_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_1024.db"
            path.write_bytes(
                build_cache_file(
                    [
                        build_cache_entry(
                            entry_hash=0xAAAA_BBBB_CCCC_DDDD,
                            identifier="aaaabbbbccccdddd",
                            data=png_bytes((9, 9, 9), (4, 4)),
                            declared_data_size=1 << 20,
                        ),
                        b"XXXX" + b"\x00" * 60,
                    ],
                    cache_type=5,
                )
            )
            profile = parse_thumbcache_file(path)
            truncated, mismatch = profile["entries"]
            self.assertEqual(truncated["decode_status"], "data-truncated")
            self.assertIn("벗어납니다", str(truncated["decode_reason"]))
            self.assertNotIn("thumbnail_preview", truncated)
            self.assertEqual(mismatch["decode_status"], "signature-mismatch")
            self.assertEqual(mismatch["signature"], "XXXX")
            self.assertEqual(profile["decoded_image_count"], 0)

    def test_entries_behind_a_damaged_entry_are_read(self) -> None:
        """Thumbcache Viewer (read_thumbcache.cpp, scan_memory) goes on at the next ``CMMM`` signature."""
        png = png_bytes((1, 2, 3), (2, 2))
        good, last = (build_cache_entry(entry_hash=index, identifier=f"{index:x}", data=png) for index in (1, 3))
        broken = bytearray(build_cache_entry(entry_hash=2, identifier="2", data=png))
        zero_size = bytes(broken[:4]) + bytes(4) + bytes(broken[8:])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_256.db"
            for name, damaged, status in (
                ("signature", b"\x00\x00\x00\x00" + bytes(broken[4:]), "signature-mismatch"),
                ("size", zero_size, "entry-size-out-of-range"),
            ):
                with self.subTest(name):
                    path.write_bytes(build_cache_file([good, damaged, last]))
                    entries = parse_thumbcache_file(path)["entries"]
                    self.assertEqual([entry["decode_status"] for entry in entries], ["decoded", status, "decoded"])
                    self.assertEqual(entries[-1]["identifier_string"], "3")

    def test_non_thumbcache_file_reports_header_status_without_entries(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_32.db"
            path.write_bytes(b"CMMM thumb cache fixture with no real header")
            profile = parse_thumbcache_file(path)
            self.assertEqual(profile["header_status"], "unsupported-format-version")
            self.assertEqual(profile["entries"], [])
            self.assertEqual(profile["entry_count"], 0)

    def test_entry_limit_marks_truncation(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_256.db"
            path.write_bytes(
                build_cache_file(
                    [
                        build_cache_entry(
                            entry_hash=index,
                            identifier=f"{index:x}",
                            data=png_bytes((index, 10, 10), (4, 4)),
                        )
                        for index in range(1, 6)
                    ]
                )
            )
            profile = parse_thumbcache_file(path, entry_limit=2)
            self.assertEqual(profile["entry_count"], 2)
            self.assertTrue(profile["entries_truncated"])

    def test_entry_past_the_read_limit_is_marked_beyond_scan_window(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "thumbcache_256.db"
            cache = sample_cache_bytes()
            path.write_bytes(cache)
            # Stop reading inside the last entry's data: the cut is a read limit, not cache damage.
            profile = parse_thumbcache_file(path, scan_limit=len(cache) - 40)
            self.assertTrue(profile["scan_truncated"])
            self.assertTrue(profile["entries_truncated"])
            statuses = [entry["decode_status"] for entry in profile["entries"]]
            self.assertEqual(statuses[0], "decoded")
            self.assertEqual(statuses[-1], "beyond-scan-window")
            self.assertIn("읽기 상한", str(profile["entries"][-1]["decode_reason"]))


class ThumbcacheEntryRecordTests(unittest.TestCase):
    def collect(self, root: Path) -> list[object]:
        return list(collect_explorer_cache_artifacts(root))

    def test_collector_emits_thumbcache_entry_rows(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            explorer = root / "Users" / "alice" / "AppData" / "Local" / "Microsoft" / "Windows" / "Explorer"
            explorer.mkdir(parents=True)
            (explorer / "thumbcache_256.db").write_bytes(sample_cache_bytes())
            records = self.collect(root)
            entries = [record for record in records if record.artifact_type == "thumbcache-entry"]
            self.assertEqual(len(entries), 3)

            decoded = entries[0].details
            self.assertEqual(decoded["entry_hash"], "1a2b3c4d5e6f7081")
            self.assertEqual(decoded["identifier_string"], "1a2b3c4d5e6f7081")
            self.assertEqual(decoded["data_format"], "png")
            self.assertEqual(decoded["decode_status"], "decoded")
            self.assertTrue(decoded["decoded"])
            self.assertEqual(decoded["cache_size_class"], "256")
            self.assertEqual(decoded["cache_type_name"], "thumbcache_256.db")
            self.assertEqual(decoded["format_version_label"], "Windows 10/11")
            self.assertTrue(decoded["thumbnail_preview"]["available"])
            self.assertEqual(decoded["source_locator"]["viewer"], "embedded-media-range")
            self.assertEqual(decoded["source_locator"]["offset"], decoded["data_offset"])
            self.assertEqual(decoded["source_locator"]["length"], decoded["data_size"])
            self.assertEqual(len(decoded["row_hash"]), 64)
            self.assertIn("thumbnail-image-recovered-from-cache", decoded["risk_flags"])

            # The format does not store the source path: the row has to say so.
            self.assertFalse(decoded["source_file_path_known"])
            self.assertEqual(decoded["source_file_path_status"], "not-stored-in-thumbcache")
            self.assertFalse(decoded["thumbcache_entry_review_profile"]["source_path_recoverable"])
            self.assertIn("do not store the original file path", decoded["validation_guidance"])
            self.assertIn("System.ThumbnailCacheId", decoded["validation_guidance"])
            self.assertEqual(decoded["correlation_keys"]["windows_search_edb_property"], "System.ThumbnailCacheId")
            self.assertEqual(decoded["correlation_keys"]["thumbcache_index_file"], "thumbcache_idx.db")
            self.assertEqual(decoded["correlation_keys"]["entry_hash"], "1a2b3c4d5e6f7081")
            self.assertIn(
                "windows-search-edb-row-candidate",
                decoded["correlation_keys"]["windows_search_edb_artifact_types"],
            )
            self.assertIsNone(decoded["timestamp"])
            self.assertEqual(decoded["timestamp_absent_reason"], "thumbcache-entry-has-no-embedded-timestamp")
            self.assertFalse(decoded["commercial_grade_ready"])

            broken = entries[2].details
            self.assertEqual(broken["decode_status"], "image-decode-failed")
            self.assertNotIn("thumbnail_preview", broken)
            self.assertTrue(broken["decode_reason"])
            self.assertFalse(broken["decoded"])
            self.assertIn("thumbcache-entry-damaged", broken["risk_flags"])

            cache_file = next(record for record in records if record.artifact_type == "thumbnail-cache-file")
            summary = cache_file.details["thumbcache_entry_profile"]
            self.assertEqual(summary["entry_count"], 3)
            self.assertEqual(summary["decoded_image_count"], 2)
            self.assertEqual(summary["decode_status_counts"]["decoded"], 2)
            self.assertEqual(summary["data_format_counts"]["png"], 3)
            self.assertFalse(summary["source_path_recoverable"])
            self.assertEqual(cache_file.details["coverage_status"], "cache-entries-decoded")
            self.assertIn(
                "thumbnail-cache-source-path-correlation-required",
                cache_file.details["commercial_grade_blockers"],
            )

    def test_invalid_entry_reports_diagnostic_without_image_claim(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "thumbcache_256.db").write_bytes(build_cache_file([b"XXXX" + bytes(60)]))
            inventory, *rows = self.collect(root)
        entry = next(row for row in rows if row.artifact_type == "thumbcache-entry")
        self.assertFalse(entry.supported)
        self.assertEqual(entry.details["decode_status"], "signature-mismatch")
        self.assertFalse(entry.details["decoded"])
        self.assertNotIn("proves a thumbnail existed", entry.details["validation_guidance"])
        self.assertNotIn("recovered picture", str(entry.details["thumbcache_entry_review_profile"]))
        self.assertNotEqual(inventory.details["coverage_status"], "cache-entries-decoded")

    def test_icon_cache_entries_are_labelled_as_icon_family(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "iconcache_32.db").write_bytes(sample_cache_bytes())
            entries = [record for record in self.collect(root) if record.artifact_type == "thumbcache-entry"]
            self.assertTrue(entries)
            self.assertEqual(entries[0].details["cache_family"], "icon")
            self.assertEqual(entries[0].details["cache_type_name"], "iconcache_256.db")
            self.assertEqual(entries[0].details["parent_artifact_type"], "icon-cache-file")
            self.assertIn("icon-cache-entry", entries[0].details["risk_flags"])

    def test_extracted_images_are_never_written_to_disk(self) -> None:
        """Cache pictures stay in memory: every file opened during collection is read-only."""
        writes: list[str] = []
        real_io_open = io.open
        real_os_open = os.open
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND

        def guarded_open(file, mode="r", *args, **kwargs):
            if any(flag in str(mode) for flag in ("w", "a", "x", "+")):
                writes.append(f"{file}:{mode}")
            return real_io_open(file, mode, *args, **kwargs)

        def guarded_os_open(path, flags, *args, **kwargs):
            if flags & write_flags:
                writes.append(f"{path}:{flags}")
            return real_os_open(path, flags, *args, **kwargs)

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "thumbcache_256.db").write_bytes(sample_cache_bytes())
            before = {path: path.stat().st_size for path in sorted(root.rglob("*"))}
            with (
                mock.patch("io.open", guarded_open),
                mock.patch("builtins.open", guarded_open),
                mock.patch("os.open", guarded_os_open),
            ):
                records = self.collect(root)
            previews = [
                record.details["thumbnail_preview"]
                for record in records
                if record.artifact_type == "thumbcache-entry" and "thumbnail_preview" in record.details
            ]
            self.assertEqual(len(previews), 2)
            self.assertTrue(all(preview["available"] for preview in previews))
            self.assertTrue(all(str(preview["data_uri"]).startswith("data:image/png;base64,") for preview in previews))
            # No write-mode open anywhere: the decoded pictures exist only as inline base64 previews.
            self.assertEqual(writes, [])
            self.assertEqual({path: path.stat().st_size for path in sorted(root.rglob("*"))}, before)


if __name__ == "__main__":
    unittest.main()
