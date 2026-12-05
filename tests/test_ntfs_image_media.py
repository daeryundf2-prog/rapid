"""Selective reads and allocated-file listing on a generated, unpartitioned NTFS volume."""

from __future__ import annotations

import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.core.e01_extract_engine import load_extract_extension
from rapidtriage.core.files import iter_evidence_paths
from rapidtriage.core.run.incremental_indexing import build_run_input_fingerprint
from tests.ntfs_volume_gen import (
    CLUSTER,
    NS_DOS,
    NS_POSIX,
    NS_WIN32,
    Link,
    VolumeBuilder,
    file_name_value,
    file_ref,
    mft_record,
    nonresident_attr,
    resident_attr,
)


class NtfsImageMediaTests(unittest.TestCase):
    long_name = "quarterly-observations-" + "0123456789" * 4 + "-資料.txt"
    resident = b"synthetic default stream\n"
    fragmented = random.Random(46).randbytes(12 * CLUSTER + 29)
    sparse = b"A" * CLUSTER + bytes(CLUSTER) + b"Z" * CLUSTER
    compressed = b"expanded fixture line\n" * 3200

    @classmethod
    def setUpClass(cls) -> None:
        cls.engine, problem = load_extract_extension()
        if cls.engine is None:
            if os.environ.get("RAPIDTRIAGE_REQUIRE_RUST_E01_EXTRACT") == "1":
                raise AssertionError(problem)
            raise unittest.SkipTest(problem)

        temp = tempfile.TemporaryDirectory(dir=Path(__file__).resolve().parents[1])
        cls.addClassCleanup(temp.cleanup)
        cls.tree = Path(temp.name) / "reference"
        (cls.tree / "samples").mkdir(parents=True)
        (cls.tree / "links").mkdir()
        reference = {
            cls.long_name: cls.resident,
            "fragments.bin": cls.fragmented,
            "extents.bin": cls.fragmented[::-1],
            "holes.bin": cls.sparse,
            "packed.log": cls.compressed,
        }
        for name, payload in reference.items():
            (cls.tree / "samples" / name).write_bytes(payload)
        os.link(cls.tree / "samples" / cls.long_name, cls.tree / "links" / "second.txt")

        volume = VolumeBuilder(seed=17)
        # WHY: Separate the NTFS boot and MFT offsets so one metadata-cache block cannot cover both.
        volume.alloc(512)
        samples = volume.add_dir(volume.root, "samples")
        links = volume.add_dir(volume.root, "links")
        volume.add_file(
            samples, cls.long_name, cls.resident, ads={"detail": b"named stream"},
            dos_name="QUARTE~1.TXT", links=[Link(links, "second.txt")],
        )
        volume.add_file(samples, "fragments.bin", cls.fragmented, layout="backward")
        volume.add_file(samples, "extents.bin", cls.fragmented[::-1], layout="attrlist")
        volume.add_file(samples, "holes.bin", cls.sparse, layout="sparse")
        volume.add_file(samples, "packed.log", cls.compressed, layout="compressed")
        retired = volume.add_file(samples, "retired.txt", b"deleted fixture", deleted=True)
        volume.stale_index.append((retired, Link(samples, "retired.txt")))
        junction = volume.add_dir(volume.root, "junction")
        volume.entries[junction].layout = "junction"
        volume.add_file(junction, "hidden.txt", b"outside the walk")
        cls.image = Path(temp.name) / "volume.raw"
        cls.image.write_bytes(volume.build_volume())

    def test_allocated_file_listing_matches_evidence_walk(self) -> None:
        expected = [p.relative_to(self.tree).as_posix() for p in iter_evidence_paths(self.tree) if p.is_file()]
        paths, _ = self.engine.list_ntfs_image(self.image)
        self.assertCountEqual(paths, expected)

    def test_padded_capture_never_reads_past_declared_volume(self) -> None:
        volume = self.image.read_bytes()
        sector_bytes = struct.unpack_from("<H", volume, 0x0B)[0]
        volume_end = sector_bytes * struct.unpack_from("<Q", volume, 0x28)[0]
        with tempfile.TemporaryDirectory(dir=self.tree.parent) as temp:
            image = Path(temp) / "padded.raw"
            image.write_bytes(volume + bytes(2 * 1024 * 1024))
            index, index_reads = self.engine.open_ntfs_image(image)
            data, data_reads = index.read_file("samples/fragments.bin", 0, len(self.fragmented))
        self.assertEqual(data, self.fragmented)
        self.assertLessEqual(max(offset + length for offset, length in index_reads + data_reads), volume_end)

    def test_index_metadata_matches_fingerprint_fields(self) -> None:
        with tempfile.TemporaryDirectory(dir=self.tree.parent) as temp:
            root = Path(temp) / "reference"
            root.mkdir()
            sub = root / "samples"
            sub.mkdir()
            volume = VolumeBuilder()
            folder = volume.add_dir(volume.root, sub.name)
            for name, payload, options in (
                ("empty.txt", b"", {}),
                ("leaf-資料.txt", self.resident, {
                    "dos_name": "LEAF~1.TXT", "ads": {"extra": b"named stream"},
                    "links": [Link(volume.root, "other-name.txt")],
                }),
                ("split.bin", self.fragmented, {"layout": "attrlist"}),
                ("sparse.bin", self.sparse, {"layout": "sparse"}),
                ("compressed.bin", self.compressed, {"layout": "compressed"}),
            ):
                number = volume.add_file(folder, name, payload, **options)
                path = sub / name
                path.write_bytes(payload)
                ticks = volume.entries[number].times[1]
                mtime_ns = (ticks - 116_444_736_000_000_000) * 100
                os.utime(path, ns=(mtime_ns, mtime_ns))
            os.link(sub / "leaf-資料.txt", root / "other-name.txt")
            volume.add_file(folder, "deleted.bin", b"deleted", deleted=True)
            # WHY: Stale NTFS filename size and mtime distinguish hard-link metadata sourced from
            # the filename attribute from the current values in STANDARD_INFORMATION.
            def stale_name_size(*args, **kwargs):
                return file_name_value(*args, **{**kwargs, "size": 123})

            image = Path(temp) / "metadata.raw"
            with patch("tests.ntfs_volume_gen.file_name_value", side_effect=stale_name_size):
                image.write_bytes(volume.build_volume())

            fingerprint = build_run_input_fingerprint(root)
            expected = [
                (row["relative_path"], row["size_bytes"], row["mtime_ns"])
                for row in fingerprint["files"]
            ]
            self.assertEqual(len(expected), 6)
            index, _ = self.engine.open_ntfs_image(image)
            self.assertCountEqual(index.list_metadata(), expected)

    def test_both_hard_link_paths_read_the_resident_default_stream(self) -> None:
        for name in (f"samples/{self.long_name}", "links/second.txt"):
            with self.subTest(name=name):
                data, _ = self.engine.read_ntfs_image(self.image, name, 0, len(self.resident))
                self.assertEqual(data, self.resident)

    def test_data_bearing_reparse_files_are_listed_with_their_tags(self) -> None:
        volume = VolumeBuilder(seed=5)
        folder = volume.add_dir(volume.root, "samples")
        volume.add_file(folder, "plain.txt", b"plain")
        tags = {"wof.dll": 0x80000017, "cloud.docx": 0x9000601A, "dedup.bin": 0x80000013}
        records = {
            volume.add_file(folder, name, name.encode()): tag
            for name, tag in {**tags, "surrogate": 0xA000000C, "unknown": 0}.items()
        }
        # WHY: A nonresident NTFS reparse buffer checks that provider tags are read outside the MFT record too.
        cloud_buffer = struct.pack("<IHH", tags["cloud.docx"], 16, 0) + bytes(16)
        runs = [(volume.alloc(1), 1)]
        volume.write_runs(runs, cloud_buffer)

        def tagged_record(number, attrs, **options):
            if number in records:
                tag = records[number]
                if tag == tags["cloud.docx"]:
                    attr = nonresident_attr(0xC0, runs, len(cloud_buffer), instance=12)
                else:
                    value = struct.pack("<IHH", tag, 16, 0) + bytes(16)
                    attr = resident_attr(0xC0, value, instance=12)
                attrs = [*attrs, attr]
            return mft_record(number, attrs, **options)

        image = self.image.with_name("reparse.raw")
        with patch("tests.ntfs_volume_gen.mft_record", side_effect=tagged_record):
            image.write_bytes(volume.build_volume())
        self.addCleanup(image.unlink)
        expected_tags = {f"samples/{name}": tag for name, tag in tags.items()}
        expected_files = sorted([*expected_tags, "samples/plain.txt"])
        files, _ = self.engine.list_ntfs_image(image)
        self.assertEqual(files, expected_files)
        index, _ = self.engine.open_ntfs_image(image)
        self.assertEqual([path for path, _, _ in index.list_metadata()], expected_files)
        self.assertEqual(dict(index.list_reparse_tags()), expected_tags)
        for path, tag in expected_tags.items():
            with self.subTest(path=path), self.assertRaisesRegex(RuntimeError, f"0x{tag:08x}"):
                index.read_file(path, 0, 8)

    def test_resident_data_at_the_end_of_a_record_is_read_through_both_names(self) -> None:
        volume = VolumeBuilder()
        long_name = "a" * 240
        other_name = "b" * 68
        payload = b"content"
        volume.add_file(volume.root, long_name, payload, links=[Link(volume.root, other_name)])
        image = self.image.with_name("long-links.raw")
        image.write_bytes(volume.build_volume())
        self.addCleanup(image.unlink)
        for name in (long_name, other_name):
            with self.subTest(name=name):
                data, _ = self.engine.read_ntfs_image(image, name, 0, len(payload))
                self.assertEqual(data, payload)

    def test_compressed_final_cluster_reads_at_eof(self) -> None:
        volume = VolumeBuilder()
        files = {
            "one.bin": b"x" * CLUSTER,
            "seventeen.bin": b"a" * (16 * CLUSTER) + b"x" * CLUSTER,
        }
        for name, payload in files.items():
            volume.add_file(volume.root, name, payload, layout="compressed")
        image = self.image.with_name("compressed-tail.raw")
        image.write_bytes(volume.build_volume())
        self.addCleanup(image.unlink)
        for name, payload in files.items():
            tail = len(payload) - CLUSTER
            for start, length in ((0, len(payload)), (max(0, tail - 7), 29), (len(payload) - 7, 29)):
                with self.subTest(name=name, offset=start, length=length):
                    data, _ = self.engine.read_ntfs_image(image, name, start, length)
                    self.assertEqual(data, payload[start:start + length])

    def test_nonresident_reads_match_known_bytes(self) -> None:
        for name, expected in (
            ("fragments.bin", self.fragmented),
            ("extents.bin", self.fragmented[::-1]),
            ("holes.bin", self.sparse),
            ("packed.log", self.compressed),
        ):
            with self.subTest(name=name):
                data, _ = self.engine.read_ntfs_image(self.image, "samples/" + name, 0, len(expected))
                self.assertEqual(data, expected)

    def test_unaligned_ranges_and_end_of_stream(self) -> None:
        end = len(self.fragmented)
        for offset, length in ((CLUSTER - 7, CLUSTER + 30), (end - 3, 19), (end, 7), (end + 5, 7), (8, 0)):
            with self.subTest(offset=offset, length=length):
                data, _ = self.engine.read_ntfs_image(self.image, "samples/fragments.bin", offset, length)
                self.assertEqual(data, self.fragmented[offset:offset + length])

    def test_only_allocated_ordinary_file_paths_can_be_selected(self) -> None:
        for name in (
            "samples/retired.txt", f"samples/{self.long_name}:detail",
            "samples/QUARTE~1.TXT", "junction/hidden.txt", "$MFT",
        ):
            with self.subTest(name=name), self.assertRaises((ValueError, OSError, RuntimeError)):
                self.engine.read_ntfs_image(self.image, name, 0, 8)

    def test_reads_over_the_per_request_limit_are_rejected(self) -> None:
        with self.assertRaises((ValueError, OSError, RuntimeError)):
            self.engine.read_ntfs_image(self.image, "links/second.txt", 0, 8 * 1024 * 1024 + 1)

    def test_damaged_allocated_records_prevent_a_complete_listing(self) -> None:
        damaged = VolumeBuilder()
        record = damaged.add_file(damaged.root, "damaged.txt", b"fixture")
        damaged.broken_fixup.add(record)
        image = self.image.with_name("damaged.raw")
        image.write_bytes(damaged.build_volume())
        self.addCleanup(image.unlink)
        with self.assertRaises((ValueError, OSError, RuntimeError)):
            self.engine.list_ntfs_image(image)

    def test_uninitialized_bytes_read_as_zero(self) -> None:
        volume = VolumeBuilder()
        on_disk = b"P" * (CLUSTER + 53)
        initialized = CLUSTER - 2
        volume.add_file(volume.root, "partial.bin", on_disk, layout="contiguous")

        def with_initialized_size(kind, runs, size, **options):
            attr = bytearray(nonresident_attr(kind, runs, size, **options))
            if kind == 0x80 and size == len(on_disk):
                struct.pack_into("<Q", attr, 0x38, initialized)
            return bytes(attr)

        image = self.image.with_name("partial.raw")
        with patch("tests.ntfs_volume_gen.nonresident_attr", side_effect=with_initialized_size):
            image.write_bytes(volume.build_volume())
        self.addCleanup(image.unlink)
        data, _ = self.engine.read_ntfs_image(image, "partial.bin", initialized - 5, 27)
        self.assertEqual(data, b"P" * 5 + bytes(22))

    def test_attribute_list_must_identify_the_correct_data_extent(self) -> None:
        volume = VolumeBuilder()
        volume.add_file(volume.root, "split.bin", self.fragmented, layout="attrlist")

        def with_stale_instance(kind, value, **options):
            if kind == 0x20:
                value = bytearray(value)
                for position in range(0, len(value), 0x20):
                    if struct.unpack_from("<I", value, position)[0] == 0x80:
                        struct.pack_into("<H", value, position + 24, 0x1234)
            return resident_attr(kind, value, **options)

        image = self.image.with_name("stale-extent.raw")
        with patch("tests.ntfs_volume_gen.resident_attr", side_effect=with_stale_instance):
            image.write_bytes(volume.build_volume())
        self.addCleanup(image.unlink)
        with self.assertRaisesRegex(RuntimeError, "extent not found"):
            self.engine.read_ntfs_image(image, "split.bin", 0, 1)

    def test_encrypted_volume_signature_has_an_audited_error(self) -> None:
        sector = bytearray(512)
        sector[3:11] = b"-FVE-FS-"
        image = self.image.with_name("encrypted-signature.raw")
        image.write_bytes(sector)
        self.addCleanup(image.unlink)
        with self.assertRaisesRegex(RuntimeError, "bitlocker-encrypted") as caught:
            self.engine.list_ntfs_image(image)
        self.assertTrue(any(start <= 3 and start + count >= 11 for start, count in caught.exception.image_byte_ranges))

    def test_image_audit_covers_physical_reads(self) -> None:
        image = self.image.read_bytes()
        _, listing_ranges = self.engine.list_ntfs_image(self.image)
        length = 37
        offset = 3 * CLUSTER + 19
        data, file_ranges = self.engine.read_ntfs_image(self.image, "samples/fragments.bin", offset, length)
        expected = self.fragmented[offset:offset + length]
        self.assertEqual(data, expected)
        physical = image.index(expected)
        self.assertEqual(image.count(expected), 1)
        self.assertTrue(any(start <= physical and start + count >= physical + length for start, count in file_ranges))
        for ranges in (listing_ranges, file_ranges):
            self.assertTrue(any(start == 0 and count >= 512 for start, count in ranges))
            previous_end = -1
            for start, count in ranges:
                self.assertGreater(start, previous_end)
                self.assertGreater(count, 0)
                previous_end = start + count
                self.assertLessEqual(previous_end, len(image))
                self.assertFalse(start <= 1536 * 1024 < previous_end)  # WHY: This byte is in an unread gap.

    def test_list_and_read_leave_image_bytes_intact(self) -> None:
        original = hashlib.sha256(self.image.read_bytes()).digest()
        self.engine.list_ntfs_image(self.image)
        self.engine.read_ntfs_image(self.image, "samples/packed.log", 501, 37)
        self.assertEqual(hashlib.sha256(self.image.read_bytes()).digest(), original)

    @unittest.skipUnless(os.name == "nt", "Windows path syntax")
    def test_device_names_are_rejected_before_opening(self) -> None:
        for name in (r"\\.\synthetic-image-only", r"\\?\GLOBALROOT\synthetic-image-only"):
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "regular image path"):
                self.engine.list_ntfs_image(name)

    @unittest.skipUnless(os.name == "posix", "POSIX symbolic link")
    def test_image_symlinks_are_rejected(self) -> None:
        alias = self.image.with_name("symlink.raw")
        alias.symlink_to(self.image)
        self.addCleanup(alias.unlink)
        with self.assertRaisesRegex(RuntimeError, "regular offline NTFS"):
            self.engine.list_ntfs_image(alias)

    def inspect_image(self, *arguments: str) -> tuple[int, dict]:
        script = Path(__file__).resolve().parents[1] / "scripts" / "inspect-ntfs-image.py"
        run = subprocess.run(
            [sys.executable, str(script), str(self.image), *arguments],
            capture_output=True, text=True, check=False,
        )
        self.assertTrue(run.stdout, run.stderr)
        return run.returncode, json.loads(run.stdout)

    def test_cli_listing_reports_image_and_read_ranges(self) -> None:
        code, row = self.inspect_image()
        files, ranges = self.engine.list_ntfs_image(self.image)
        self.assertEqual((code, row["status"], row["reason"]), (0, "ok", "listing"))
        self.assertEqual(row["image"], str(self.image))
        self.assertEqual(row["files"], files)
        self.assertEqual(row["image_byte_ranges"], [list(pair) for pair in ranges])

    def test_many_queries_use_the_open_index(self) -> None:
        volume = VolumeBuilder()
        files = {f"file-{n:02}.txt": bytes([n]) * 40 for n in range(48)}
        folder = volume.add_dir(volume.root, "indexed")
        for name, payload in files.items():
            volume.add_file(folder, name, payload)
        # WHY: Separate the MFT extents so a fresh NTFS scan reads the unaligned middle
        # even when the lookup's target record is already cached.
        volume.next_record += 4096
        image = self.image.with_name("indexed.raw")
        image.write_bytes(volume.build_volume())
        self.addCleanup(image.unlink)
        index, build_ranges = self.engine.open_ntfs_image(image)
        self.assertGreater(sum(size for _, size in build_ranges), 4 << 20)
        self.assertEqual(index.list_files(), [f"indexed/{name}" for name in files])
        for offset in (0, 5, 17):
            for name, payload in files.items():
                data, ranges = index.read_file(f"indexed/{name}", offset, 9)
                self.assertEqual(data, payload[offset:offset + 9])
                self.assertFalse(ranges, "resident records in the cached first MFT block need no physical reads")
        with self.assertRaisesRegex(RuntimeError, "absent") as missing:
            index.read_file("indexed/missing.txt", 0, 1)
        self.assertEqual(missing.exception.image_byte_ranges, [])

    def test_cli_batch_records_index_and_each_query_including_failures(self) -> None:
        target = "samples/fragments.bin"
        code, row = self.inspect_image(
            "--query", target, "7", "33", "--query", "absent", "0", "2",
            "--query", "links/second.txt", "3", "4",
        )
        self.assertNotEqual(code, 0)
        self.assertEqual((row["reason"], row["status"]), ("indexed-queries", "error"))
        self.assertTrue(row["index_byte_ranges"])
        first, missing, last = row["queries"]
        self.assertEqual(first["sha256"], hashlib.sha256(self.fragmented[7:40]).hexdigest())
        self.assertTrue(first["image_byte_ranges"])
        self.assertEqual((missing["status"], missing["image_byte_ranges"]), ("error", []))
        self.assertEqual(last["sha256"], hashlib.sha256(self.resident[3:7]).hexdigest())

    def test_cli_reports_the_selected_file_range_digest(self) -> None:
        target = "samples/fragments.bin"
        code, row = self.inspect_image("--file", target, "--offset", "7", "--length", "33")
        self.assertEqual((code, row["status"], row["reason"]), (0, "ok", "selected-file"))
        self.assertEqual((row["file"], row["file_offset"], row["requested_length"]), (target, 7, 33))
        self.assertEqual(row["bytes_read"], 33)
        self.assertEqual(row["sha256"], hashlib.sha256(self.fragmented[7:40]).hexdigest())
        self.assertTrue(row["image_byte_ranges"])

    def test_cli_reports_a_failed_lookup(self) -> None:
        code, row = self.inspect_image("--file", "absent", "--length", "2")
        self.assertNotEqual(code, 0)
        self.assertEqual((row["status"], row["reason"], row["file"]), ("error", "selected-file", "absent"))
        self.assertTrue(row["error"])
        self.assertTrue(any(start == 0 and count >= 512 for start, count in row["image_byte_ranges"]))
        self.assertNotIn("sha256", row)

    def test_unrepresentable_names_have_distinct_queryable_paths(self) -> None:
        volume = VolumeBuilder()
        folder = volume.add_dir(volume.root, "d:r")
        names = {
            ":": "~ntfs~3a",
            "~ntfs~3a": "~ntfs~7e6e7466737e3361",
            "a\\b": "~ntfs~615c62",
            "a\0b": "~ntfs~610062",
            "a/b": "~ntfs~612f62",
            "..": "~ntfs~2e2e",
        }
        expected = {}
        for name, listed in names.items():
            payload = name.encode()
            volume.add_file(folder, name, payload, namespace=NS_POSIX)
            expected[f"~ntfs~643a72/{listed}"] = payload

        image = self.image.with_name("unrepresentable.raw")
        image.write_bytes(volume.build_volume())
        self.addCleanup(image.unlink)
        index, _ = self.engine.open_ntfs_image(image)
        self.assertEqual(index.list_files(), sorted(expected))
        self.assertEqual({p: size for p, size, _ in index.list_metadata()}, {p: len(v) for p, v in expected.items()})
        for path, payload in expected.items():
            with self.subTest(path=path):
                data, _ = index.read_file(path, 0, len(payload))
                self.assertEqual(data, payload)

    def test_unpaired_surrogate_name_has_a_queryable_escaped_path(self) -> None:
        # WHY: NTFS FILE_NAME accepts an unpaired UTF-16 surrogate; its raw UTF-16LE bytes keep a
        # distinct reversible path, and the other evidence files stay readable.
        odd = "odd\udc80.txt"
        listed = "~ntfs~utf16le-" + odd.encode("utf-16-le", "surrogatepass").hex()
        volume = VolumeBuilder()
        docs = volume.add_dir(volume.root, "docs")
        volume.add_file(docs, "normal.txt", b"normal evidence")
        volume.add_file(volume.root, odd, b"odd name")
        volume.add_file(volume.root, listed, b"literal escape spelling")
        image = self.image.with_name("surrogate.raw")
        image.write_bytes(volume.build_volume())
        self.addCleanup(image.unlink)
        expected = {
            "docs/normal.txt": b"normal evidence",
            listed: b"odd name",
            "~ntfs~" + listed.encode().hex(): b"literal escape spelling",
        }
        paths, _ = self.engine.list_ntfs_image(image)
        self.assertEqual(sorted(paths), sorted(expected))
        self.assertEqual(self.engine.read_ntfs_image(image, "docs/normal.txt", 0, 64)[0], b"normal evidence")
        index, _ = self.engine.open_ntfs_image(image)
        self.assertEqual({p: size for p, size, _ in index.list_metadata()}, {p: len(v) for p, v in expected.items()})
        for path, payload in expected.items():
            with self.subTest(path=path):
                self.assertEqual(index.read_file(path, 0, 64)[0], payload)

    def test_unresolved_unnamed_stream_size_is_not_reported_as_zero(self) -> None:
        # WHY: A base record whose only unnamed DATA extent starts past VCN 0 has no logical EOF;
        # the metadata listing must refuse it like the read path instead of reporting 0 bytes.
        volume = VolumeBuilder(seed=8)
        payload = b"Q" * (3 * CLUSTER)
        volume.add_file(volume.root, "orphan-extent.bin", payload, layout="contiguous")
        volume.add_file(volume.root, "ok.bin", b"fine")
        original = nonresident_attr

        def shifted(kind, runs, size, **kwargs):
            if kind == 0x80 and size == len(payload) and not kwargs.get("name"):
                kwargs["lowest_vcn"] = 5
            return original(kind, runs, size, **kwargs)

        image = self.image.with_name("nonleading-extent.raw")
        with patch("tests.ntfs_volume_gen.nonresident_attr", side_effect=shifted):
            image.write_bytes(volume.build_volume())
        self.addCleanup(image.unlink)
        index, _ = self.engine.open_ntfs_image(image)
        self.assertEqual(index.list_files(), ["ok.bin", "orphan-extent.bin"])
        with self.assertRaisesRegex(RuntimeError, "unresolved unnamed stream size: orphan-extent.bin"):
            index.list_metadata()
        with self.assertRaises(RuntimeError):
            index.read_file("orphan-extent.bin", 0, 8)
        self.assertEqual(index.read_file("ok.bin", 0, 8)[0], b"fine")

    def test_dos_names_only_when_no_long_name_in_base_or_extensions(self) -> None:
        volume = VolumeBuilder()
        volume.add_file(volume.root, "ONLYDOS.TXT", b"dos only", namespace=NS_DOS)
        base = volume.add_file(volume.root, "ALIAS~1.TXT", b"extended", namespace=NS_DOS)
        extension = volume.new_record()
        value = file_name_value(file_ref(volume.root), "Long name.txt", NS_WIN32, volume.entries[base].times)
        volume.extra_records[extension] = mft_record(
            extension, [resident_attr(0x30, value, instance=1)], flags=1, base=file_ref(base)
        )
        image = self.image.with_name("dos-names.raw")
        image.write_bytes(volume.build_volume())
        self.addCleanup(image.unlink)
        index, _ = self.engine.open_ntfs_image(image)
        self.assertEqual(index.list_files(), ["Long name.txt", "ONLYDOS.TXT"])
        self.assertEqual(index.read_file("ONLYDOS.TXT", 0, 8)[0], b"dos only")
        self.assertEqual(index.read_file("Long name.txt", 0, 8)[0], b"extended")
