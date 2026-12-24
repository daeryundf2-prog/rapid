"""Regressions of the opus56 review: VSC compare/extract, EGG/ALZ/ISO listings, VSS catalog, evidence preflight."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import struct
import tempfile
import unittest
import uuid
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

from rapidtriage.cli import main
from rapidtriage.core import vsc
from rapidtriage.core.egg_archive import list_alz, list_egg
from rapidtriage.core.evidence import detect_fde_indicators, identify_evidence
from rapidtriage.core.extract import DEFAULT_EXTRACT_MANIFEST_NAME
from rapidtriage.core.extract_zip import verified_extract_zip
from rapidtriage.core.iso9660 import list_iso
from rapidtriage.core.vss_store import VSS_IDENTIFIER_BYTES, parse_vss_catalog

MTIME = 1_700_000_000
EGG_END = struct.pack("<I", 0x08E28222)
SECTOR = 2048


class TempCase(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()

    def put(self, path: Path, data: bytes = b"x") -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.utime(path, (MTIME, MTIME))
        return path

    def link(self, target: Path, link: Path) -> None:
        try:
            link.symlink_to(target, target_is_directory=target.is_dir())
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"cannot create a symlink here: {exc}")

    def lock(self, path: Path) -> None:
        if os.name == "nt" or os.geteuid() == 0:
            self.skipTest("needs POSIX permissions and a non-root user")
        mode = path.stat().st_mode
        path.chmod(0)
        self.addCleanup(path.chmod, mode)


class VscCompareTests(TempCase):
    def setUp(self) -> None:
        super().setUp()
        self.current = self.base / "current"
        self.snapshot = self.base / "snap1"
        self.current.mkdir()
        self.snapshot.mkdir()

    def changes(self, payload: dict) -> list[tuple[str, str]]:
        return [(row["status"], row["relative_path"]) for row in payload["comparisons"][0]["records"]]

    def test_unreadable_folder_is_not_reported_as_deleted(self) -> None:
        for root in (self.current, self.snapshot):
            self.put(root / "locked" / "a.docx")
        self.put(self.snapshot / "gone.docx")
        self.lock(self.current / "locked")
        for skip_links in (False, True):
            with self.subTest(skip_links=skip_links):
                payload = vsc.compare_vsc_snapshots(self.current, [self.snapshot], skip_links=skip_links)
                self.assertEqual(self.changes(payload), [("deleted", "gone.docx")])
                self.assertEqual(payload["summary"]["unverified"], 1)
                comparison = payload["comparisons"][0]
                self.assertEqual(comparison["unverified"][0]["reason"], "current-unreadable")
                self.assertEqual(comparison["unreadable_paths"]["current"], ["locked"])

    def test_unreadable_snapshot_folder_is_not_reported_as_added(self) -> None:
        for root in (self.current, self.snapshot):
            self.put(root / "locked" / "a.docx")
        self.lock(self.snapshot / "locked")
        payload = vsc.compare_vsc_snapshots(self.current, [self.snapshot])
        self.assertEqual((payload["summary"]["added"], payload["summary"].get("unverified")), (0, 1))

    def test_failed_hash_is_unverified_not_unchanged(self) -> None:
        self.put(self.current / "f.bin", b"AAAA")
        self.lock(self.put(self.snapshot / "f.bin", b"BBBB"))
        payload = vsc.compare_vsc_snapshots(self.current, [self.snapshot], compute_hashes=True)
        self.assertEqual(payload["summary"].get("unverified"), 1)
        self.assertEqual(payload["comparisons"][0]["unverified"][0]["reason"], "hash-failed")

    def test_counts_each_status_once_including_unchanged(self) -> None:
        for root in (self.current, self.snapshot):
            for name in ("same1", "same2"):
                self.put(root / name)
        self.put(self.current / "new")
        self.put(self.snapshot / "gone")
        self.put(self.current / "edited", b"1")
        self.put(self.snapshot / "edited", b"22")
        summary = vsc.compare_vsc_snapshots(self.current, [self.snapshot])["summary"]
        counts = {key: summary[key] for key in ("deleted", "added", "modified", "unchanged")}
        self.assertEqual(counts, {"deleted": 1, "added": 1, "modified": 1, "unchanged": 2})

    def test_links_out_of_the_snapshot_are_skipped_and_counted(self) -> None:
        self.put(self.base / "host" / "secret.txt")
        self.put(self.snapshot / "Users" / "note.txt")
        self.link(self.base / "host", self.snapshot / "Documents and Settings")
        self.link(self.snapshot / "Users", self.snapshot / "inside")
        manifest = vsc.extract_vsc_changes(self.current, [self.snapshot], self.base / "out")
        copied = sorted(row["relative_path"] for row in manifest["copied"])
        self.assertEqual(copied, ["Users/note.txt", "inside/note.txt"])
        self.assertEqual(manifest["summary"]["link_skipped_count"], 1)
        self.link(self.base / "host", self.current / "out-link")
        payload = vsc.compare_vsc_snapshots(self.current, [self.snapshot, self.snapshot])
        self.assertEqual(payload["summary"]["link_skipped_count"], 3)

    def test_link_loop_inside_the_tree_is_walked_once(self) -> None:
        self.put(self.snapshot / "a" / "one.txt")
        self.put(self.snapshot / "b" / "two.txt")
        self.link(self.snapshot, self.snapshot / "a" / "loop")
        index = vsc.build_file_index(self.snapshot, compute_hashes=False, case_sensitive=False)
        self.assertEqual(sorted(index), ["a/one.txt", "b/two.txt"])
        (self.snapshot / "a" / "loop").unlink()
        self.link(self.snapshot / "b", self.snapshot / "a" / "to_b")
        self.link(self.snapshot / "a", self.snapshot / "b" / "to_a")
        index = vsc.build_file_index(self.snapshot, compute_hashes=False, case_sensitive=False)
        self.assertEqual(sorted(index), ["a/one.txt", "a/to_b/two.txt", "b/to_a/one.txt", "b/two.txt"])

    def test_names_that_differ_only_by_case_are_each_compared_and_extracted(self) -> None:
        self.put(self.current / "Doc.txt")
        self.put(self.snapshot / "Doc.txt")
        self.put(self.snapshot / "doc.txt")
        walk = vsc.iter_regular_files

        def case_sensitive_walk(root: Path, **options: object):
            if root == self.snapshot:
                return iter([root / "Doc.txt", root / "doc.txt"])
            return walk(root, **options)

        with patch.object(vsc, "iter_regular_files", case_sensitive_walk):
            payload = vsc.compare_vsc_snapshots(self.current, [self.snapshot])
            self.assertEqual(self.changes(payload), [("deleted", "doc.txt")])
            self.assertEqual(payload["comparisons"][0]["summary"]["snapshot_file_count"], 2)
            (self.current / "Doc.txt").unlink()
            manifest = vsc.extract_vsc_changes(self.current, [self.snapshot], self.base / "out", overwrite=True)
        destinations = {row["destination_path"].casefold() for row in manifest["copied"]}
        self.assertEqual((manifest["summary"]["copied_count"], len(destinations)), (2, 2))

    def test_snapshot_inside_the_current_root_is_found_and_not_counted_as_added(self) -> None:
        nested = self.current / "VSS" / "copy1"
        self.put(self.current / "a.txt")
        for name in ("a.txt", "gone.docx"):
            self.put(nested / name)
        self.put(self.current / "System Volume Information" / "SPP" / "metadata")
        found = vsc.discover_vsc_snapshot_roots(self.current)["snapshots"]
        self.assertEqual([row["path"] for row in found if str(self.current) in row["path"]], [str(nested)])
        payload = vsc.compare_vsc_snapshots(self.current, [nested])
        self.assertEqual(self.changes(payload), [("deleted", "gone.docx"), ("added", "System Volume Information/SPP/metadata")])
        self.assertEqual(payload["current_index_excluded_snapshots"], [str(nested)])


class VscCliOutputTests(TempCase):
    def test_outputs_inside_the_evidence_are_refused(self) -> None:
        current, snapshot = self.base / "current", self.base / "snapshot"
        self.put(current / "a.txt")
        self.put(snapshot / "gone.txt")
        before = sorted(self.base.rglob("*"))
        commands = (
            ["vsc-extract", str(current), str(snapshot), "--output-dir", str(snapshot / "out")],
            ["vsc-extract", str(current), str(snapshot), "--output-dir", str(current / "out")],
            ["vsc-compare", str(current), str(snapshot), "--output", str(snapshot / "compare.json")],
            ["vsc-discover", str(current), "--output", str(current / "discover.json")],
            [
                "vsc-extract", str(current), str(snapshot),
                "--output-dir", str(self.base / "out"), "--manifest", str(snapshot / "manifest.json"),
            ],
        )
        for command in commands:
            with self.subTest(command=command), contextlib.redirect_stdout(io.StringIO()):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    main(command)
                self.assertEqual(sorted(self.base.rglob("*")), before)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["vsc-compare", str(current), str(snapshot), "--output", str(self.base / "c.json")]), 0)


def egg_extra(signature: int, data: bytes) -> bytes:
    return struct.pack("<IBH", signature, 0, len(data)) + data


def egg_file(name: str, size: int, *extras: bytes) -> bytes:
    header = struct.pack("<IIQ", 0x0A8590E3, 1, size) + egg_extra(0x0A8591AC, name.encode())
    return header + b"".join(extras) + EGG_END


def egg_block(method: int, size: int, data: bytes, crc: int, *, data_size: int | None = None) -> bytes:
    stored = len(data) if data_size is None else data_size
    return struct.pack("<IBBIII", 0x02B50C13, method, 0, size, stored, crc) + EGG_END + data


def egg_stored(data: bytes) -> bytes:
    return egg_block(0, len(data), data, zlib.crc32(data))


EGG_HEAD = struct.pack("<IHII", 0x41474745, 0x100, 1, 0) + EGG_END


def alz_file(name: bytes, size: int) -> bytes:
    head = b"BLZ\x01" + struct.pack("<HBIBB", len(name), 0x20, 0, 0x80, 0)
    return head + b"\x00\x00" + struct.pack("<IQQ", 0, size, size) + name


class ArchiveTests(TempCase):
    def egg(self, *parts: bytes) -> dict[str, object]:
        path = self.base / "a.egg"
        path.write_bytes(EGG_HEAD + b"".join(parts))
        return list_egg(path)

    def sparse(self, name: str, head: bytes, gap: int, tail: bytes) -> Path:
        path = self.base / name
        with path.open("wb") as handle:
            handle.write(head)
            handle.seek(gap, 1)
            handle.write(tail)
        if path.stat().st_blocks * 512 > 64 * 1024 * 1024:
            self.skipTest("this file system does not keep sparse files")
        return path

    @unittest.skipIf(os.name == "nt", "needs a sparse file")
    def test_members_past_four_gib_are_listed(self) -> None:
        gap = 4 * 1024**3 - 1
        egg = self.sparse(
            "big.egg",
            EGG_HEAD + egg_file("a.bin", gap) + egg_block(3, gap, b"", 0, data_size=gap),
            gap,
            egg_file("evil.exe", 3) + egg_stored(b"MZ!") + EGG_END,
        )
        listing = list_egg(egg)
        self.assertEqual([entry["name"] for entry in listing["entries"]], ["a.bin", "evil.exe"])
        self.assertEqual(listing["analysis_status"], "egg-parsed")
        alz = self.sparse("big.alz", b"ALZ\x01\0\0\0\0" + alz_file(b"a.bin", gap), gap, alz_file(b"evil.exe", 3) + b"MZ!CLZ\x01")
        listing = list_alz(alz)
        self.assertEqual([entry["name"] for entry in listing["entries"]], ["a.bin", "evil.exe"])
        self.assertEqual(listing["analysis_status"], "alz-parsed")

    def test_crc_is_not_ok_when_a_later_block_failed(self) -> None:
        listing = self.egg(egg_file("two.bin", 8), egg_stored(b"abcd"), egg_block(1, 4, b"\xff" * 4, 0), EGG_END)
        entry = listing["entries"][0]
        self.assertTrue(entry["extract_note"].startswith("decompress-failed"))
        self.assertIsNone(entry["crc_ok"])
        good = self.egg(egg_file("two.bin", 8), egg_stored(b"abcd"), egg_stored(b"efgh"), EGG_END)["entries"][0]
        self.assertEqual((good["crc_ok"], good["sha256"]), (True, hashlib.sha256(b"abcdefgh").hexdigest()))

    def test_posix_directory_is_a_directory(self) -> None:
        info = egg_extra(0x1EE922E5, struct.pack("<IIIQ", 0o40755, 0, 0, MTIME))
        self.assertTrue(self.egg(egg_file("folder", 0, info), EGG_END)["entries"][0]["is_dir"])
        info = egg_extra(0x1EE922E5, struct.pack("<IIIQ", 0o100644, 0, 0, MTIME))
        self.assertFalse(self.egg(egg_file("file", 0, info), EGG_END)["entries"][0]["is_dir"])

    def test_archive_cut_after_a_whole_member_keeps_it_and_says_partial(self) -> None:
        listing = self.egg(egg_file("a.txt", 1), egg_stored(b"a"))
        self.assertEqual([entry["name"] for entry in listing["entries"]], ["a.txt"])
        self.assertEqual(listing["analysis_status"], "egg-partial")
        path = self.base / "cut.alz"
        path.write_bytes(b"ALZ\x01\0\0\0\0" + alz_file(b"a.txt", 1) + b"a")
        listing = list_alz(path)
        self.assertEqual([entry["name"] for entry in listing["entries"]], ["a.txt"])
        self.assertEqual(listing["analysis_status"], "alz-partial")

    def test_member_cut_off_mid_data_is_named_in_the_notes(self) -> None:
        listing = self.egg(egg_file("lost.docx", 9), egg_stored(b"123456789")[:-4])
        self.assertIn("member-cut-off:lost.docx", listing["notes"])
        path = self.base / "cut.alz"
        path.write_bytes(b"ALZ\x01\0\0\0\0" + alz_file(b"lost.docx", 9) + b"123")
        self.assertIn("member-cut-off:lost.docx", list_alz(path)["notes"])


def both(value: int) -> bytes:
    return struct.pack("<I", value) + struct.pack(">I", value)


def iso_record(name: bytes, extent: int, size: int, flags: int = 0, xar: int = 0) -> bytes:
    length = (33 + len(name) + 1) // 2 * 2
    head = bytes([length, xar]) + both(extent) + both(size) + bytes([125, 1, 2, 3, 4, 5, 36, flags, 0, 0])
    return (head + struct.pack("<H", 1) + struct.pack(">H", 1) + bytes([len(name)]) + name).ljust(length, b"\x00")


class IsoTests(TempCase):
    def iso(self, *records: bytes, extra: dict[int, bytes] | None = None, root_size: int = SECTOR) -> dict[str, object]:
        image = bytearray(SECTOR * 40)
        image[16 * SECTOR : 16 * SECTOR + 6] = b"\x01CD001"
        image[16 * SECTOR + 128 : 16 * SECTOR + 130] = struct.pack("<H", SECTOR)
        image[16 * SECTOR + 156 : 16 * SECTOR + 190] = iso_record(b"\x00", 20, root_size, 2)
        image[17 * SECTOR : 17 * SECTOR + 6] = b"\xffCD001"
        for sector, data in {20: b"".join(records), **(extra or {})}.items():
            image[sector * SECTOR : sector * SECTOR + len(data)] = data
        path = self.base / "a.iso"
        path.write_bytes(image)
        return list_iso(path)

    def names(self, listing: dict[str, object]) -> list[str]:
        return [entry["name"] for entry in listing["entries"]]

    def test_multi_extent_file_is_one_entry_with_its_whole_size(self) -> None:
        listing = self.iso(
            iso_record(b"BIG.IMG;1", 25, 4096, 0x80), iso_record(b"BIG.IMG;1", 27, 4096, 0x80),
            iso_record(b"BIG.IMG;1", 29, 100), iso_record(b"Z.TXT;1", 30, 5),
        )
        self.assertEqual([(e["name"], e["uncompressed_size"]) for e in listing["entries"]], [("BIG.IMG", 8292), ("Z.TXT", 5)])
        self.assertEqual((listing["entries"][0]["extent_count"], listing["analysis_status"]), (3, "iso9660-parsed"))
        cut = self.iso(iso_record(b"BIG.IMG;1", 25, 4096, 0x80), iso_record(b"Z.TXT;1", 30, 5))
        self.assertEqual(cut["analysis_status"], "iso9660-partial")
        self.assertIn("multi-extent-file-incomplete:/", cut["notes"])

    def test_corrupt_record_is_disclosed_and_the_next_sector_is_read(self) -> None:
        first = iso_record(b"A.TXT;1", 25, 5) + b"\x05" + b"\xff" * 8
        listing = self.iso(first, extra={21: iso_record(b"EVIL.EXE;1", 26, 9)}, root_size=2 * SECTOR)
        self.assertEqual(self.names(listing), ["A.TXT", "EVIL.EXE"])
        self.assertEqual(listing["analysis_status"], "iso9660-partial")
        self.assertIn("directory-record-corrupt:/", listing["notes"])

    def test_directory_outside_the_image_makes_the_listing_partial(self) -> None:
        listing = self.iso(iso_record(b"SECRET", 5000, SECTOR, 2))
        self.assertEqual(listing["analysis_status"], "iso9660-partial")

    def test_directory_with_an_extended_attribute_record_is_read(self) -> None:
        inner = iso_record(b"\x00", 22, SECTOR, 2, 1) + iso_record(b"INNER.EXE;1", 30, 7)
        listing = self.iso(iso_record(b"SUB", 22, SECTOR, 2, 1), extra={23: inner})
        self.assertEqual(self.names(listing), ["SUB", "SUB/INNER.EXE"])


class ExtractZipTests(TempCase):
    def test_member_older_than_1980_does_not_block_the_download(self) -> None:
        folder = self.base / "case"
        member = self.put(folder / "old.txt", b"data")
        os.utime(member, (0, 0))
        entry = {"relative_path": "old.txt", "size": 4, "sha256": hashlib.sha256(b"data").hexdigest()}
        (folder / DEFAULT_EXTRACT_MANIFEST_NAME).write_text(json.dumps({"entries": [entry]}), encoding="utf-8")
        with zipfile.ZipFile(verified_extract_zip(folder, max_bytes=1 << 20)) as bundle:
            self.assertEqual(bundle.read("old.txt"), b"data")


class VssCatalogTests(unittest.TestCase):
    def catalog(self, *entries: bytes) -> bytes:
        header = VSS_IDENTIFIER_BYTES + struct.pack("<IIQQQ", 1, 2, 0, 0x10000, 0)
        return b"".join(part.ljust(128, b"\x00") for part in (header, *entries)).ljust(0x4000, b"\x00")

    def test_store_location_entry_before_its_store_entry_is_kept(self) -> None:
        store = uuid.uuid4().bytes_le
        description = struct.pack("<QQ", 2, 1 << 30) + store + struct.pack("<QQQ", 1, 0x40, 133_500_000_000_000_000)
        location = struct.pack("<QQ", 3, 0x20000) + store + struct.pack("<QQQQQQ", 0x24000, 0x28000, 0x2C000, 5, 1 << 20, 7)
        usual = parse_vss_catalog(self.catalog(description, location)).shadow_copies[0].payload()
        swapped = parse_vss_catalog(self.catalog(location, description)).shadow_copies[0].payload()
        ignored = {"catalog_entry_offset"}
        self.assertEqual({k: v for k, v in swapped.items() if k not in ignored}, {k: v for k, v in usual.items() if k not in ignored})
        self.assertEqual(swapped["store_header_offset"], 0x24000)

    def test_store_location_without_a_store_entry_is_counted(self) -> None:
        location = struct.pack("<QQ", 3, 0x20000) + uuid.uuid4().bytes_le
        self.assertEqual(parse_vss_catalog(self.catalog(location)).summary().get("unmatched_store_location_count"), 1)


class EvidencePreflightTests(TempCase):
    def container(self, size: int, manifest_sha256: str | None = None, encoding: str = "utf-8") -> dict[str, object]:
        path = self.base / "case.ad1"
        with path.open("wb") as handle:
            handle.write(b"ADSEGMENTEDFILE")
            handle.truncate(size)
        with path.open("rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
        manifest = {
            "vendor_tool": "도구", "vendor_tool_version": "8", "export_root_sha256": "0" * 64,
            "source_sha256": manifest_sha256 or digest, "files": [{"path": "a", "sha256": "1" * 64}],
        }
        sidecar = self.base / "case.ad1.export-manifest.json"
        sidecar.write_bytes(json.dumps(manifest, ensure_ascii=False).encode(encoding))
        return identify_evidence(path).verified_export_manifest_profile

    def test_hash_that_was_not_computed_is_not_a_mismatch(self) -> None:
        with patch("rapidtriage.core.e01.DIRECT_IMAGE_HASH_LIMIT_BYTES", 1024), patch(
            "rapidtriage.core.e01.describe_source_integrity.__kwdefaults__", {"max_hash_bytes": 1024}
        ):
            large = self.container(4096)
        self.assertIsNone(large["source_hash_matches_manifest"])
        self.assertEqual(large["source_hash_comparison"], "not-compared-source-hash-not-computed")
        self.assertFalse([text for text in large["warnings"] if "does not match" in text])
        self.assertTrue([text for text in large["warnings"] if "not compared" in text])
        self.assertIs(self.container(4096)["source_hash_matches_manifest"], True)
        wrong = self.container(4096, "a" * 64)
        self.assertIs(wrong["source_hash_matches_manifest"], False)
        self.assertTrue([text for text in wrong["warnings"] if "does not match" in text])

    def test_manifest_with_a_byte_order_mark_is_read(self) -> None:
        for encoding in ("utf-8-sig", "utf-16"):
            with self.subTest(encoding=encoding):
                self.assertEqual(self.container(64, encoding=encoding)["validation_status"], "manifest-linked")
        path = self.base / "case.ad1"
        (self.base / "case.ad1.export-manifest.json").write_bytes(b"\xff\xfe\x00")
        self.assertEqual(identify_evidence(path).verified_export_manifest_profile["parse_status"], "failed")

    def disk(self, name: str, *, volume: bytes, size: int = 40 * 1024 * 1024) -> Path:
        start = 16 * 1024 * 1024
        path = self.base / name
        with path.open("wb") as handle:
            handle.seek(446)
            handle.write(struct.pack("<B3sB3sII", 0, b"", 7, b"", start // 512, 8 * 1024 * 1024 // 512))
            handle.seek(510)
            handle.write(b"\x55\xaa")
            if size > start:
                handle.seek(start)
                handle.write(volume)
            handle.truncate(size)
        return path

    def test_encrypted_partition_past_the_scanned_prefix_is_found(self) -> None:
        for volume, product, position in ((b"\xeb\x58\x90-FVE-FS-", "BitLocker", 3), (b"LUKS\xba\xbe", "LUKS", 0)):
            with self.subTest(product=product):
                profile = detect_fde_indicators(self.disk("disk.raw", volume=volume))
                self.assertEqual(profile["status"], "indicator-found")
                self.assertEqual(
                    [(row["product_hint"], row["offset"]) for row in profile["indicators"]],
                    [(product, 16 * 1024 * 1024 + position)],
                )

    def test_partial_scan_says_so(self) -> None:
        result = identify_evidence(self.disk("disk.raw", volume=b"\xeb\x52\x90NTFS    "))
        workflow = result.recovery_unlock_profile["fde_unlock_workflow"]
        self.assertEqual((workflow["status"], workflow["scan_coverage"]), ("partial-scan", "prefix-and-partition-starts"))
        self.assertTrue([text for text in result.warnings if "Encryption scan read only the first" in text])
        segment = detect_fde_indicators(self.disk("disk.001", volume=b"", size=8 * 1024 * 1024))
        self.assertEqual(segment["partition_scan"]["unread_partition_offsets"], [16 * 1024 * 1024])
        small = self.put(self.base / "small.raw", b"\x00" * 4096)
        self.assertEqual(detect_fde_indicators(small)["status"], "completed")
        self.assertFalse([text for text in identify_evidence(small).warnings if "Encryption scan" in text])

    def test_container_scan_says_the_volume_was_not_read(self) -> None:
        for name in ("disk.vmdk", "disk.vhdx", "disk.qcow2", "disk.vdi", "disk.E01"):
            with self.subTest(name=name):
                result = identify_evidence(self.put(self.base / name, b"\x00" * 4096))
                workflow = result.recovery_unlock_profile["fde_unlock_workflow"]
                self.assertEqual(workflow.get("scan_coverage"), "container-bytes-only")
                self.assertTrue([text for text in result.warnings if "not the volume inside it" in text])

    def test_snapshot_names_above_the_evidence_root_are_not_candidates(self) -> None:
        root = self.base / "snapshot_case" / "vss" / "C"
        self.put(root / "memo.txt")
        workflow = identify_evidence(root).recovery_unlock_profile["snapshot_workflow"]
        self.assertEqual((workflow["status"], workflow["candidate_count"]), ("not-detected", 0))

    def test_candidate_cap_is_not_described_as_the_entry_budget(self) -> None:
        for index in range(51):
            (self.base / f"snapshot-{index:03d}").mkdir()
        text = " ".join(text for text in identify_evidence(self.base).warnings if "Snapshot scan stopped" in text)
        self.assertIn("50 candidates", text)
        self.assertNotIn("entry limit", text)


if __name__ == "__main__":
    unittest.main()
