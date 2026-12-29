"""``Zone.Identifier`` and other named streams the built-in extraction recovers from an NTFS image."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.cli import main
from rapidtriage.core.e01_native import EwfSectorReader, RawMediaHandle
from rapidtriage.core.e01_native.ntfs_named_streams import recover_named_streams
from rapidtriage.core.e01_native.ntfs_streams import NtfsMetadataStreams
from tests import ntfs_volume_gen as gen

ZONE = b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://download.example.test/setup.exe\r\n"


class NamedStreamTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name).resolve()
        builder = gen.VolumeBuilder(5)
        downloads = builder.makedirs("Users", "kim", "Downloads")
        builder.add_file(downloads, "설치.exe", b"MZ", ads={"Zone.Identifier": ZONE, "긴스트림": b"x" * 9000}, dos_name="AAAA~1.EXE")
        builder.add_file(downloads, "지운파일.exe", b"MZ", ads={"Zone.Identifier": ZONE}, deleted=True)
        self.image = self.base / "disk.dd"
        gen.build_disk_image(self.image, bulk_files=5, bulk_dirs=1, builder=builder)

    def recover(self, **limits: int) -> dict[str, object]:
        handle = RawMediaHandle(self.image)
        self.addCleanup(handle.close)
        volume = NtfsMetadataStreams(EwfSectorReader(handle, base=gen.PARTITION_SECTOR * gen.SECTOR))
        return recover_named_streams(volume, self.base / "stage", **limits)

    def mine(self, payload: dict[str, object]) -> dict[str, dict[str, object]]:
        rows = [row for row in payload["streams"] if str(row["host_relative_path"]).startswith("Users/kim/Downloads/설치")]
        return {str(row["stream_name"]): row for row in rows}

    def test_reused_attribute_numbers_do_not_share_output_paths(self) -> None:
        from rapidtriage.core.e01_native import ntfs_named_streams

        listing = ntfs_named_streams._named_streams

        def reused(*args, **kwargs):
            for inode, name, _ in listing(*args, **kwargs):
                yield inode, name, 0

        with mock.patch.object(ntfs_named_streams, "_named_streams", reused):
            rows = self.mine(self.recover())
        self.assertNotEqual(rows["Zone.Identifier"]["recovered_path"], rows["긴스트림"]["recovered_path"])
        self.assertEqual(Path(rows["Zone.Identifier"]["recovered_path"]).read_bytes(), ZONE)
        self.assertEqual(Path(rows["긴스트림"]["recovered_path"]).read_bytes(), b"x" * 9000)

    def test_streams_keep_their_long_path_and_bytes(self) -> None:
        rows = self.mine(self.recover())
        self.assertEqual(set(rows), {"Zone.Identifier", "긴스트림"})
        self.assertEqual({row["host_relative_path"] for row in rows.values()}, {"Users/kim/Downloads/설치.exe"})
        self.assertEqual(Path(rows["Zone.Identifier"]["recovered_path"]).read_bytes(), ZONE)
        self.assertEqual(Path(rows["긴스트림"]["recovered_path"]).read_bytes(), b"x" * 9000)

    def test_a_cut_stream_keeps_its_readable_part_and_an_unusual_name_its_file(self) -> None:
        """[MS-FSCC] 2.1: NTFS does not check the UTF-16 units of a name, so an unpaired surrogate is a valid one."""
        builder = gen.VolumeBuilder(5)
        content = b"0123456789abcdef" * 2048
        host = builder.add_file(builder.root, "host.txt", b"text", ads={"late": content, "aQb": b"odd name"})
        volume = builder.build_volume().replace("aQb".encode("utf-16-le"), "a\ud800b".encode("utf-16-le", "surrogatepass"))
        start = volume.index(content[:4096])

        class Unreadable(io.BytesIO):
            def read(self, size: int = -1) -> bytes:
                left = start + 9_000 - self.tell()
                return super().read(min(size, max(left, 0)) if self.tell() < start + len(content) and left < size else size)

        payload = recover_named_streams(NtfsMetadataStreams(Unreadable(volume)), self.base / "stage")
        rows = {row["stream_name"]: row for row in payload["streams"] if row["inode"] == host}
        self.assertEqual((rows["late"]["status"], rows["late"]["listing_size"]), ("size-mismatch", len(content)))
        self.assertEqual(Path(rows["late"]["recovered_path"]).read_bytes(), content[:9_000])
        self.assertEqual((payload["size_mismatch_count"], payload["read_failed_count"]), (1, 0))
        self.assertEqual(Path(rows["a%ud800b"]["recovered_path"]).read_bytes(), b"odd name")

    def test_limits_are_disclosed_and_zone_identifier_comes_first(self) -> None:
        payload = self.recover(max_streams=1)
        self.assertEqual([row["stream_name"] for row in payload["streams"]], ["Zone.Identifier"])
        self.assertIn("1개만 복구", payload["warnings"][0])
        payload = self.recover(max_stream_bytes=1000)
        self.assertIn("크기 제한을 넘은 대체 스트림 2개", payload["warnings"][0])
        rows = self.mine(payload)
        self.assertEqual((rows["긴스트림"]["status"], rows["긴스트림"]["listing_size"]), ("skipped-size-cap", 9000))

    def test_a_run_on_the_image_reports_the_download_source(self) -> None:
        output = self.base / "out"
        with mock.patch("rapidtriage.core.disk_image.extraction.missing_raw_image_tools", return_value=["mmls", "tsk_recover"]):
            self.assertEqual(main(["run", str(self.image), "--mode", "hacking", "--output-dir", str(output)]), 0)
        rows = [
            json.loads(line)
            for path in output.glob("artifacts/*windows-filesystem.jsonl")
            for line in path.read_text(encoding="utf-8").splitlines()
        ]
        zones = [row for row in rows if row.get("artifact_type") == "zone-identifier" and "설치.exe" in row["path"]]
        self.assertEqual([row["details"]["host_url"] for row in zones], ["https://download.example.test/setup.exe"])
        self.assertTrue(zones[0]["path"].replace("\\", "/").endswith("Users/kim/Downloads/설치.exe:Zone.Identifier"))
        self.assertEqual(zones[0]["details"]["source_id"], "native-ads-stream")


if __name__ == "__main__":
    unittest.main()
