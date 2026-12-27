"""Which stored text of a Shell Link is its target, and what a link in Recent says was opened."""

from __future__ import annotations

import struct
import unittest
from datetime import datetime, timezone

from rapidtriage.artifacts.windows.recent_files import parse_lnk_metadata_from_bytes
from rapidtriage.core.user_activity import classify_row
from tests.test_d19_formats import lnk_header, namespace_link, relative_path_link
from tests.test_parser_quality_prefetch_lnk import link_info_local
from tests.test_parser_quality_r2_artifacts import (
    MY_COMPUTER,
    shell_directory,
    shell_root,
    shell_volume,
)
from tests.windows_artifact_fixtures import build_minimal_lnk

TIME = datetime(2023, 6, 1, tzinfo=timezone.utc)


def named(name: str) -> bytes:
    return shell_directory(name, modified=TIME, created=TIME, accessed=TIME)


def id_list_link(items: list[bytes], flags: int = 0x81, link_info: bytes = b"") -> bytes:
    body = b"".join(items) + b"\0\0"
    return lnk_header(flags) + struct.pack("<H", len(body)) + body + link_info + bytes(4)


class TargetTests(unittest.TestCase):
    def target(self, data: bytes) -> tuple[object, object]:
        details = parse_lnk_metadata_from_bytes(data)
        return details["target_path"], details["target_path_source"]

    def test_icon_of_a_link_without_a_path_is_not_its_target(self) -> None:
        icon = r"C:\Users\Lab\Downloads\viewer.exe"
        data = bytearray(namespace_link())
        struct.pack_into("<I", data, 0x14, 0xC1)
        details = parse_lnk_metadata_from_bytes(bytes(data[:-4]) + struct.pack("<H", len(icon)) + icon.encode("utf-16-le") + bytes(4))
        self.assertEqual((details["target_path"], details["icon_location"]), ("", icon))
        self.assertIn(icon, details["embedded_paths"])

    def test_cut_relative_path_is_not_the_target(self) -> None:
        whole = relative_path_link(r"..\Lab\report.docx")
        self.assertEqual(self.target(whole)[0], r"..\Lab\report.docx")
        details = parse_lnk_metadata_from_bytes(whole[:-6])
        self.assertEqual(details["target_path"], "")
        self.assertEqual((details["relative_path"], details["string_data_truncated_fields"]), (r"..\Lab\report.doc", ["relative_path"]))

    def test_id_list_read_to_the_limit_is_a_part_of_the_path(self) -> None:
        folders = [shell_volume("D"), *[named("a")] * 127]
        cut = parse_lnk_metadata_from_bytes(id_list_link([*folders, named("report.txt")]))
        self.assertEqual((cut["target_path"], cut["shell_item_metadata"]["parse_status"]), ("", "item-limit-reached"))
        self.assertTrue(cut["id_list_partial_path"].endswith("\\a\\a"))
        exact = parse_lnk_metadata_from_bytes(id_list_link(folders))
        self.assertEqual((exact["target_path_source"], exact["shell_item_metadata"]["parse_status"]), ("link-target-id-list", "parsed"))
        self.assertNotIn("id_list_partial_path", exact)

    def test_suffix_of_a_damaged_link_info_does_not_replace_the_whole_path(self) -> None:
        items = [shell_root(MY_COMPUTER), shell_volume("D"), named("Lab"), named("report.txt")]
        info = bytearray(link_info_local(1, "L", "E:\\Other\\", "report.txt"))
        self.assertEqual(self.target(id_list_link(items, 0x83, bytes(info)))[0], "E:\\Other\\report.txt")
        struct.pack_into("<I", info, 16, 0xFFFF)
        struct.pack_into("<I", info, 28, 0xFFFF)
        self.assertEqual(self.target(id_list_link(items, 0x83, bytes(info))), ("D:\\Lab\\report.txt", "link-target-id-list"))
        self.assertEqual(self.target(lnk_header(0x82) + bytes(info) + bytes(4)), ("report.txt", "link-info:common-path-suffix-only"))

    def test_recent_link_to_a_folder_opened_no_document(self) -> None:
        data = bytearray(build_minimal_lnk("C:\\Lab\\Reports", TIME))
        for attributes, action in ((0x10, "folder-open"), (0x20, "document-open"), (0, "document-open")):
            struct.pack_into("<I", data, 0x18, attributes)
            activity = classify_row("recent-shortcut", "recent-files", {"details": parse_lnk_metadata_from_bytes(bytes(data))})
            with self.subTest(attributes=attributes):
                self.assertEqual((activity.action, activity.target, activity.time), (action, "C:\\Lab\\Reports", ""))


if __name__ == "__main__":
    unittest.main()
