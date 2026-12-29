"""Files that a sound Windows PC has under a misleading name are no damage of the evidence."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.artifacts.collection import run_artifact_collection


class SoundPcTests(unittest.TestCase):
    def errors(self, kind: str, files: dict[str, bytes]) -> list[str]:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name, content in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes(content)
            found = run_artifact_collection(root, kind=kind)
            return sorted(Path(error["path"]).name for error in found.get("parser_errors") or [])

    def test_the_compressed_files_of_the_component_store_are_not_damaged(self) -> None:
        store = "Windows/WinSxS/amd64_microsoft-windows-b..-bcdtemplate-client_31bf3856ad364e35_10.0.1_none_4b10/"
        delta = b"DCS\x01\x01\x00\x00\x00" + bytes(range(64))
        self.assertEqual(self.errors("windows-registry", {f"{store}BCD-Template": delta}), [])
        self.assertEqual(self.errors("media-image", {f"{store}user.bmp": delta}), [])

    def test_the_same_bytes_elsewhere_are_told(self) -> None:
        self.assertEqual(self.errors("windows-registry", {"Windows/System32/config/SYSTEM": b"DCS\x01" + bytes(range(64))}), ["SYSTEM"])

    def test_a_blank_log_is_not_damaged(self) -> None:
        place = "Windows/System32/LogFiles/WMI/RtBackup/EtwRTUBPM.etl"
        self.assertEqual(self.errors("eventlog", {place: bytes(72)}), [])

    def test_a_page_saved_under_the_name_of_a_picture_is_no_damaged_picture(self) -> None:
        self.assertEqual(self.errors("media-image", {"Users/kim/a.gif": b"<html><body>moved</body></html>" * 9}), [])
        self.assertEqual(self.errors("media-image", {"Users/kim/a.gif": b"\x01\x02moved" * 400}), ["a.gif"])
        self.assertEqual(self.errors("media-image", {"Users/kim/a.gif": b"<\x02moved" * 400}), ["a.gif"])


if __name__ == "__main__":
    unittest.main()
