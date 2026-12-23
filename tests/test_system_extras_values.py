"""Text, users and limits shared by the system rows."""

from __future__ import annotations

import base64
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.system_extras import collect_system_extras
from rapidtriage.artifacts.windows.system_extras import collector as extras
from rapidtriage.artifacts.windows.system_extras.values import (
    decode_text,
    iter_lines,
    user_of,
)
from rapidtriage.core.provider_progress import StageCancelled
from tests.test_export_row_readers import TemporaryRoot

KEY_BLOB = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))
KEY_TEXT = base64.b64encode(KEY_BLOB).decode()


class SharedValueTests(TemporaryRoot):
    def test_a_read_cut_inside_a_character_stays_utf_8(self) -> None:
        self.assertEqual(decode_text("탐지 김".encode()[:-1]), "탐지 ")
        self.assertEqual(decode_text("탐지".encode("cp949")), "탐지")

    def test_only_line_breaks_number_lines(self) -> None:
        self.assertEqual(list(iter_lines("a\u2028b\x0cc\r\nd\re"))[:3], [(1, "a\u2028b\x0cc"), (2, "d"), (3, "e")])

    def test_user_of_an_xp_profile(self) -> None:
        self.assertEqual(user_of(self.root / "Documents and Settings" / "kim" / "a" / "b.vmx", self.root), "kim")

    def test_a_stopped_collector_and_dropped_rows_are_reported(self) -> None:
        self.write("Users/a/.ssh/known_hosts", f"h1 ssh-ed25519 {KEY_TEXT}\nh2 ssh-ed25519 {KEY_TEXT}\nh3 ssh-ed25519 {KEY_TEXT}\n")

        def stopped(root: Path, provider: str):
            yield from ()
            raise PermissionError(13, "denied")

        with mock.patch.object(extras, "collect_wallpaper_files", stopped), mock.patch.object(extras, "MAX_ROWS_PER_TYPE", 1):
            records = list(collect_system_extras(self.root, "p"))
        errors = [record.details for record in records if record.artifact_type == "collection-error"]
        [cut] = [error for error in errors if error.get("truncated")]
        [failed] = [error for error in errors if error.get("parser_error")]
        self.assertEqual(sum(record.artifact_type == "ssh-known-host" for record in records), 1)
        self.assertEqual((cut["row_type"], cut["rows_total"], cut["truncated_rows"]), ("ssh-known-host", 3, 2))
        self.assertEqual((failed["collector"], failed["error_type"]), ("stopped", "PermissionError"))

    def test_an_unexpected_error_is_a_row_but_a_cancelled_stage_ends_the_run(self) -> None:
        def failing(error: Exception):
            def collect(root: Path, provider: str):
                yield from ()
                raise error

            return collect

        with mock.patch.object(extras, "collect_ssh_files", failing(IndexError("short"))):
            [failed] = [record.details for record in collect_system_extras(self.root, "p")]
        self.assertEqual((failed["reason"], failed["error_type"], failed["parser_error"]), ("collector-stopped", "IndexError", True))
        with mock.patch.object(extras, "collect_ssh_files", failing(StageCancelled())), self.assertRaises(StageCancelled):
            list(collect_system_extras(self.root, "p"))

    def test_a_denied_home_does_not_stop_the_other_users(self) -> None:
        for user in ("a", "b", "c"):
            self.write(f"Users/{user}/.ssh/known_hosts", f"{user}.example ssh-ed25519 {KEY_TEXT}\n")
            self.write(f"Users/{user}/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/{user}.cmd", "x")
        listed = Path.iterdir

        def iterdir(folder: Path):
            if "b" in folder.parts:
                raise PermissionError(13, "Permission denied")
            return listed(folder)

        with mock.patch.object(Path, "iterdir", iterdir):
            records = list(collect_system_extras(self.root, "p"))
        for artifact_type in ("ssh-known-host", "startup-item"):
            users = [record.details["user"] for record in records if record.artifact_type == artifact_type]
            self.assertEqual(users, ["a", "c"], artifact_type)
        errors = [Path(record.path).relative_to(self.root).parts[1] for record in records if record.artifact_type == "collection-error"]
        self.assertEqual(errors, ["b", "b"])

    def test_a_folder_with_thousands_of_files_is_listed_whole(self) -> None:
        folder = self.write("Users/a/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/0000.txt", "").parent
        for number in range(1, 2_003):
            (folder / f"{number:04}.txt").touch()
        names = [record.details["item_name"] for record in collect_system_extras(self.root, "p") if record.artifact_type == "startup-item"]
        self.assertEqual((len(names), names[-1]), (2_003, "2002.txt"))


if __name__ == "__main__":
    unittest.main()
