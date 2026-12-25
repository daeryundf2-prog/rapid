"""Regressions: Windows tool names, ANSI/UTF-8 .reg exports and KakaoTalk paths below the evidence root."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.email_pst import collect_outlook_container
from rapidtriage.artifacts.kakaotalk_macos import (
    iter_kakaotalk_macos_candidate_roots,
    iter_kakaotalk_macos_databases,
)
from rapidtriage.artifacts.kakaotalk_messages import find_picture_paths
from rapidtriage.artifacts.kakaotalk_windows import (
    extract_deviceinfo_values,
    find_kakaotalk_app_databases,
    read_registry_export_lines,
)
from tests.email_pst_fixtures import (
    PST_HEADER,
    fake_pffexport_runner,
)
from tests.kakaotalk_message_fixtures import DEVICEINFO

TOOLS_ON = {"RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS": "1"}
WINDOWS_PFFEXPORT = r"C:\Program Files\libpff\pffexport.EXE"


def touch(path: Path, data: bytes = b"") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class WindowsToolNameTests(unittest.TestCase):
    def test_resolved_windows_pffexport_is_normalised(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pst = touch(Path(tmp) / "alice.pst", PST_HEADER)
            rows = list(
                collect_outlook_container(
                    pst,
                    tool_resolver=lambda name: WINDOWS_PFFEXPORT if name == "pffexport" else None,
                    command_runner=fake_pffexport_runner,
                    environ=TOOLS_ON,
                )
            )
        inventory = next(row.details for row in rows if row.artifact_type == "email-container-inventory")
        self.assertEqual((inventory["status"], inventory["message_count"]), ("normalized", 4))


class RegistryExportTests(unittest.TestCase):
    def test_even_length_utf8_regedit4_export_is_not_read_as_utf16(self) -> None:
        lines = ["REGEDIT4", "", r"[HKEY_CURRENT_USER\Software\Kakao\KakaoTalk\DeviceInfo]"]
        lines += [f'"{name}"="{value}"' for name, value in DEVICEINFO.items()]
        data = ("\r\n".join(lines) + "\r\n").encode("utf-8")
        if len(data) % 2:
            data += b" "
        with tempfile.TemporaryDirectory() as tmp:
            read = read_registry_export_lines(touch(Path(tmp) / "kakao.reg", data))
        self.assertEqual(read[0], "REGEDIT4")
        self.assertEqual(extract_deviceinfo_values(read), DEVICEINFO)


class KakaoTalkCaseFolderTests(unittest.TestCase):
    """A case folder named after KakaoTalk, as the evidence root or above it, says nothing about the files in it."""

    ROOTS = (
        "kakaotalk_2024",
        "kakaotalk_2024/image",
        "KakaoTalk-case",
        "kakao_cases/image",
        "cases/Kakao/image",
        "Evidence/KakaoTalk/PC1",
        "cases/Kakao",
        "cases/KakaoTalk",
    )
    STORE = "Users/alice/Library/Containers/com.kakao.KakaoTalkMac/Data/Library/Application Support/com.kakao.KakaoTalkMac"

    def test_windows_app_databases(self) -> None:
        for relative in self.ROOTS:
            with self.subTest(root=relative), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / relative
                for name in (
                    "Users/alice/NTUSER.DAT",
                    "Windows/System32/sru/SRUDB.dat",
                    "ProgramData/Microsoft/Search/Data/Applications/Windows/Windows.edb",
                    "Users/alice/AppData/Local/Microsoft/Windows/Explorer/thumbcache_256.db",
                    "Users/alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat",
                    "Users/alice/Documents/budget.db",
                ):
                    touch(root / name)
                kakao = touch(root / "Users/alice/AppData/Local/Kakao/KakaoTalk/users/abc/chat_data/chatLogs_42.edb")
                self.assertEqual(list(find_kakaotalk_app_databases(root)), [kakao])

    def test_shared_pictures(self) -> None:
        for relative in self.ROOTS:
            with self.subTest(root=relative), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / relative
                touch(root / "Users/alice/AppData/Local/Temp/photo.png")
                thumb = touch(root / "Users/alice/AppData/Local/Kakao/KakaoTalk/users/abc/cache/thumb/i_3f9a1c7e5b2d4086.jpg")
                self.assertEqual(list(find_picture_paths(root)), [(thumb, "app-cache")])

    def test_macos_databases(self) -> None:
        for relative in self.ROOTS:
            with self.subTest(root=relative), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp) / relative
                touch(root / "Users/alice/Library/Application Support/Notes/notes.db")
                touch(root / "Users/alice/Library/Application Support/Notes" / ("a" * 40))
                talk = touch(root / self.STORE / "abc" / "talk.db")
                candidates = list(iter_kakaotalk_macos_candidate_roots(root))
                self.assertEqual(list(iter_kakaotalk_macos_databases(candidates, root)), [talk])


class KakaoTalkRootInsideAppTests(unittest.TestCase):
    """An evidence root picked inside the KakaoTalk or AppData folders still reads as KakaoTalk data."""

    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.base = Path(folder.name)

    def test_windows_database_below_a_kakaotalk_root(self) -> None:
        for relative in ("a/Users/alice/AppData/Local/Kakao/KakaoTalk/users/abc", "b/Users/alice/AppData/Local/Kakao", "c/u2/AppData/Roaming/Kakao"):
            with self.subTest(root=relative):
                root = self.base / relative
                database = touch(root / "misc_v9.dat")
                self.assertEqual(list(find_kakaotalk_app_databases(root)), [database])

    def test_pictures_of_a_kakaotalk_or_received_files_root(self) -> None:
        thumb = touch(self.base / "Users/alice/AppData/Local/Kakao/KakaoTalk/users/abc/cache/thumb/i_3f9a1c7e5b2d4086.jpg")
        for relative in ("Users/alice/AppData", "Users/alice/AppData/Local/Kakao", "Users/alice/AppData/Local/Kakao/KakaoTalk"):
            with self.subTest(root=relative):
                self.assertEqual(list(find_picture_paths(self.base / relative)), [(thumb, "app-cache")])
        received = touch(self.base / "카카오톡 받은 파일" / "photo.jpg")
        self.assertEqual(list(find_picture_paths(received.parent)), [(received, "received-folder")])

    def test_macos_root_inside_the_container(self) -> None:
        data = self.base / "Users/alice/Library/Containers/com.kakao.KakaoTalkMac/Data"
        user = data / "Library/Application Support/com.kakao.KakaoTalkMac/abc"
        talk = touch(user / "talk.db")
        for root in (data, user):
            with self.subTest(root=root.name):
                candidates = list(iter_kakaotalk_macos_candidate_roots(root))
                self.assertEqual(list(iter_kakaotalk_macos_databases(candidates, root)), [talk])


if __name__ == "__main__":
    unittest.main()
