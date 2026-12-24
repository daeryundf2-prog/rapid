"""Regression tests for the Windows execution / filesystem artifact review (synthetic inputs only)."""

from __future__ import annotations

import contextlib
import datetime as dt
import errno
import os
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows import (
    av_ahnlab,
    ese_native,
    execution,
    filesystem,
    media_players,
    pca,
    phone_link,
    recent_files,
    remote_access,
    superfetch,
)
from tests.xpress_huffman_encoder import mam

EPOCH = dt.datetime(1601, 1, 1)
END, FREE, FATSECT = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD


def filetime(moment: dt.datetime) -> int:
    return (moment - EPOCH) // dt.timedelta(microseconds=1) * 10


class TempRootCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)


def import_rows(root: Path) -> list:
    return [
        row
        for row in filesystem.WindowsFilesystemProvider().collect(root)
        if row.details.get("parser") == "windows-filesystem-import" or row.artifact_type == "collection-error"
    ]


class NtfsExportImportTests(TempRootCase):
    def test_case_folder_name_does_not_turn_user_files_into_ntfs_records(self) -> None:
        for case_name in ("mft-case", "usn-2024"):
            with self.subTest(case=case_name):
                documents = self.root / case_name / "Users" / "kim"
                documents.mkdir(parents=True)
                (documents / "accounts.csv").write_text("name,amount\nLee,300\n", encoding="utf-8")
                self.assertEqual(import_rows(self.root / case_name), [])
        exported = self.root / "plain" / "mft"
        exported.mkdir(parents=True)
        (exported / "output.csv").write_text("EntryNumber,FullPath\n1,a\n", encoding="utf-8")
        self.assertEqual([row.artifact_type for row in import_rows(self.root / "plain")], ["mft-record"])

    def test_undecodable_export_is_reported_not_read_as_empty(self) -> None:
        contents = {
            "MFT.csv": "EntryNumber,FullPath\n1,C:\\한글\n".encode("cp949"),
            "MFT.json": b'[{"EntryNumber":1},{"EntryNumber":2',
        }
        for name, content in contents.items():
            with self.subTest(name=name), tempfile.TemporaryDirectory() as folder:
                (Path(folder) / name).write_bytes(content)
                (row,) = import_rows(Path(folder))
                self.assertEqual(row.artifact_type, "collection-error")
                self.assertTrue(row.details["parser_error"])
                self.assertIn("undecodable-after-0-rows", row.details["reason"])


def destlist_entry(number: int, path: str, ticks: int) -> bytes:
    raw = path.encode("utf-16-le")
    entry = bytearray(0x82)
    struct.pack_into("<I", entry, 0x58, number)
    struct.pack_into("<Qi", entry, 0x64, ticks, -1)
    struct.pack_into("<IIH", entry, 0x70, 0, 3, 0)
    struct.pack_into("<H", entry, 0x80, len(raw) // 2)
    return bytes(entry) + raw + bytes(4)


class JumpListTests(TempRootCase):
    def test_directory_walk_survives_a_long_sibling_chain_in_order(self) -> None:
        count = 5000
        entries = [
            {"name": str(index), "type": 2, "left_id": FREE, "child_id": FREE, "right_id": index + 1 if index + 1 < count else FREE}
            for index in range(count)
        ]
        self.assertEqual([item for item, _path in recent_files.cfb.walk_cfb_directory(entries, 0, ())], list(range(count)))
        tree = [
            {"name": "b", "type": 1, "left_id": 1, "child_id": 2, "right_id": 3},
            {"name": "a", "type": 2, "left_id": FREE, "child_id": FREE, "right_id": FREE},
            {"name": "inner", "type": 2, "left_id": FREE, "child_id": FREE, "right_id": FREE},
            {"name": "c", "type": 2, "left_id": FREE, "child_id": FREE, "right_id": FREE},
        ]
        self.assertEqual(
            list(recent_files.cfb.walk_cfb_directory(tree, 0, ())), [(1, ("a",)), (0, ("b",)), (2, ("b", "inner")), (3, ("c",))]
        )

    def destlist(self, data: bytes) -> dict[str, object]:
        return recent_files.parse_destlist_metadata([{"name": "DestList", "path": "DestList", "data": data, "size": len(data)}])

    def test_cut_or_padded_destlist_keeps_exactly_its_intact_entries(self) -> None:
        ticks = filetime(dt.datetime(2024, 1, 17, 21, 20))
        paths = ["C:\\a.txt", "C:\\b.txt", "C:\\c.txt"]
        data = struct.pack("<IIiIQQ", 4, 3, 0, 0, 3, 0)
        data += b"".join(destlist_entry(index, path, ticks) for index, path in enumerate(paths, start=1))
        cut, padded = self.destlist(data[:-6]), self.destlist(data + bytes(300))
        self.assertEqual([entry["path"] for entry in cut["destlist_entries_all"]], paths[:2])
        self.assertEqual({entry["last_modified_at"] for entry in cut["destlist_entries_all"]}, {"2024-01-17T21:20:00+00:00"})
        self.assertEqual((cut["destlist_entry_coverage"], cut["destlist_unparsed_entry_count"]), ("partial", 1))
        self.assertEqual([entry["path"] for entry in padded["destlist_entries_all"]], paths)

    def test_upper_case_shortcut_is_collected_on_every_host(self) -> None:
        recent = self.root.joinpath("Users", "kim", *recent_files.RECENT_ROOT)
        recent.mkdir(parents=True)
        (recent / "REPORT.LNK").write_bytes(b"not a link")
        (recent.parent / "OUTSIDE.LNK").write_bytes(b"not a link")
        names = [row.details["entry_name"] for row in recent_files.WindowsRecentFilesProvider().collect(self.root)]
        self.assertEqual(names, ["REPORT.LNK", "OUTSIDE.LNK"])

    def test_appid_index_reads_windows_10_volume_paths(self) -> None:
        path = "\\VOLUME{01d2c4c5b1f0b3a0-90ab12cd}\\TOOLS\\APP.EXE".encode("utf-16-le")
        scca = bytearray(0x200)
        struct.pack_into("<I4s", scca, 0, 30, b"SCCA")
        struct.pack_into("<IIIIII", scca, 0x54, 0x130, 1, 0, 0, 0x180, len(path) + 2)
        struct.pack_into("<II", scca, 0x130 + 12, 0, len(path) // 2)
        scca[0x180 : 0x180 + len(path)] = path
        prefetch = self.root.joinpath(*recent_files.appid_index.APPID_PREFETCH_ROOT)
        prefetch.mkdir(parents=True)
        for name, data in (("PLAIN.EXE-1.pf", bytes(scca)), ("MAM.EXE-1.pf", mam(bytes(scca)))):
            (prefetch / name).write_bytes(data)
            self.assertEqual(set(recent_files.appid_index.iter_appid_prefetch_paths(self.root)), {"C:\\TOOLS\\APP.EXE"}, name)
            (prefetch / name).unlink()


class ExecutionTests(TempRootCase):
    def test_qword_size_is_a_number_and_a_qword_filetime_a_time(self) -> None:
        self.assertEqual(execution.parse_reg_value('"Size"=hex(b):00,10,00,00,00,00,00,00'), ("Size", "4096"))
        ticks = filetime(dt.datetime(2024, 4, 1, 6, 7, 8)).to_bytes(8, "little")
        line = '"LastTime"=hex(b):' + ",".join(f"{byte:02x}" for byte in ticks)
        self.assertEqual(execution.parse_reg_value(line), ("LastTime", "2024-04-01T06:07:08+00:00"))

    def test_unreadable_pca_file_is_reported(self) -> None:
        (self.root / "PcaAppLaunchDic.txt").write_text("C:\\a.exe|2024-01-02 03:04:05.678\n", encoding="utf-8")
        with mock.patch.object(pca, "read_hashed_bytes", side_effect=PermissionError(errno.EACCES, "denied")):
            (row,) = pca.collect_pca_text_files(self.root, "windows-execution")
        self.assertEqual((row.artifact_type, row.details["errno"]), ("collection-error", errno.EACCES))


class SmallDecoderTests(TempRootCase):
    def test_superfetch_partial_reads_are_marked_truncated(self) -> None:
        path = self.root / "AgAppLaunch.db"
        path.write_bytes(b"\x01\x02\x03\x04" + bytes(100))
        self.assertFalse(superfetch.superfetch_profile(path, 104)["scan_truncated"])
        with mock.patch.object(superfetch, "MAX_SUPERFETCH_SCAN_BYTES", 50):
            self.assertTrue(superfetch.superfetch_profile(path, 104)["scan_truncated"])
        detail = {"declared_uncompressed_size": 200_000, "status": "truncated-block"}
        path.write_bytes(b"MEM0" + struct.pack("<I", 200_000))
        with mock.patch.object(superfetch, "decompress_mem0", return_value=(bytes(65536), detail)):
            self.assertTrue(superfetch.superfetch_profile(path, 8)["scan_truncated"])


class NativeNtfsTests(TempRootCase):
    def test_upper_case_recycle_bin_folder_is_read(self) -> None:
        folder = self.root / "$RECYCLE.BIN" / "S-1-5-21-1"
        folder.mkdir(parents=True)
        name = "C:\\a.txt\0"
        ticks = filetime(dt.datetime(2024, 1, 2, 3, 4, 5))
        (folder / "$iABCDEF.txt").write_bytes(struct.pack("<QQQI", 2, 5, ticks, len(name)) + name.encode("utf-16-le"))
        (row,) = filesystem.collect_recycle_bin_artifacts(self.root)
        self.assertEqual((row.details["original_path"], row.details["deleted_at"]), ("C:\\a.txt", "2024-01-02T03:04:05+00:00"))


class LaterExecutionTests(TempRootCase):
    def test_xp_userassist_counter_offset_is_stated(self) -> None:
        layout = execution.userassist.userassist_value_layout(struct.pack("<IIQ", 1, 6, filetime(dt.datetime(2005, 1, 2))))
        self.assertEqual(layout["run_counter"], 6)
        self.assertTrue(layout["run_counter_note"])

    def test_powershell_history_of_every_host_splits_only_at_line_ends(self) -> None:
        folder = self.root.joinpath("Users", "kim", *execution.POWERSHELL_HISTORY).parent
        folder.mkdir(parents=True)
        (folder / "ConsoleHost_history.txt").write_bytes("echo a\u2028b\r\nwhoami\r\n".encode())
        (folder / "Visual Studio Code Host_history.txt").write_bytes(b"Get-Secret\n")
        commands = {row.details["command_line"] for row in execution.collect_powershell_history(self.root)}
        self.assertEqual(commands, {"echo a\u2028b", "whoami", "Get-Secret"})

    def test_unparsed_pca_files_are_reported(self) -> None:
        path = self.root / "PcaAppLaunchDic.txt"
        path.write_text("garbage\nmore\n", encoding="utf-8")
        self.assertEqual(len(list(pca.collect_pca_text_files(self.root, "windows-execution"))), 1)
        with mock.patch.object(pca, "MAX_PCA_FILE_BYTES", 4):
            (row,) = pca.collect_pca_text_files(self.root, "windows-execution")
        self.assertEqual((row.artifact_type, row.details["errno"]), ("collection-error", errno.EFBIG))

    def test_korean_code_page_and_native_xpress_ese_values(self) -> None:
        column = ese_native.pages.EseColumn(300, "x", 12, codepage=949)
        self.assertEqual(ese_native.values.parse_column_value(column, "홍길동".encode("cp949")), "홍길동")
        value = b"\x18\x04\x00" + struct.pack("<I", 0x0FFFFFFF) + b"abcd"
        with mock.patch.dict("sys.modules", {"dissect": None, "dissect.util": None, "dissect.util.compression": None}):
            self.assertEqual(ese_native.decompress_ese_value(value), b"abcd")


def shell_item(body: bytes) -> bytes:
    return struct.pack("<H", len(body) + 2) + body


class ShortcutTests(TempRootCase):
    def recent(self, user: str) -> Path:
        folder = self.root.joinpath("Users", user, *recent_files.RECENT_ROOT)
        folder.mkdir(parents=True)
        return folder

    def test_absolute_id_list_path_wins_over_the_relative_path(self) -> None:
        entry = shell_item(b"\x2fC:\\" + bytes(19)) + shell_item(b"\x32\0" + struct.pack("<IHHH", 5, 0x5821, 0, 32) + b"REPORT.TXT\0\0")
        id_list, relative = entry + b"\0\0", "..\\..\\REPORT.TXT"
        blob = struct.pack("<I", 0x4C) + recent_files.LNK_CLSID + struct.pack("<II", 0x89, 0x2220) + bytes(0x4C - 28)
        blob += struct.pack("<H", len(id_list)) + id_list + struct.pack("<H", len(relative)) + relative.encode("utf-16-le") + bytes(4)
        metadata = recent_files.parse_lnk_metadata_from_bytes(blob)
        self.assertEqual((metadata["target_path"], metadata["target_path_source"]), ("C:\\REPORT.TXT", "link-target-id-list"))

    @unittest.skipIf(os.name == "nt", "symbolic links need a privilege on Windows")
    def test_shortcut_scan_does_not_follow_a_folder_link_out_of_the_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as outside:
            (Path(outside) / "host.lnk").write_bytes(b"not a link")
            desktop = self.root / "Users" / "kim" / "Desktop"
            desktop.mkdir(parents=True)
            (desktop / "host.lnk").symlink_to(Path(outside) / "host.lnk")
            self.assertEqual(list(recent_files.WindowsRecentFilesProvider().collect(self.root)), [])


class RemoteAccessTests(TempRootCase):
    def test_mru_values_are_destinations_and_the_addins_key_is_not(self) -> None:
        key = "[HKEY_CURRENT_USER\\Software\\Microsoft\\Terminal Server Client\\Default"
        lines = ["Windows Registry Editor Version 5.00", "", key + "]", '"MRU0"="10.0.0.5"', '"MRU1"="srv.example:3390"', "", key + "\\AddIns]", ""]
        (self.root / "RDP.REG").write_text("\r\n".join(lines), encoding="utf-16")
        rows = remote_access.collect_rdp_registry_exports(self.root)
        self.assertEqual({row.details["destination"] for row in rows}, {"10.0.0.5", "srv.example:3390"})

    def test_case_folder_name_does_not_make_every_file_a_remote_tool(self) -> None:
        case = self.root / "teamviewer-2024"
        (case / "Users").mkdir(parents=True)
        (case / "Users" / "note.txt").write_text("plain", encoding="utf-8")
        self.assertEqual(list(remote_access.collect_third_party_remote_control_artifacts(case)), [])


class ApplicationDatabaseTests(TempRootCase):
    def database(self, path: Path, *statements: str) -> None:
        path.parent.mkdir(parents=True)
        with contextlib.closing(sqlite3.connect(path)) as connection:
            for statement in statements:
                connection.execute(statement)
            connection.commit()

    def test_ahnlab_table_without_rowid_does_not_lose_the_database(self) -> None:
        self.database(
            self.root / "ProgramData" / "AhnLab" / "V3Lite" / "detect_history.db",
            "CREATE TABLE a_detect(id INTEGER, file_path TEXT, detect_time INTEGER, threat TEXT)",
            "INSERT INTO a_detect VALUES(1, 'C:\\x.exe', 1700000000, 'EICAR')",
            "CREATE TABLE b_detect(k TEXT PRIMARY KEY, file_path TEXT, detect_time INTEGER) WITHOUT ROWID",
            "INSERT INTO b_detect VALUES('k', 'C:\\y.exe', 1700000001)",
        )
        rows = [row for row in av_ahnlab.collect_ahnlab_v3(self.root, "p") if row.artifact_type == av_ahnlab.DETECTION_TYPE]
        self.assertEqual([row.details.get("object_path") for row in rows], ["C:\\x.exe", "C:\\y.exe"])

    def test_phone_link_counterpart_of_an_incoming_message_is_the_sender(self) -> None:
        folder = ("Users", "kim", "AppData", "Local", "Packages", phone_link.PACKAGE_DIRS[0], "LocalCache", "Indexed", "G", "System", "Database")
        self.database(
            self.root.joinpath(*folder, "phone.db"),
            "CREATE TABLE message(message_id INTEGER, from_address TEXT, to_address TEXT, body TEXT, type INTEGER, timestamp INTEGER)",
            "INSERT INTO message VALUES(1, '+8210SENDER', '+8210OWNER', 'hi', 1, 1700000000000)",
            "INSERT INTO message VALUES(2, '+8210OWNER', '+8210FRIEND', 'yo', 2, 1700000000001)",
        )
        rows = [row.details for row in phone_link.WindowsPhoneLinkProvider().collect(self.root) if row.artifact_type == "phone-link-message"]
        self.assertEqual({row["direction"]: row["counterpart"] for row in rows}, {"incoming": "+8210SENDER", "outgoing": "+8210FRIEND"})

    def test_media_player_file_cap_is_disclosed(self) -> None:
        folder = self.root / "Users" / "kim" / "AppData" / "Roaming" / "PotPlayer64"
        folder.mkdir(parents=True)
        for index in range(25):
            (folder / f"{index:02d}.ini").write_text(f"[Recent]\nr0=C:\\v{index}.mp4\n", encoding="utf-8")
        rows = media_players.WindowsMediaPlayersProvider().collect(self.root)
        (inventory,) = [r for r in rows if r.artifact_type == "media-player-inventory" and r.details["player_id"] == "potplayer"]
        self.assertEqual(inventory.details["caps_hit"], ["file-count-cap:*.ini"])


if __name__ == "__main__":
    unittest.main()
