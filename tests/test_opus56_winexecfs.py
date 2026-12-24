"""Regression tests for the Windows execution / filesystem artifact review (synthetic inputs only)."""

from __future__ import annotations

import codecs
import contextlib
import datetime as dt
import errno
import hashlib
import json
import os
import sqlite3
import struct
import subprocess
import tempfile
import time
import types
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
    search_index,
    shellbags,
    srum_ese,
    superfetch,
)
from rapidtriage.artifacts.windows.ese_native import EseDatabase
from rapidtriage.artifacts.windows.shellbags import decode_shell_item_entry
from rapidtriage.core import collection_index
from tests import ntfs_synthetic as synth
from tests.test_d12_registry import amcache_hive
from tests.test_parser_quality_registry import (
    REG_BINARY,
    HiveWriter,
    Key,
    build_system_hive,
    build_usrclass_shellbags,
    write_hive,
)
from tests.windows_artifact_fixtures import (
    _minimal_ese_database_with_catalog,
    build_minimal_ese_database_with_lv,
    cfb_directory_entry,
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
    def test_mftecmd_in_use_column_is_not_a_deleted_flag(self) -> None:
        (self.root / "MFTECmd_$MFT_Output.csv").write_text(
            "EntryNumber,InUse,FileName\n40,True,live.docx\n41,False,gone.docx\n", encoding="utf-8"
        )
        self.assertEqual(
            {row.details["file_path"]: row.details["deleted_hint"] for row in import_rows(self.root)},
            {"live.docx": False, "gone.docx": True},
        )

    def test_explicit_deleted_column_and_flag_text_still_decide(self) -> None:
        rows = [{"Deleted": "true", "InUse": "true"}, {"Deleted": "0"}, {"Flags": "Deleted"}, {"Flags": "1"}, {}]
        (self.root / "mft.json").write_text(json.dumps(rows), encoding="utf-8")
        self.assertEqual([row.details["deleted_hint"] for row in import_rows(self.root)], [True, False, True, False, False])

    def test_mftecmd_journal_export_is_a_usn_record_with_time_and_reason(self) -> None:
        (self.root / "20240102030405_MFTECmd_$J_Output.csv").write_text(
            "Name,EntryNumber,ParentEntryNumber,UpdateTimestamp,UpdateReasons\n"
            "secret.xlsx,77,5,2024-01-02 03:04:05.1234567,FileDelete|Close\n",
            encoding="utf-8",
        )
        (row,) = import_rows(self.root)
        self.assertEqual(row.artifact_type, "usn-record")
        self.assertEqual(row.details["timestamp"], "2024-01-02 03:04:05.1234567")
        self.assertEqual(row.details["reason"], "FileDelete|Close")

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

    def test_row_with_more_fields_than_the_header_does_not_end_the_provider(self) -> None:
        (self.root / "MFT.csv").write_text("EntryNumber,FullPath\n1,a\n2,b,extra\n3,c\n", encoding="utf-8")
        rows = import_rows(self.root)
        self.assertEqual([row.details["file_path"] for row in rows], ["a", "b", "c"])
        self.assertEqual(rows[1].details["raw"]["extra_columns"], ["extra"])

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

    def test_attribute_list_entry_of_record_zero_resolves_to_record_zero(self) -> None:
        entry = {"attribute_type": 0x80, "extension_reference_decoded": {"record_number": 0, "sequence_number": 1}}
        (record,) = filesystem.enrich_mft_records_with_attribute_list_resolution(
            [{"record_number_candidate": 0, "sequence_number": 1, "attribute_list_entries": [entry]}]
        )
        self.assertEqual(record["attribute_list_resolution"]["resolution_status"], "all-resolved-bounded-scan")

    def test_string_extraction_cost_grows_linearly(self) -> None:
        def cost(count: int) -> float:
            blob = b"".join(f"C:\\dir\\file{index:06d}.exe".encode("utf-16-le") + b"\0\0" for index in range(count))
            started = time.perf_counter()
            self.assertEqual(len(filesystem.extract_utf16_strings(blob, min_chars=8, limit=200_000)), count)
            return time.perf_counter() - started

        cost(500)
        self.assertLess(cost(8000), 12 * max(cost(2000), 0.005))


class AdsTests(TempRootCase):
    def test_sidecar_after_ten_thousand_files_is_collected(self) -> None:
        listing = [self.root / f"{index:05d}.txt" for index in range(10_000)] + [self.root / "z.exe.Zone.Identifier"]
        listing[-1].write_bytes(b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://example.test/z.exe\r\n")
        with mock.patch.object(filesystem, "sorted_evidence_files", return_value=listing):
            (row,) = filesystem.collect_ads_stream_artifacts(self.root)
        self.assertEqual(row.details["host_url"], "https://example.test/z.exe")

    def native(self, **run: object) -> list:
        windows = types.SimpleNamespace(**{**vars(os), "name": "nt"})
        with (
            mock.patch.object(filesystem, "os", windows),
            mock.patch.object(filesystem.subprocess, "run", **run),
        ):
            return list(filesystem.collect_native_ads_stream_artifacts(self.root))

    def test_unfinished_live_listing_is_reported(self) -> None:
        for failure, reason in (
            ({"side_effect": subprocess.TimeoutExpired("powershell", 30)}, "ads-enumeration-timeout"),
            ({"side_effect": FileNotFoundError()}, "ads-enumeration-not-started"),
            ({"return_value": subprocess.CompletedProcess([], 0, stdout="[{", stderr="")}, "ads-enumeration-undecodable-output"),
        ):
            with self.subTest(reason=reason):
                (row,) = self.native(**failure)
                self.assertEqual((row.artifact_type, row.details["reason"]), ("collection-error", reason))

    @unittest.skipIf(os.name == "nt", "a POSIX file name stands in for the stream")
    def test_live_stream_hash_covers_the_whole_stream(self) -> None:
        host = self.root / "host.txt"
        host.write_bytes(b"x")
        content = b"A" * (filesystem.ADS_PREFIX_SCAN_LIMIT + 100)
        (self.root / "host.txt:big:$DATA").write_bytes(content)
        listing = json.dumps({"FileName": str(host), "Stream": "big", "Length": len(content)})
        (row,) = self.native(return_value=subprocess.CompletedProcess([], 0, stdout=listing, stderr=""))
        self.assertEqual(row.details["source_size"], len(content))
        self.assertEqual(row.details["source_hashes"], {"sha256": hashlib.sha256(content).hexdigest()})


def mini_stream_cfb(payload: bytes, declared_size: int, *, size_high: int = 0) -> bytes:
    """512-byte-sector CFB: FAT, directory, mini FAT, mini stream, then eight sectors of other data."""
    chain = -(-len(payload) // 64)
    mini = payload.ljust(-(-len(payload) // 512) * 512, b"\0")
    mini_sectors = len(mini) // 512
    header = bytearray(512)
    header[:8] = recent_files.CFB_SIGNATURE
    struct.pack_into("<5H", header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into("<9I", header, 40, 0, 1, 1, 0, 4096, 2, 1, END, 0)
    struct.pack_into("<109I", header, 76, 0, *([FREE] * 108))
    fat = [FATSECT, END, END, *range(4, 3 + mini_sectors), END, *range(4 + mini_sectors, 11 + mini_sectors), END]
    root = cfb_directory_entry("Root Entry", 5, child_id=1, start_sector=3, stream_size=len(mini))
    stream = bytearray(cfb_directory_entry("1", 2, start_sector=0, stream_size=declared_size))
    struct.pack_into("<I", stream, 124, size_high)
    mini_fat = [*range(1, chain), END]
    return b"".join(
        (
            bytes(header),
            struct.pack("<128I", *fat, *([FREE] * (128 - len(fat)))),
            (root + bytes(stream)).ljust(512, b"\0"),
            struct.pack("<128I", *mini_fat, *([FREE] * (128 - len(mini_fat)))),
            mini,
            b"OTHER..." * 512,
        )
    )


def destlist_entry(number: int, path: str, ticks: int) -> bytes:
    raw = path.encode("utf-16-le")
    entry = bytearray(0x82)
    struct.pack_into("<I", entry, 0x58, number)
    struct.pack_into("<Qi", entry, 0x64, ticks, -1)
    struct.pack_into("<IIH", entry, 0x70, 0, 3, 0)
    struct.pack_into("<H", entry, 0x80, len(raw) // 2)
    return bytes(entry) + raw + bytes(4)


class JumpListTests(TempRootCase):
    def test_mini_stream_digest_covers_only_its_own_bytes(self) -> None:
        payload = bytes(range(192))
        (stream,) = recent_files.parse_ole_compound_streams(mini_stream_cfb(payload, 1000))
        self.assertEqual(stream["data"], payload)
        self.assertEqual((stream["sha256"], stream["sha256_scope"]), ("", "readable-prefix-only"))
        self.assertEqual(stream["hashed_bytes"], len(payload))
        self.assertEqual(stream["readable_prefix_sha256"], hashlib.sha256(payload).hexdigest())

    def test_version_3_stream_size_ignores_the_high_dword(self) -> None:
        payload = bytes(range(200))
        (stream,) = recent_files.parse_ole_compound_streams(mini_stream_cfb(payload, 200, size_high=0xDEAD))
        self.assertEqual((stream["size"], stream["data"]), (200, payload))
        self.assertEqual(stream["sha256"], hashlib.sha256(payload).hexdigest())

    def test_directory_walk_survives_a_long_sibling_chain_in_order(self) -> None:
        count = 5000
        entries = [
            {"name": str(index), "type": 2, "left_id": FREE, "child_id": FREE, "right_id": index + 1 if index + 1 < count else FREE}
            for index in range(count)
        ]
        self.assertEqual([item for item, _path in recent_files.walk_cfb_directory(entries, 0, ())], list(range(count)))
        tree = [
            {"name": "b", "type": 1, "left_id": 1, "child_id": 2, "right_id": 3},
            {"name": "a", "type": 2, "left_id": FREE, "child_id": FREE, "right_id": FREE},
            {"name": "inner", "type": 2, "left_id": FREE, "child_id": FREE, "right_id": FREE},
            {"name": "c", "type": 2, "left_id": FREE, "child_id": FREE, "right_id": FREE},
        ]
        self.assertEqual(
            list(recent_files.walk_cfb_directory(tree, 0, ())), [(1, ("a",)), (0, ("b",)), (2, ("b", "inner")), (3, ("c",))]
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
        prefetch = self.root.joinpath(*recent_files.APPID_PREFETCH_ROOT)
        prefetch.mkdir(parents=True)
        for name, data in (("PLAIN.EXE-1.pf", bytes(scca)), ("MAM.EXE-1.pf", mam(bytes(scca)))):
            (prefetch / name).write_bytes(data)
            self.assertEqual(set(recent_files.iter_appid_prefetch_paths(self.root)), {"C:\\TOOLS\\APP.EXE"}, name)
            (prefetch / name).unlink()


class EseTests(TempRootCase):
    def test_long_value_with_missing_chunks_is_unreadable_not_shorter(self) -> None:
        chunks = [b"\x00" * 1200, b"\x00" * 1200, b"\x00" * 517]
        blob = bytearray(build_minimal_ese_database_with_lv(lv_chunks=chunks))
        tag_state = 7 * 4096 + 34
        count = int.from_bytes(blob[tag_state : tag_state + 2], "little")
        blob[tag_state : tag_state + 2] = (count - 1).to_bytes(2, "little")
        database = EseDatabase(bytes(blob))
        ((_node, row, markers),) = database.iter_table_rows(database.tables[0])
        self.assertNotIn("Blob", row)
        self.assertEqual(row.unreadable_values["Blob"]["status"], "long-value-unreadable")
        self.assertIn("Blob:lv-key-unresolved", markers)

    def test_srum_long_term_tables_are_rows_and_the_cap_is_disclosed(self) -> None:
        blob = _minimal_ese_database_with_catalog().replace(b"TestTable", b"{FEE4E}LT")
        path = self.root / "SRUDB.dat"
        path.write_bytes(blob)
        self.assertEqual([row["table_name"] for row in srum_ese.iter_srudb_schema_rows(path)], ["{FEE4E}LT"])
        coverage = execution.build_srum_database_inventory_record(path).details["srum_schema_row_coverage"]
        self.assertEqual((coverage["available_rows"], coverage["rows_truncated"]), (1, False))
        with mock.patch.object(execution, "MAX_NATIVE_SRUM_SCHEMA_ROWS", 0):
            coverage = execution.build_srum_database_inventory_record(path).details["srum_schema_row_coverage"]
        self.assertEqual((coverage["emitted_rows"], coverage["rows_truncated"]), (0, True))


class ExecutionTests(TempRootCase):
    def test_shimcache_windows_8_time_and_windows_10_timeless_entry(self) -> None:
        moment = dt.datetime(2015, 6, 7, 8, 9, 10)
        raw = "C:\\Tools\\a.exe".encode("utf-16-le")
        path = struct.pack("<H", len(raw)) + raw

        def entry(body: bytes) -> bytes:
            return b"10ts" + struct.pack("<II", 0, len(body)) + body

        windows_8 = bytes(0x80) + entry(path + struct.pack("<HIIQI", 0, 2, 0, filetime(moment), 0))
        (row,) = execution.decode_shimcache_value_data(windows_8)[0]
        self.assertEqual((row["last_mod_date"], row["exec_flag"]), ("2015-06-07T08:09:10+00:00", True))
        windows_10 = bytes(0x34) + entry(path + struct.pack("<QI", 0, 0)) + entry(path + struct.pack("<QI", filetime(moment), 0))
        rows = execution.decode_shimcache_value_data(windows_10)[0]
        self.assertEqual([(row["cache_order"], row.get("last_mod_date", "")) for row in rows], [(0, ""), (1, "2015-06-07T08:09:10+00:00")])

    def test_bam_export_yields_every_program_with_its_time(self) -> None:
        sid = "S-1-5-21-1-2-3-1001"
        names = {
            "\\Device\\HarddiskVolume3\\Windows\\a.exe": dt.datetime(2024, 1, 2, 3, 4, 5),
            "\\Device\\HarddiskVolume3\\Windows\\b.exe": dt.datetime(2024, 2, 2, 3, 4, 5),
            "Microsoft.Windows.ShellExperienceHost_cw5n1h2txyewy": dt.datetime(2024, 3, 2, 3, 4, 5),
        }
        lines = ["Windows Registry Editor Version 5.00", "", f"[HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\Services\\bam\\State\\UserSettings\\{sid}]"]
        for name, moment in names.items():
            data = ",".join(f"{byte:02x}" for byte in struct.pack("<QQQ", filetime(moment), 0, 0))
            lines.append('"' + name.replace("\\", "\\\\") + f'"=hex:{data}')
        lines += ['"Version"=dword:00000001', '"SequenceNumber"=dword:0000002a', ""]
        (self.root / "bam.reg").write_text("\r\n".join(lines), encoding="utf-16")
        rows = list(execution.collect_execution_reg_exports(self.root))
        self.assertEqual(
            {row.details["executable_path"]: row.details["timestamp"] for row in rows},
            {name: moment.isoformat() + "+00:00" for name, moment in names.items()},
        )
        self.assertEqual({row.details["user_sid"] for row in rows}, {sid})
        self.assertEqual(len({row.details["registry_value_path"] for row in rows}), 3)

    def test_qword_size_is_a_number_and_a_qword_filetime_a_time(self) -> None:
        self.assertEqual(execution.parse_reg_value('"Size"=hex(b):00,10,00,00,00,00,00,00'), ("Size", "4096"))
        ticks = filetime(dt.datetime(2024, 4, 1, 6, 7, 8)).to_bytes(8, "little")
        line = '"LastTime"=hex(b):' + ",".join(f"{byte:02x}" for byte in ticks)
        self.assertEqual(execution.parse_reg_value(line), ("LastTime", "2024-04-01T06:07:08+00:00"))

    def test_srum_export_with_an_extra_field_is_read_once(self) -> None:
        path = self.root / "srum.csv"
        path.write_text("AppId,BytesSent\na.exe,1\nb.exe,2,extra\nc.exe,3\n", encoding="utf-8")
        with mock.patch.object(collection_index, "open_content", wraps=collection_index.open_content) as opened:
            rows = list(execution.collect_srum_imports(self.root))
        self.assertEqual([row.details["bytes_sent"] for row in rows], [1, 2, 3])
        self.assertEqual({row.details["source_hashes"]["sha256"] for row in rows}, {hashlib.sha256(path.read_bytes()).hexdigest()})
        self.assertEqual(opened.call_count, 1)

    def test_undecodable_srum_export_and_unreadable_pca_file_are_reported(self) -> None:
        (self.root / "srum.csv").write_bytes("AppId,BytesSent\n한글.exe,1\n".encode("cp949"))
        (row,) = execution.collect_srum_imports(self.root)
        self.assertEqual((row.artifact_type, row.details["errno"]), ("collection-error", errno.EILSEQ))
        (self.root / "PcaAppLaunchDic.txt").write_text("C:\\a.exe|2024-01-02 03:04:05.678\n", encoding="utf-8")
        with mock.patch.object(pca, "read_hashed_bytes", side_effect=PermissionError(errno.EACCES, "denied")):
            (row,) = pca.collect_pca_text_files(self.root, "windows-execution")
        self.assertEqual((row.artifact_type, row.details["errno"]), ("collection-error", errno.EACCES))


class SmallDecoderTests(TempRootCase):
    def test_superfetch_partial_reads_are_marked_truncated(self) -> None:
        unknown = b"\x01\x02\x03\x04" + bytes(100)
        self.assertFalse(superfetch.superfetch_profile(unknown, 104)["scan_truncated"])
        self.assertTrue(superfetch.superfetch_profile(unknown[:50], 104)["scan_truncated"])
        detail = {"declared_uncompressed_size": 200_000, "status": "truncated-block"}
        with mock.patch.object(superfetch, "decompress_mem0", return_value=(bytes(65536), detail)):
            self.assertTrue(superfetch.superfetch_profile(b"MEM0" + struct.pack("<I", 200_000), 8)["scan_truncated"])

    def test_network_shell_item_flags_come_from_the_flags_byte(self) -> None:
        name = b"\\\\server\\share\0"
        item = struct.pack("<HBBB", 5 + len(name), 0x42, 0x11, 0xC1) + name
        self.assertEqual(decode_shell_item_entry(item)["network_flags"], 0xC1)


def volume_record(number: int, attributes: list[bytes], *, base: int = 0) -> bytes:
    body = b"".join(attributes) + b"\xff\xff\xff\xff\0\0\0\0"
    record = bytearray(1024)
    record[:4] = b"FILE"
    struct.pack_into("<HHQHHHHIIQHHI", record, 4, 0x30, 3, 0, 1, 1, 0x38, 1, 0x38 + len(body), 1024, base, 9, 0, number)
    record[0x38 : 0x38 + len(body)] = body
    record[0x30:0x36] = b"\1\0" + record[510:512] + record[1022:1024]
    record[510:512] = record[1022:1024] = b"\1\0"
    return bytes(record)


def resident(kind: int, value: bytes) -> bytes:
    length = (24 + len(value) + 7) & ~7
    return struct.pack("<IIBBHHHIHBB", kind, length, 0, 0, 24, 0, 0, len(value), 24, 0, 0) + value.ljust(length - 24, b"\0")


def reference(record: int, generation: int) -> int:
    return generation << 48 | record


def file_name(name: str, namespace: int) -> bytes:
    ticks = filetime(dt.datetime(2024, 1, 17, 21, 20))
    head = struct.pack("<5Q", reference(5, 5), *[ticks] * 4) + bytes(16) + struct.pack("<IIBB", 32, 0, len(name), namespace)
    return resident(0x30, head + name.encode("utf-16-le"))


def usn_record(usn: int, frn: int, name: str, reason: int) -> bytes:
    raw = name.encode("utf-16-le")
    length = (60 + len(raw) + 7) & ~7
    ticks = filetime(dt.datetime(2024, 1, 17, 21, 20)) + usn * 10**7
    head = struct.pack("<IHHQQQQIIIIHH", length, 2, 0, frn, reference(5, 5), usn, ticks, reason, 0, 0, 32, len(raw), 60)
    return head + raw.ljust(length - 60, b"\0")


class NativeNtfsTests(TempRootCase):
    def native(self, kind: str) -> list[dict[str, object]]:
        return [row.details for row in filesystem.collect_native_ntfs_artifacts(self.root) if row.artifact_type == kind]

    def test_journal_events_of_a_reused_record_number_are_not_joined(self) -> None:
        records = filesystem.parse_usn_records(
            usn_record(1, reference(50, 3), "old.tmp", 0x100) + usn_record(2, reference(50, 5), "secret.docx", 0x80000200)
        )
        (deleted,) = filesystem.usn_delete_lifecycle_preview(records)["candidates"]
        self.assertEqual((deleted["lifecycle_status"], deleted["create_usn"]), ("delete-without-prior-create-in-window", ""))
        renames = filesystem.parse_usn_records(
            usn_record(1, reference(50, 3), "a.txt", 0x1000) + usn_record(2, reference(50, 9), "other.txt", 0x2000)
        )
        self.assertEqual(filesystem.usn_rename_pair_preview(renames)["pairs"], [])
        later = {"path": "\\Windows\\Temp\\later.tmp", "chain": [{"sequence_number": 6, "name": "later.tmp", "parent_record_number": 5}]}
        (transition,) = filesystem.usn_bounded_state_replay_preview(records[1:], {50: later})["transitions"]
        self.assertEqual((transition["transition"], transition["previous_path"]), ("delete", ""))

    def test_mft_path_is_the_long_name_not_file_content(self) -> None:
        content = "C:\\Users\\victim\\other\\secret.docx".encode("utf-16-le")
        names = [file_name("CONFID~1.TXT", 2), file_name("confidential notes.txt", 1)]
        (self.root / "$MFT").write_bytes(
            volume_record(0, [file_name("$MFT", 3)])
            + volume_record(1, [*names, resident(0x80, content)])
            + volume_record(2, [resident(0x80, b"x")], base=reference(1, 1))
        )
        rows = self.native("mft-record")
        self.assertEqual([row["file_path"] for row in rows], ["$MFT", "confidential notes.txt", ""])

    def test_partial_mft_scan_is_disclosed(self) -> None:
        (self.root / "$MFT").write_bytes(b"".join(volume_record(number, [file_name(f"{number}.txt", 3)]) for number in range(4)))
        (whole,) = self.native("mft-file")
        self.assertFalse(whole["scan_truncated"])
        with mock.patch.object(filesystem, "NATIVE_SCAN_LIMIT", 2048):
            (cut,) = self.native("mft-file")
        self.assertTrue(cut["scan_truncated"])

    def test_journal_behind_leading_sparse_zeros_is_read(self) -> None:
        zeros = 20 * 1024 * 1024
        (self.root / "$J").write_bytes(bytes(zeros) + usn_record(9, reference(50, 3), "late.txt", 0x100))
        self.assertEqual([row["record_offset"] for row in self.native("usn-record")], [zeros])

    def test_log_file_signatures_are_counted_and_a_partial_scan_is_not_complete(self) -> None:
        (self.root / "$LogFile").write_bytes((b"RCRD" + bytes(4092)) * 3000)
        (row,) = filesystem.collect_ntfs_logfile_artifacts(self.root)
        self.assertEqual(row.details["signature_counts"], [{"value": "log_record_page", "count": 2048}])
        self.assertFalse(row.details["validation_checks"]["bounded_scan_completed"])

    def test_version_3_journal_records_name_their_mft_records(self) -> None:
        users, alice = synth.reference(64, 2), synth.reference(65, 7)
        (self.root / "$MFT").write_bytes(synth.build_mft(synth.parity_mft_specs()))
        refs = (0xABCDEF << 64) | alice
        (self.root / "$J").write_bytes(
            synth.usn_v3("alice report.txt", 0x100, alice, users, 1, synth.ticks(1))
            + synth.usn_v3("refs.txt", 0x100, refs, (1 << 127) | users, 2, synth.ticks(2))
            + synth.usn_v4(alice, users, 3, 0x2, [(0, 4096)])
        )
        ntfs, foreign, extents = self.native("usn-record")
        for row in (ntfs, extents):
            self.assertEqual(row["file_reference_number_decoded"],
                             {"format": "file-id-128", "hex": f"{alice:032x}", "record_number": 65, "sequence_number": 7})
            self.assertEqual(row["parent_file_reference_number_decoded"]["record_number"], 64)
        self.assertEqual(ntfs["usn_bounded_mft_path"]["path_candidate"], "\\Users\\alice report.txt")
        # WHY: a ReFS file ID uses all 128 bits; its low bytes are no NTFS record number.
        self.assertNotIn("record_number", foreign["file_reference_number_decoded"])
        self.assertEqual((foreign["usn_bounded_mft_path"]["file_reference_number"],
                          foreign["usn_bounded_mft_path"]["path_candidate"]), ("", ""))

    def test_name_with_an_unpaired_surrogate_is_neither_shortened_nor_called_valid(self) -> None:
        name, shown = "a\ud800b.txt", "a\ufffdb.txt"
        raw = name.encode("utf-16-le", "surrogatepass").hex()
        stream = synth.MftSpec(1, names=[("plain.txt", synth.WIN32, synth.reference(5, 5))],
                               extra_attribute=synth._resident(0x80, b"x", attribute_id=9, name="s1"))
        blob = bytearray(synth.build_mft([synth.MftSpec(0, names=[(name, synth.WIN32, synth.reference(5, 5))]), stream]))
        position = blob.index("s1".encode("utf-16-le"))
        blob[position : position + 2] = b"\x00\xdc"
        named, streamed = filesystem.parse_mft_record_headers(bytes(blob))
        (entry,) = named["file_name_entries"]
        self.assertEqual((entry["file_name"], entry["file_name_utf16le"], named["validation_status"]),
                         (shown, raw, "valid-with-warnings"))
        self.assertTrue([item for item in named["validation_warnings"] if item.startswith("file-name-invalid-utf16:")])
        self.assertEqual(streamed["attributes"][-1]["name"], "\ufffd1")
        self.assertTrue([item for item in streamed["validation_warnings"] if item.startswith("attribute-name-invalid-utf16:")])
        (record,) = filesystem.parse_usn_records(synth.usn_v2(name, 0x100, 1, 5, 1, synth.ticks(1)))
        self.assertEqual((record["file_name"], record["file_name_utf16le"], record["file_name_decode_status"]),
                         (shown, raw, "invalid-utf16"))

    def test_records_marked_baad_are_counted(self) -> None:
        for size in (1024, 4096):
            with self.subTest(size=size):
                specs = [synth.MftSpec(number, names=[(f"{number}.txt", synth.WIN32, synth.reference(5, 5))]) for number in range(4)]
                blob = bytearray(synth.build_mft(specs, size=size))
                blob[2 * size : 2 * size + 4] = b"BAAD"
                blob[size + 700 : size + 704] = b"BAAD"
                (self.root / "$MFT").write_bytes(blob)
                (row,) = self.native("mft-file")
                self.assertEqual((row["native_record_count"], row["baad_record_count"], row["baad_record_offsets"]), (3, 1, [2 * size]))

    def test_upper_case_recycle_bin_folder_is_read(self) -> None:
        folder = self.root / "$RECYCLE.BIN" / "S-1-5-21-1"
        folder.mkdir(parents=True)
        name = "C:\\a.txt\0"
        ticks = filetime(dt.datetime(2024, 1, 2, 3, 4, 5))
        (folder / "$iABCDEF.txt").write_bytes(struct.pack("<QQQI", 2, 5, ticks, len(name)) + name.encode("utf-16-le"))
        (row,) = filesystem.collect_recycle_bin_artifacts(self.root)
        self.assertEqual((row.details["original_path"], row.details["deleted_at"]), ("C:\\a.txt", "2024-01-02T03:04:05+00:00"))


class SameBytesTests(TempRootCase):
    """A source replaced right after its first read: no row may pair one file's digest with the other's content."""

    def check(self, path: Path, collect, found: str, planted: str, *codecs_: str) -> None:
        original = path.read_bytes()
        replaced = original
        for codec in codecs_:
            replaced = replaced.replace(found.encode(codec), planted.encode(codec))
        self.assertNotEqual(original, replaced)
        self.assertEqual(len(original), len(replaced))
        digests = {hashlib.sha256(original).hexdigest(): planted, hashlib.sha256(replaced).hexdigest(): found}
        real_open = Path.open
        real_read = Path.read_bytes
        swapped = []

        def swap() -> None:
            if not swapped:
                swapped.append(True)
                staged = path.with_name(path.name + ".staged")
                with real_open(staged, "wb") as handle:
                    handle.write(replaced)
                staged.replace(path)

        class Swapping:
            def __init__(self, context) -> None:
                self.context = context

            def __enter__(self):
                return self.context.__enter__()

            def __exit__(self, *failure):
                result = self.context.__exit__(*failure)
                swap()
                return result

        real_content = collection_index.open_content

        def open_content(target, *args, **kwargs):
            context = real_content(target, *args, **kwargs)
            return Swapping(context) if Path(target) == path else context

        def open_path(target, mode="r", *args, **kwargs):
            context = real_open(target, mode, *args, **kwargs)
            return Swapping(context) if target == path and not swapped else context

        def read_bytes(target):
            data = real_read(target)
            if target == path:
                swap()
            return data

        with (
            mock.patch.object(collection_index, "open_content", open_content),
            mock.patch.object(Path, "open", open_path),
            mock.patch.object(Path, "read_bytes", read_bytes),
        ):
            rows = [row for row in collect() if row.artifact_type != "collection-error"]
        self.assertTrue(swapped)
        texts = [(row.details["source_hashes"]["sha256"], json.dumps(row.details, ensure_ascii=False, default=str)) for row in rows]
        self.assertTrue(any(found in text or planted in text for _digest, text in texts))
        for digest, text in texts:
            self.assertNotIn(digests[digest], text)

    def test_registry_hives(self) -> None:
        amcache = write_hive(self.root, "Amcache.hve", amcache_hive())
        self.check(amcache, lambda: execution.build_native_amcache_records(amcache), "demo.exe", "evil.exe", "utf-16-le")
        for build, found, planted, codec in (
            (execution.build_native_shimcache_records, "a.exe", "b.exe", "utf-16-le"),
            (execution.build_native_bam_dam_records, "cmd.exe", "bad.exe", "latin-1"),
        ):
            system = write_hive(self.root, "SYSTEM", build_system_hive())
            with self.subTest(build=build.__name__):
                self.check(system, lambda build=build, system=system: build(system), found, planted, codec)

    def test_userassist_and_shellbags(self) -> None:
        user = Key("ROOT")
        count = user.path(
            "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\\Count"
        )
        record = bytearray(72)
        struct.pack_into("<I", record, 4, 3)
        struct.pack_into("<Q", record, 60, filetime(dt.datetime(2025, 5, 30)))
        count.value(codecs.encode("C:\\Tool\\tool.exe", "rot_13"), REG_BINARY, bytes(record))
        hive = write_hive(self.root, "NTUSER.DAT", HiveWriter().build(user))
        encoded = codecs.encode("tool.exe", "rot_13"), codecs.encode("evil.exe", "rot_13")
        self.check(hive, lambda: execution.build_native_userassist_records(hive), *encoded, "latin-1")
        bags = write_hive(self.root, "UsrClass.dat", build_usrclass_shellbags())
        self.check(bags, lambda: shellbags.collect_native_shellbag_hive(bags), "급여대장", "가나다라", "utf-16-le")

    def test_srum_powershell_and_superfetch(self) -> None:
        srum = self.root / "SRUDB.dat"
        srum.write_bytes(_minimal_ese_database_with_catalog().replace(b"TestTable", b"{FEE4E}LT"))
        self.check(srum, lambda: execution.collect_srum_dat_inventory(self.root), "{FEE4E}LT", "{D10CA}LT", "latin-1")
        history = self.root.joinpath("Users", "kim", *execution.POWERSHELL_HISTORY)
        history.parent.mkdir(parents=True)
        history.write_bytes(b"whoami\n")
        self.check(history, lambda: execution.collect_powershell_history(self.root), "whoami", "ipconf", "latin-1")
        database = self.root.joinpath(*superfetch.SUPERFETCH_ROOT, "AgAppLaunch.db")
        database.parent.mkdir(parents=True)
        database.write_bytes(bytes(64) + "\\VOLUME{01d2c4c5b1f0b3a0-90ab12cd}\\TOOLS\\AAAA.EXE\0".encode("utf-16-le") + bytes(64))
        self.check(database, lambda: superfetch.collect_superfetch_databases(self.root), "AAAA.EXE", "BBBB.EXE", "utf-16-le")


class LaterExecutionTests(TempRootCase):
    def test_windows_8_amcache_numeric_value_names(self) -> None:
        values = {"15": "C:\\tools\\evil.exe", "101": "0000" + "a" * 40, "0": "Evil", "1": "ACME", "6": "100"}
        fields = execution.amcache_schema_row_fields({"section": "File", "values": values})
        self.assertEqual(
            (fields["executable_path"], fields["sha1"], fields["product_name"], fields["publisher"], fields["size_bytes"]),
            ("C:\\tools\\evil.exe", "a" * 40, "Evil", "ACME", "100"),
        )

    def test_xp_userassist_counter_offset_is_stated(self) -> None:
        layout = execution.userassist_value_layout(struct.pack("<IIQ", 1, 6, filetime(dt.datetime(2005, 1, 2))))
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
        column = ese_native.EseColumn(300, "x", 12, codepage=949)
        self.assertEqual(ese_native.parse_column_value(column, "홍길동".encode("cp949")), "홍길동")
        value = b"\x18\x04\x00" + struct.pack("<I", 0x0FFFFFFF) + b"abcd"
        with mock.patch.dict("sys.modules", {"dissect": None, "dissect.util": None, "dissect.util.compression": None}):
            self.assertEqual(ese_native.decompress_ese_value(value), b"abcd")


class SearchIndexTests(TempRootCase):
    def collect(self) -> list:
        return list(search_index.WindowsSearchIndexProvider().collect(self.root))

    def test_export_with_extra_column_or_foreign_code_page(self) -> None:
        export = self.root / "windows-search.csv"
        export.write_text("Path,Size\nC:\\a,1\nC:\\b,2,extra\n", encoding="utf-8")
        self.assertEqual([row.artifact_type for row in self.collect()].count("windows-search-index-entry"), 2)
        export.write_bytes("Path,Size\nC:\\한글,1\n".encode("cp949"))
        (row,) = self.collect()
        self.assertEqual((row.artifact_type, row.details["errno"]), ("collection-error", errno.EILSEQ))

    def test_edb_changed_while_read_gives_no_rows(self) -> None:
        database = self.root / "Windows.edb"
        database.write_bytes(_minimal_ese_database_with_catalog())
        real = search_index.build_edb_inventory_record

        def rewrite(path: Path, *arguments: object):
            record = real(path, *arguments)
            with path.open("ab") as handle:
                handle.write(b"more")
            return record

        with mock.patch.object(search_index, "build_edb_inventory_record", rewrite):
            rows = self.collect()
        self.assertEqual({(row.artifact_type, row.details.get("reason")) for row in rows}, {("collection-error", "changed during collection")})

    def test_row_candidate_without_its_own_url_does_not_borrow_the_first(self) -> None:
        details = {
            "path_candidates": ["C:\\a.docx", "C:\\b.docx"],
            "url_candidates": ["https://example.test/a"],
            "content_candidates": [],
        }
        urls = {row["item_path"]: row["url"] for row in search_index.build_search_row_candidates(details) if row["item_path"]}
        self.assertEqual(urls, {"C:\\a.docx": "https://example.test/a", "C:\\b.docx": ""})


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

    def test_unreadable_recent_folder_is_reported_and_other_users_continue(self) -> None:
        blocked, readable = self.recent("a"), self.recent("b")
        for folder in (blocked, readable):
            (folder / "x.lnk").write_bytes(b"not a link")
        real = recent_files.recent_folder_files

        def listing(folder: Path, pattern: str) -> list[Path]:
            if blocked in (folder, *folder.parents):
                raise PermissionError(errno.EACCES, "denied")
            return real(folder, pattern)

        with mock.patch.object(recent_files, "recent_folder_files", listing):
            rows = list(recent_files.WindowsRecentFilesProvider().collect(self.root))
        self.assertEqual([row.details.get("errno") for row in rows if row.artifact_type == "collection-error"], [errno.EACCES])
        self.assertIn("b", {row.details.get("user") for row in rows})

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
