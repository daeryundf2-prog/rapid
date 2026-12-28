"""Values of Windows records whose stored number, bytes or name does not mean what it seems to.

Expected values are worked out by hand from the format descriptions named in each test.
"""

from __future__ import annotations

import struct
import tempfile
import unittest
import uuid
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

from rapidtriage.artifacts.windows import browser_webstorage, pca
from rapidtriage.artifacts.windows.execution.userassist import userassist_value_layout
from rapidtriage.artifacts.windows.os_account.native_sam import (
    collect_native_sam_records,
)
from rapidtriage.artifacts.windows.prefetch.scca import prefetch_trace_chain_status
from rapidtriage.artifacts.windows.prefetch.values import (
    executable_hint,
    prefetch_hash_hint,
)
from rapidtriage.artifacts.windows.recent_files import (
    appid_resolution_fields,
    build_appid_index,
)
from rapidtriage.artifacts.windows.recent_files.constants import LNK_CLSID
from rapidtriage.artifacts.windows.recent_files.lnk import (
    parse_lnk_metadata_from_bytes,
)
from rapidtriage.artifacts.windows.registry import WindowsRegistryProvider
from rapidtriage.artifacts.windows.registry_depth.network import channel_hints_ssid
from rapidtriage.artifacts.windows.system.tasks import task_temporal_profile
from rapidtriage.core.appid import appid_folder_matches
from rapidtriage.core.files.recorded_times import FileTime
from rapidtriage.core.report_evidence import evidence_facts
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events
from rapidtriage.core.triage_rules.catalog import load_catalog
from rapidtriage.core.windows_versions import windows_os_name
from tests.test_parser_quality_registry import (
    REG_DWORD,
    REG_MULTI_SZ,
    REG_SZ,
    HiveWriter,
    Key,
    build_sam_hive,
    sz,
    write_hive,
)
from tests.windows_artifact_fixtures import build_minimal_lnk

FILETIME_2024 = 133614366710000000


class ExecutionValueTests(unittest.TestCase):
    def test_pca_record_types(self) -> None:
        """https://www.sygnia.co/blog/new-windows-11-pca-artifact/ : 0 Installer failed ... 3 PCA Resolve is called."""
        lines = [f"2024-05-29 06:11:11.123|{kind}|c:\\a.exe||||| message" for kind in range(6)]
        entries, malformed, _ = pca._parse_pca_bytes("PcaGeneralDb0.txt", "\n".join(lines).encode())
        self.assertEqual(malformed, 0)
        labels = [str(entry["record_type_label"]) for entry in entries]
        self.assertEqual(
            [label.split("(")[0] for label in labels],
            ["설치 프로그램 실패", "드라이버 차단", "비정상 종료", "PCA Resolve 호출", "뜻 확인 못 함", ""],
        )
        self.assertEqual([entry["record_type"] for entry in entries], ["0", "1", "2", "3", "4", "5"])

    def test_windows_xp_userassist_counter_starts_at_five(self) -> None:
        def counters(stored: int) -> tuple[object, object]:
            layout = userassist_value_layout(struct.pack("<IIQ", 1, stored, FILETIME_2024))
            return layout["run_counter"], layout["run_counter_raw"]

        self.assertEqual([counters(stored) for stored in (6, 12, 5, 2)], [(1, 6), (7, 12), (0, 5), (None, 2)])
        seven = bytearray(72)
        struct.pack_into("<I", seven, 4, 6)
        self.assertEqual(userassist_value_layout(bytes(seven))["run_counter"], 6)

    def test_operation_prefetch_name(self) -> None:
        name = "Op-EXPLORER.EXE-A80E4F97-000000F5.pf"
        self.assertEqual((executable_hint(name), prefetch_hash_hint(name)), ("EXPLORER.EXE", "A80E4F97"))
        self.assertEqual((executable_hint("A-B.EXE-12345678.pf"), prefetch_hash_hint("A-B.EXE-12345678.pf")), ("A-B.EXE", "12345678"))

    def test_windows_8_trace_chain_entries_have_twelve_bytes(self) -> None:
        self.assertEqual(prefetch_trace_chain_status(bytes(100 + 5 * 12), 26, 100, 5), "counted")
        self.assertEqual(prefetch_trace_chain_status(bytes(100 + 5 * 12 - 1), 26, 100, 5), "declared-out-of-bounds")


class RegistryValueTests(unittest.TestCase):
    def test_windows_11_is_named_by_its_build(self) -> None:
        root = Key("ROOT")
        version = root.path(r"Microsoft\Windows NT\CurrentVersion")
        for name, value in (("ProductName", "Windows 10 Pro"), ("DisplayVersion", "23H2"), ("CurrentBuild", "22631")):
            version.value(name, REG_SZ, sz(value))
        with tempfile.TemporaryDirectory() as tmp:
            write_hive(Path(tmp), "Windows/System32/config/SOFTWARE", HiveWriter().build(root))
            rows = {row.artifact_type: row.details for row in WindowsRegistryProvider().collect(Path(tmp))}
        details = rows["windows-os-version"]
        self.assertEqual((details["os_name"], details["product_name"]), ("Windows 11 Pro", "Windows 10 Pro"))
        self.assertEqual(details["raw_preview"], "Windows 11 Pro 23H2 (ProductName: Windows 10 Pro)")
        self.assertEqual(rows["registry-summary"]["os_version"]["os_name"], "Windows 11 Pro")
        for name, build, expected in (
            ("Windows 10 Pro", "19045", "Windows 10 Pro"), ("Windows 10 Home", "22000", "Windows 11 Home"),
            ("Windows Server 2022 Standard", "20348", "Windows Server 2022 Standard"), ("Windows 10 Pro", "", "Windows 10 Pro"),
        ):
            self.assertEqual(windows_os_name(name, build), expected)

    def test_service_pack_and_internet_explorer_are_part_of_the_version(self) -> None:
        """Windows 7 has no DisplayVersion: its service pack is ``CSDVersion``. Internet Explorer 11 keeps "9.11..." in ``Version``."""
        root = Key("ROOT")
        version = root.path(r"Microsoft\Windows NT\CurrentVersion")
        for name, value in (("ProductName", "Windows 7 Ultimate"), ("CurrentVersion", "6.1"), ("CSDVersion", "Service Pack 1"), ("SystemRoot", "C:\\Windows")):
            version.value(name, REG_SZ, sz(value))
        explorer = root.path(r"Microsoft\Internet Explorer")
        for name, value in (("Version", "9.11.9600.17691"), ("svcVersion", "11.0.9600.17691")):
            explorer.value(name, REG_SZ, sz(value))
        with tempfile.TemporaryDirectory() as tmp:
            write_hive(Path(tmp), "Windows/System32/config/SOFTWARE", HiveWriter().build(root))
            details = next(row.details for row in WindowsRegistryProvider().collect(Path(tmp)) if row.artifact_type == "windows-os-version")
        self.assertEqual(
            [details[name] for name in ("current_version", "service_pack", "system_root", "internet_explorer_version")],
            ["6.1", "Service Pack 1", "C:\\Windows", "11.0.9600.17691"],
        )

    def test_volume_labels_come_from_windows_search_and_readyboost(self) -> None:
        """CFReDS 2015 PC image, answer 22: the label of the USB stick is in both keys. ReadyBoost writes the volume serial
        number in decimal: 3034076057 is B4D8-5399, the serial number in the boot sector of that stick."""
        root = Key("ROOT")
        cache = r"Microsoft\Windows Search\VolumeInfoCache"
        root.path(cache + r"\C:").value("VolumeLabel", REG_SZ, sz(""))
        root.path(cache + r"\E:").value("VolumeLabel", REG_SZ, sz("MY $_@"))
        device = "_??_USBSTOR#Disk&Ven_SanDisk&Prod_Cruzer#4C53&0#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
        card = "_??_SD#VID_03&OID_5344#5&1#{53f56307-b6bf-11d0-94f2-00a0c91efb8b}"
        version = root.path(r"Microsoft\Windows NT\CurrentVersion")
        version.value("InstallDate", REG_DWORD, struct.pack("<I", 4_000_000_000))
        for name in ("TO_B__MY $_@_3034076057", device + "A_B_1551191358", "ED_Q___3389815368", card + "CARD_1"):
            root.path("Microsoft\\Windows NT\\CurrentVersion\\EMDMgmt\\" + name)
        with tempfile.TemporaryDirectory() as tmp:
            write_hive(Path(tmp), "Windows/System32/config/SOFTWARE", HiveWriter().build(root))
            rows = [row.details for row in WindowsRegistryProvider().collect(Path(tmp)) if row.artifact_type == "windows-mounted-device"]
        self.assertEqual(
            sorted((row["volume_label"], row.get("drive_letter"), row.get("volume_serial_number"), row.get("usb_serial_number")) for row in rows if row.get("volume_serial_number")),
            [("", None, "CA0C-7A48", ""), ("A_B", None, "5C75-4D3E", "4C53&0"), ("CARD", None, "0000-0001", ""), ("MY $_@", None, "B4D8-5399", "")],
        )
        self.assertEqual([(row["volume_label"], row["drive_letter"]) for row in rows if row.get("drive_letter")], [("MY $_@", "E:")])
        self.assertTrue(all("설치 원본" in row["evidence_note"] for row in rows), "every key is older than this installation")

    def test_files_left_out_of_shadow_copies_and_backups(self) -> None:
        """The same case, answer 50: an OST is not in the shadow copy because Outlook put it on this list."""
        root = Key("ROOT")
        root.path("Select").value("Current", REG_DWORD, struct.pack("<I", 1))
        lists = root.path(r"ControlSet001\Control\BackupRestore")
        ost = r"$UserProfile$\AppData\Local\Microsoft\Outlook\*.ost"
        lists.path("FilesNotToSnapshot").value("OutlookOST", REG_MULTI_SZ, sz(ost) + b"\0\0")
        lists.path("FilesNotToBackup").value("Power Management", REG_MULTI_SZ, sz(r"\hiberfil.sys") + b"\0\0")
        with tempfile.TemporaryDirectory() as tmp:
            write_hive(Path(tmp), "Windows/System32/config/SYSTEM", HiveWriter().build(root))
            rows = [row.details for row in WindowsRegistryProvider().collect(Path(tmp)) if row.artifact_type == "windows-backup-exclusion"]
        self.assertEqual(
            [(row["exclusion_list"], row["value_name"], row["excluded_paths"]) for row in rows],
            [("FilesNotToSnapshot", "OutlookOST", [ost]), ("FilesNotToBackup", "Power Management", [r"\hiberfil.sys"])],
        )

    def test_product_column_shows_the_corrected_name_first(self) -> None:
        family = next(family for family in load_catalog().families if family["id"] == "system-info")
        column = next(column for column in family["core_columns"] if column["label"] == "제품")
        self.assertEqual((column["key"], column["aliases"][0]), ("os_name", "product_name"))

    def test_report_of_an_older_run_names_windows_11(self) -> None:
        stored = {"product_name": "Windows 10 Pro", "display_version": "23H2", "current_build": "22631"}
        facts = dict(evidence_facts({"disclosures": {"registry_context": {"os_version": stored}}}, None))
        self.assertEqual(facts["운영체제"], "Windows 11 Pro 23H2 22631 (레지스트리의 제품 이름: Windows 10 Pro)")

    def test_korean_wireless_network_name(self) -> None:
        def hint(name: bytes) -> dict[str, str]:
            return channel_hints_ssid(len(name).to_bytes(4, "little") + name.ljust(32, b"\0"))

        name = "우리집와이파이"
        self.assertEqual(hint(name.encode("cp949")), {"ssid": name, "ssid_encoding": "cp949", "ssid_hex": name.encode("cp949").hex()})
        self.assertEqual((hint(name.encode())["ssid"], hint(name.encode())["ssid_encoding"]), (name, "utf-8"))
        self.assertEqual((hint(b"Caf\xe9")["ssid"], hint(b"Caf\xe9")["ssid_encoding"]), ("Café", "latin-1"))
        self.assertEqual(channel_hints_ssid(b""), {"ssid": "", "ssid_encoding": "", "ssid_hex": ""})

    def test_administrators_are_known_by_the_group_sid(self) -> None:
        # WHY: hive format: same length in UTF-16, so the offsets of the fixture's alias stay right.
        hive = build_sam_hive()
        translated = hive.replace("Administrators".encode("utf-16-le"), "Administradore".encode("utf-16-le"))
        self.assertNotEqual(hive, translated)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "SAM"
            path.write_bytes(translated)
            records, _ = collect_native_sam_records(path)
        account = next(row.details for row in records if row.artifact_type == "windows-sam-account")
        self.assertEqual(account["group_memberships"], ["Administradore"])
        self.assertTrue(account["admin_member"])


class TaskTimelineTests(unittest.TestCase):
    def test_task_registration_is_on_the_timeline(self) -> None:
        root = ET.fromstring("<Task><RegistrationInfo><Date>2025-05-30T10:00:00</Date></RegistrationInfo></Task>")
        details = {"task_name": "Updater", "task_temporal_profile": task_temporal_profile(root, FileTime(""), [])}
        events = list(iter_artifact_detail_events("task-scheduler-task", details))
        self.assertEqual(
            [(event["event_type"], event["timezone"]) for event in map(dict, events)],
            [("artifact-task-scheduler-task-registered", "local-unknown")],
        )
        self.assertTrue(str(dict(events[0])["timestamp"]).startswith("2025-05-30T10:00:00"))


class ShortcutValueTests(unittest.TestCase):
    def test_an_absolute_id_list_beats_the_relative_path(self) -> None:
        """[MS-SHLLINK] 2.4: RELATIVE_PATH is relative to the link's own folder."""
        def item(body: bytes) -> bytes:
            return struct.pack("<H", len(body) + 2) + body

        def entry(kind: int, name: bytes) -> bytes:
            return item(bytes([kind, 0]) + struct.pack("<IHHH", 0, 0x5ABD, 0x3000, 0x20) + name + b"\0" * (2 - len(name) % 2))

        ids = (
            item(b"\x1f\x50" + uuid.UUID("20d04fe0-3aea-1069-a2d8-08002b30309d").bytes_le)
            + item(b"\x2fC:\\" + b"\0" * 19) + entry(0x31, b"Tools") + entry(0x32, b"evil.exe") + b"\0\0"
        )
        relative = "..\\..\\Tools\\evil.exe"
        header = struct.pack("<I", 0x4C) + LNK_CLSID + struct.pack("<II", 0x1 | 0x8 | 0x80, 0x20) + bytes(24) + struct.pack("<IIIHHII", 1, 0, 1, 0, 0, 0, 0)
        details = parse_lnk_metadata_from_bytes(
            header + struct.pack("<H", len(ids)) + ids + struct.pack("<H", len(relative)) + relative.encode("utf-16-le") + bytes(4)
        )
        self.assertEqual((details["target_path"], details["target_path_source"]), ("C:\\Tools\\evil.exe", "link-target-id-list"))
        self.assertEqual(details["relative_path"], relative)

    def test_a_link_target_with_a_variable_confirms_the_folder_of_the_app_id(self) -> None:
        for target, hashed, expected in (
            (r"%windir%\system32\notepad.exe", r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe", True),
            (r"%SystemRoot%\System32\notepad.exe", r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\notepad.exe", True),
            (r"%windir%\system32\notepad.exe", r"{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}\notepad.exe", False),
            (r"%ProgramFiles%\Office\a.exe", r"{6D809377-6AF0-444B-8957-A3773F02200E}\Office\a.exe", True),
            (r"%ProgramFiles%\Office\a.exe", r"{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}\Office\a.exe", False),
            (r"%ProgramFiles(x86)%\Office\a.exe", r"{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}\Office\a.exe", True),
        ):
            with self.subTest(target=target, hashed=hashed):
                self.assertIs(appid_folder_matches(target, hashed), expected)

    def test_app_id_of_the_32_bit_folder_is_not_shown_as_system32(self) -> None:
        """https://hexacorn.com/tools/appid_calc.pl : {D65231B0-...}\\notepad.exe is 918e0ecb43d17e23, in SysWOW64."""
        syswow64_id = "918e0ecb43d17e23"
        system32, syswow64 = r"C:\Windows\System32\notepad.exe", r"C:\Windows\SysWOW64\notepad.exe"

        def index_of(*targets: str) -> dict[str, str]:
            with tempfile.TemporaryDirectory() as tmp:
                programs = Path(tmp) / "ProgramData/Microsoft/Windows/Start Menu/Programs"
                programs.mkdir(parents=True)
                for number, target in enumerate(targets):
                    (programs / f"{number}.lnk").write_bytes(build_minimal_lnk(target, datetime(2026, 1, 1, tzinfo=timezone.utc)))
                return build_appid_index(Path(tmp))

        both = appid_resolution_fields(syswow64_id, index_of(system32, syswow64))
        self.assertEqual((both["application_name"], both["application_path"]), ("notepad.exe", syswow64))
        only_64 = appid_resolution_fields(syswow64_id, index_of(system32))
        self.assertEqual(
            (only_64["application_name"], only_64["application_path"], only_64["application_path_candidate"]),
            ("notepad.exe", "", system32),
        )


class IndexedDbValueTests(unittest.TestCase):
    """Chromium idb_value_wrapping.cc: FF 11 02 + Snappy, FF 11 01 + blob size and index, behind the record version."""

    BODY = b'\xff\x15\xff\x0fo"\x04body"\x25contract signed by Kim, contract void{\x01'
    # WHY: Snappy format: length 52, literal of 37 bytes, copy of 9 bytes from 24 back ("contract "), literal of the last 6 bytes.
    COMPRESSED = (
        bytes([52, (37 - 1) << 2]) + BODY[:37] + bytes([((9 - 1) << 2) | 2]) + (24).to_bytes(2, "little")
        + bytes([(6 - 1) << 2]) + BODY[46:]
    )

    def fields(self, value: bytes) -> tuple[object, object]:
        row = browser_webstorage._value_fields(browser_webstorage.INDEXEDDB, value)
        return row["value_text"], row["value_encoding"]

    def test_compressed_value_is_read_whole(self) -> None:
        self.assertEqual(len(self.BODY), 52)
        self.assertEqual(
            self.fields(b"\x01\xff\x11\x02" + self.COMPRESSED), ("body contract signed by Kim, contract void", "snappy+v8-string-scan")
        )
        self.assertEqual(self.fields(b"\x01" + self.BODY)[1], "v8-string-scan")

    def test_unread_values_say_so(self) -> None:
        self.assertEqual(self.fields(b"\x01\xff\x11\x02" + self.COMPRESSED[:-3]), ("", "snappy-undecodable"))
        self.assertEqual(self.fields(b"\x01\xff\x11\x01\xb2\x05\x00"), ("", "external-blob-reference"))


if __name__ == "__main__":
    unittest.main()
