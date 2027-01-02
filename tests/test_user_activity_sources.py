"""User activity rows built from what the collectors really write (not from hand-made details)."""

from __future__ import annotations

import codecs
import struct
import tempfile
import unittest
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from rapidtriage.core.artifacts.collection import get_artifact_collector
from rapidtriage.core.user_activity import (
    ARTIFACT_ACTION_MAP,
    ActivityRow,
    classify_row,
)
from tests.browser_cache_fixtures import sample_webcache
from tests.test_d16_ntfs_usb import recycle_v2
from tests.test_parser_quality_prefetch_lnk import destlist_v3_entry
from tests.test_parser_quality_registry import (
    REG_BINARY,
    REG_SZ,
    HiveWriter,
    Key,
    build_system_hive,
    build_usrclass_shellbags,
    filetime,
    sz,
    write_hive,
)
from tests.windows_artifact_fixtures import (
    build_minimal_lnk,
    build_minimal_ole_jumplist_streams,
    build_windows_artifact_fixture,
)

SID = "S-1-5-21-1-2-3-1001"
OPENED = datetime(2024, 5, 6, 7, 8, 9, tzinfo=timezone.utc)
TARGET_TIME = datetime(2020, 1, 1, tzinfo=timezone.utc)
KEY_TIME_TEXT = "2025-05-30T03:27:49+00:00"
EXPLORER = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer"


def userassist_value(run_counter: int, ran: datetime | None) -> bytes:
    record = bytearray(72)
    struct.pack_into("<I", record, 4, run_counter)
    struct.pack_into("<Q", record, 60, filetime(ran) if ran else 0)
    return bytes(record)


def ntuser_hive() -> bytes:
    root = Key("ROOT")
    count = root.path(f"{EXPLORER}\\UserAssist\\{{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}}\\Count")
    count.value(codecs.encode("C:\\Tools\\ran.exe", "rot_13"), REG_BINARY, userassist_value(12, OPENED))
    count.value(codecs.encode("C:\\Tools\\only-focused.exe", "rot_13"), REG_BINARY, userassist_value(0, None))
    recent = root.path(f"{EXPLORER}\\RecentDocs")
    recent.value("0", REG_BINARY, sz("older.docx")).value("1", REG_BINARY, sz("newest.docx"))
    recent.value("MRUListEx", REG_BINARY, struct.pack("<3I", 1, 0, 0xFFFFFFFF))
    root.path(f"{EXPLORER}\\RunMRU").value("a", REG_SZ, sz("cmd\\1")).value("MRUList", REG_SZ, sz("a"))
    root.path(f"{EXPLORER}\\TypedPaths").value("url1", REG_SZ, sz("C:\\Windows"))
    root.path("Software\\Microsoft\\Internet Explorer\\TypedURLs").value("url1", REG_SZ, sz("https://typed.example/"))
    return HiveWriter().build(root)


def amcache_hive() -> bytes:
    root = Key("ROOT")
    row = root.path("Root\\InventoryApplicationFile\\a.exe|1234567890abcdef")
    row.value("LowerCaseLongPath", REG_SZ, sz("c:\\tools\\present.exe"))
    return HiveWriter().build(root)


def build_evidence(root: Path) -> None:
    build_windows_artifact_fixture(root)
    write_hive(root, "Users/alice/NTUSER.DAT", ntuser_hive())
    write_hive(root, "Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat", build_usrclass_shellbags())
    write_hive(root, "Windows/System32/config/SYSTEM", build_system_hive())
    write_hive(root, "Windows/AppCompat/Programs/Amcache.hve", amcache_hive())
    recent = root / "Users/alice/AppData/Roaming/Microsoft/Windows/Recent"
    (recent / "plan.lnk").write_bytes(build_minimal_lnk("C:\\Docs\\plan.docx", TARGET_TIME))
    entry = destlist_v3_entry(number=1, host=b"host", path="C:\\Docs\\plan.docx", modified=OPENED, pin=-1, access_count=2)
    jumplist = build_minimal_ole_jumplist_streams(
        [
            ("1", build_minimal_lnk("C:\\Docs\\plan.docx", TARGET_TIME)),
            ("2", build_minimal_lnk("C:\\Docs\\no-entry.docx", TARGET_TIME)),
            ("DestList", struct.pack("<II", 3, 1).ljust(32, b"\0") + entry),
        ]
    )
    for path, data in (
        (recent / "AutomaticDestinations/9b9cdc69c1c24e2b.automaticDestinations-ms", jumplist),
        (root / f"$Recycle.Bin/{SID}/$IABCDEF.txt", recycle_v2("C:\\Users\\alice\\secret.txt")),
        (root / "Users/alice/Desktop/tool.lnk", build_minimal_lnk("C:\\Tools\\tool.exe", TARGET_TIME)),
        (root / "Users/alice/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat", sample_webcache()[0]),
        (
            root / "Windows/INF/setupapi.dev.log",
            b">>>  [Device Install (Hardware initiated) - USBSTOR\\Disk&Ven_SanDisk&Prod_Ultra&Rev_1.00\\4C53&0]\r\n"
            b">>>  2024/03/05 08:00:00.000: Section start\r\n<<<  2024/03/05 08:00:02.000: Section end\r\n",
        ),
    ):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


class CollectedActivityTests(unittest.TestCase):
    rows: dict[str, list[ActivityRow]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        # WHY: evidence copies often lie below the examiner's own profile, whose name is not an evidence user.
        root = Path(cls.tmp.name).resolve() / "Users" / "examiner" / "case"
        build_evidence(root)
        cls.rows = defaultdict(list)
        cls.artifact_types = set()
        for kind, rules in ARTIFACT_ACTION_MAP.items():
            for record in get_artifact_collector(kind).collect(root):
                if record.artifact_type not in rules:
                    continue
                cls.artifact_types.add((kind, record.artifact_type))
                row = classify_row(record.artifact_type, kind, {"details": record.details}, (str(root),))
                if row is not None:
                    cls.rows[record.artifact_type].append(row)

    def one(self, artifact_type: str, target: str) -> ActivityRow:
        [row] = [row for row in self.rows[artifact_type] if row.target == target]
        return row

    def test_every_mapped_type_is_collected_and_gives_rows_with_a_target(self) -> None:
        self.assertEqual(self.artifact_types, {(kind, name) for kind, rules in ARTIFACT_ACTION_MAP.items() for name in rules})
        for artifact_type, rows in self.rows.items():
            self.assertTrue(all(row.target for row in rows), artifact_type)
        self.assertNotIn("examiner", {row.user_raw for rows in self.rows.values() for row in rows})

    def test_document_open_time_is_the_opening_and_the_file_time_is_named(self) -> None:
        opened, file_time, label = OPENED.isoformat(), TARGET_TIME.isoformat(), "대상 파일 수정 시각"
        for artifact_type, expected in (
            ("recent-shortcut", ("document-open", "", file_time, label)),
            ("jumplist-entry", ("document-open", opened, file_time, label)),
        ):
            row = self.one(artifact_type, "C:\\Docs\\plan.docx")
            self.assertEqual((row.action, row.time, row.other_time, row.other_time_label), expected)
            self.assertEqual(row.user_raw, "alice")
        times = {row.target: row.time for row in self.rows["registry-user-activity"] if row.action == "document-open"}
        self.assertEqual(times, {"newest.docx": KEY_TIME_TEXT, "older.docx": ""})
        local_file = self.one("browser-history", "file:///C:/Users/alice/Documents/plan.docx")
        self.assertEqual((local_file.action, local_file.time), ("document-open", "2024-07-01T10:21:00+00:00"))

    def test_presence_is_not_execution(self) -> None:
        for artifact_type, target, label in (
            ("shimcache-schema-entry", "C:\\Tools\\a.exe", "프로그램 파일 수정 시각"),
            ("amcache-schema-row", "c:\\tools\\present.exe", "Amcache 항목 기록 시각"),
        ):
            row = self.one(artifact_type, target)
            self.assertEqual((row.action, row.time, row.other_time_label), ("program-presence", "", label))
            self.assertTrue(row.other_time)

    def test_program_runs(self) -> None:
        run = self.one("userassist-schema-entry", "C:\\Tools\\ran.exe")
        self.assertEqual((run.action, run.time, run.user_raw), ("program-execution", OPENED.isoformat(), "alice"))
        self.assertNotIn("C:\\Tools\\only-focused.exe", [row.target for row in self.rows["userassist-schema-entry"]])
        [bam] = self.rows["bam-schema-entry"]
        self.assertEqual((bam.time, bam.user_raw), ("2025-05-29T23:30:00.0000003+00:00", SID))
        [prefetch] = self.rows["prefetch-file"]
        self.assertEqual((prefetch.time, prefetch.target, prefetch.user_raw), ("2024-04-01T09:10:11+00:00", "POWERSHELL.EXE", ""))
        self.assertEqual({row.target for row in self.rows["registry-user-activity"] if row.action == "program-execution"}, {"cmd"})

    def test_web_folders_devices_logons_and_deletions(self) -> None:
        self.assertIn(("https://contoso.example/downloads", "2024-02-03T04:05:06+00:00"), [(row.target, row.time) for row in self.rows["browser-visit"]])
        self.assertIn(("C:\\Users\\alice\\Downloads\\installer.exe", "2024-02-04T05:06:07+00:00"), [(row.target, row.time) for row in self.rows["browser-download"]])
        self.assertEqual({(row.action, row.time, row.other_time) for row in self.rows["shellbag-entry"]}, {("folder-open", "", KEY_TIME_TEXT)})
        [device] = self.rows["windows-usb-device"]
        self.assertEqual((device.time[:19], device.other_time[:19], device.other_time_label), ("2025-05-30T03:27:49", "2025-05-30T03:27:48", "설치 시각"))
        [installed] = self.rows["usb-setupapi-device"]
        self.assertEqual((installed.time, installed.other_time), ("", "2024-03-05T08:00:00.000"))
        [logon] = self.rows["eventlog-logon-session"]
        self.assertEqual((logon.time, logon.target, logon.user_raw), ("2024-04-01T01:02:03.000000+00:00", "10.0.0.5", "alice"))
        [deleted] = self.rows["recycle-bin-entry"]
        self.assertEqual((deleted.target, deleted.time, deleted.user_raw), ("C:\\Users\\alice\\secret.txt", "2024-01-01T00:00:00+00:00", SID))


class TemplateShortcutTests(unittest.TestCase):
    def test_folder_shortcut_and_jump_list_entry_both_record_folder_opens(self) -> None:
        path = r"C:\Docs\Reports.2024"
        link = bytearray(build_minimal_lnk(path, TARGET_TIME))
        struct.pack_into("<I", link, 0x18, 0x11)
        entry = destlist_v3_entry(number=1, host=b"host", path=path, modified=OPENED, pin=-1, access_count=2)
        container = build_minimal_ole_jumplist_streams([
            ("DestList", struct.pack("<II", 3, 1).ljust(32, b"\0") + entry), ("1", bytes(link)),
        ])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            recent = root / "Users/Lab/AppData/Roaming/Microsoft/Windows/Recent"
            automatic = recent / "AutomaticDestinations"
            automatic.mkdir(parents=True)
            (recent / "folder.lnk").write_bytes(link)
            (automatic / "1.automaticDestinations-ms").write_bytes(container)
            rows = get_artifact_collector("recent-files").collect(root)
            actions = [a for r in rows if (a := classify_row(r.artifact_type, "recent-files", r.to_dict()))]
        self.assertCountEqual([(a.action, a.target, a.time) for a in actions], [
            ("folder-open", path, ""), ("folder-open", path, OPENED.isoformat()),
        ])

    def test_template_link_remains_evidence_but_not_a_user_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for user in ("Default", "DefaultAlice"):
                link = root / "Users" / user / "AppData/Roaming/Microsoft/Windows/Recent/guide.lnk"
                link.parent.mkdir(parents=True)
                link.write_bytes(build_minimal_lnk(r"C:\Docs\guide.docx", TARGET_TIME))
            links = [r for r in get_artifact_collector("recent-files").collect(root) if r.artifact_type == "recent-shortcut"]
            self.assertCountEqual([r.details["user"] for r in links], ["Default", "DefaultAlice"])
            actions = [a for r in links if (a := classify_row(r.artifact_type, "recent-files", r.to_dict()))]
            self.assertEqual([(a.user_raw, a.action, a.direct) for a in actions], [("DefaultAlice", "document-open", True)])

    def test_template_destlist_entries_keep_the_record_without_attributing_an_open(self) -> None:
        entry = destlist_v3_entry(number=1, host=b"host", path=r"C:\Docs\plan.docx", modified=OPENED, pin=-1, access_count=2)
        data = build_minimal_ole_jumplist_streams([("DestList", struct.pack("<II", 3, 1).ljust(32, b"\0") + entry)])
        users = ["Default01", "PublicA", "alpha", "건우", "lab.user", "J Smith", "bob", "usr9", "test_2", "summer"]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for user in [*users, "Default", "DEFAULT USER", "All Users"]:
                recent = root / "Users" / user / "AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations"
                recent.mkdir(parents=True)
                (recent / "1.automaticDestinations-ms").write_bytes(data)
            rows = [r for r in get_artifact_collector("recent-files").collect(root) if r.artifact_type == "jumplist-entry"]
            self.assertEqual(len(rows), len(users) + 3)
            actions = [a for r in rows if (a := classify_row(r.artifact_type, "recent-files", r.to_dict()))]
            self.assertCountEqual([(a.user_raw, a.action) for a in actions], [(name, "document-open") for name in users])


if __name__ == "__main__":
    unittest.main()
