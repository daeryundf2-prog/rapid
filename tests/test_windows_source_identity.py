import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.browser.provider import (
    WindowsBrowserArtifactsProvider,
)
from rapidtriage.artifacts.windows.execution.registry_export import (
    collect_execution_reg_exports,
)
from rapidtriage.artifacts.windows.filesystem.recycle_bin import (
    collect_recycle_bin_artifacts,
)
from rapidtriage.artifacts.windows.prefetch.provider import WindowsPrefetchProvider
from rapidtriage.artifacts.windows.recent_files.provider import (
    WindowsRecentFilesProvider,
)
from rapidtriage.artifacts.windows.registry.provider import WindowsRegistryProvider
from rapidtriage.core.user_activity import classify_row
from tests.test_parser_quality_prefetch_lnk import (
    TARGET_TIMES,
    build_destlist_v3,
    build_lnk,
    build_scca,
    link_info_local,
    link_info_network,
)
from tests.test_srum_usage_rows import (
    NETWORK_USAGE,
    USAGE_COLUMNS,
    collect,
    id_map,
    id_map_row,
    row_of,
)
from tests.windows_artifact_fixtures import build_minimal_ole_jumplist_streams


def shortcut(suffix, base="C:\\Docs\\"):
    block = (
        link_info_network(base, suffix)
        if base.startswith("\\\\")
        else link_info_local(1, "", base, suffix)
    )
    return build_lnk(block, **TARGET_TIMES)


def automatic(link, path):
    entry = dict(
        number=1,
        host=b"PC",
        path=path,
        modified=TARGET_TIMES["modified"],
        pin=-1,
        access_count=1,
    )
    return build_minimal_ole_jumplist_streams(
        [("DestList", build_destlist_v3([entry])), ("1", link)]
    )


def usage(*mapping):
    columns = USAGE_COLUMNS + [("BytesSent", 15, 8), ("BytesRecvd", 15, 8)]
    _, rows = collect(
        [
            id_map(*mapping),
            (NETWORK_USAGE, columns, [row_of("<idiiqq", 1, 45292.75, 7, 9, 100, 50)]),
        ]
    )
    return next(row for row in rows if row["table_name"] == NETWORK_USAGE)


class SourceIdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.recent = (
            self.root / "Users/operator/AppData/Roaming/Microsoft/Windows/Recent"
        )
        self.profile = (
            self.root / "Users/operator/AppData/Local/Google/Chrome/User Data/Default"
        )

    def recent_rows(self, kind):
        return [
            r.details
            for r in WindowsRecentFilesProvider().collect(self.root)
            if r.artifact_type == kind
        ]

    def test_registry_extensions(self):
        data = r"""Windows Registry Editor Version 5.00

[HKEY_CURRENT_USER\Software\Microsoft\Internet Explorer\TypedURLs]
"url1"="https://a.test"

[HKEY_CURRENT_USER\Software\Microsoft\Internet Explorer\TypedURLsTime]
"url1"=hex:00,c0,89,76,45,3c,da,01

[HKEY_LOCAL_MACHINE\AMCACHE\Root\InventoryApplicationFile\file]
"LowerCaseLongPath"="C:\\tool.exe"
"""
        for name in ("first.reg", "second.REG", "third.Reg"):
            (self.root / name).write_text(data, encoding="utf-16")
        self.assertEqual(
            sum(
                r.artifact_type == "registry-key"
                for r in WindowsRegistryProvider().collect(self.root)
            ),
            9,
        )
        self.assertEqual(
            sum(
                r.artifact_type == "amcache-entry"
                for r in collect_execution_reg_exports(self.root)
            ),
            3,
        )

    def test_jump_extensions(self):
        link = shortcut("a.txt")
        for folder, content in [
            ("AutomaticDestinations", automatic(link, r"C:\Docs\a.txt")),
            ("CustomDestinations", link),
        ]:
            directory = self.recent / folder
            directory.mkdir(parents=True)
            ext = folder[0].lower() + folder[1:] + "-ms"
            for n, case in enumerate([ext, ext.lower(), ext.upper()]):
                (directory / f"{n:016x}.{case}").write_bytes(content)
        self.assertEqual(len(self.recent_rows("jumplist-entry")), 6)

    def test_conflicting_jump_paths(self):
        folder = self.recent / "AutomaticDestinations"
        folder.mkdir(parents=True)
        dest = r"C:\Archive\b.txt"
        (folder / "abcdef0123456789.automaticDestinations-ms").write_bytes(
            automatic(shortcut("a.txt"), dest)
        )
        (entry,) = self.recent_rows("jumplist-entry")
        action = classify_row("jumplist-entry", "recent-files", {"details": entry})
        self.assertEqual(action.target, dest)
        self.assertTrue(entry["destlist_path_conflict"])
        self.assertEqual(entry["target_path"], r"C:\Docs\a.txt")
        self.assertTrue(action.time)

    def test_spellings_of_one_jump_path(self):
        folder = self.recent / "AutomaticDestinations"
        folder.mkdir(parents=True)
        share = r"\\server\share"
        for base, suffix, recorded, conflict in [
            (share, r"dir\a.txt", r"Z:\dir\a.txt", False),
            (share, r"dir\a.txt", r"Z:\a.txt", False),
            (share, r"dir\a.txt", r"Z:\b.txt", True),
            (share, "a.txt", r"\\?\UNC\server\share\a.txt", False),
            (share, "a.txt", r"\\server\other\a.txt", True),
            ("C:\\Docs\\", "a.txt", r"\\?\C:\Docs\a.txt", False),
            ("C:\\Users\\OPERAT~1\\", "a.txt", r"C:\Users\operator one\a.txt", False),
            ("C:\\Users\\OPERAT~1\\", "a.txt", r"C:\Users\guest\a.txt", True),
            ("C:\\Docs\\", "a.txt", r"D:\Docs\a.txt", True),
        ]:
            with self.subTest(recorded=recorded, base=base):
                (folder / "abcdef0123456789.automaticDestinations-ms").write_bytes(
                    automatic(shortcut(suffix, base), recorded)
                )
                (entry,) = self.recent_rows("jumplist-entry")
                self.assertEqual(bool(entry.get("destlist_path_conflict")), conflict)

    def test_unlisted_jump_folder(self):
        for name in ("AutomaticDestinations", "CustomDestinations"):
            (self.recent / name).mkdir(parents=True)
        (self.recent / "CustomDestinations/0123456789abcdef.customDestinations-ms").write_bytes(shortcut("a.txt"))
        listing = Path.iterdir

        def refused(path):
            if path.name == "AutomaticDestinations":
                raise PermissionError(13, "denied", str(path))
            return listing(path)

        with mock.patch.object(Path, "iterdir", refused):
            kinds = [r.artifact_type for r in WindowsRecentFilesProvider().collect(self.root)]
        self.assertIn("collection-error", kinds)
        self.assertIn("jumplist-entry", kinds)

    def test_cookie_stores(self):
        (self.profile / "Network").mkdir(parents=True)
        for folder, host in [
            (self.profile, "old.test"),
            (self.profile / "Network", "new.test"),
        ]:
            db = sqlite3.connect(folder / "Cookies")
            db.execute("CREATE TABLE cookies(name,host_key,creation_utc)")
            db.execute(
                "INSERT INTO cookies VALUES ('flag',?,13344473600000000)", (host,)
            )
            db.commit()
            db.close()
        rows = [
            r
            for r in WindowsBrowserArtifactsProvider().collect(self.root)
            if r.artifact_type == "browser-cookie"
        ]
        self.assertEqual(len({r.path for r in rows}), 2)

    def test_srum_conflicts(self):
        mappings = [
            id_map_row(0, 7, s.encode("utf-16le")) for s in ("Report.exe", "Edit.exe")
        ]
        mappings.extend(
            id_map_row(3, 9, bytes.fromhex("0101000000000005" + rid + "000000"))
            for rid in ("12", "13")
        )
        for order in [mappings, mappings[::-1]]:
            row = usage(*order)
            self.assertEqual((row["app_identity"], row["user_sid"]), ("", ""))
            self.assertEqual(row["bytes_total"], 150)
            self.assertEqual(row["app_id_candidates"], ["Edit.exe", "Report.exe"])
            self.assertEqual(row["user_id_candidates"], ["S-1-5-18", "S-1-5-19"])
            self.assertEqual(
                (row["app_id_status"], row["user_id_status"]), ("conflict", "conflict")
            )
        row = usage(*(id_map_row(0, 7, s.encode("utf-16le")) for s in ("Edit.exe", "EDIT.EXE")))
        self.assertEqual((row["app_identity"], row["app_id_status"]), ("Edit.exe", "resolved"))

    def recycle(
        self,
        raw,
        ticks=133485408000000001,
        ext="txt",
        body="txt",
        subdir="S-1-5-21-1-2-3-1001",
    ):
        folder = self.root / "$Recycle.Bin" / subdir
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"$I000009.{ext}").write_bytes(
            struct.pack("<QQQI", 2, 4, ticks, len(raw) // 2) + raw
        )
        (folder / f"$R000009.{body}").write_bytes(b"data")
        return next(
            r.details
            for r in collect_recycle_bin_artifacts(self.root)
            if "original_path" in r.details
        )

    def test_recycle_suffix(self):
        row = self.recycle("C:\\test.ß\0".encode("utf-16le"), ext="ß", body="ss")
        self.assertFalse(row["paired_payload_path"])

    def prefetch(self, name, paths, first_length=None):
        folder = self.root / "Windows/Prefetch"
        folder.mkdir(parents=True)
        data = bytearray(
            build_scca(
                executable=name,
                paths=paths,
                run_times=list(TARGET_TIMES.values())[:2],
                run_count_c8=2,
            )
        )
        struct.pack_into(
            "<I",
            data,
            0x128 + 16,
            first_length or len(paths[0].encode("utf-16le")) // 2,
        )
        (folder / "TOOL.EXE-6D6290C5.PF").write_bytes(data)
        return next(
            r.details
            for r in WindowsPrefetchProvider().collect(self.root)
            if r.artifact_type == "prefetch-file"
        )

    def test_prefetch_spaces(self):
        path = r"C:\Lab\ TOOL.EXE"
        self.assertEqual(
            self.prefetch(" TOOL.EXE", [path, r"D:\other\TOOL.EXE"])[
                "executable_reference_path"
            ],
            path,
        )

    def test_shortcut_spaces(self):
        self.recent.mkdir(parents=True)
        for name, base in [("local", "C:\\Docs\\"), ("net", r"\\srv\share")]:
            (self.recent / f"{name}.lnk").write_bytes(shortcut(" file.docx", base))
        self.assertEqual(
            {r["target_path"] for r in self.recent_rows("recent-shortcut")},
            {r"C:\Docs\ file.docx", r"\\srv\share\ file.docx"},
        )

    def test_broken_recycle_path(self):
        for raw in ["C:\\a\0b.txt\0", "C:\\a\ud800b.txt\0"]:
            data = raw.encode("utf-16le", "surrogatepass")
            row = self.recycle(data)
            self.assertEqual(row["metadata_status"], "partial")
            self.assertEqual(row["original_path_raw_hex"], data.hex())
            self.assertEqual(row["original_path"], "C:\\a\ufffdb.txt")

    def test_bytes_behind_a_fixed_path(self):
        path = "C:\\a.txt\0".encode("utf-16le")
        folder = self.root / "$Recycle.Bin/S-1-5-21-1-2-3-1001"
        folder.mkdir(parents=True)
        (folder / "$I000009.txt").write_bytes(
            struct.pack("<QQQ", 1, 4, 133485408000000001) + path + b"\x00\xd8" * ((520 - len(path)) // 2)
        )
        (row,) = [r.details for r in collect_recycle_bin_artifacts(self.root)]
        self.assertEqual((row["original_path"], row["metadata_status"]), (r"C:\a.txt", "parsed"))

    def test_broken_deletion_time(self):
        row = self.recycle("C:\\a.txt\0".encode("utf-16le"), 2**64 - 1)
        self.assertEqual(row["metadata_status"], "partial")
        self.assertTrue(row["metadata_issue"])
        self.assertFalse(row["deleted_at"])
        self.assertEqual(row["deleted_at_filetime"], 2**64 - 1)
        self.assertEqual(row["original_path"], r"C:\a.txt")

    def test_recycle_owner(self):
        self.assertEqual(
            self.recycle("C:\\a.txt\0".encode("utf-16le"), subdir="")["sid_hint"], ""
        )

    def test_prefetch_utf16_units(self):
        name = "A" * 27 + "💻.EXE"
        path = "C:\\Lab\\" + name
        row = self.prefetch(name, [path, r"C:\other.dll"])
        self.assertTrue(row["header_executable_name_may_be_truncated"])
        self.assertEqual(row["executable_reference_path"], path)

    def test_prefetch_header_ends_inside_a_pair(self):
        path = "C:\\Lab\\" + "A" * 28 + "💻.EXE"
        row = self.prefetch(path[7:], [path, r"C:\other.dll"])
        self.assertEqual(row["executable_reference_path"], path)

    def test_prefetch_lone_surrogate(self):
        paths = ["C:\\Lab\\a_.dll", r"C:\Lab\b.dll"]
        folder = self.root / "Windows/Prefetch"
        folder.mkdir(parents=True)
        blob = build_scca(executable="TOOL.EXE", paths=paths, run_times=[], run_count_c8=2)
        (folder / "TOOL.EXE-6D6290C5.pf").write_bytes(blob.replace(b"a\0_\0", b"a\0\x3d\xd8"))
        row = next(r.details for r in WindowsPrefetchProvider().collect(self.root) if r.artifact_type == "prefetch-file")
        self.assertEqual(row["referenced_paths"], ["C:\\Lab\\a\ufffd.dll", paths[1]])

    def test_prefetch_boundary(self):
        paths = [r"C:\LAB\a.dll", r"C:\LAB\b.dll"]
        row = self.prefetch("TOOL.EXE", paths, 20)
        self.assertEqual(row["file_metrics_decoded_count"], 1)
        self.assertEqual(row["referenced_paths"], paths[1:])
        self.assertEqual(row["file_metric_errors"][0]["index"], 0)

    def test_parent_name(self):
        self.recent.mkdir(parents=True)
        (self.recent / "a.lnk").write_bytes(shortcut("Docs"))
        (row,) = self.recent_rows("recent-shortcut")
        self.assertEqual(row["target_path"], r"C:\Docs\Docs")

    def test_invalid_unicode(self):
        self.recent.mkdir(parents=True)
        data = shortcut("d_cx").replace(b"d\0_\0c\0x\0", b"d\0\0\xd8c\0x\0")
        (self.recent / "a.lnk").write_bytes(data)
        (row,) = self.recent_rows("recent-shortcut")
        self.assertEqual(row["target_path"], "C:\\Docs\\d\ufffdcx")
        self.assertTrue(row["lnk_incomplete"])
        self.assertIn("640000d863007800", str(row["link_info"]))

    def test_jump_folder(self):
        folder = self.recent / "AutomaticDestinations"
        folder.mkdir(parents=True)
        link = bytearray(shortcut("Reports"))
        struct.pack_into("<I", link, 0x18, 0x10)
        (folder / "abcdef0123456789.automaticDestinations-ms").write_bytes(
            automatic(bytes(link), r"C:\Docs\Reports")
        )
        (row,) = self.recent_rows("jumplist-entry")
        self.assertTrue(row.get("target_is_directory"))
        self.assertEqual(
            classify_row("jumplist-entry", "recent-files", {"details": row}).action,
            "folder-open",
        )
