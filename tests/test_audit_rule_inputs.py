"""Rules whose input no collector wrote: the fields are now read from independently built files."""

from __future__ import annotations

import struct
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

from rapidtriage.artifacts._shared import normalize_key
from rapidtriage.artifacts.generic.archive import collect_archive_inventory
from rapidtriage.artifacts.generic.documents import collect_document_metadata_risk
from rapidtriage.artifacts.generic.ole import ole_object_storages
from rapidtriage.artifacts.mobile.normalize import normalize_message
from tests.test_audit_rule_conclusions import run_rows

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PACKAGE_REL = "http://schemas.openxmlformats.org/package/2006/relationships"


def collected(collector, files: dict[str, bytes]) -> dict[str, dict[str, object]]:
    """``{file name: row}`` of a collector over one folder."""
    with tempfile.TemporaryDirectory() as temp:
        for name, data in files.items():
            (Path(temp) / name).write_bytes(data)
        return {Path(row.path).name: {"artifact_type": row.artifact_type, "path": row.path, "details": row.details} for row in collector(Path(temp))}


def ooxml(parts: dict[str, str]) -> bytes:
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "x"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("[Content_Types].xml", "<Types/>")
            for name, text in parts.items():
                archive.writestr(name, text)
        return path.read_bytes()


def pdf(updates: int, *, linearized: bool = False) -> bytes:
    """ISO 32000-1 7.5: one object per section; each section's trailer names the previous one with /Prev."""
    body = bytearray(b"%PDF-1.7\n")
    if linearized:
        body += b"1 0 obj\n<< /Linearized 1 /N 1 >>\nendobj\n"
    offsets: list[int] = []
    for number in range(updates + (2 if linearized else 1)):
        item = len(body)
        body += b"%d 0 obj\n<< /Producer (p) >>\nendobj\n" % (number + 2)
        offsets.append(len(body))
        body += b"xref\n%d 1\n%010d 00000 n \ntrailer\n<< /Size %d /Info 2 0 R" % (number + 2, item, number + 3)
        if len(offsets) > 1:
            body += b" /Prev %d" % offsets[-2]
        body += b" >>\nstartxref\n%d\n%%%%EOF\n" % offsets[-1]
    return bytes(body)


class DocumentContentTests(unittest.TestCase):
    def test_pdf_updates_are_the_sections_after_the_first_save(self) -> None:
        """ISO 32000-1 7.5.6 (incremental updates) and Annex F: a linearized file has two sections and two %%EOF by itself."""
        rows = collected(
            collect_document_metadata_risk,
            {"plain.pdf": pdf(0), "signed.pdf": pdf(2), "web.pdf": pdf(0, linearized=True), "webedit.pdf": pdf(1, linearized=True), "cut.pdf": pdf(2).replace(b"/Prev", b"/Prex", 1).replace(b"/Prev ", b"/Prev 9")},
        )
        counts = {name: row["details"].get("incremental_update_count") for name, row in rows.items()}
        self.assertEqual({key: counts[key] for key in ("plain.pdf", "signed.pdf", "web.pdf", "webedit.pdf")}, {"plain.pdf": 0, "signed.pdf": 2, "web.pdf": 0, "webedit.pdf": 1})
        self.assertIsNone(counts["cut.pdf"])
        flags, _ = run_rows({"document": list(rows.values())})
        self.assertEqual(
            sorted(item["evidence"]["document"] for item in flags["documents.pdf_incremental_update"]), ["signed.pdf", "webedit.pdf"]
        )

    def test_authors_objects_and_dde_of_office_packages(self) -> None:
        """ECMA-376 17.13.5 (w:ins/w:del w:author), 17.13.4 (comments), 17.16.5.17 (DDEAUTO), 18.14.4 (ddeLink); body text is no attribute."""
        relationship = f'<Relationships xmlns="{PACKAGE_REL}"><Relationship Id="rId5" Type="{REL}/oleObject" Target="embeddings/oleObject1.bin"/><Relationship Id="rId6" Type="{REL}/package" Target="embeddings/chart.xlsx"/></Relationships>'
        document = (
            f'<w:document xmlns:w="{W}"><w:body><w:p><w:ins w:id="1" w:author="Lee &amp; Co" w:date="2024-05-01T00:00:00Z"><w:r><w:t>x</w:t></w:r></w:ins>'
            '<w:r><w:t>w:author="Nobody"</w:t></w:r><w:r><w:instrText>DDE</w:instrText></w:r><w:r><w:instrText>AUTO c:\\\\windows\\\\cmd.exe</w:instrText></w:r></w:p></w:body></w:document>'
        )
        comments = f'<w:comments xmlns:w="{W}"><w:comment w:id="0" w:author="Park" w:date="2024-05-01T00:00:00Z"/></w:comments>'
        rows = collected(
            collect_document_metadata_risk,
            {
                "a.docx": ooxml({"word/document.xml": document, "word/comments.xml": comments, "word/_rels/document.xml.rels": relationship}),
                "b.xlsx": ooxml({"xl/comments1.xml": "<comments><authors><author>Choi</author><author>tc={0-1}</author></authors></comments>", "xl/externalLinks/externalLink1.xml": '<externalLink><ddeLink ddeService="cmd"/></externalLink>'}),
                "plain.docx": ooxml({"word/document.xml": f'<w:document xmlns:w="{W}"><w:body><w:p><w:r><w:t>DDEAUTO is a field</w:t></w:r></w:p></w:body></w:document>'}),
            },
        )
        details = {name: row["details"] for name, row in rows.items()}
        self.assertEqual((details["a.docx"]["tracked_change_authors"], details["a.docx"]["comment_authors"]), (["Lee & Co"], ["Park"]))
        self.assertEqual((details["a.docx"]["ole_object_count"], details["a.docx"]["dde_present"]), (1, True))
        self.assertEqual((details["b.xlsx"]["comment_authors"], details["b.xlsx"]["dde_present"]), (["Choi"], True))
        self.assertEqual((details["plain.docx"]["ole_object_count"], details["plain.docx"]["dde_present"]), (0, False))
        for row in rows.values():
            row["details"]["author"] = "Kim"
        flags, _ = run_rows({"document": list(rows.values())})
        self.assertEqual(flags["documents.tracked_authors_many"][0]["evidence"]["authors"], ["Lee & Co", "Park"])
        self.assertEqual(sorted(item["evidence"]["document"] for item in flags["documents.macro_or_ole"]), ["a.docx", "b.xlsx"])

    def test_embedded_objects_of_binary_office_files(self) -> None:
        """[MS-DOC] 2.1.10 ObjectPool storage, [MS-XLS] 2.1.7 embedding storages (MBD + 8 hex digits)."""
        names = ["ObjectPool/_1234567890/\x01Ole", "ObjectPool/_1234567890/CONTENTS", "ObjectPool/_1234567891/\x01Ole", "WordDocument", "MBD0001A2B3/Workbook", "MBDx/y"]
        self.assertEqual(ole_object_storages(names), {"ObjectPool/_1234567890", "ObjectPool/_1234567891", "MBD0001A2B3"})


def seven_zip(header: bytes, *, packed: bytes = b"") -> bytes:
    """7zFormat.txt: signature header (CRC, next header offset and size) and the end header."""
    start = struct.pack("<QQI", len(packed), len(header), zlib.crc32(header))
    return b"7z\xbc\xaf\x27\x1c\x00\x04" + struct.pack("<I", zlib.crc32(start)) + start + packed + header


class HiddenFileListTests(unittest.TestCase):
    def test_encrypted_file_lists_of_rar_and_7z(self) -> None:
        """RAR 5.0 technote (archive encryption header, type 4); RAR 4 MHD_PASSWORD 0x0080; 7zFormat.txt (0x17, coder 06F10701)."""
        rar5 = b"Rar!\x1a\x07\x01\x00"
        rar4 = b"Rar!\x1a\x07\x00"
        lzma = b"\x17\x06\x10\x01\x09\x20\x00\x07\x0b\x01\x00\x01\x23\x03\x01\x01\x05\x5d\x00\x00\x10\x00\x0c\x40\x00\x00"
        aes = b"\x17\x06\x10\x01\x09\x20\x00\x07\x0b\x01\x00\x02\x24\x06\xf1\x07\x01\x0a\x53\x07" + bytes(16) + b"\x00\x00"
        rows = collected(
            collect_archive_inventory,
            {
                "hidden5.rar": rar5 + b"\x11\x22\x33\x44\x21\x04\x00\x00\x01\x0f" + bytes(16),
                "open5.rar": rar5 + b"\x11\x22\x33\x44\x0b\x01\x05\x07\x00\x06\x01\x01" + bytes(16),
                "hidden4.rar": rar4 + b"\xce\x99\x73\x80\x00\x0d\x00" + bytes(20),
                "open4.rar": rar4 + b"\xcf\x90\x73\x00\x00\x0d\x00" + bytes(20),
                "hidden.7z": seven_zip(aes, packed=b"\x00" * 40),
                "open.7z": seven_zip(lzma, packed=b"\x00" * 40),
                "cut.7z": seven_zip(aes, packed=b"\x00" * 40)[:50],
                "text.rar": b"not an archive",
            },
        )
        hidden = {name: row["details"]["archive_inventory_profile"].get("header_encrypted") for name, row in rows.items()}
        self.assertEqual(
            hidden,
            {"hidden5.rar": True, "open5.rar": False, "hidden4.rar": True, "open4.rar": False, "hidden.7z": True, "open.7z": False, "cut.7z": None, "text.rar": None},
        )
        flags, _ = run_rows({"document": list(rows.values())})
        self.assertEqual(
            sorted(item["evidence"]["archive"] for item in flags["archives.header_encrypted_list_hidden"]), ["hidden.7z", "hidden4.rar", "hidden5.rar"]
        )


class MessageFieldTests(unittest.TestCase):
    @staticmethod
    def message(name: str = "messages.json", **fields: object) -> dict[str, object]:
        row = {normalize_key(key): value for key, value in {"service": "WhatsApp", "conversation_id": "c", "body": "hi", **fields}.items()}
        return {"artifact_type": "mobile-message", "path": name, "details": normalize_message(row, Path(name))}

    def test_server_time_and_timer_columns_reach_their_rules(self) -> None:
        """WhatsApp msgstore columns timestamp / receipt_server_timestamp / ephemeral_duration, Signal expires_in; epoch milliseconds."""
        sent = 1714557600000
        rows = [
            self.message(timestamp=sent, receipt_server_timestamp=sent + 1800_000),
            self.message(timestamp=sent, receipt_server_timestamp=sent + 60_000, ephemeral_duration=604800),
            self.message(timestamp=sent, received_timestamp=sent + 7200_000, expires_in=0),
            self.message("m.csv", timestamp="2024-05-01 19:00:00", server_timestamp="2024-05-01T10:00:00Z"),
        ]
        flags, _ = run_rows({"mobile-export": rows})
        self.assertEqual([item["index"] for item in flags["messenger.server_client_skew"]], [0])
        self.assertEqual(flags["messenger.server_client_skew"][0]["evidence"]["skew_seconds"], 1800)
        self.assertEqual([item["index"] for item in flags["messenger.disappearing_on"]], [1])


class ShortcutTimeTests(unittest.TestCase):
    def test_zero_target_times_use_the_header_for_local_and_network_links(self) -> None:
        from rapidtriage.artifacts.windows.recent_files import (
            parse_lnk_metadata_from_bytes,
        )
        from tests.test_d19_formats import lnk_header
        from tests.test_parser_quality_prefetch_lnk import (
            link_info_local,
            link_info_network,
        )

        local = link_info_local(1, "L", "C:\\Lab\\", "notes.txt")
        network = link_info_network(r"\\lab\share", "notes.txt")
        rows = []
        for info, ticks in ((local, 0), (network, 0), (b"", 0), (network, 2**64 - 1), (local, 2**64 - 1)):
            header = bytearray(lnk_header(2 if info else 0))
            struct.pack_into("<Q", header, 0x24, ticks)
            rows.append({"artifact_type": "recent-shortcut", "details": parse_lnk_metadata_from_bytes(bytes(header) + info + bytes(4))})
        flags, _ = run_rows({"recent-files": rows})
        self.assertEqual([r["index"] for r in flags["lnk.timestamp_anomaly"]], [0, 1])

    def test_shortcut_file_times_come_from_the_image_listing(self) -> None:
        """MS-SHLLINK holds no time of the link file itself; $STANDARD_INFORMATION of the listing does. A copy's time is none."""
        folder = r"C:\Users\kim\Recent"
        links = [
            {"artifact_type": "recent-shortcut", "path": rf"{folder}\f{index}.lnk", "details": {"target_path": rf"C:\d\f{index}.txt", "target_created_at": created, "target_modified_at": created}}
            for index, created in enumerate(["2024-05-01T12:00:00Z", *["2024-04-01T00:00:00Z"] * 19])
        ]
        usb = {"artifact_type": "windows-usb-device", "path": "SYSTEM", "details": {"key_path": "SYSTEM\\\\ControlSet001\\\\Enum\\\\USBSTOR\\\\Disk&Ven_X\\\\1", "friendly_name": "Stick", "last_arrival_at": "2024-05-01T10:10:00Z"}}
        kinds = {"recent-files": links, "windows-registry": [usb]}
        for field, fires in (("fs_modified_at", True), ("source_file_mtime", False)):
            listing = {"summary": {}, "candidates": [{"path": rf"{folder}\f{index}.lnk", "name": f"f{index}.lnk", field: f"2024-05-01T10:{index:02}:00Z"} for index in range(20)]}
            flags, _ = run_rows(kinds, files=listing)
            self.assertEqual([item["index"] for item in flags.get("lnk.timestamp_anomaly", [])], [0] if fires else [], field)
            self.assertEqual("usb.mass_storage_activity" in flags, fires, field)


class SuperfetchTests(unittest.TestCase):
    def test_superfetch_paths_reach_the_rules_of_their_family(self) -> None:
        """libagdb: paths are volume-relative UTF-16 strings of the loaded files; they hold no run time."""
        rows = [
            {"artifact_type": "superfetch-path-candidate", "path": "AgGlGlobalHistory.db", "details": {"path_candidate": path}}
            for path in (r"\USERS\KIM\DOWNLOADS\SDELETE64.EXE", r"\USERS\KIM\DOWNLOADS\HELPER.DLL", r"\WINDOWS\SYSTEM32\NOTEPAD.EXE")
        ]
        flags, _ = run_rows({"windows-prefetch": rows})
        self.assertEqual([item["index"] for item in flags["execution.presence_suspicious_path"]], [0])
        self.assertNotIn("execution.suspicious_path", flags)
        self.assertEqual([item["index"] for item in flags["antiforensics.tool_present"]], [0])

    def test_a_file_in_several_databases_is_flagged_once_and_servicing_files_never(self) -> None:
        """NIST CFReDS "Data Leakage Case" PC: Ag*.db of a normal Windows 7 name what setup programs and servicing unpacked."""
        paths = (
            r"\USERS\INFORMANT\DOWNLOADS\GOOGLEDRIVESYNC.EXE",
            r"\$RECYCLE.BIN\S-1-5-21-1-2-3-1000\$IJEMT64.EXE",
            r"\WINDOWS\WINSXS\TEMP\80993D39B364D00137210000F80E440B\0ACED63CB364D001_MSHTA.EXE",
            r"\WINDOWS\TEMP\SDIAG_F50CFF9B-E0E6-4F82-BA37-0EBAEFDBBEE0\TS_WERQUEUE.PS1",
            r"\WINDOWS\ASSEMBLY\TMP\1KKIXJVK\MICROSOFT.WORKFLOW.COMPILER.EXE",
            r"\USERS\INFORMANT\APPDATA\LOCAL\TEMP\GUMA150.TMP\GOOGLEUPDATE.EXE",
        )
        rows = [
            {"artifact_type": "superfetch-path-candidate", "path": rf"C:\Windows\Prefetch\{name}", "details": {"path_candidate": path}}
            for name in ("AgGlGlobalHistory.db", "AgGlFgAppHistory.db")
            for path in paths
        ]
        found = run_rows({"windows-prefetch": rows})[0]["execution.presence_suspicious_path"]
        self.assertEqual([item["evidence"]["path"] for item in found], list(paths[:2]))


class NotEvaluatedTests(unittest.TestCase):
    @staticmethod
    def reasons(kinds: dict[str, list[dict[str, object]]], **options: object) -> dict[str, str]:
        _flags, summary = run_rows(kinds, **options)
        return {str(entry["id"]): str(entry["reason"]) for entry in summary["not_evaluated"]}

    def test_rules_that_judged_nothing_are_named_with_the_reason(self) -> None:
        """No hit of a rule is a result only when the rule had something to judge."""
        shortcut = {"artifact_type": "recent-shortcut", "path": "a.lnk", "details": {"target_path": r"C:\x\a.txt", "machine_id": "ws01"}}
        login = {"artifact_type": "browser-login", "path": "Login Data", "details": {"date_created": "2024-05-01T00:00:00Z", "origin": "https://a.example"}}
        reasons = self.reasons({"recent-files": [shortcut], "browser": [login]})
        self.assertEqual(
            {key: reasons.get(key) for key in ("archives.nested_deep", "eventlog.log_cleared", "browser.dl_dangerous", "lnk.target_missing", "lnk.foreign_machine", "browser.cred_first_use_new_site", "lnk.network_target")},
            {
                "archives.nested_deep": "unsupported",
                "eventlog.log_cleared": "no-output",
                "browser.dl_dangerous": "no-rows",
                "lnk.target_missing": "file-listing",
                "lnk.foreign_machine": "host-name",
                "browser.cred_first_use_new_site": "incident-window",
                "lnk.network_target": None,
            },
        )
        listing = {"summary": {}, "candidates": [], "inventory": [{"path": r"C:\Users\kim\b.txt", "name": "b.txt"}]}
        named = {"artifact_type": "windows-computer-name", "path": "SYSTEM", "details": {"computer_name": "WS01"}}
        full = self.reasons({"recent-files": [shortcut], "browser": [login], "windows-registry": [named]}, files=listing, incident_start="2024-04-01T00:00:00Z", incident_end="2024-06-01T00:00:00Z")
        self.assertFalse({"lnk.target_missing", "lnk.foreign_machine", "browser.cred_first_use_new_site"} & set(full))


if __name__ == "__main__":
    unittest.main()


class MobileExportScopeTests(unittest.TestCase):
    """Two acquisitions in one run are two devices: their lists and timelines are not one (catalogue: "한 추출물")."""

    @staticmethod
    def row(export: str, kind: str, index: int, **details: object) -> dict[str, object]:
        return {
            "artifact_type": kind,
            "path": f"C:/e/{export}/{kind}-{index}.json",
            "details": {"mobile_acquisition_root": export, **details},
        }

    def flagged(self, rule: str, rows: list[dict[str, object]]) -> set[str]:
        flags, _ = run_rows({"mobile-export": rows})
        return {str(rows[int(flag["index"])]["details"]["mobile_acquisition_root"]) for flag in flags.get(rule, [])}  # type: ignore[index]

    def test_contacts_of_one_phone_do_not_answer_for_another(self) -> None:
        def calls(export: str, number: str) -> list[dict[str, object]]:
            return [self.row(export, "mobile-call", i, phone_number=number, timestamp=f"2024-01-0{i + 1}T00:00:00Z") for i in range(5)]

        contact = self.row("a", "mobile-contact", 0, phone_number="010-1111-2222")
        rule = "mobile.call_to_unsaved_number"
        self.assertEqual(self.flagged(rule, [contact, *calls("a", "010-1111-2222"), *calls("b", "010-1111-2222")]), set())
        other = self.row("b", "mobile-contact", 0, phone_number="010-9999-8888")
        self.assertEqual(self.flagged(rule, [contact, other, *calls("a", "010-1111-2222"), *calls("b", "010-1111-2222")]), {"b"})

    def test_the_other_side_of_a_message_follows_its_direction(self) -> None:
        """An export names the phone's owner on one side of every message: the sender of an incoming message is the
        other side, the recipient of an outgoing one. Five saved friends who each wrote once do not make the owner an
        unsaved number; without a direction neither side is taken."""
        owner, stranger = "+821099990000", "+821055556666"
        friends = [f"+8210111100{i:02d}" for i in range(5)]
        rows: list[dict[str, object]] = []
        for export, direction, sender, recipient in (
            ("incoming", "Incoming", friends, [owner] * 5),
            ("outgoing", "Outgoing", [owner] * 5, [stranger] * 5),
            ("undirected", "", [stranger] * 5, [owner] * 5),
        ):
            rows += [self.row(export, "mobile-contact", i, phone_number=number) for i, number in enumerate(friends)]
            rows += [
                self.row(export, "mobile-message", i, sender=s, recipient=r, direction=direction, timestamp=f"2024-01-0{i + 1}T00:00:00Z")
                for i, (s, r) in enumerate(zip(sender, recipient))
            ]
        self.assertEqual(self.flagged("mobile.call_to_unsaved_number", rows), {"outgoing"})

    def test_a_deleted_column_is_read_as_a_flag(self) -> None:
        """Vendor exports write the Deleted column as Yes/true/1 or as words; "Not deleted" and "Intact" are no deletion."""
        values = ["Yes", "true", "1", "Deleted", "freelist", "Not deleted", "Intact", "No", "0", "Undeleted"]
        rows = [self.row(value, "mobile-message", i, deleted_state=value, timestamp="2024-01-01T00:00:00Z") for i, value in enumerate(values)]
        self.assertEqual(self.flagged("mobile.deleted_calls_sms", rows), {"Yes", "true", "1", "Deleted", "freelist"})

    def test_bursts_and_gaps_are_those_of_one_phone(self) -> None:
        calls = [
            self.row("ab"[i % 2], "mobile-call", i, phone_number="010-1111-2222", timestamp=f"2024-01-01T00:{i:02d}:00Z")
            for i in range(24)
        ]
        self.assertEqual(self.flagged("mobile.call_burst_event", calls), set())
        old = [self.row("old", "mobile-message", i, timestamp=f"2020-01-0{i + 1}T00:00:00Z") for i in range(3)]
        new = [self.row("new", "mobile-message", i, timestamp=f"2024-01-0{i + 1}T00:00:00Z") for i in range(3)]
        self.assertEqual(self.flagged("mobile.factory_reset_gap", old + new), set())
        late = self.row("old", "mobile-message", 9, timestamp="2024-01-01T12:00:00Z")
        self.assertEqual(self.flagged("mobile.factory_reset_gap", [*old, *new, late]), {"old"})

    def test_a_second_phone_does_not_move_the_centre_of_the_first(self) -> None:
        seoul = [self.row("a", "mobile-location", i, latitude=37.5, longitude=127.0) for i in range(20)]
        busan = [self.row("b", "mobile-location", i, latitude=35.1, longitude=129.0) for i in range(25)]
        self.assertEqual(self.flagged("mobile.location_outlier", seoul + busan), set())
        self.assertEqual(self.flagged("mobile.location_outlier", [*seoul, busan[0] | {"details": {**seoul[0]["details"], "latitude": 35.1, "longitude": 129.0}}]), {"a"})  # type: ignore[dict-item]
