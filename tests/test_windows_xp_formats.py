"""Stores of Windows XP and older: what is read, and that what is not read is named."""

from __future__ import annotations

import datetime as dt
import struct
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.email_clients import EmailClientsProvider
from rapidtriage.artifacts.windows.browser import WindowsBrowserArtifactsProvider
from rapidtriage.artifacts.windows.filesystem import WindowsFilesystemProvider
from rapidtriage.artifacts.windows.os_account import WindowsOsAccountProvider
from rapidtriage.artifacts.windows.registry import WindowsRegistryProvider
from rapidtriage.core.timeline.artifact_events import build_artifact_summary
from rapidtriage.core.timeline.detail_events import iter_artifact_detail_events
from tests.test_parser_quality_registry import (
    REG_BINARY,
    REG_DWORD,
    REG_SZ,
    HiveWriter,
    Key,
    dword,
    sz,
    write_hive,
)

PROFILE = "Documents and Settings/Kim"
DBX = bytes.fromhex("cfad12fec5fd746f") + bytes(100)


SID = "S-1-5-21-1-2-3-1003"
EPOCH = dt.datetime(1601, 1, 1)
VISIT = dt.datetime(2004, 8, 20, 15, 4, 51)
LOCAL = VISIT - dt.timedelta(hours=5)


def filetime(moment: dt.datetime) -> int:
    return int((moment - EPOCH).total_seconds()) * 10_000_000


def info2(*records: tuple[int, str, int], removed: tuple[int, ...] = (), wide: bool = True) -> bytes:
    """An INFO2 file of (number, original path, size) records deleted at ``VISIT``."""
    data = struct.pack("<IIIII", 5, 0, 0, 800 if wide else 280, 0)
    for number, path, size in records:
        ansi = path.encode("cp949")
        ansi = (b"\0" + ansi[1:] if number in removed else ansi).ljust(260, b"\0")
        data += ansi + struct.pack("<IIQI", number, 2, filetime(VISIT), size)
        data += path.encode("utf-16-le").ljust(520, b"\0") if wide else b""
    return data


def url_record(location: str, primary: dt.datetime, secondary: dt.datetime, *, data: bytes = b"", file_name: str = "", hits: int = 1, version: str = "5.2") -> bytes:
    """A ``URL`` record laid out as the libmsiecf format document says."""
    old = version == "4.7"
    body = bytearray(104)
    start = 104
    placed = []
    for item in (location.encode("cp949") + b"\0", file_name.encode() + b"\0", data):
        placed.append(start)
        body += item + bytes(-len(item) % 8)
        start = len(body)
    struct.pack_into("<QQ", body, 8, filetime(secondary), filetime(primary))
    struct.pack_into("<I", body, 56 if old else 52, placed[0])
    struct.pack_into("<I", body, 64 if old else 60, placed[1] if file_name else 0)
    struct.pack_into("<II", body, 72 if old else 68, placed[2] if data else 0, len(data))
    struct.pack_into("<I", body, 88 if old else 84, hits)
    if old:
        struct.pack_into("<Q", body, 24, filetime(dt.datetime(2005, 1, 2, 3, 4, 6)))
    else:
        struct.pack_into("<HH", body, 24, (2005 - 1980) << 9 | 1 << 5 | 2, 3 << 11 | 4 << 5 | 3)
    body += bytes(-len(body) % 128)
    body[0:8] = b"URL " + struct.pack("<I", len(body) // 128)
    return bytes(body)


def index_dat(*records: bytes, free: tuple[int, ...] = (), version: str = "5.2", folders: tuple[str, ...] = ()) -> bytes:
    """An index.dat of ``records``; the blocks of those numbered in ``free`` are marked unused."""
    head = bytearray(0x4000)
    head[0:28] = f"Client UrlCache MMF Ver {version}\0".encode()
    struct.pack_into("<I", head, 72, len(folders))
    for number, name in enumerate(folders):
        struct.pack_into("<I8s", head, 76 + 12 * number, 1, name.encode())
    block = 0
    for number, record in enumerate(records):
        for _ in range(len(record) // 128):
            head[0x250 + block // 8] |= (number not in free) << block % 8
            block += 1
    return bytes(head) + b"".join(records)


class XpTestCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        (self.root / PROFILE / "Application Data").mkdir(parents=True)

    def put(self, relative: str, data: bytes) -> Path:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def collect(self, provider):
        rows = list(provider.collect(self.root))
        return rows, " ".join(provider.collection_notes)


class UnreadStoreNoteTests(XpTestCase):
    def test_outlook_express_stores_are_named_and_not_reported_as_a_missing_mail_client(self) -> None:
        folder = f"{PROFILE}/Local Settings/Application Data/Identities/{{A}}/Microsoft/Outlook Express"
        self.put(f"{folder}/alt.example.dbx", DBX)
        self.put(f"{PROFILE}/Application Data/Dropbox/config.dbx", b"encrypted database of another program")
        rows, notes = self.collect(EmailClientsProvider())
        [row] = rows
        self.assertEqual(("email-client-profile", "Kim", "Outlook Express"), (row.artifact_type, row.details["user"], row.details["mail_client"]))
        self.assertEqual(["alt.example"], [item["folder"] for item in row.details["mail_folders"]])
        self.assertIn("alt.example.dbx", notes)
        self.assertNotIn("config.dbx", notes)
        self.assertNotIn("발견되지 않았습니다", notes)

    def test_program_folders_at_their_xp_place_are_named(self) -> None:
        self.put(f"{PROFILE}/Application Data/Thunderbird/Profiles/a.default/prefs.js", b"")
        self.put(f"{PROFILE}/Local Settings/Application Data/Google/Chrome/User Data/Default/History", b"")
        _, mail = self.collect(EmailClientsProvider())
        _, web = self.collect(WindowsBrowserArtifactsProvider())
        self.assertIn("Thunderbird", mail)
        self.assertNotIn("발견되지 않았습니다", mail)
        self.assertIn("chrome", web)

    def test_windows_98_registry_is_named(self) -> None:
        self.put("WINDOWS/SYSTEM.DAT", b"CREG" + bytes(60))
        self.put("Games/system.dat", b"not a registry")
        _, notes = self.collect(WindowsOsAccountProvider())
        self.assertIn("SYSTEM.DAT", notes)
        self.assertNotIn("Games", notes)


class RecyclerIndexTests(XpTestCase):
    def bin_rows(self) -> list[dict[str, object]]:
        return [row.details for row in WindowsFilesystemProvider().collect(self.root) if row.artifact_type == "recycle-bin-entry"]

    def test_records_give_the_original_path_the_time_and_the_file_in_the_bin(self) -> None:
        self.put(f"RECYCLER/{SID}/INFO2", info2((1, "C:\\문서\\a.exe", 4096), (2, "C:\\b.txt", 512), (3, "C:\\folder.d", 9000), removed=(2,)))
        self.put(f"RECYCLER/{SID}/Dc1.exe", b"MZ" + bytes(4000))
        self.put(f"RECYCLER/{SID}/Dc3.d/inner.txt", b"x")
        first, second, third = self.bin_rows()
        self.assertEqual(
            ("C:\\문서\\a.exe", "2004-08-20T15:04:51+00:00", SID, "Dc1.exe", "present", "in-bin", "recycled"),
            (*(first[key] for key in ("original_path", "deleted_at", "sid_hint", "recycle_id", "recycle_body_status", "record_state")), first["recovery"]["deletion_state"]),
        )
        self.assertTrue(str(first["paired_payload_path"]).endswith("Dc1.exe"))
        self.assertIn("대응 휴지통 본문 있음: Dc1.exe", build_artifact_summary("recycle-bin-entry", str(first["source_path"]), first))
        self.assertEqual(("C:\\b.txt", "missing", "removed-from-bin"), (second["original_path"], second["recycle_body_status"], second["record_state"]))
        self.assertEqual(("directory", "present"), (third["paired_payload_kind"], third["recycle_body_status"]))

    def test_windows_98_record_keeps_the_drive_of_a_removed_item(self) -> None:
        self.put("RECYCLED/INFO2", info2((7, "C:\\내 문서\\a.txt", 10), removed=(7,), wide=False))
        [row] = self.bin_rows()
        self.assertEqual(("C:\\내 문서\\a.txt", "", "Dc7.txt"), (row["original_path"], row["sid_hint"], row["recycle_id"]))

    def test_content_of_another_length_is_not_called_the_deleted_file(self) -> None:
        self.put(f"RECYCLER/{SID}/INFO2", info2((1, "C:\\a.bin", 4096)))
        self.put(f"RECYCLER/{SID}/Dc1.bin", b"x" * 5000)
        self.assertEqual("size-mismatch", self.bin_rows()[0]["recycle_body_status"])

    def test_damaged_index_is_reported(self) -> None:
        self.put(f"RECYCLER/{SID}/INFO2", info2((1, "C:\\a.txt", 10), (2, "C:\\b.txt", 10))[:-100])
        rows = [row for row in WindowsFilesystemProvider().collect(self.root) if "INFO2" in row.path]
        self.assertEqual(["recycle-bin-entry", "collection-error"], [row.artifact_type for row in rows])


class IndexDatTests(XpTestCase):
    def rows(self, artifact_type: str) -> list[dict[str, object]]:
        return [row.details for row in WindowsBrowserArtifactsProvider().collect(self.root) if row.artifact_type == artifact_type]

    def test_time_zone_of_a_visit_follows_the_kind_of_history(self) -> None:
        history = f"{PROFILE}/Local Settings/History/History.IE5"
        title = "제목".encode("utf-16-le") + b"\0\0"
        data = struct.pack("<HBB", 4 + len(title), 0x10, 0x1F) + title + bytes(4)
        self.put(f"{history}/index.dat", index_dat(url_record("Visited: J. Kim@http://a.kr/", VISIT, VISIT, data=data, hits=3)))
        week = VISIT + dt.timedelta(days=5)
        self.put(f"{history}/MSHist012004081620040823/index.dat", index_dat(url_record(":2004081620040823: J. Kim@http://a.kr/", week, LOCAL)))
        self.put(f"{history}/MSHist012004082020040821/index.dat", index_dat(url_record(":2004082020040821: J. Kim@:Host: a.kr", VISIT, LOCAL)))
        main, weekly, daily = self.rows("browser-history")
        self.assertEqual(
            ("Kim", "http://a.kr/", "제목", 3, "2004-08-20T15:04:51+00:00", "UTC"),
            tuple(main[key] for key in ("user", "url", "title", "visit_count", "timestamp", "timestamp_timezone")),
        )
        self.assertEqual(
            ("2004-08-20T10:04:51", "local-unknown", "2004-08-25T15:04:51+00:00"),
            tuple(weekly[key] for key in ("timestamp", "timestamp_timezone", "history_created_at")),
        )
        self.assertEqual(
            ("2004-08-20T15:04:51+00:00", "UTC", "2004-08-20T10:04:51", "a.kr"),
            tuple(daily[key] for key in ("timestamp", "timestamp_timezone", "last_visited_local_at", "domain")),
        )

    def test_cache_and_cookie_records(self) -> None:
        cache = f"{PROFILE}/Local Settings/Temporary Internet Files/Content.IE5"
        for version in ("5.2", "4.7"):
            with self.subTest(version=version):
                page = url_record(
                    "http://a.kr/p.htm", VISIT, LOCAL, data=b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n", file_name="p[1].htm", version=version
                )
                self.put(f"{cache}/index.dat", index_dat(page, version=version, folders=("ABCD1234",)))
                self.put(f"{cache}/ABCD1234/p[1].htm", b"<html>")
                [entry] = self.rows("browser-cache-entry")
                self.assertEqual(
                    ("http://a.kr/p.htm", "2004-08-20T15:04:51+00:00", "2005-01-02T03:04:06+00:00", "hashed", 6, "text/html"),
                    tuple(entry[key] for key in ("url", "accessed_at", "expires_at", "body_status", "body_size", "content_type")),
                )
        self.put(f"{PROFILE}/Cookies/index.dat", index_dat(url_record("Cookie:j. kim@a.kr/x", VISIT, LOCAL)))
        [cookie] = self.rows("browser-cookie")
        self.assertEqual(("a.kr", "/x", "j. kim"), (cookie["host"], cookie["path"], cookie["webcache_user"]))

    def test_deleted_and_damaged_records_are_told_apart(self) -> None:
        kept, gone = (url_record(f"Visited: k@http://{name}.kr/", VISIT, VISIT) for name in ("kept", "gone"))
        damaged = bytearray(url_record("Visited: k@http://c.kr/", VISIT, VISIT))
        damaged[4:8] = b"\xff\xff\xff\x00"
        self.put(f"{PROFILE}/Local Settings/History/History.IE5/index.dat", index_dat(kept, gone, bytes(damaged), free=(1,)))
        rows = list(WindowsBrowserArtifactsProvider().collect(self.root))
        history = {row.details["url"]: row.details["record_deleted_flag"] for row in rows if row.artifact_type == "browser-history"}
        self.assertEqual({"http://kept.kr/": False, "http://gone.kr/": True}, history)
        self.assertEqual(1, sum(row.artifact_type == "collection-error" for row in rows))

    def test_unknown_version_is_reported_and_another_programs_file_is_not(self) -> None:
        self.put("WINDOWS/HelpCtr/index.dat", b"help cache")
        self.put(f"{PROFILE}/Cookies/index.dat", index_dat(version="9.9"))
        [row] = WindowsBrowserArtifactsProvider().collect(self.root)
        self.assertEqual("collection-error", row.artifact_type)
        self.assertIn("9.9", row.details["reason_ko"])


class XpRegistryValueTests(XpTestCase):
    def hive_rows(self, relative: str, root: Key, artifact_type: str) -> list[dict[str, object]]:
        write_hive(self.root, relative, HiveWriter().build(root))
        return [row.details for row in WindowsRegistryProvider().collect(self.root) if row.artifact_type == artifact_type]

    def test_network_card_is_joined_to_its_interface_by_the_guid(self) -> None:
        guid = "{11111111-2222-3333-4444-555555555555}"
        software = Key("ROOT")
        card = software.path("Microsoft\\Windows NT\\CurrentVersion\\NetworkCards\\2")
        card.value("ServiceName", REG_SZ, sz(guid)).value("Description", REG_SZ, sz("Example Ethernet"))
        [row] = self.hive_rows("WINDOWS/system32/config/software", software, "registry-network-card")
        self.assertEqual(("Example Ethernet", guid), (row["card_description"], row["interface_guid"]))
        system = Key("ROOT")
        system.path("Select").value("Current", REG_DWORD, dword(1))
        adapter = system.path("ControlSet001\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\0001")
        adapter.value("NetCfgInstanceId", REG_SZ, sz(guid)).value("DriverDesc", REG_SZ, sz("Example Ethernet"))
        system.path(f"ControlSet001\\Services\\Tcpip\\Parameters\\Interfaces\\{guid.lower()}").value("IPAddress", REG_SZ, sz("10.0.0.2"))
        [interface] = self.hive_rows("WINDOWS/system32/config/system", system, "windows-network-interface")
        self.assertEqual("Example Ethernet", interface["adapter_description"])

    def test_installation_time_of_a_windows_without_install_time_is_a_timeline_event(self) -> None:
        software = Key("ROOT")
        software.path("Microsoft\\Windows NT\\CurrentVersion").value("InstallDate", REG_DWORD, dword(1092955707))
        [row] = self.hive_rows("WINDOWS/system32/config/software", software, "windows-os-version")
        [event] = iter_artifact_detail_events("windows-os-version", row)
        self.assertEqual("2004-08-19T22:48:27+00:00", event["timestamp"])

    def test_outlook_express_accounts_without_their_passwords(self) -> None:
        user = Key("ROOT")
        accounts = "Software\\Microsoft\\Internet Account Manager\\Accounts"
        mail = user.path(f"{accounts}\\00000001")
        mail.value("POP3 Server", REG_SZ, sz("pop.a.kr")).value("POP3 User Name", REG_SZ, sz("kim"))
        mail.value("SMTP Server", REG_SZ, sz("smtp.a.kr")).value("SMTP Email Address", REG_SZ, sz("kim@a.kr"))
        mail.value("POP3 Password2", REG_BINARY, b"secret-bytes")
        news = user.path(f"Identities\\{{B}}\\{accounts}\\00000001")
        news.value("NNTP Server", REG_SZ, sz("news.a.kr"))
        user.path("Identities\\{B}").value("Username", REG_SZ, sz("둘째"))
        user.path(f"{accounts}\\Bigfoot").value("LDAP Server", REG_SZ, sz("ldap.example.com"))
        rows = self.hive_rows(f"{PROFILE}/NTUSER.DAT", user, "email-client-account")
        self.assertEqual(
            [("kim@a.kr", "pop3", "pop.a.kr", "kim", "smtp.a.kr", True, ""), ("news.a.kr", "nntp", "news.a.kr", "", "", False, "둘째")],
            [
                tuple(row[key] for key in ("account", "server_type", "server_hostname", "server_username", "smtp_server", "password_saved", "identity_name"))
                for row in rows
            ],
        )
        self.assertNotIn("secret-bytes", str(rows))


if __name__ == "__main__":
    unittest.main()
