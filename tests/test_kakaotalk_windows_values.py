"""Values of the Windows KakaoTalk rows and reports: every database, log, key and dump here is synthetic."""

from __future__ import annotations

import base64
import contextlib
import csv
import hashlib
import importlib.util
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import kakaotalk_messages, kakaotalk_windows
from rapidtriage.artifacts.kakaotalk_messages import derive_deviceinfo_pragmas
from rapidtriage.artifacts.kakaotalk_windows import KakaoTalkWindowsProvider
from rapidtriage.artifacts.mobile.normalize import normalize_message
from rapidtriage.core import kakaotalk
from rapidtriage.core.aes_cbc import aes_cbc_encrypt
from rapidtriage.core.kakaotalk_wal import scan_wal
from tests.kakaotalk_message_fixtures import (
    DEVICEINFO,
    PAGE_SIZE,
    encrypt_pagewise,
    fixture_key_iv,
    write_registry_export,
)
from tests.registry_hive_gen import REG_SZ, GenKey, GenValue, RegfBuilder, utf16z

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "kakaotalk_zip_to_report.py"
SPEC = importlib.util.spec_from_file_location("kakaotalk_zip_to_report_values", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(report)

SQLCIPHER = shutil.which("sqlcipher")
OPENSSL = shutil.which("openssl")
COLUMNS = (
    "logId INTEGER PRIMARY KEY, chatId INTEGER, authorId INTEGER, type INTEGER, sendAt INTEGER, message TEXT, "
    "attachement TEXT, deleted INTEGER, is_encrypt_delete_msg INTEGER"
)
NO_OPERATOR = {f"RAPIDTRIAGE_KAKAO_{name}": "" for name in ("KEY_HEX", "IV_HEX", "PRAGMA", "USER_ID", "PRAGMA_KEY_HEX")}


def message(log_id: int, text: str, *, at: object = 1710000000, kind: object = 1, attachment: object = "", deleted: int = 0, for_all: int = 0) -> tuple[object, ...]:
    stored = json.dumps(attachment, ensure_ascii=False) if attachment else ""
    return (log_id, 42, 12345, kind, at, text, stored, deleted, for_all)


def profile(root: Path, user: str, account: str) -> Path:
    folder = root / "Users" / user / "AppData" / "Local" / "Kakao" / "KakaoTalk" / "users" / (account * 40) / "chat_data"
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def plain_database(rows: Sequence[tuple[object, ...]], *, extra: str = "") -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "plain.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(f"PRAGMA page_size = {PAGE_SIZE}")
            db.execute(f"CREATE TABLE chatLogs ({COLUMNS})")
            db.executemany("INSERT INTO chatLogs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows)
            db.executescript(extra)
        return path.read_bytes()


def write_database(folder: Path, chat_id: int, rows: Sequence[tuple[object, ...]], *, extra: str = "") -> Path:
    path = folder / f"chatLogs_{chat_id}.edb"
    path.write_bytes(encrypt_pagewise(plain_database(rows, extra=extra), *fixture_key_iv()))
    return path


def wal_checksum(data: bytes, first: int, second: int, order: str) -> tuple[int, int]:
    """SQLite file format 4.2, written out again so that the test does not use the code under test."""
    for offset in range(0, len(data), 8):
        first = (first + int.from_bytes(data[offset : offset + 4], order) + second) % 2**32  # type: ignore[arg-type]
        second = (second + int.from_bytes(data[offset + 4 : offset + 8], order) + first) % 2**32  # type: ignore[arg-type]
    return first, second


def write_database_with_wal(folder: Path, chat_id: int) -> tuple[Path, Path]:
    """Message 1 is in the database, message 2 only in its log; pages of both are encrypted, checksums cover ciphertext."""
    key, iv = fixture_key_iv()
    path = folder / f"chatLogs_{chat_id}.edb"
    with tempfile.TemporaryDirectory() as tmp:
        plain = Path(tmp) / "plain.sqlite"
        with closing(sqlite3.connect(plain)) as db:
            db.execute(f"PRAGMA page_size = {PAGE_SIZE}")
            db.execute("PRAGMA journal_mode = WAL")
            db.execute("PRAGMA wal_autocheckpoint = 0")
            db.execute(f"CREATE TABLE chatLogs ({COLUMNS})")
            db.execute("INSERT INTO chatLogs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", message(1, "본 파일"))
            db.commit()
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            db.execute("INSERT INTO chatLogs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", message(2, "WAL에만 있음", at=1710000060))
            db.commit()
            path.write_bytes(encrypt_pagewise(plain.read_bytes(), key, iv))
            log = plain.with_name("plain.sqlite-wal").read_bytes()
    order = "big" if log[3] & 1 else "little"
    running = wal_checksum(log[:24], 0, 0, order)
    out = bytearray(log[:32])
    for offset in range(32, len(log), 24 + PAGE_SIZE):
        header = log[offset : offset + 24]
        page = aes_cbc_encrypt(key, iv, log[offset + 24 : offset + 24 + PAGE_SIZE])
        running = wal_checksum(page, *wal_checksum(header[:8], *running, order), order)
        out += header[:16] + b"".join(value.to_bytes(4, "big") for value in running) + page
    wal = path.with_name(path.name + "-wal")
    wal.write_bytes(out)
    return path, wal


class RowCase(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)
        self.root = self.tmp / "evidence"
        self.root.mkdir()
        environment = mock.patch.dict(os.environ, NO_OPERATOR)
        environment.start()
        self.addCleanup(environment.stop)

    def rows(self, artifact_type: str) -> list[dict[str, object]]:
        return [record.details for record in KakaoTalkWindowsProvider().collect(self.root) if record.artifact_type == artifact_type]

    def run_report(self, *options: str) -> dict[str, object]:
        argv = [str(SCRIPT), str(self.root), "--output-dir", str(self.tmp / "report"), "--no-xlsx", *options]
        output = io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(output):
            report.main()
        return json.loads(output.getvalue())

    def table(self, name: str) -> list[dict[str, str]]:
        with (self.tmp / "report" / f"kakaotalk_{name}.csv").open(encoding="utf-8-sig", newline="") as handle:
            return list(csv.DictReader(handle))


class MessageRowValueTests(RowCase):
    def setUp(self) -> None:
        super().setUp()
        write_registry_export(self.root)
        self.folder = profile(self.root, "alice", "a")

    def test_message_deleted_for_everyone_is_deleted_and_its_ciphertext_is_not_its_text(self) -> None:
        # WHY: stored format of such a message: base64 of AES-CBC with a filler before every character (doi:10.13089/JKIISC.2023.33.1.51, Fig. 11).
        key = hashlib.md5(b"==Talk=Delete=All=Message=").digest()
        iv = hashlib.md5(base64.b64encode(key)).digest()
        text = "비밀 계좌".encode()
        padded = text + bytes([16 - len(text) % 16]) * (16 - len(text) % 16)
        stored = "".join(f"x{character}" for character in base64.b64encode(aes_cbc_encrypt(key, iv, padded)).decode())
        write_database(self.folder, 42, [message(1, "안녕"), message(2, "", deleted=1), message(3, stored, for_all=1)])
        shown = [(row["deleted_state"], row["deletion_scope"], row["message_text"]) for row in self.rows("kakaotalk-message")]
        self.assertEqual(shown, [("", "", "안녕"), ("deleted", "나에게서만 삭제", ""), ("deleted", "모두에게서 삭제", "")])
        last = self.rows("kakaotalk-message")[2]
        self.assertEqual(last["stored_ciphertext"], stored)
        self.assertIn("본문 확인 못 함", last["message_text_preview"])

    def test_messages_that_are_only_in_the_wal_are_read(self) -> None:
        write_database_with_wal(self.folder, 42)
        self.assertEqual([row["message_text"] for row in self.rows("kakaotalk-message")], ["본 파일", "WAL에만 있음"])
        [inventory] = self.rows("kakaotalk-app-inventory")
        self.assertEqual((inventory["decryption_status"], inventory["chat_databases"][0]["wal_status"]), ("decrypted", "applied"))  # type: ignore[index]

    def test_a_damaged_wal_is_not_called_complete(self) -> None:
        _path, wal = write_database_with_wal(self.folder, 42)
        data = bytearray(wal.read_bytes())
        data[32 + 24 + 100] ^= 0xFF
        wal.write_bytes(data)
        self.assertEqual([row["message_text"] for row in self.rows("kakaotalk-message")], ["본 파일"])
        [inventory] = self.rows("kakaotalk-app-inventory")
        self.assertEqual((inventory["decryption_status"], inventory["status_label"]), ("partial", "일부만 복호"))
        self.assertIn("WAL 미반영", inventory["reason"])

    def test_links_mentions_and_replies_are_no_attachments(self) -> None:
        links = {"urls": ["https://a.example/report.pdf", "https://b.example/x"]}
        mentions = {"mentions": [{"user_id": 67890, "at": [1], "len": 3}]}
        reply = {"attach_only": False, "attach_type": 0, "mentions": [], "src_logId": 1, "src_userId": 12345, "src_type": 1, "src_message": "원문"}
        file = {"name": "계약.pdf", "k": "x/y.pdf", "s": 10}
        write_database(
            self.folder,
            42,
            [
                message(1, "https://a.example/report.pdf", attachment=links),
                message(2, "@길동 네", attachment=mentions),
                message(3, "네", kind=26, attachment=reply),
                message(4, "파일", kind=18, attachment=file),
            ],
        )
        rows = self.rows("kakaotalk-message")
        self.assertEqual([(row["attachment_count"], row["attachment_name"]) for row in rows], [(0, ""), (0, ""), (0, ""), (1, "계약.pdf")])
        self.assertEqual(rows[0]["linked_urls"], links["urls"])
        self.assertEqual(rows[1]["mentioned_user_ids"], ["67890"])
        self.assertEqual((rows[2]["reply_to_message_id"], rows[2]["reply_to"]["src_message"]), ("1", "원문"))  # type: ignore[index]

    def test_a_time_that_is_no_number_is_unread_not_absent(self) -> None:
        write_database(self.folder, 42, [message(1, "a", at="깨짐")])
        [row] = self.rows("kakaotalk-message")
        self.assertEqual((row["timestamp"], row["timestamp_raw"], row["unread_fields"]), ("", "깨짐", ["timestamp"]))

    def test_partly_opened_profile_is_not_called_complete(self) -> None:
        write_database(self.folder, 1, [message(1, "a")])
        (self.folder / "chatLogs_2.edb").write_bytes(b"\x11" * PAGE_SIZE)
        [inventory] = self.rows("kakaotalk-app-inventory")
        self.assertEqual(inventory["decryption_status"], "partial")
        self.assertTrue(str(inventory["reason"]).startswith("일부만 복호 — 대화 DB 2개 중 1개 복호"))

    def test_more_than_500_rooms_are_read_and_the_cap_that_is_left_is_counted(self) -> None:
        data = write_database(self.folder, 0, [message(1, "a")]).read_bytes()
        for chat_id in range(1, 505):
            (self.folder / f"chatLogs_{chat_id}.edb").write_bytes(data)
        self.assertEqual(self.rows("kakaotalk-app-inventory")[0]["decrypted_database_count"], 505)
        with mock.patch.object(kakaotalk_windows, "KAKAO_CHAT_DB_LIMIT", 3):
            [inventory] = self.rows("kakaotalk-app-inventory")
            [summary] = self.rows("kakaotalk-windows-correlation-summary")
        self.assertEqual((inventory["chat_database_count"], inventory["decrypted_database_count"]), (505, 3))
        self.assertIn("대화 DB 505개 중 3개 복호", inventory["reason"])
        self.assertIn("전체 505개 중 3개", summary["app_database_note_ko"])

    def test_every_deviceinfo_key_is_tried(self) -> None:
        shutil.rmtree(self.root / "Users" / "alice")
        folder = profile(self.root, "alice", "a")
        write_database(folder, 42, [message(1, "a")])
        base = r"[HKEY_CURRENT_USER\Software\Kakao\KakaoTalk"
        lines = [f"{base}]", '"talk_user_id"="12345"', rf"{base}\DeviceInfo\20230101000000]"]
        lines += [f'"{name}"="{value}"' for name, value in DEVICEINFO.items()]
        lines += [rf"{base}\DeviceInfo\20240101000000]", '"sys_uuid"="other"', '"hdd_model"="Other"', '"hdd_serial"="S2"']
        (self.root / "Users" / "alice" / "kakao.reg").write_text("\n".join(lines), encoding="utf-16")
        [inventory] = self.rows("kakaotalk-app-inventory")
        self.assertEqual((inventory["decryption_status"], inventory["key_material"]["deviceinfo_set_count"]), ("decrypted", 2))  # type: ignore[index]

    def test_a_picture_sent_to_two_rooms_names_both(self) -> None:
        picture = self.root / "Users" / "alice" / "Documents" / unicodedata.normalize("NFD", "카카오톡 받은 파일") / "photo.jpg"
        picture.parent.mkdir(parents=True)
        picture.write_bytes(b"\xff\xd8\xffA")
        attachment = {"k": "x/y.jpg", "cs": hashlib.sha1(picture.read_bytes()).hexdigest()}
        for chat_id in (1, 2):
            write_database(self.folder, chat_id, [message(chat_id, "사진", kind=2, attachment=attachment)])
        [row] = self.rows("kakaotalk-shared-picture")
        self.assertEqual(row["linked_message_count"], 2)
        self.assertEqual({link["message_id"] for link in row["linked_messages"]}, {"1", "2"})  # type: ignore[index]

    def test_saved_time_from_the_file_name_has_no_known_zone(self) -> None:
        (self.root / "KakaoTalk_20240310_010203456.jpg").write_bytes(b"\xff\xd8\xff")
        [row] = self.rows("kakaotalk-shared-picture")
        self.assertEqual((row["download_time"], row["download_time_timezone"]), ("2024-03-10T01:02:03.456", "local-unknown"))


class WalFormatTests(RowCase):
    def test_uncommitted_and_older_frames_are_not_applied(self) -> None:
        path, wal = write_database_with_wal(self.root, 42)
        data = wal.read_bytes()
        frame = 24 + PAGE_SIZE
        frames = (len(data) - 32) // frame
        self.assertEqual(scan_wal(path, page_size=PAGE_SIZE).committed_frames, frames)
        # WHY: SQLite file format 4.1: a frame whose salts differ from the header is left over from an earlier log.
        wal.write_bytes(data + bytes(frame))
        self.assertEqual((scan_wal(path, page_size=PAGE_SIZE).status, scan_wal(path, page_size=PAGE_SIZE).committed_frames), ("applied", frames))
        wal.write_bytes(data[:-10])
        self.assertTrue(scan_wal(path, page_size=PAGE_SIZE).incomplete)
        wal.write_bytes(b"not a log" * 10)
        self.assertEqual(scan_wal(path, page_size=PAGE_SIZE).status, "not-applied")


class RegistryExportTests(unittest.TestCase):
    def test_reg_export_escapes_are_undone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kakao.reg"
            lines = [
                "Windows Registry Editor Version 5.00",
                r"[HKEY_CURRENT_USER\Software\Kakao\KakaoTalk]",
                r'"InstallPath"="C:\\Program Files\\Kakao\\KakaoTalk.exe"',
                '"talk_user_id"=dword:00bc614e',
            ]
            path.write_text("\n".join(lines), encoding="utf-16")
            paths = [record.details["path_candidates"] for record in kakaotalk_windows.collect_registry_kakao_candidates(path)]
            [user] = kakaotalk.extract_user_id_candidates_from_reg_export(path)
        self.assertIn([r"C:\Program Files\Kakao\KakaoTalk.exe"], paths)
        self.assertEqual(user["value"], str(0x00BC614E))

    def test_hive_deviceinfo_fields_of_different_dates_are_not_mixed(self) -> None:
        def dated(name: str, values: dict[str, str]) -> GenKey:
            return GenKey(name, values=[GenValue(field, REG_SZ, utf16z(value)) for field, value in values.items()])

        newer = {"sys_uuid": "other", "hdd_model": "Other", "hdd_serial": "S2"}
        tree = GenKey("DeviceInfo", children=[dated("20230101000000", DEVICEINFO), dated("20240101000000", newer)])
        for name in ("KakaoTalk", "Kakao", "Software", "ROOT"):
            tree = GenKey(name, children=[tree])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "NTUSER.DAT"
            path.write_bytes(RegfBuilder().build(tree))
            self.assertEqual(kakaotalk.extract_deviceinfo_sets_from_native_hive(path), [DEVICEINFO, newer])


class ConversationExportTests(unittest.TestCase):
    def test_user_column_of_the_kakaotalk_csv_is_the_sender(self) -> None:
        row = {"date": "2024-03-10 01:00:00", "user": "홍길동", "message": "첫 줄\n둘째 줄"}
        details = normalize_message(row, Path("KakaoTalk_Chat_회계팀_2024-03-10-10-00-00.csv"))
        self.assertEqual((details["service"], details["sender"], details["timestamp_timezone"]), ("KakaoTalk", "홍길동", "local-unknown"))
        self.assertEqual(normalize_message({**row, "chatid": "7"}, Path("messages.csv"))["sender"], "")


class KeyStoreFileTests(unittest.TestCase):
    def test_key_store_names_the_database_of_its_own_account(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            databases = [root / "users" / account / "chat_data" / "chatLogs_42.edb" for account in ("a", "b")]
            for database in databases:
                database.parent.mkdir(parents=True)
                database.write_bytes(b"x")
            index = kakaotalk.build_kakaotalk_relative_file_index(root)
            own = [
                kakaotalk.key_store_files_for(index, root / "users" / account / "appstate.dat", "chat_data/chatLogs_42.edb")
                for account in ("a", "b")
            ]
            shared = kakaotalk.key_store_files_for(index, root / "appstate.dat", "chat_data/chatLogs_42.edb")
        self.assertEqual(own, [[databases[0]], [databases[1]]])
        self.assertEqual(shared, databases)


@unittest.skipUnless(OPENSSL and SQLCIPHER, "openssl and sqlcipher are required for the report script")
class ReportValueTests(RowCase):
    def legacy_options(self) -> list[str]:
        return ["--legacy-user-id", "12345", "--legacy-pragma", derive_deviceinfo_pragmas(DEVICEINFO)[0]["pragma"]]

    def test_two_accounts_in_one_room_keep_their_own_messages(self) -> None:
        # WHY: evidence of Korean account names: neither folder has an ASCII letter to tell the exported copies apart.
        write_database(profile(self.root, "가나", "a"), 42, [message(1, "가-1"), message(2, "가-2", at=1719000000)])
        drafts = "CREATE TABLE drafts (id INTEGER, message TEXT); INSERT INTO drafts VALUES (1, 'd1'), (2, 'd2');"
        write_database(profile(self.root, "다라", "a"), 42, [message(9, "다-1", at=1700000000)], extra=drafts)
        summary = self.run_report(*self.legacy_options())
        self.assertEqual(sorted(row["message"] for row in self.table("messages")), ["가-1", "가-2", "다-1"])
        self.assertEqual(
            sorted((room["message_count"], room["last_updated_at_utc"]) for room in self.table("rooms")),
            [("1", "2023-11-14T22:13:20+00:00"), ("2", "2024-06-21T20:00:00+00:00")],
        )
        self.assertEqual((summary["message_count"], summary["raw_recovered_message_row_count"], summary["read_status"]), (3, 3, "complete"))

    def test_the_report_reads_the_wal_and_marks_deleted_messages(self) -> None:
        folder = profile(self.root, "alice", "a")
        write_database_with_wal(folder, 42)
        write_database(folder, 43, [message(5, "xQxUxJxD", for_all=1)])
        self.run_report(*self.legacy_options())
        rows = {row["log_id"]: row for row in self.table("messages")}
        self.assertEqual((rows["1"]["message"], rows["2"]["message"]), ("본 파일", "WAL에만 있음"))
        self.assertEqual((rows["5"]["message"], rows["5"]["deletion_scope"], rows["5"]["stored_ciphertext"]), ("", "모두에게서 삭제", "xQxUxJxD"))

    def write_sqlcipher(self, folder: Path, chat_id: int, texts: Sequence[str]) -> bytes:
        key, salt = os.urandom(32).hex(), os.urandom(16).hex()
        inserts = "".join(f"INSERT INTO chatLogs VALUES ({index}, 5, 1, 1710000000, '{text}', '');\n" for index, text in enumerate(texts, 1))
        script = (
            f"PRAGMA key = \"x'{key}{salt}'\";\nCREATE TABLE chatLogs (logId INTEGER PRIMARY KEY, authorId INTEGER, "
            f"type INTEGER, sendAt INTEGER, message TEXT, attachement TEXT);\n{inserts}"
        )
        subprocess.run([str(SQLCIPHER), "-batch", str(folder / f"chatLogs_{chat_id}.edb")], input=script.encode(), capture_output=True, check=True)
        return f"x'{key}{salt}'".encode()

    def test_databases_opened_with_memory_keys_give_their_messages_and_counts(self) -> None:
        literals = [
            self.write_sqlcipher(profile(self.root, "alice", "a"), 42, ["a1", "a2"]),
            self.write_sqlcipher(profile(self.root, "bob", "b"), 42, ["b1"]),
        ]
        (self.root / "kakaotalk_1.dmp").write_bytes(bytes(300) + bytes(200).join(literals))
        summary = self.run_report()
        self.assertEqual(sorted(row["message"] for row in self.table("messages")), ["a1", "a2", "b1"])
        self.assertEqual(sorted(row["message_row_count"] for row in self.table("database_counts")), ["1", "2"])
        self.assertEqual(
            {name: summary[name] for name in ("opened_database_count", "unopened_database_count", "raw_recovered_message_row_count", "read_status", "analysis_mode")},
            {
                "opened_database_count": 2,
                "unopened_database_count": 0,
                "raw_recovered_message_row_count": 3,
                "read_status": "complete",
                "analysis_mode": "postpatch-sqlcipher+legacy-attempted",
            },
        )

    def test_export_with_a_wal_has_its_messages(self) -> None:
        source = self.tmp / "source.edb"
        key, salt = os.urandom(32).hex(), os.urandom(16).hex()
        writer = subprocess.Popen([str(SQLCIPHER), "-batch", str(source)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        assert writer.stdin is not None and writer.stdout is not None
        writer.stdin.write(
            f"PRAGMA key = \"x'{key}{salt}'\";\nPRAGMA journal_mode = WAL;\nPRAGMA wal_autocheckpoint = 0;\n"
            "CREATE TABLE chatLogs (logId INTEGER, message TEXT);\nPRAGMA wal_checkpoint(TRUNCATE);\n"
            "INSERT INTO chatLogs VALUES (1, 'WAL에만 있음');\nSELECT 'written';\n"
        )
        writer.stdin.flush()
        while writer.stdout.readline().strip() != "written":
            pass
        database = self.root / "chatLogs_1.edb"
        shutil.copyfile(source, database)
        shutil.copyfile(source.with_name("source.edb-wal"), database.with_name("chatLogs_1.edb-wal"))
        writer.communicate()
        result = kakaotalk.export_sqlcipher_database(
            str(SQLCIPHER), database, key_hex=key + salt, export_path=self.tmp / "plain.sqlite", timeout_seconds=5.0
        )
        self.assertEqual((result["status"], result["wal_status"]), ("exported", "applied"))
        with closing(sqlite3.connect(self.tmp / "plain.sqlite")) as db:
            self.assertEqual(db.execute("SELECT message FROM chatLogs").fetchall(), [("WAL에만 있음",)])

    def test_databases_that_did_not_open_are_counted(self) -> None:
        literal = self.write_sqlcipher(profile(self.root, "alice", "a"), 1, ["a1"])
        (profile(self.root, "alice", "a") / "chatLogs_2.edb").write_bytes(os.urandom(PAGE_SIZE))
        (self.root / "kakaotalk_1.dmp").write_bytes(bytes(300) + literal)
        summary = self.run_report("--analysis-mode", "postpatch")
        self.assertEqual((summary["read_status"], summary["unopened_database_count"]), ("partial", 1))
        self.assertIn("전체 2개 중 1개", summary["read_status_note_ko"])
        self.assertEqual({row["chat_id"]: row["sqlite_status"] for row in self.table("database_counts")}, {"1": "opened", "2": "not-opened"})


class CountValueTests(RowCase):
    def test_room_previews_beyond_the_old_limit_and_total(self) -> None:
        path = self.tmp / "chatListInfo.edb.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE chatRoomList (chatId INTEGER, type TEXT, lastChatMessage TEXT, lastChatlog TEXT, lastUpdatedAt INTEGER)")
            db.executemany("INSERT INTO chatRoomList VALUES (?, 'MultiChat', 'm', '', 1710000000)", [(index,) for index in range(260)])
        self.assertEqual(len(kakaotalk.extract_postpatch_chat_room_previews([path], root=self.tmp)), 260)
        self.assertEqual(len(kakaotalk.extract_postpatch_chat_room_previews([path], root=self.tmp, max_rooms=5)), 5)
        self.assertEqual(kakaotalk.count_postpatch_chat_rooms([path]), 260)

    def test_message_count_is_the_chat_table_and_previews_have_the_time(self) -> None:
        path = self.tmp / "plain.sqlite"
        path.write_bytes(plain_database([message(1, "a")], extra="CREATE TABLE misc (context TEXT); INSERT INTO misc VALUES ('x'), ('y');"))
        result = kakaotalk.inspect_decrypted_sqlite(path, include_message_preview=True, max_messages=10)
        self.assertEqual(result["message_row_count"], 1)
        [preview] = result["message_previews"]
        self.assertEqual(preview["fields"]["sendAt"], "1710000000")

    def test_copies_of_a_message_in_memory_are_one_message_and_absent_values_are_not_zero(self) -> None:
        def stored(**fields: object) -> bytes:
            return json.dumps({"chatId": 42, **fields}, separators=(",", ":")).encode()

        copy = stored(logId=1, authorId=12345, type=1, sendAt=1710000000, message="a")
        dump = self.tmp / "kakaotalk.dmp"
        dump.write_bytes(bytes(8).join([copy, copy, copy, stored(logId=2, message="b")]))
        residues = kakaotalk.extract_memory_chat_message_residues(dump, max_messages=0, include_message_preview=True)
        [room] = kakaotalk.build_kakaotalk_postpatch_room_evidence(room_previews=[], message_residues=residues)
        self.assertEqual((room["memory_message_count"], room["memory_residue_count"]), (2, 4))
        self.assertEqual((residues[-1]["author_id"], residues[-1]["type"], residues[-1]["send_at"]), (None, None, None))

    def test_rooms_of_two_accounts_are_two_rooms(self) -> None:
        previews = [{"chat_id": "42", "profile_path": name, "room_title": name} for name in ("a", "b")]
        rooms = kakaotalk.build_kakaotalk_postpatch_room_evidence(
            room_previews=previews, message_residues=[{"chat_id": 42, "log_id": 1}]
        )
        self.assertEqual({(room["profile_path"], room["memory_message_count"]) for room in rooms}, {("a", 0), ("b", 0), ("", 1)})

    def test_message_row_cap_says_how_many_of_how_many(self) -> None:
        write_registry_export(self.root)
        write_database(profile(self.root, "alice", "a"), 42, [message(index, "a") for index in range(1, 8)])
        with mock.patch.object(kakaotalk_messages, "MESSAGE_ROW_LIMIT", 5):
            [inventory] = self.rows("kakaotalk-app-inventory")
        self.assertEqual((inventory["decryption_status"], inventory["message_row_count"], inventory["message_row_total"]), ("partial", 5, 7))
        self.assertIn("메시지 7건 중 5건", inventory["reason"])


if __name__ == "__main__":
    unittest.main()
