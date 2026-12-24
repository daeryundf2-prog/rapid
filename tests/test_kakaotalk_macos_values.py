"""Values of the macOS KakaoTalk report: every database here is synthetic."""

from __future__ import annotations

import csv
import os
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import kakaotalk_macos as macos

UUID = "12345678-ABCD-4EF0-9123-456789ABCDEF"
USER_ID = 424242
STORE = Path("Library/Containers/com.kakao.KakaoTalkMac/Data/Library/Application Support/com.kakao.KakaoTalkMac")
SQLCIPHER = shutil.which("sqlcipher")
# WHY: column names of the evidence schema: https://github.com/hyoseop1231/talkdrive-backup-custom/blob/main/research/decryption/macos_sqlcipher.md
SCHEMA = """
CREATE TABLE NTChatMessage(chatId INTEGER, logId INTEGER, msgId INTEGER, authorId INTEGER, type INTEGER,
    message TEXT, attachment TEXT, sentAt INTEGER, localFilePath TEXT);
CREATE TABLE NTChatRoom(chatId INTEGER, type INTEGER, chatName TEXT);
CREATE TABLE NTUser(userId INTEGER, nickName TEXT, friendNickName TEXT, displayName TEXT);
INSERT INTO NTChatMessage VALUES (7, 1, 1, 424242, 1, '첫 줄
둘째 줄, "따옴표"', '', 1710000000, NULL);
INSERT INTO NTChatMessage VALUES (7, 2, 2, 555, 2, '사진', '{"k":"a/b.jpg","cs":"aa"}', 1710000060, NULL);
INSERT INTO NTChatMessage VALUES (7, 3, 3, 555, 1, '줄' || char(13) || '끝' || char(1), '{}', 1710000120, NULL);
INSERT INTO NTChatMessage VALUES (7, 4, 4, 555, 1, 'https://a.example/x.pdf', '{"urls":["https://a.example/x.pdf"]}', 1710000180, NULL);
INSERT INTO NTChatRoom VALUES (7, 1, '회계팀');
INSERT INTO NTUser VALUES (555, '길동이', '거래처 홍길동', '홍길동');
"""


class MacReportValueTests(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.tmp = Path(holder.name)
        self.store = self.tmp / "home" / STORE
        self.store.mkdir(parents=True)
        environment = mock.patch.dict(
            os.environ, {"RAPIDTRIAGE_KAKAO_MAC_UUID": UUID, "RAPIDTRIAGE_KAKAO_MAC_USER_ID": str(USER_ID)}
        )
        environment.start()
        self.addCleanup(environment.stop)

    def write_plain(self) -> None:
        with closing(sqlite3.connect(self.store / "talk.db")) as db, db:
            db.executescript(SCHEMA)

    def write_encrypted(self) -> None:
        key = macos.derive_kakaotalk_macos_secure_key(USER_ID, UUID)
        database = self.store / macos.derive_kakaotalk_macos_database_name(USER_ID, UUID)
        script = f"PRAGMA cipher_default_compatibility = 3;\nPRAGMA key = '{key}';\n{SCHEMA}"
        subprocess.run([str(SQLCIPHER), "-batch", str(database)], input=script.encode(), capture_output=True, check=True)

    def report(self, **options: object) -> dict[str, object]:
        options.setdefault("include_message_text", True)
        return macos.run_kakaotalk_macos_report(self.tmp / "home", output_dir=self.tmp / "out", **options)  # type: ignore[arg-type]

    def table(self, name: str) -> list[dict[str, str]]:
        with (self.tmp / "out" / f"kakaotalk_macos_{name}.csv").open(encoding="utf-8-sig", newline="") as handle:
            return list(csv.DictReader(handle))

    @unittest.skipUnless(SQLCIPHER, "real sqlcipher binary is not installed on PATH")
    def test_encrypted_database_gives_the_stored_values(self) -> None:
        self.write_encrypted()
        payload = self.report()
        messages = self.table("messages")
        self.assertEqual(
            [(row["chat_id"], row["log_id"], row["author_id"], row["message_type"], row["sent_at_iso_guess"]) for row in messages],
            [
                ("7", "1", "424242", "1", "2024-03-09T16:00:00+00:00"),
                ("7", "2", "555", "2", "2024-03-09T16:01:00+00:00"),
                ("7", "3", "555", "1", "2024-03-09T16:02:00+00:00"),
                ("7", "4", "555", "1", "2024-03-09T16:03:00+00:00"),
            ],
        )
        self.assertEqual([row["message_text"] for row in messages[:3]], ['첫 줄\n둘째 줄, "따옴표"', "사진", "줄\r끝\x01"])
        self.assertEqual(payload["summary"]["message_export_status"], "complete")  # type: ignore[index]
        self.assertEqual(payload["summary"]["message_row_count_total"], 4)  # type: ignore[index]

    def test_pragma_result_line_is_not_the_header(self) -> None:
        output = 'ok\r\nok\r\nlogId,message\r\n1,"a\r\nb"\r\n'
        self.assertEqual(macos.sqlcipher_csv_rows(output, ["logId", "message"]), [{"logId": "1", "message": "a\r\nb"}])
        self.assertEqual(macos.sqlcipher_csv_rows("ok\r\nok\r\n", ["logId", "message"]), [])
        with self.assertRaises(macos.KakaoTalkMacOsReadError):
            macos.sqlcipher_csv_rows("ok\r\n1,a\r\n", ["logId", "message"])

    def test_room_and_user_names(self) -> None:
        self.write_plain()
        self.report()
        room, user = self.table("rooms")
        self.assertEqual(room["display_text"], "회계팀")
        self.assertEqual(
            (user["nick_name"], user["friend_nick_name"], user["display_name"]), ("길동이", "거래처 홍길동", "홍길동")
        )

    def test_media_count_does_not_depend_on_redaction(self) -> None:
        self.write_plain()
        shown = self.report()["summary"]["media_reference_count"]  # type: ignore[index]
        self.assertEqual([row["log_id"] for row in self.table("media")], ["2"])
        redacted = self.report(include_message_text=False)["summary"]["media_reference_count"]  # type: ignore[index]
        self.assertEqual((shown, redacted), (1, 1))
        self.assertNotIn("사진", (self.tmp / "out" / "kakaotalk_macos_messages.csv").read_text(encoding="utf-8-sig"))

    @unittest.skipUnless(SQLCIPHER, "real sqlcipher binary is not installed on PATH")
    def test_a_read_that_ran_out_of_time_is_not_an_empty_database(self) -> None:
        self.write_encrypted()
        with mock.patch.object(macos, "run_sqlcipher_csv", side_effect=macos.KakaoTalkMacOsReadError("timeout")):
            payload = self.report()
        entry = payload["databases"][0]  # type: ignore[index]
        self.assertEqual((entry["message_export_status"], entry["message_table_row_count"]), ("timeout", 4))
        self.assertIn("전체 4건 중 0건", entry["message_export_note_ko"])
        self.assertEqual(payload["summary"]["message_export_status"], "partial")  # type: ignore[index]
        self.assertIn("다 읽지 못한 DB", (self.tmp / "out" / "kakaotalk_macos_viewer.html").read_text(encoding="utf-8"))

    def test_message_limit_says_how_many_of_how_many(self) -> None:
        self.write_plain()
        payload = self.report(max_messages=3)
        entry = payload["databases"][0]  # type: ignore[index]
        self.assertEqual(entry["message_export_status"], "partial")
        self.assertIn("전체 4건 중 3건", entry["message_export_note_ko"])


if __name__ == "__main__":
    unittest.main()
