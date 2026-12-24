"""Mobile export, iOS backup and Android collectors: rows lost, misattributed or misdated without a trace."""
from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
import plistlib
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts import android
from rapidtriage.artifacts.android import AndroidApkProvider
from rapidtriage.artifacts.mobile import collector
from rapidtriage.artifacts.mobile.adb_backup import collect_adb_backup
from rapidtriage.artifacts.mobile.collector import (
    MobileExportProvider,
    collect_chat_app_database_inventory,
    collect_mobile_export,
)
from rapidtriage.artifacts.mobile.correlation import build_mobile_correlation_summary
from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row

ROOT = Path(__file__).resolve().parents[1]


class TemporaryRootCase(unittest.TestCase):
    def setUp(self) -> None:
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = Path(holder.name).resolve()

    def vendor_export(self) -> Path:
        vendor = self.root / "Cellebrite UFED"
        vendor.mkdir()
        (vendor / "export-metadata.json").write_text(json.dumps({"vendor_tool": "Cellebrite"}), encoding="utf-8")
        return vendor

    def ios_backup(self) -> Path:
        backup = self.root / "iOS Backup"
        backup.mkdir()
        (backup / "Info.plist").write_bytes(plistlib.dumps({"Device Name": "Phone"}))
        (backup / "Status.plist").write_bytes(plistlib.dumps({"SnapshotState": "finished"}))
        with contextlib.closing(sqlite3.connect(backup / "Manifest.db")) as connection:
            connection.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)")
            connection.commit()
        return backup

    def collect(self) -> list:
        return list(MobileExportProvider().collect(self.root))


def messages(records: list) -> dict[str, dict]:
    return {row.details["message_id"]: row.details for row in records if row.artifact_type == "mobile-message"}


class MobileLoaderTests(TemporaryRootCase):
    def test_blank_csv_line_with_surplus_commas_keeps_the_export(self) -> None:
        vendor = self.vendor_export()
        (vendor / "Messages.csv").write_text("MessageId,From,Body\nm1,Kim,first\n,,,,\nm2,Lee,second\n", encoding="utf-8")
        self.assertEqual(set(messages(self.collect())), {"m1", "m2"})

    def test_long_csv_field_keeps_every_message(self) -> None:
        vendor = self.vendor_export()
        (vendor / "Messages.csv").write_text(
            f"MessageId,From,Body\nm1,Kim,first\nm2,Kim,{'가' * 200_000}\nm3,Lee,last\n", encoding="utf-8"
        )
        found = messages(self.collect())
        self.assertEqual(set(found), {"m1", "m2", "m3"})
        self.assertEqual(len(found["m2"]["message_text"]), 200_000)

    def test_unparseable_export_is_reported_not_silent(self) -> None:
        vendor = self.vendor_export()
        whole = json.dumps({"messages": [{"id": "m1", "sender": "Kim", "body": "hi"}]})
        (vendor / "messages.json").write_text(whole[:-4], encoding="utf-8")
        errors = [row for row in self.collect() if row.artifact_type == "collection-error"]
        self.assertEqual([Path(row.path).name for row in errors], ["messages.json"])
        self.assertTrue(errors[0].details["parser_error"])

    def test_damaged_jsonl_lines_are_counted(self) -> None:
        vendor = self.vendor_export()
        (vendor / "messages.jsonl").write_text(
            '{"id": "m1", "sender": "Kim", "body": "hi"}\n{"id": "m2", "sender": \n{"id": "m3", "sender": "Lee", "body": "yo"}\n',
            encoding="utf-8",
        )
        records = self.collect()
        self.assertEqual(set(messages(records)), {"m1", "m3"})
        errors = [row.details for row in records if row.artifact_type == "collection-error"]
        self.assertEqual(len(errors), 1)
        self.assertIn("1", errors[0]["reason"])

    def test_korean_ansi_and_utf16_csv_text_is_decoded(self) -> None:
        text = "MessageId,From,Body\nm1,김철수,내일 만나요\n"
        for encoding in ("cp949", "utf-16", "utf-8-sig"):
            with self.subTest(encoding=encoding):
                source = self.root / f"messages-{encoding}.csv"
                source.write_bytes(text.encode(encoding))
                records = list(collect_mobile_export(source))
                found = messages(records)
                self.assertEqual((found["m1"]["sender"], found["m1"]["message_text"]), ("김철수", "내일 만나요"))
                profile = next(
                    row.details["mobile_export_source_profile"]
                    for row in records
                    if row.artifact_type == "mobile-export-source"
                )
                self.assertEqual(any("cp949" in item for item in profile["warnings"]), encoding == "cp949")


class MobileNormalizeTests(TemporaryRootCase):
    def test_compact_wall_clock_is_not_read_as_a_1970_epoch(self) -> None:
        for artifact_type, fields in (
            ("mobile-call", {"phone": "01012345678"}),
            ("mobile-browser", {"url": "https://example.com"}),
            ("mobile-message", {"body": "hi", "sender": "Kim"}),
        ):
            with self.subTest(artifact_type=artifact_type):
                row = normalize_mobile_row(artifact_type, {**fields, "timestamp": "20250201120000"}, Path("export.json"))
                self.assertEqual(row["timestamp"], "2025-02-01T12:00:00")
        call = normalize_mobile_row("mobile-call", {"phone": "1", "timestamp": "1738407600"})
        self.assertEqual(call["timestamp"], "2025-02-01T11:00:00+00:00")
        old_epoch = normalize_mobile_row("mobile-call", {"phone": "1", "timestamp": "17000000000000"})
        self.assertEqual(old_epoch["timestamp"], "1970-07-16T18:13:20+00:00")

    def test_service_never_comes_from_the_message_body(self) -> None:
        source = self.root / "Messages.csv"
        source.write_text(
            "Source,MessageId,From,Body\n"
            "SMS,m1,Kim,Let's move to Telegram\n"
            ",m2,Kim,Call me on WhatsApp\n"
            "com.kakao.talk,m3,Kim,Not on Telegram\n",
            encoding="utf-8",
        )
        found = messages(list(collect_mobile_export(source)))
        self.assertEqual({key: row["service"] for key, row in found.items()}, {"m1": "SMS", "m2": "", "m3": "KakaoTalk"})

    def test_message_identity_does_not_depend_on_hash_seed(self) -> None:
        code = (
            "from pathlib import Path\n"
            "from rapidtriage.artifacts.mobile.normalize import normalize_mobile_row\n"
            "row = normalize_mobile_row('mobile-message', {'id': '1', 'rowid': '2', 'guid': '3', 'messageid': '4',"
            " 'serverid': '5', 'msgid': '6', 'body': 'x', 'filename': 'a.jpg', 'thumbnail': 't.jpg',"
            " 'mediapath': '/m/a.jpg'}, Path('m.csv'))\n"
            "print(row['message_id'], row['media_reference'])\n"
        )
        seen = {
            subprocess.run(
                [sys.executable, "-c", code],
                cwd=ROOT,
                env={**os.environ, "PYTHONHASHSEED": str(seed)},
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            for seed in range(6)
        }
        self.assertEqual(seen, {"4 /m/a.jpg"})

    def test_media_status_past_the_link_cap_is_not_called_unresolved(self) -> None:
        rows: list[dict] = []
        for index in range(130):
            rows.append(
                {
                    "artifact_type": "mobile-message",
                    "message_id": f"m{index}",
                    "timestamp": f"2025-02-01T00:{index // 60:02d}:{index % 60:02d}+00:00",
                    "participants": [f"person{index}", f"other{index}"],
                    "media_reference": f"photo{index:03d}.jpg",
                }
            )
            rows.append(
                {"artifact_type": "mobile-media", "file_name": f"photo{index:03d}.jpg", "media_path": f"/DCIM/photo{index:03d}.jpg"}
            )
        summary = build_mobile_correlation_summary(rows)
        events = {
            event["message_id"]: event["media_link_status"]
            for event in summary["mobile_timeline_correlation_profile"]["events"]
            if event["event_type"] == "message"
        }
        self.assertEqual(events["m0"], "candidate")
        self.assertEqual(events["m129"], "not-evaluated-link-cap")
        self.assertTrue(summary["media_message_links_truncated"])
        self.assertEqual(summary["unified_contact_call_sms_view_total"], 260)
        self.assertTrue(summary["unified_contact_call_sms_view_truncated"])

    def test_timeline_orders_offsets_by_instant(self) -> None:
        rows = [
            {"artifact_type": "mobile-message", "message_id": "second", "timestamp": "2025-02-01T03:00:00+00:00", "participants": ["a"]},
            {"artifact_type": "mobile-message", "message_id": "first", "timestamp": "2025-02-01T11:00:00+09:00", "participants": ["a"]},
        ]
        summary = build_mobile_correlation_summary(rows)
        events = summary["mobile_timeline_correlation_profile"]["events"]
        self.assertEqual([event["message_id"] for event in events], ["first", "second"])
        actor = summary["unified_contact_call_sms_view"][0]
        self.assertEqual((actor["first_seen_at"], actor["last_seen_at"]), ("2025-02-01T11:00:00+09:00", "2025-02-01T03:00:00+00:00"))


class MobileDatabaseTests(TemporaryRootCase):
    def test_encrypted_chat_database_is_not_an_empty_one(self) -> None:
        database = self.root / "KakaoTalk.db"
        database.write_bytes(bytes(range(256)) * 32)
        details = collect_chat_app_database_inventory(database, hint=Path("com.kakao.talk/KakaoTalk.db")).details
        self.assertFalse(details["validation_checks"]["opened_readonly"])
        self.assertIn("not a database", details["validation_checks"]["sqlite_error"])

    def test_encrypted_ios_manifest_reports_the_read_failure(self) -> None:
        backup = self.ios_backup()
        (backup / "Manifest.plist").write_bytes(plistlib.dumps({"IsEncrypted": True}))
        (backup / "Manifest.db").write_bytes(b"SQLite format 3\x00" + b"\x5a" * 8176)
        source = next(row.details for row in self.collect() if row.artifact_type == "ios-backup-source")
        self.assertTrue(source["validation_checks"].get("sqlite_error"))
        self.assertFalse(source["validation_checks"]["opened_readonly"])
        self.assertEqual(source["ios_backup_root_profile"]["encrypted_backup_state"], "encrypted-or-unknown")

    def test_status_plist_encryption_flag_is_honoured(self) -> None:
        backup = self.ios_backup()
        (backup / "Status.plist").write_bytes(plistlib.dumps({"IsEncrypted": True}))
        source = next(row.details for row in self.collect() if row.artifact_type == "ios-backup-source")
        self.assertEqual(source["ios_backup_root_profile"]["encrypted_backup_state"], "encrypted-or-unknown")

    def test_damaged_plist_keeps_the_other_backup_rows(self) -> None:
        backup = self.ios_backup()
        (backup / "Info.plist").write_text('<?xml version="1.0"?><plist><dict><key>Device Name</key>', encoding="utf-8")
        records = self.collect()
        self.assertIn("ios-backup-source", {row.artifact_type for row in records})
        info = next(row.details for row in records if row.details.get("plist_name") == "Info.plist")
        self.assertFalse(info["validation_checks"]["plist_parseable"])

    def test_plist_backup_date_is_marked_utc(self) -> None:
        backup = self.ios_backup()
        (backup / "Info.plist").write_bytes(plistlib.dumps({"Last Backup Date": dt.datetime(2026, 4, 26, 4, 0)}))
        records = self.collect()
        info = next(row.details for row in records if row.details.get("plist_name") == "Info.plist")
        self.assertEqual(info["timestamp"], "2026-04-26T04:00:00+00:00")


class AndroidCollectorTests(TemporaryRootCase):
    def apk(self, name: str, *, encrypted_flag: bool = False) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("AndroidManifest.xml", '<manifest package="com.example.app"/>')
            archive.writestr("classes.dex", b"dex" * 100)
        if encrypted_flag:
            data = bytearray(path.read_bytes())
            for signature, flag_offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
                start = data.find(signature)
                while start >= 0:
                    data[start + flag_offset] |= 1
                    start = data.find(signature, start + 4)
            path.write_bytes(data)
        return path

    def test_encryption_flagged_apk_does_not_end_the_collector(self) -> None:
        self.apk("a-packed.apk", encrypted_flag=True)
        self.apk("b-plain.apk")
        rows = {Path(row.path).name: row.details for row in AndroidApkProvider().collect(self.root)}
        self.assertEqual(set(rows), {"a-packed.apk", "b-plain.apk"})
        self.assertEqual(rows["b-plain.apk"]["package"], "com.example.app")
        self.assertNotEqual(rows["a-packed.apk"]["manifest_format"], "xml")

    def test_secondary_user_app_data_is_inventoried(self) -> None:
        for parts in (("data", "data"), ("data", "user", "150"), ("data", "user_de", "0")):
            target = self.root.joinpath(*parts, "com.kakao.talk", "databases", "KakaoTalk.db")
            target.parent.mkdir(parents=True)
            target.write_bytes(b"db")
        rows = [row.details for row in AndroidApkProvider().collect(self.root)]
        self.assertEqual([row["package"] for row in rows], ["com.kakao.talk"] * 3)
        layouts = {row["android_app_data_profile"]["source_layout_profile"]["layout"] for row in rows}
        self.assertEqual(layouts, {"private-app-data"})

    def test_app_data_header_check_does_not_read_the_whole_file(self) -> None:
        target = self.root / "data" / "data" / "com.example.app" / "files" / "video.mp4"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"\x00" * 64)
        with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("whole file read")):
            self.assertEqual(len(list(AndroidApkProvider().collect(self.root))), 1)

    @unittest.skipIf(os.name == "nt" or os.geteuid() == 0, "needs POSIX permissions")
    def test_one_unreadable_app_file_keeps_the_rest(self) -> None:
        folder = self.root / "data" / "data" / "com.example.app" / "files"
        folder.mkdir(parents=True)
        (folder / "a.bin").write_bytes(b"locked")
        (folder / "b.bin").write_bytes(b"open")
        os.chmod(folder / "a.bin", 0)
        self.addCleanup(os.chmod, folder / "a.bin", 0o600)
        rows = [(Path(row.path).name, row.artifact_type) for row in AndroidApkProvider().collect(self.root)]
        self.assertEqual(rows, [("a.bin", "collection-error"), ("b.bin", "android-app-data")])

    def test_app_data_file_cap_is_disclosed(self) -> None:
        folder = self.root / "data" / "data" / "com.example.app" / "files"
        folder.mkdir(parents=True)
        for index in range(4):
            (folder / f"{index}.bin").write_bytes(b"x")
        provider = AndroidApkProvider()
        with mock.patch.object(android, "MAX_APP_DATA_FILES", 3):
            rows = list(provider.collect(self.root))
        self.assertEqual(len(rows), 3)
        self.assertTrue(any("3" in note for note in provider.collection_notes))


def message(row: dict, name: str = "export.json") -> dict:
    return normalize_mobile_row("mobile-message", {"body": "hi", **row}, Path(name))


class MobileFieldTests(TemporaryRootCase):
    def test_a_read_status_or_message_type_is_not_a_direction(self) -> None:
        self.assertEqual(message({"status": "Read"})["direction"], "")
        self.assertEqual(message({"type": "text"})["direction"], "")
        self.assertEqual(message({"type": "Sent"})["direction"], "Sent")
        self.assertEqual(message({"status": "수신"})["direction"], "수신")
        self.assertEqual(message({"messagetype": "photo", "status": "Incoming"})["direction"], "Incoming")
        self.assertEqual(message({"direction": "2"})["direction"], "2")

    def test_a_false_deleted_flag_is_not_a_deletion(self) -> None:
        for value in (False, 0, "0", "false", "No", "N", "not deleted"):
            with self.subTest(value=value):
                self.assertEqual(message({"deleted": value})["deleted_state"], "")
        for value in (True, "Yes", "1", "Trash"):
            with self.subTest(value=value):
                self.assertEqual(message({"deleted": value})["deleted_state"], str(value))

    def test_snake_case_time_columns_date_the_message(self) -> None:
        for key in ("sentat", "createdat", "receivedat", "messagedate", "senddate", "datesent"):
            with self.subTest(key=key):
                self.assertEqual(message({key: "1738407600"})["timestamp"], "2025-02-01T11:00:00+00:00")

    def test_korean_and_slashed_dates_are_read_when_the_year_comes_first(self) -> None:
        expected = "2025-02-01T15:20:11"
        for text in ("2025. 2. 1. 오후 3:20:11", "2025년 2월 1일 오후 3:20:11", "2025/02/01 15:20:11", "2025-02-01 3:20:11 PM"):
            with self.subTest(text=text):
                row = message({"date": text})
                self.assertEqual((row["timestamp"], row["timestamp_timezone"]), (expected, "local-unknown"))
        self.assertEqual(message({"date": "2025-02-01 오전 12:05"})["timestamp"], "2025-02-01T00:05:00")
        self.assertEqual(message({"date": "2025/02/01 15:20:11 (UTC+9)"})["timestamp"], "2025-02-01T15:20:11+09:00")
        self.assertEqual(message({"date": "01/02/2025 15:20"})["timestamp_status"], "unparsed")
        self.assertEqual(message({"date": "2025-13-01 15:20"})["timestamp_status"], "unparsed")

    def test_fractional_epoch_is_a_time(self) -> None:
        row = normalize_mobile_row("mobile-call", {"phone": "1", "timestamp": "1738407600.25"})
        self.assertEqual(row["timestamp"], "2025-02-01T11:00:00.250000+00:00")
        row = normalize_mobile_row("mobile-call", {"phone": "1", "timestamp": 1738407600.0})
        self.assertEqual(row["timestamp"], "2025-02-01T11:00:00+00:00")

    def test_scaled_coordinates_follow_their_column(self) -> None:
        def point(**row: object) -> tuple[object, object]:
            found = normalize_mobile_row("mobile-location", row)
            return found["latitude"], found["longitude"]

        self.assertEqual(point(latitudee7="150", longitudee7="1270000000"), (0.000015, 127.0))
        self.assertEqual(point(latitude="120.5", longitude="37.5"), (None, 37.5))
        self.assertEqual(point(latitude="37.5", longitude="127.0"), (37.5, 127.0))

    def test_participant_names_with_commas_stay_whole(self) -> None:
        self.assertEqual(message({"participants": "Kim, Minsu; Lee, Young"})["participants"], ["Kim, Minsu", "Lee, Young"])
        self.assertEqual(message({"participants": "a,b"})["participants"], ["a", "b"])

    def test_actor_name_or_chat_address_is_not_listed_as_a_phone_or_email(self) -> None:
        rows = [
            {"artifact_type": "mobile-message", "participants": ["김철수", "010-1234-5678", "821012345678@s.whatsapp.net", "kim@example.com"]},
            {"artifact_type": "mobile-call", "phone_number": "", "contact_name": "이영희"},
        ]
        actors = {row["actor"]: row for row in build_mobile_correlation_summary(rows)["unified_contact_call_sms_view"]}
        self.assertEqual((actors["김철수"]["phones"], actors["이영희"]["phones"]), ([], []))
        self.assertEqual(actors["010-1234-5678"]["phones"], ["010-1234-5678"])
        self.assertEqual(actors["821012345678@s.whatsapp.net"]["emails"], [])
        self.assertEqual(actors["kim@example.com"]["emails"], ["kim@example.com"])

    def test_line_inside_another_word_is_not_the_line_messenger(self) -> None:
        from rapidtriage.artifacts.mobile.ios import build_ios_backup_file_profile

        def category(domain: str, path: str) -> str:
            return str(build_ios_backup_file_profile(domain, path, "f", 1)["category"])

        self.assertEqual(category("AppDomain-com.airline.booking", "Library/offline.plist"), "other")
        self.assertEqual(category("AppDomain-jp.naver.line", "Library/a.plist"), "message-or-chat-store")
        target = self.root / "data" / "data" / "com.airline.booking" / "files" / "offline.bin"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"x")
        row = next(iter(AndroidApkProvider().collect(self.root))).details
        self.assertEqual(row["android_app_data_profile"]["candidate_store_family"], "other")


    def test_app_file_category_ignores_the_examiners_folders(self) -> None:
        target = self.root / "tmp message case" / "data" / "data" / "com.example.app" / "files" / "a.bin"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"x")
        row = next(iter(AndroidApkProvider().collect(self.root))).details
        self.assertEqual((row["data_category"], row["android_app_data_profile"]["candidate_store_family"]), ("file", "other"))
        self.assertNotIn("communication-store-candidate", row["risk_flags"])

    def test_from_me_flag_gives_the_direction(self) -> None:
        self.assertEqual(message({"fromme": 1})["direction"], "outgoing")
        self.assertEqual(message({"isfromme": "false"})["direction"], "incoming")


class NestedExportTests(TemporaryRootCase):
    def test_messages_nested_in_chats_are_rows_with_their_room(self) -> None:
        vendor = self.vendor_export()
        export = {
            "chats": {
                "list": [
                    {"name": "가족", "type": "personal_chat", "id": 7, "messages": [
                        {"id": 1, "type": "message", "date": "2025-02-01T12:00:00", "from": "Kim", "text": "one"},
                        {"id": 2, "type": "message", "date": "2025-02-01T12:01:00", "from": "Lee", "text": "two"},
                    ]},
                    {"name": "회사", "id": 8, "messages": [{"id": 3, "date": "2025-02-02T12:00:00", "from": "Park", "text": "three"}]},
                ]
            }
        }
        (vendor / "result.json").write_text(json.dumps(export, ensure_ascii=False), encoding="utf-8")
        found = messages(self.collect())
        self.assertEqual({key: row["message_text"] for key, row in found.items()}, {"1": "one", "2": "two", "3": "three"})
        self.assertEqual((found["1"]["conversation_id"], found["1"]["conversation_title"]), ("7", "가족"))
        self.assertEqual(found["3"]["conversation_title"], "회사")

    def test_attachments_of_a_message_stay_part_of_it(self) -> None:
        vendor = self.vendor_export()
        rows = [{"id": "m1", "sender": "Kim", "body": "hi", "attachments": [{"filename": "a.jpg", "mime": "image/jpeg"}]}]
        (vendor / "messages.json").write_text(json.dumps({"messages": rows}), encoding="utf-8")
        types = [row.artifact_type for row in self.collect()]
        self.assertEqual(types.count("mobile-message"), 1)
        self.assertEqual(types.count("mobile-media"), 0)


class InventoryLimitTests(TemporaryRootCase):
    def test_ios_manifest_cap_is_exact_and_disclosed(self) -> None:
        backup = self.ios_backup()
        with contextlib.closing(sqlite3.connect(backup / "Manifest.db")) as connection:
            connection.executemany("INSERT INTO Files VALUES (?, 'HomeDomain', 'a', 1)", [(str(index),) for index in range(3)])
            connection.commit()
        for limit, truncated in ((3, False), (2, True)):
            with self.subTest(limit=limit), mock.patch.object(collector, "MAX_IOS_BACKUP_FILES", limit):
                rows = self.collect()
                source = next(row.details for row in rows if row.artifact_type == "ios-backup-source")
                self.assertEqual(sum(row.artifact_type == "ios-backup-file" for row in rows), min(limit, 3))
                self.assertEqual(source["ios_backup_scope_profile"]["truncated_by_row_limit"], truncated)
                self.assertEqual(source["ios_backup_deep_parser_manifest"]["manifest_db"]["truncated_by_row_limit"], truncated)
                self.assertEqual(source["ios_backup_scope_profile"]["manifest_total_row_count"], 3)

    def chat_database(self, tables: int) -> Path:
        path = self.root / "KakaoTalk.db"
        with contextlib.closing(sqlite3.connect(path)) as connection:
            for index in range(tables):
                connection.execute(f'CREATE TABLE "chat logs {index}" (message TEXT)')
                connection.execute(f'INSERT INTO "chat logs {index}" VALUES (?)', ("x",))
            connection.commit()
        return path

    def test_chat_database_table_cap_and_odd_table_names(self) -> None:
        path = self.chat_database(4)
        with mock.patch.object(collector, "MAX_SQLITE_TABLES", 3):
            details = collect_chat_app_database_inventory(path, hint=Path("com.kakao.talk/KakaoTalk.db")).details
        self.assertEqual((details["table_count"], details["tables_truncated"]), (4, True))
        self.assertEqual([(row["row_count"], row["columns"]) for row in details["table_summaries"]], [(1, ["message"])] * 3)

    def test_android_table_cap_is_disclosed_and_damage_is_not_opened(self) -> None:
        with mock.patch.object(android, "MAX_ANDROID_SQLITE_TABLES", 3):
            inventory = android.build_android_sqlite_schema_inventory(self.chat_database(4))
        self.assertEqual((inventory["table_count"], inventory["listed_table_count"], inventory["tables_truncated"]), (4, 3, True))
        damaged = self.root / "damaged.db"
        damaged.write_bytes(b"SQLite format 3\x00" + b"\x5a" * 8176)
        inventory = android.build_android_sqlite_schema_inventory(damaged)
        self.assertFalse(inventory["opened_readonly"])
        self.assertTrue(inventory["sqlite_error"])

    def test_row_cap_flag_needs_a_row_left_out(self) -> None:
        source = self.root / "Messages.csv"
        source.write_text("MessageId,From,Body\n" + "".join(f"m{index},Kim,x\n" for index in range(3)), encoding="utf-8")
        for limit, truncated in ((3, False), (2, True)):
            with self.subTest(limit=limit), mock.patch.object(collector, "MAX_ROWS_PER_SOURCE", limit):
                rows = list(collect_mobile_export(source))
                profile = next(row.details["mobile_export_source_profile"] for row in rows if row.artifact_type == "mobile-export-source")
                self.assertEqual(profile["truncated_by_row_cap"], truncated)


class AdbBackupTests(TemporaryRootCase):
    def backup(self, *, keep: int | None = None, compressed: bool = True, drop_tail: bool = False) -> Path:
        import io
        import tarfile
        import zlib

        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for name in ("apps/com.example/f/one.txt", "apps/com.example/f/two.txt"):
                info = tarfile.TarInfo(name)
                info.size = 3
                archive.addfile(info, io.BytesIO(b"abc"))
        data = buffer.getvalue()[:2048 + 1024] if not drop_tail else buffer.getvalue()[:1024]
        payload = zlib.compress(data) if compressed else data
        if keep is not None:
            payload = payload[:keep]
        path = self.root / "phone.ab"
        path.write_bytes(b"ANDROID BACKUP\n5\n" + (b"1" if compressed else b"0") + b"\nnone\n" + payload)
        return path

    def summary(self, path: Path) -> dict:
        return next(row.details for row in collect_adb_backup(path) if row.artifact_type == "android-backup")

    def test_backup_cut_at_a_member_boundary_is_partial(self) -> None:
        for compressed in (True, False):
            with self.subTest(compressed=compressed):
                whole = self.summary(self.backup(compressed=compressed))
                self.assertEqual((whole["status"], whole["member_count"]), ("completed", 2))
                cut = self.summary(self.backup(compressed=compressed, drop_tail=True))
                self.assertEqual((cut["status"], cut["member_count"]), ("partial", 1))
                self.assertTrue(cut["status_reason"])


class ApkRiskTests(TemporaryRootCase):
    def details(self, manifest: str, dex: bytes) -> dict:
        path = self.root / "app.apk"
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", manifest)
            archive.writestr("classes.dex", dex)
        return next(iter(AndroidApkProvider().collect(self.root))).details

    def test_su_inside_a_word_is_not_a_root_command(self) -> None:
        self.assertEqual(self.details("<manifest/>", b"result summary issue")["string_pivots"], [])
        pivots = self.details("<manifest/>", b"\x00/system/xbin/su\x00")["string_pivots"]
        self.assertEqual([pivot["value"] for pivot in pivots], ["su"])

    def test_sdk23_permissions_and_accessibility_services_are_seen(self) -> None:
        space = 'xmlns:android="http://schemas.android.com/apk/res/android"'
        details = self.details(
            f'<manifest {space}><uses-permission-sdk-23 android:name="android.permission.READ_SMS"/><application>'
            '<service android:name=".Spy" android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE"/></application></manifest>',
            b"dex",
        )
        self.assertEqual(details["dangerous_permissions"], ["android.permission.READ_SMS"])
        self.assertLessEqual({"sms-access", "accessibility-service-capability"}, set(details["risk_flags"]))


class SyntheticMediaTests(unittest.TestCase):
    def test_signal_count_is_the_real_count(self) -> None:
        from rapidtriage.artifacts import synthetic_media

        payload = {"status": "ok", "kind": "image", "result": {"signals": [{"id": index} for index in range(30)]}}
        details = synthetic_media.build_scan_record(Path("/e/a.jpg"), stat_size=1, source_hashes={}, payload=payload, cli_path="").details
        self.assertEqual((details["signal_count"], len(details["signals"]), details["signals_truncated"]), (30, 25, True))


if __name__ == "__main__":
    unittest.main()
