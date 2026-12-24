"""Mobile export, iOS backup and Android collectors: rows lost, misattributed or misdated without a trace."""
from __future__ import annotations

import contextlib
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


def message(row: dict, name: str = "export.json") -> dict:
    return normalize_mobile_row("mobile-message", {"body": "hi", **row}, Path(name))


class MobileFieldTests(TemporaryRootCase):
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


class InventoryLimitTests(TemporaryRootCase):
    def test_ios_manifest_cap_is_exact_and_disclosed(self) -> None:
        backup = self.ios_backup()
        with contextlib.closing(sqlite3.connect(backup / "Manifest.db")) as connection:
            connection.executemany("INSERT INTO Files VALUES (?, 'HomeDomain', 'a', 1)", [(str(index),) for index in range(3)])
            connection.commit()
        for limit, truncated in ((3, False), (2, True)):
            with self.subTest(limit=limit), mock.patch.object(collector.ios_sources, "MAX_IOS_BACKUP_FILES", limit):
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

    def test_chat_database_table_cap_is_disclosed(self) -> None:
        path = self.chat_database(4)
        with mock.patch.object(collector.chat_database, "MAX_SQLITE_TABLES", 3):
            details = collect_chat_app_database_inventory(path, hint=Path("com.kakao.talk/KakaoTalk.db")).details
        checks = details["validation_checks"]
        self.assertEqual((checks["table_count"], checks["tables_truncated"], len(details["table_summaries"])), (4, True, 3))

    def test_android_table_cap_is_disclosed_and_damage_is_not_opened(self) -> None:
        with mock.patch.object(android.app_data_profile, "MAX_ANDROID_SQLITE_TABLES", 3):
            inventory = android.build_android_sqlite_schema_inventory(self.chat_database(4))
        self.assertEqual((inventory["table_count"], len(inventory["tables"]), inventory["tables_truncated"]), (4, 3, True))
        damaged = self.root / "damaged.db"
        damaged.write_bytes(b"SQLite format 3\x00" + b"\x5a" * 8176)
        inventory = android.build_android_sqlite_schema_inventory(damaged)
        self.assertFalse(inventory["opened_readonly"])
        self.assertTrue(inventory["sqlite_error"])

    def test_row_cap_flag_needs_a_row_left_out(self) -> None:
        source = self.root / "Messages.csv"
        source.write_text("MessageId,From,Body\n" + "".join(f"m{index},Kim,x\n" for index in range(3)), encoding="utf-8")
        for limit, truncated in ((3, False), (2, True)):
            with self.subTest(limit=limit), mock.patch.object(collector.exports, "MAX_ROWS_PER_SOURCE", limit):
                rows = list(collect_mobile_export(source))
                profile = next(row.details["mobile_export_source_profile"] for row in rows if row.artifact_type == "mobile-export-source")
                self.assertEqual(profile["truncated_by_row_cap"], truncated)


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
