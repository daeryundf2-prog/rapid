from __future__ import annotations

import contextlib
import json
import sqlite3
import tempfile
import unittest
import zipfile
from pathlib import Path

from rapidtriage.artifacts.android import (
    build_android_app_data_record,
    build_apk_record,
)
from rapidtriage.artifacts.android.provider import AndroidApkProvider
from rapidtriage.cli import build_parser, main
from tests.test_document_property_decoding import damage_member


class RapidTriageAndroidApkTests(unittest.TestCase):
    def test_parser_exposes_android_apk_collector_kind(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices
        help_text = commands["artifacts"].format_help()

        self.assertIn("android-apk", help_text)

    def test_android_apk_artifacts_collect_manifest_permissions_hashes_and_risk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            apk_path = root / "exports" / "suspicious.apk"
            apk_path.parent.mkdir()
            write_apk_fixture(apk_path)
            app_data_path = root / "Android" / "data" / "com.example.spy" / "files" / "browser_messages_media.db"
            app_data_path.parent.mkdir(parents=True)
            with contextlib.closing(sqlite3.connect(app_data_path)) as connection:
                connection.execute("CREATE TABLE sms_messages (id INTEGER PRIMARY KEY, address TEXT, body TEXT, media_url TEXT)")
                connection.execute(
                    "INSERT INTO sms_messages (address, body, media_url) VALUES (?, ?, ?)",
                    ("01000000000", "redacted", "content://media/external/images/1"),
                )
                connection.commit()
            output = root / "apk-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "android-apk", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["kind"], "android-apk")
            self.assertEqual(payload["provider"]["name"], "android-apk-artifacts")
            self.assertEqual(payload["summary"]["artifact_count"], 2)
            artifact = next(item for item in payload["artifacts"] if item["artifact_type"] == "android-apk")
            details = artifact["details"]
            self.assertEqual(artifact["artifact_type"], "android-apk")
            self.assertEqual(details["package"], "com.example.spy")
            self.assertEqual(details["version_name"], "1.2.3")
            self.assertIn("android.permission.SEND_SMS", details["permissions"])
            self.assertIn("android.permission.SEND_SMS", details["dangerous_permissions"])
            self.assertIn("dangerous-permissions", details["risk_flags"])
            self.assertIn("native-code", details["risk_flags"])
            self.assertIn("suspicious-code-strings", details["risk_flags"])
            self.assertIn("network-indicators", details["risk_flags"])
            self.assertEqual(details["dex_count"], 2)
            self.assertEqual(details["native_library_count"], 1)
            self.assertEqual(details["native_architectures"], ["arm64-v8a"])
            self.assertEqual(details["component_counts"]["service"], 1)
            self.assertEqual(details["component_counts"]["receiver"], 1)
            self.assertEqual(details["apk_analysis_profile"]["dangerous_permission_count"], 2)
            self.assertEqual(details["apk_analysis_profile"]["signature_chain_validation_status"], "signature-entry-inventory-only")
            self.assertEqual(details["apk_analysis_profile"]["signing_block_entry_count"], 3)
            self.assertEqual(details["apk_signing_inventory"]["entry_count"], 3)
            self.assertTrue(details["apk_signing_inventory"]["signature_block_present"])
            self.assertTrue(details["apk_signing_inventory"]["signature_file_present"])
            self.assertTrue(details["apk_signing_inventory"]["jar_manifest_present"])
            self.assertFalse(details["apk_signing_inventory"]["certificate_chain_parsed"])
            self.assertTrue(details["entry_hashes"])
            self.assertTrue(any(item["value"] == "DexClassLoader" for item in details["string_pivots"]))
            self.assertTrue(any(item["value"] == "https://c2.example.test/payload" for item in details["string_pivots"]))
            self.assertTrue(any(item["value"] == "10.0.0.66" for item in details["string_pivots"]))
            self.assertIn("sha256", details["hashes"])
            self.assertGreater(details["risk_score"], 0)

            app_data = next(item for item in payload["artifacts"] if item["artifact_type"] == "android-app-data")
            self.assertEqual(app_data["details"]["package"], "com.example.spy")
            self.assertEqual(app_data["details"]["data_category"], "database")
            self.assertIn("communication-store-candidate", app_data["details"]["risk_flags"])
            self.assertIn("browser-store-candidate", app_data["details"]["risk_flags"])
            self.assertIn("media-store-candidate", app_data["details"]["risk_flags"])
            self.assertFalse(app_data["details"]["validation_checks"]["secret_values_extracted"])
            self.assertTrue(app_data["details"]["validation_checks"]["sqlite_schema_inventory_present"])
            self.assertTrue(app_data["details"]["validation_checks"]["sample_values_redacted"])
            self.assertTrue(app_data["details"]["validation_checks"]["android_artifact_matrix_present"])
            self.assertTrue(app_data["details"]["android_app_data_profile"]["sqlite_header_present"])
            self.assertEqual(app_data["details"]["android_app_data_profile"]["candidate_store_family"], "communication")
            app_data_profile = app_data["details"]["android_app_data_profile"]
            sqlite_inventory = app_data_profile["sqlite_schema_inventory"]
            self.assertTrue(sqlite_inventory["opened_readonly"])
            self.assertEqual(sqlite_inventory["table_count"], 1)
            self.assertEqual(sqlite_inventory["tables"][0]["table"], "sms_messages")
            self.assertEqual(sqlite_inventory["tables"][0]["row_count"], 1)
            self.assertEqual(sqlite_inventory["tables"][0]["artifact_family"], "message-or-chat")
            self.assertTrue(sqlite_inventory["values_redacted"])
            self.assertIn("sms", app_data_profile["artifact_family_matrix"]["positive_families"])
            self.assertIn("media", app_data_profile["artifact_family_matrix"]["positive_families"])
            self.assertEqual(app_data_profile["source_layout_profile"]["layout"], "external-app-data")

    def test_damaged_apk_entries_cost_only_themselves(self) -> None:
        """RFC 1951 3.2.3: a deflate block of type 11 is an error. The other entries and the other APKs are still read; an
        entry version above the reader's (APPNOTE.TXT 4.4.3) refuses the whole archive, not the collection."""
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            for name in ("a.apk", "b.apk", "c.apk", "z.apk"):
                write_apk_fixture(root / name, zipfile.ZIP_DEFLATED)
            damage_member(root / "a.apk", "AndroidManifest.xml")
            for entry in ("classes.dex", "META-INF/CERT.RSA"):
                damage_member(root / "b.apk", entry)
            data = bytearray((root / "c.apk").read_bytes())
            data[data.rfind(b"PK\x01\x02") + 6] = 250
            (root / "c.apk").write_bytes(data)
            rows = {Path(record.path).name: record.details for record in AndroidApkProvider().collect(root)}
        self.assertEqual(sorted(rows), ["a.apk", "b.apk", "c.apk", "z.apk"])
        a, b, c, z = (rows[name] for name in sorted(rows))
        self.assertEqual((a["manifest_format"], a["unreadable_entries"], len(a["entry_hashes"])), ("unreadable", ["AndroidManifest.xml"], 4))
        self.assertIn("manifest-not-decoded", a["risk_flags"])
        self.assertEqual((b["package"], b["unreadable_entries"]), ("com.example.spy", ["META-INF/CERT.RSA", "classes.dex"]))
        self.assertEqual([item["entry"] for item in b["entry_hashes"]], ["classes2.dex", "lib/arm64-v8a/libpayload.so"])
        self.assertFalse(c["valid_zip"])
        self.assertEqual(z["package"], "com.example.spy")
        self.assertNotIn("unreadable_entries", z)

    def test_apk_row_names_the_entries_of_which_the_end_was_not_searched(self) -> None:
        url = b"https://late.example/payload"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "late.apk"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 1_600_000 + url)
                archive.writestr("classes2.dex", b"dex\n035\x00")
            details = build_apk_record(path).details
        self.assertEqual(details["string_pivots"], [])
        self.assertEqual(details["string_scan_limit_bytes"], 1024 * 1024)
        self.assertEqual(details["string_scan_incomplete_entries"], ["classes.dex"])
        self.assertEqual(details["string_scan_incomplete_entry_count"], 1)
        self.assertIn("1,048,576 bytes", details["legal_limitations"][0])

    def test_apk_row_names_the_entries_behind_the_limits_of_the_list(self) -> None:
        urls = b"\x00".join(b"https://h%d.example/p" % number for number in range(60))
        with tempfile.TemporaryDirectory() as tmp:
            many = Path(tmp) / "many.apk"
            with zipfile.ZipFile(many, "w") as archive:
                for number in range(52):
                    archive.writestr(f"lib/arm64-v8a/lib{number:02}.so", b"\x7fELF")
            full = Path(tmp) / "full.apk"
            with zipfile.ZipFile(full, "w") as archive:
                archive.writestr("classes.dex", urls)
                archive.writestr("classes2.dex", b"https://unlisted.example/")
            many_details, full_details = build_apk_record(many).details, build_apk_record(full).details
        self.assertEqual(
            many_details["string_scan_incomplete_entries"], ["lib/arm64-v8a/lib50.so", "lib/arm64-v8a/lib51.so"]
        )
        self.assertEqual(len(full_details["string_pivots"]), 50)
        self.assertEqual(full_details["string_scan_incomplete_entries"], ["classes.dex", "classes2.dex"])

    def test_app_data_table_gives_its_column_count_when_the_list_is_cut(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data" / "data" / "com.example.app" / "databases" / "wide.db"
            path.parent.mkdir(parents=True)
            with contextlib.closing(sqlite3.connect(path)) as connection:
                connection.execute(f"CREATE TABLE wide ({', '.join(f'c{number} TEXT' for number in range(120))})")
                connection.execute("CREATE TABLE narrow (a TEXT)")
                connection.commit()
            details = build_android_app_data_record(path, "com.example.app").details
        narrow, wide = details["android_app_data_profile"]["sqlite_schema_inventory"]["tables"]
        self.assertEqual((wide["columns_truncated"], wide["table_column_count"], len(wide["columns"])), (True, 120, 80))
        self.assertNotIn("columns_truncated", narrow)


def write_apk_fixture(path: Path, compression: int = zipfile.ZIP_STORED) -> None:
    manifest = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.spy"
    android:versionName="1.2.3"
    android:versionCode="12">
  <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35" />
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission android:name="android.permission.SEND_SMS" />
  <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED" />
  <application android:label="Spy Sample">
    <service android:name=".SpyService" android:exported="false" />
    <receiver android:name=".BootReceiver" android:exported="true" />
  </application>
</manifest>
"""
    with zipfile.ZipFile(path, "w", compression) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr(
            "classes.dex",
            b"dex\n035\x00"
            b"Ldalvik/system/DexClassLoader;"
            b"Runtime.getRuntime"
            b"https://c2.example.test/payload\x00"
            b"10.0.0.66",
        )
        archive.writestr("classes2.dex", b"dex\n035\x00")
        archive.writestr("lib/arm64-v8a/libpayload.so", b"\x7fELF")
        archive.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
        archive.writestr("META-INF/CERT.SF", b"Signature-Version: 1.0\n")
        archive.writestr("META-INF/CERT.RSA", b"certificate")


if __name__ == "__main__":
    unittest.main()
