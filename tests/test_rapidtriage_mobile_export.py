from __future__ import annotations

import contextlib
import hashlib
import json
import plistlib
import sqlite3
import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.mobile import (
    collect_mobile_export,
)
from rapidtriage.artifacts.mobile.collector.ios_sources import (
    collect_ios_keychain_inventory,
    collect_ios_manifest_db,
    collect_ios_plist_metadata,
)
from rapidtriage.cli import build_parser, main


class RapidTriageMobileExportTests(unittest.TestCase):
    def test_parser_exposes_mobile_export_collector_kind(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices
        help_text = commands["artifacts"].format_help()

        self.assertIn("mobile-export", help_text)

    def test_vendor_export_manifest_survives_non_utf8_codepage(self) -> None:
        from rapidtriage.artifacts.mobile import build_vendor_export_manifest_profile

        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            export_path = root / "device-export.csv"
            export_path.write_text("header\n", encoding="ascii")
            manifest_path = root / "export-metadata.json"
            # A vendor export authored on a CP949 Korean Windows host can
            # embed host-codepage bytes; strict UTF-8 decoding raised
            # UnicodeDecodeError and killed the whole run before this guard.
            manifest_path.write_bytes(
                json.dumps({"tool_name": "vendor", "source_sha256": "a" * 64}).encode("ascii").replace(
                    b'"vendor"', b'"\xd4 vendor"'
                )
            )

            profile = build_vendor_export_manifest_profile(
                export_path,
                source_hashes={"sha256": "b" * 64},
                source_tool="cellebrite",
                rows=[],
            )

            self.assertTrue(profile["manifest_present"])
            self.assertIn(
                "Vendor export metadata sidecar was not valid UTF-8; decoded with replacement characters.",
                profile["warnings"],
            )

    def test_vendor_message_csv_preserves_roles_and_compact_timestamp_provenance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            evidence = root / "evidence"
            vendor = evidence / "Cellebrite UFED"
            vendor.mkdir(parents=True)
            (vendor / "export-metadata.json").write_text(
                json.dumps({"vendor_tool": "Cellebrite Physical Analyzer"}), encoding="utf-8"
            )
            source = vendor / "Messages.csv"
            source.write_text(
                "\n".join(
                    [
                        "Timestamp,From,To,Body,Direction,Service,Participants",
                        "20250201120000,,Example Recipient,Recipient only,outgoing,SMS,",
                        "20240229120000,Example Sender,Example Sender,Self addressed,outgoing,SMS,",
                        "20250229120000,,,Membership only,,SMS,Member A;Member B",
                        "1738407600,Example Sender,,Epoch seconds,incoming,SMS,",
                        "1738407600000,,,Epoch millis,,SMS,",
                        "1738407600000000,,,Epoch micros,,SMS,",
                        "17000000000000,,,Other 14-digit epoch,,SMS,",
                        "2025-02-01 12:00:00+09:00,Example Sender,Example Recipient,Known offset,incoming,SMS,",
                        "2025-02-01 12:00:00,Example Sender,Example Recipient,Unknown offset,incoming,SMS,",
                    ]
                ),
                encoding="utf-8",
            )
            output = root / "mobile-artifacts.json"

            self.assertEqual(main(["artifacts", str(evidence), "--kind", "mobile-export", "--output", str(output)]), 0)
            rows = {
                row["details"]["message_text"]: row["details"]
                for row in json.loads(output.read_text(encoding="utf-8"))["artifacts"]
                if row["artifact_type"] == "mobile-message"
            }
            self.assertEqual(len(rows), 9)
            self.assertEqual(rows["Unknown offset"]["timestamp_timezone"], "local-unknown")
            self.assertEqual(rows["Unknown offset"]["timestamp_raw"], "2025-02-01 12:00:00")
            recipient_only = rows["Recipient only"]
            self.assertEqual((recipient_only["sender"], recipient_only["recipient"]), ("", "Example Recipient"))
            self.assertEqual(recipient_only["participants"], ["Example Recipient"])
            self.assertEqual(recipient_only["timestamp"], "2025-02-01T12:00:00")
            self.assertEqual(recipient_only["timestamp_raw"], "20250201120000")
            self.assertEqual(recipient_only["timestamp_status"], "compact-calendar-zone-unrecorded")
            self.assertEqual(recipient_only["timestamp_timezone"], "local-unknown")
            self.assertEqual(recipient_only["timestamp_kind"], "recorded-message-time")
            self.assertEqual(recipient_only["message_role_basis"], "explicit-export-fields")

            self_addressed = rows["Self addressed"]
            self.assertEqual((self_addressed["sender"], self_addressed["recipient"]), ("Example Sender", "Example Sender"))
            self.assertEqual(self_addressed["participants"], ["Example Sender"])
            self.assertEqual(self_addressed["timestamp"], "2024-02-29T12:00:00")

            membership = rows["Membership only"]
            self.assertEqual((membership["sender"], membership["recipient"]), ("", ""))
            self.assertEqual(membership["participants"], ["Member A", "Member B"])
            self.assertEqual(membership["timestamp"], "")
            self.assertEqual(membership["timestamp_raw"], "20250229120000")
            self.assertEqual(membership["timestamp_status"], "invalid-compact-calendar")
            self.assertNotIn("timestamp_timezone", membership)

            self.assertEqual((rows["Epoch seconds"]["sender"], rows["Epoch seconds"]["recipient"]), ("Example Sender", ""))
            for label in ("Epoch seconds", "Epoch millis", "Epoch micros"):
                self.assertEqual(rows[label]["timestamp"], "2025-02-01T11:00:00+00:00")
                self.assertNotIn("timestamp_status", rows[label])
            self.assertEqual(rows["Other 14-digit epoch"]["timestamp"], "1970-07-16T18:13:20+00:00")
            known_offset = rows["Known offset"]
            self.assertEqual((known_offset["sender"], known_offset["recipient"]), ("Example Sender", "Example Recipient"))
            self.assertEqual(known_offset["timestamp"], "2025-02-01T12:00:00+09:00")

    def test_message_body_cannot_override_the_exported_service(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            source = Path(tmp_dir) / "Messages.csv"
            source.write_text(
                "Service,MessageId,Body,App\n"
                "Signal,m1,Can we switch to WhatsApp?,\n"
                "SMS,m2,Please call me on Telegram,\n"
                "org.thoughtcrime.securesms,m3,Check WhatsApp later,\n"
                ",m4,See you tomorrow,com.whatsapp\n",
                encoding="utf-8",
            )
            messages = {
                row.details["message_id"]: row.details
                for row in collect_mobile_export(source)
                if row.artifact_type == "mobile-message"
            }

        self.assertEqual(
            {key: message["service"] for key, message in messages.items()},
            {"m1": "Signal", "m2": "SMS", "m3": "Signal", "m4": "WhatsApp"},
        )

    def test_subsecond_message_epochs_keep_their_order_in_the_mobile_timeline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            source = Path(tmp_dir) / "Messages.csv"
            source.write_text(
                "Timestamp,MessageId,Body\n"
                "1738407600123001,later,Reply\n"
                "1738407600123,earlier,Question\n",
                encoding="utf-8",
            )
            records = list(collect_mobile_export(source))

        summary = next(row.details for row in records if row.artifact_type == "mobile-correlation-summary")
        events = summary["mobile_timeline_correlation_profile"]["events"]
        self.assertEqual(
            [(event["message_id"], event["timestamp"]) for event in events],
            [("earlier", "2025-02-01T11:00:00.123000+00:00"), ("later", "2025-02-01T11:00:00.123001+00:00")],
        )

    def test_out_of_range_epoch_keeps_the_raw_value_and_later_messages(self) -> None:
        # WHY: chat.db stores nanoseconds since 2001; that raw timestamp in an export overflows a Unix epoch.
        with tempfile.TemporaryDirectory() as tmp_dir:
            source = Path(tmp_dir) / "Messages.csv"
            source.write_text(
                "Timestamp,MessageId,Body\n"
                "759999999123456789,apple,Raw chat.db date\n"
                "1738407600,unix,Seconds\n",
                encoding="utf-8",
            )
            messages = {
                row.details["message_id"]: row.details
                for row in collect_mobile_export(source)
                if row.artifact_type == "mobile-message"
            }

        apple = messages["apple"]
        self.assertEqual(
            (apple["timestamp"], apple["timestamp_raw"], apple["timestamp_status"]),
            ("", "759999999123456789", "unparsed"),
        )
        self.assertEqual(messages["unix"]["timestamp"], "2025-02-01T11:00:00+00:00")

    def test_mobile_export_collects_vendor_csv_and_json_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            write_mobile_export_fixtures(root)
            output = root / "mobile-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "mobile-export", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["kind"], "mobile-export")
            self.assertEqual(payload["provider"]["name"], "mobile-export-artifacts")
            artifact_types = {artifact["artifact_type"] for artifact in payload["artifacts"]}
            self.assertEqual(
                artifact_types,
                {
                    "mobile-message",
                    "mobile-contact",
                    "mobile-call",
                    "mobile-app",
                    "mobile-file",
                    "mobile-account",
                    "mobile-media",
                    "mobile-browser",
                    "mobile-location",
                    "mobile-health",
                    "mobile-screen-time",
                    "mobile-chat-database",
                    "mobile-correlation-summary",
                    "mobile-export-source",
                    "ios-backup-file",
                    "ios-backup-source",
                    "ios-backup-metadata",
                    "ios-keychain-inventory",
                },
            )

            message = next(
                artifact
                for artifact in payload["artifacts"]
                if artifact["artifact_type"] == "mobile-message" and artifact["details"]["source_tool"] == "cellebrite"
            )
            self.assertEqual(message["details"]["source_tool"], "cellebrite")
            self.assertEqual(message["details"]["sender"], "+15550100")
            self.assertEqual(message["details"]["recipient"], "+15550200")
            self.assertIn("credential-or-otp", message["details"]["risk_flags"])
            self.assertIn("sha256", message["details"]["source_hashes"])
            self.assertIn("message_text_sha256", message["details"])

            location = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "mobile-location")
            self.assertEqual(location["details"]["latitude"], 37.422)
            self.assertEqual(location["details"]["longitude"], -122.0840575)
            self.assertTrue(location["details"]["map_review_profile"]["coordinate_pair_present"])
            self.assertIn("precise-location", location["details"]["risk_flags"])

            health = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "mobile-health")
            self.assertEqual(health["details"]["metric_type"], "steps")
            self.assertEqual(health["details"]["metric_value"], "1234")
            self.assertTrue(health["details"]["health_review_profile"]["metric_value_present"])

            screen_time = next(
                artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "mobile-screen-time"
            )
            self.assertEqual(screen_time["details"]["app_name"], "KakaoTalk")
            self.assertEqual(
                [screen_time["details"][key] for key in ("duration_seconds", "duration_raw", "duration_status")],
                ["", "600", "unit-unrecorded"],
            )
            self.assertTrue(screen_time["details"]["screen_time_review_profile"]["duration_present"])
            source_record = next(
                artifact
                for artifact in payload["artifacts"]
                if artifact["artifact_type"] == "mobile-export-source"
                and artifact["details"]["source_tool"] == "cellebrite"
            )
            source_profile = source_record["details"]["mobile_export_source_profile"]
            self.assertEqual(source_profile["source_tool"], "cellebrite")
            self.assertEqual(source_profile["input_row_count"], source_record["details"]["input_row_count"])
            self.assertEqual(source_profile["emitted_row_count"], source_record["details"]["row_count"])
            self.assertIn("mobile-message", source_profile["detected_artifact_types"])
            self.assertIn("mobile-message", {entry["artifact_type"] for entry in source_record["details"]["artifact_type_counts"]})
            self.assertEqual(
                sum(entry["row_count"] for entry in source_record["details"]["artifact_type_counts"]),
                source_record["details"]["row_count"],
            )
            self.assertFalse(source_profile["truncated_by_row_cap"])
            self.assertTrue(source_profile["vendor_export_manifest_present"])
            self.assertEqual(source_profile["vendor_tool_version"], "7.66")
            self.assertTrue(source_profile["source_hash_matches_manifest"])
            self.assertTrue(source_profile["original_acquisition_hash_verified"])
            self.assertEqual(source_profile["vendor_schema_registry_profile"]["vendor_family"], "cellebrite-ufed-physical-analyzer")
            self.assertIn("messages", source_profile["vendor_schema_registry_profile"]["observed_artifact_families"])
            manifest_profile = source_record["details"]["vendor_export_manifest_profile"]
            self.assertEqual(manifest_profile["validation_status"], "metadata-linked")
            self.assertTrue(manifest_profile["original_acquisition_hash_present"])
            self.assertTrue(source_record["details"]["validation_checks"]["vendor_export_settings_verified"])
            self.assertTrue(source_record["details"]["validation_checks"]["original_acquisition_hash_verified"])
            self.assertTrue(source_record["details"]["validation_checks"]["schema_profile_emitted"])

            chat_messages = [
                artifact
                for artifact in payload["artifacts"]
                if artifact["artifact_type"] == "mobile-message"
                and artifact["details"]["service_family"]
                in {"kakaotalk", "whatsapp", "telegram", "signal", "line", "discord", "instagram", "facebook-messenger"}
            ]
            self.assertGreaterEqual(len(chat_messages), 8)
            services = {artifact["details"]["service"] for artifact in chat_messages}
            self.assertTrue(
                {"KakaoTalk", "WhatsApp", "Telegram", "Signal", "LINE", "Discord", "Instagram", "Facebook Messenger"}.issubset(
                    services
                )
            )
            kakao = next(artifact for artifact in chat_messages if artifact["details"]["service"] == "KakaoTalk")
            self.assertEqual(kakao["details"]["conversation_title"], "Case Room")
            self.assertEqual(kakao["details"]["reaction"], "👍")
            self.assertTrue(kakao["details"]["validation_checks"]["service_detected"])
            self.assertFalse(kakao["details"]["validation_checks"]["app_schema_validated"])
            self.assertTrue(kakao["details"]["validation_checks"]["kakaotalk_review_profile_emitted"])
            self.assertTrue(kakao["details"]["validation_checks"]["kakaotalk_message_hash_present"])
            self.assertTrue(kakao["details"]["validation_checks"]["kakaotalk_attachment_metadata_present"])
            kakao_review_profile = kakao["details"]["kakaotalk_message_review_profile"]
            self.assertEqual(kakao_review_profile["attachment_class"], "image")
            self.assertFalse(kakao_review_profile["attachment_local_bytes_verified"])
            self.assertEqual(kakao_review_profile["review_display_mode"], "chat-bubble-row-with-metadata-collapsed")
            self.assertEqual(kakao_review_profile["content_source_status"], "authorized-export-row-not-native-decrypt")
            self.assertIn("schema-version-known-answer", {item["id"] for item in kakao["details"]["chat_app_issue_matrix"]})
            self.assertEqual(
                kakao["details"]["kakaotalk_compatibility_assessment"]["status"],
                "post-bigbang-legacy-method-not-applicable",
            )
            self.assertIn(
                "kakaotalk-post-2025-08-bigbang",
                {item["id"] for item in kakao["details"]["chat_app_issue_matrix"]},
            )
            self.assertEqual(
                kakao["details"]["kakaotalk_compatibility_assessment"]["strategy_profile"]["selected_track"],
                "post-bigbang-memory-key-store-and-export-validation",
            )
            kakao_parser_manifest = kakao["details"]["kakaotalk_parser_manifest"]
            self.assertEqual(kakao_parser_manifest["manifest_version"], "kakaotalk-parser-manifest-v1")
            self.assertEqual(kakao_parser_manifest["item_number"], 31)
            self.assertEqual(kakao_parser_manifest["gap_id"], "#31")
            self.assertEqual(kakao_parser_manifest["qc_prep_item_number"], 37)
            self.assertEqual(kakao_parser_manifest["service"], "KakaoTalk")
            self.assertEqual(kakao_parser_manifest["source_tool"], "axiom")
            self.assertEqual(kakao_parser_manifest["compatibility"]["status"], "post-bigbang-legacy-method-not-applicable")
            self.assertEqual(
                kakao_parser_manifest["compatibility"]["selected_track"],
                "post-bigbang-memory-key-store-and-export-validation",
            )
            self.assertEqual(
                kakao_parser_manifest["row_citation"]["source_viewer_locator"]["viewer"],
                "kakaotalk-message-row",
            )
            self.assertIn("row_hash", kakao_parser_manifest["row_citation"])
            self.assertEqual(kakao_parser_manifest["message_review"]["attachment_class"], "image")
            self.assertTrue(kakao_parser_manifest["message_review"]["message_text_sha256_present"])
            self.assertFalse(kakao_parser_manifest["validation"]["trusted_export_or_native_db_diff_attached"])
            self.assertEqual(
                kakao_parser_manifest["large_data_controls"]["viewer_default"],
                "conversation-grouped-virtualized-chat-review",
            )
            self.assertEqual(len(kakao_parser_manifest["manifest_sha256"]), 64)
            self.assertEqual(
                kakao["details"]["kakaotalk_parser_manifest_hash"],
                kakao_parser_manifest["manifest_sha256"],
            )
            kakao_validation_plan = kakao["details"]["kakaotalk_report_grade_validation_plan"]
            self.assertEqual(
                kakao_validation_plan["profile_version"],
                "kakaotalk-report-grade-validation-plan-v1",
            )
            self.assertEqual(kakao_validation_plan["item_number"], 31)
            self.assertEqual(kakao_validation_plan["gap_id"], "#31")
            self.assertEqual(kakao_validation_plan["status"], "report-validation-blocked")
            self.assertFalse(kakao_validation_plan["commercial_grade"])
            self.assertEqual(len(kakao_validation_plan["manifest_sha256"]), 64)
            self.assertEqual(
                kakao["details"]["kakaotalk_report_grade_validation_plan_hash"],
                kakao_validation_plan["manifest_sha256"],
            )
            self.assertEqual(
                {command["id"] for command in kakao_validation_plan["validation_commands"]},
                {
                    "source-kakaotalk-export-manifest",
                    "kakaotalk-export-import",
                    "trusted-kakaotalk-diff",
                    "kakaotalk-version-known-answer-run",
                },
            )
            kakao_validation_slots = {slot["id"]: slot for slot in kakao_validation_plan["evidence_slots"]}
            self.assertEqual(kakao_validation_slots["source-export-row-integrity"]["status"], "complete")
            self.assertEqual(kakao_validation_slots["service-profile-row-citation"]["status"], "complete")
            self.assertEqual(kakao_validation_slots["message-pivot-normalization"]["status"], "complete")
            self.assertEqual(kakao_validation_slots["database-inventory-boundary"]["status"], "not-applicable")
            self.assertEqual(kakao_validation_slots["bigbang-compatibility-classification"]["status"], "complete")
            self.assertEqual(kakao_validation_slots["hash-only-text-policy"]["status"], "complete")
            self.assertEqual(kakao_validation_slots["source-viewer-locator"]["status"], "complete")
            self.assertEqual(
                kakao_validation_slots["trusted-kakaotalk-export-native-db-diff"]["status"],
                "pending-cross-tool-validate",
            )
            self.assertTrue(kakao_validation_slots["post-bigbang-known-answer-corpus"]["blocking"])
            self.assertTrue(kakao_validation_slots["encrypted-store-key-authority-boundary"]["blocking"])
            self.assertIn(
                "post-bigbang-known-answer-corpus-required",
                kakao_validation_plan["commercial_grade_blockers"],
            )
            self.assertEqual(kakao_validation_plan["ready_slot_count"], 6)
            self.assertEqual(kakao_validation_plan["blocking_slot_count"], 7)
            kakao_manifest = kakao["details"]["messenger_export_framework_manifest"]
            self.assertEqual(kakao_manifest["manifest_version"], "messenger-export-framework-manifest-v1")
            self.assertEqual(kakao_manifest["item_number"], 50)
            self.assertEqual(kakao_manifest["gap_id"], "#50")
            self.assertEqual(kakao_manifest["service"], "KakaoTalk")
            self.assertGreaterEqual(kakao_manifest["supported_service_count"], 20)
            self.assertEqual(len(kakao_manifest["manifest_sha256"]), 64)
            self.assertEqual(
                kakao["details"]["messenger_export_framework_manifest_hash"],
                kakao_manifest["manifest_sha256"],
            )
            self.assertEqual(
                kakao_manifest["row_citation"]["source_viewer_locator"]["viewer"],
                "messenger-export-row",
            )
            self.assertIn("row_hash", kakao_manifest["row_citation"])
            self.assertTrue(kakao_manifest["large_data_controls"]["text_values_hash_only_by_default"])
            self.assertIn("Facebook Messenger", {artifact["details"]["service"] for artifact in chat_messages})
            whatsapp = next(artifact for artifact in chat_messages if artifact["details"]["service"] == "WhatsApp")
            self.assertTrue(whatsapp["details"]["validation_checks"]["whatsapp_review_profile_emitted"])
            self.assertTrue(whatsapp["details"]["validation_checks"]["whatsapp_message_hash_present"])
            self.assertTrue(whatsapp["details"]["validation_checks"]["whatsapp_media_metadata_present"])
            self.assertTrue(whatsapp["details"]["validation_checks"]["whatsapp_jid_attribution_present"])
            whatsapp_review_profile = whatsapp["details"]["whatsapp_message_review_profile"]
            self.assertEqual(whatsapp_review_profile["media_class"], "image")
            self.assertEqual(whatsapp_review_profile["sender_shape"], "user-jid")
            self.assertEqual(whatsapp_review_profile["recipient_shape"], "user-jid")
            self.assertEqual(whatsapp_review_profile["crypt_key_authority_status"], "not-attached")
            self.assertEqual(
                whatsapp_review_profile["review_display_mode"],
                "chat-bubble-row-with-media-and-crypt-metadata-collapsed",
            )
            telegram = next(artifact for artifact in chat_messages if artifact["details"]["service"] == "Telegram")
            self.assertTrue(telegram["details"]["validation_checks"]["telegram_review_profile_emitted"])
            self.assertTrue(telegram["details"]["validation_checks"]["telegram_message_hash_present"])
            self.assertTrue(telegram["details"]["validation_checks"]["telegram_account_or_dialog_attribution_present"])
            self.assertTrue(telegram["details"]["validation_checks"]["telegram_media_cache_metadata_present"])
            telegram_review_profile = telegram["details"]["telegram_message_review_profile"]
            self.assertEqual(telegram_review_profile["media_class"], "image")
            self.assertTrue(telegram_review_profile["dialog_id_present"])
            self.assertTrue(telegram_review_profile["author_present"])
            self.assertEqual(telegram_review_profile["local_store_decryption_status"], "not-performed")
            self.assertEqual(
                telegram_review_profile["review_display_mode"],
                "chat-bubble-row-with-account-cache-metadata-collapsed",
            )
            signal = next(artifact for artifact in chat_messages if artifact["details"]["service"] == "Signal")
            self.assertTrue(signal["details"]["validation_checks"]["signal_review_profile_emitted"])
            self.assertTrue(signal["details"]["validation_checks"]["signal_message_hash_present"])
            self.assertTrue(signal["details"]["validation_checks"]["signal_thread_or_recipient_attribution_present"])
            self.assertTrue(signal["details"]["validation_checks"]["signal_attachment_metadata_present"])
            signal_review_profile = signal["details"]["signal_message_review_profile"]
            self.assertEqual(signal_review_profile["attachment_class"], "audio")
            self.assertTrue(signal_review_profile["thread_id_present"])
            self.assertTrue(signal_review_profile["recipient_id_present"])
            self.assertEqual(signal_review_profile["sqlcipher_key_authority_status"], "not-attached")
            self.assertEqual(
                signal_review_profile["review_display_mode"],
                "chat-bubble-row-with-recipient-sqlcipher-metadata-collapsed",
            )
            line = next(artifact for artifact in chat_messages if artifact["details"]["service"] == "LINE")
            line_profile = line["details"]["extended_messenger_message_review_profile"]
            self.assertEqual(line_profile["service"], "LINE")
            self.assertEqual(line_profile["source_track"], "line-export-database-schema-review")
            self.assertEqual(line_profile["attachment_class"], "image")
            self.assertTrue(line_profile["thread_or_channel_attribution_present"])
            self.assertTrue(line_profile["account_or_actor_attribution_present"])
            self.assertTrue(line["details"]["validation_checks"]["extended_messenger_review_profile_emitted"])
            self.assertTrue(line["details"]["validation_checks"]["extended_messenger_thread_or_channel_present"])
            self.assertTrue(line["details"]["validation_checks"]["extended_messenger_attachment_metadata_present"])
            for service in ("Discord", "Instagram"):
                artifact = next(artifact for artifact in chat_messages if artifact["details"]["service"] == service)
                profile = artifact["details"]["extended_messenger_message_review_profile"]
                self.assertEqual(profile["service"], service)
                self.assertTrue(profile["thread_or_channel_attribution_present"])
                self.assertTrue(artifact["details"]["validation_checks"]["extended_messenger_review_profile_emitted"])

            app = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "mobile-app")
            self.assertEqual(app["details"]["source_tool"], "graykey")
            self.assertEqual(app["details"]["package"], "ai.openai.chatgpt")
            self.assertIn("ai-service-app", app["details"]["risk_flags"])
            self.assertIn("validation_checks", app["details"])

            browser = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "mobile-browser")
            self.assertEqual(browser["details"]["url"], "https://chatgpt.com/c/example")
            self.assertIn("ai-service-usage", browser["details"]["risk_flags"])

            account = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "mobile-account")
            self.assertEqual(account["details"]["account_identifier"], "alice@example.com")
            self.assertIn("account_identifier_sha256", account["details"])

            ios_file = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "ios-backup-file")
            self.assertEqual(ios_file["details"]["domain"], "AppDomain-com.apple.MobileSMS")
            self.assertIn("message-store-candidate", ios_file["details"]["risk_flags"])
            self.assertEqual(ios_file["details"]["ios_backup_file_profile"]["category"], "message-or-chat-store")

            self.assertIn(
                "Info.plist",
                {row["details"]["plist_name"] for row in payload["artifacts"] if row["artifact_type"] == "ios-backup-metadata"},
            )
            ios_source = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "ios-backup-source")
            self.assertEqual(ios_source["details"]["ios_backup_scope_profile"]["manifest_row_count"], 1)
            self.assertEqual(ios_source["details"]["ios_backup_scope_profile"]["domain_count"], 1)
            self.assertEqual(ios_source["details"]["app_database_candidate_count"], 1)
            self.assertEqual(ios_source["details"]["app_database_candidates"][0]["category"], "message-or-chat-store")
            root_profile = ios_source["details"]["ios_backup_root_profile"]
            self.assertTrue(root_profile["required_files_present"])
            self.assertEqual(root_profile["validation_status"], "inventory-ready")
            self.assertEqual(root_profile["device_name"], "Alice iPhone")
            self.assertEqual(root_profile["product_version"], "18.4")
            self.assertEqual(root_profile["snapshot_state"], "finished")
            self.assertTrue(root_profile["is_full_backup"])
            self.assertTrue(root_profile["required_files"]["Manifest.db"]["sha256"])
            self.assertTrue(root_profile["required_files"]["Info.plist"]["sha256"])
            self.assertTrue(root_profile["keychain_file"]["present"])
            self.assertTrue(ios_source["details"]["validation_checks"]["backup_root_profile_emitted"])
            self.assertTrue(ios_source["details"]["validation_checks"]["required_backup_files_present"])

            keychain = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "ios-keychain-inventory")
            self.assertFalse(keychain["details"]["validation_checks"]["secrets_extracted"])
            self.assertTrue(keychain["details"]["validation_checks"]["values_redacted"])
            self.assertIn("sensitive-artifact-redacted", keychain["details"]["risk_flags"])
            keychain_scope = keychain["details"]["ios_keychain_scope_profile"]
            self.assertEqual(keychain_scope["sensitive_table_names"], ["genp"])
            self.assertEqual(keychain_scope["table_class_counts"]["generic-password"], 1)
            self.assertIn("data", keychain_scope["sensitive_column_names"])
            self.assertGreaterEqual(keychain_scope["protected_value_column_count"], 1)
            self.assertTrue(keychain_scope["redaction_policy"]["values_redacted"])
            self.assertFalse(keychain_scope["redaction_policy"]["secrets_extracted"])
            self.assertEqual(keychain_scope["table_inventory_validation_status"], "inventory-ready")
            authority_gate = keychain["details"]["ios_keychain_authority_gate"]
            self.assertFalse(authority_gate["secret_reveal_allowed"])
            self.assertTrue(authority_gate["audit_required_before_reveal"])
            self.assertIn("generic-password", authority_gate["blocked_table_classes"])
            self.assertIn("data", authority_gate["blocked_sensitive_columns"])

            chat_db = next(artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "mobile-chat-database")
            self.assertEqual(chat_db["details"]["service"], "WhatsApp")
            self.assertTrue(chat_db["details"]["validation_checks"]["opened_readonly"])
            self.assertGreaterEqual(chat_db["details"]["validation_checks"]["message_table_candidate_count"], 1)
            self.assertTrue(chat_db["details"]["validation_checks"]["sample_values_redacted"])
            self.assertIn("mobile-chat-database", chat_db["details"]["risk_flags"])
            whatsapp_db_profile = chat_db["details"]["whatsapp_database_review_profile"]
            self.assertIn("messages", whatsapp_db_profile["message_table_candidates"])
            self.assertTrue(whatsapp_db_profile["msgstore_shape_present"])
            self.assertEqual(whatsapp_db_profile["crypt_key_authority_status"], "not-attached")
            chat_db_manifest = chat_db["details"]["messenger_export_framework_manifest"]
            self.assertEqual(chat_db_manifest["artifact_type"], "mobile-chat-database")
            self.assertEqual(chat_db_manifest["table_summary_count"], 1)
            self.assertEqual(chat_db_manifest["table_citation_count"], 1)
            self.assertEqual(chat_db_manifest["table_citations"][0]["table_name"], "messages")
            self.assertEqual(
                chat_db_manifest["table_citations"][0]["source_viewer_locator"]["viewer"],
                "sqlite-table-inventory",
            )

            summaries = [artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "mobile-correlation-summary"]
            self.assertTrue(any(summary["details"]["message_count"] >= 7 for summary in summaries))
            messenger_summary = next(summary for summary in summaries if summary["details"]["message_count"] >= 7)
            self.assertTrue(messenger_summary["details"]["timeline_correlation_ready"])
            self.assertGreaterEqual(messenger_summary["details"]["participant_count"], 2)
            self.assertGreaterEqual(messenger_summary["details"]["media_message_link_count"], 1)
            self.assertEqual(
                messenger_summary["details"]["message_media_links"][0]["validation_status"],
                "unresolved-candidate",
            )
            timeline_profile = messenger_summary["details"]["mobile_timeline_correlation_profile"]
            self.assertEqual(timeline_profile["profile_version"], "mobile-timeline-correlation-v1")
            self.assertGreaterEqual(timeline_profile["event_count"], messenger_summary["details"]["message_count"])
            self.assertGreaterEqual(timeline_profile["message_event_count"], messenger_summary["details"]["message_count"])
            self.assertGreaterEqual(timeline_profile["message_media_link_count"], 1)
            self.assertGreaterEqual(timeline_profile["unresolved_media_link_count"], 1)
            self.assertFalse(timeline_profile["device_wide_timeline_ready"])
            self.assertTrue(timeline_profile["known_answer_correlation_required"])
            self.assertLessEqual(len(timeline_profile["events"]), timeline_profile["event_cap"])
            self.assertGreaterEqual(messenger_summary["details"]["unified_contact_call_sms_view_count"], 2)
            self.assertGreaterEqual(messenger_summary["details"]["schema_version_registry_count"], 1)
            self.assertIn("this export only", messenger_summary["details"]["legal_limitations"][0])

            source_rows = [artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "mobile-export-source"]
            self.assertGreaterEqual(len(source_rows), 4)
            for row in (*source_rows, messenger_summary):
                self.assertTrue(any("deleted records" in text for text in row["details"]["legal_limitations"]))

    def test_ios_rows_state_what_is_not_listed_or_not_decoded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backup = Path(tmp) / "MobileSync" / "Backup" / "UDID"
            backup.mkdir(parents=True)
            with contextlib.closing(sqlite3.connect(backup / "Manifest.db")) as connection:
                connection.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)")
                connection.execute("INSERT INTO Files VALUES ('ab', 'AppDomain-com.example.chat', 'Documents/chat.sqlite', 1)")
                connection.commit()
            (backup / "Info.plist").write_bytes(plistlib.dumps({"Device Name": "Phone", **{f"Key {n:03}": n for n in range(90)}}))
            (backup / "Status.plist").write_bytes(plistlib.dumps({"SnapshotState": "finished"}))
            with contextlib.closing(sqlite3.connect(backup / "keychain-2.db")) as connection:
                connection.execute(f"CREATE TABLE a_wide ({', '.join(f'c{n} TEXT' for n in range(60))})")
                for number in range(104):
                    connection.execute(f"CREATE TABLE t{number:03} (a TEXT)")
                connection.commit()
            source = [row for row in collect_ios_manifest_db(backup / "Manifest.db") if row.artifact_type == "ios-backup-source"]
            info = collect_ios_plist_metadata(backup / "Info.plist").details
            status = collect_ios_plist_metadata(backup / "Status.plist").details
            keychain = collect_ios_keychain_inventory(backup / "keychain-2.db").details
        self.assertEqual(
            [item["payload_decode_status"] for item in source[0].details["app_database_candidates"]], ["not-decoded"]
        )
        self.assertIn("selected fields", info["legal_limitations"][0])
        self.assertTrue(info["available_keys_truncated"])
        self.assertEqual((info["metadata"]["available_key_count"], len(info["metadata"]["available_keys"])), (91, 80))
        self.assertNotIn("available_keys_truncated", status)
        self.assertIn("100 tables", keychain["legal_limitations"][0])
        self.assertTrue(keychain["tables_truncated"])
        self.assertEqual((keychain["database_table_count"], len(keychain["table_summaries"])), (105, 100))
        wide = next(table for table in keychain["table_summaries"] if table["table"] == "a_wide")
        self.assertEqual((wide["columns_truncated"], wide["table_column_count"], len(wide["columns"])), (True, 60, 50))


def write_mobile_export_fixtures(root: Path) -> None:
    cellebrite = root / "Cellebrite UFED" / "Messages.csv"
    cellebrite.parent.mkdir(parents=True)
    cellebrite.write_text(
        "\n".join(
            [
                "Timestamp,From,To,Body,Direction,Service",
                "2026-04-26T01:02:03Z,+15550100,+15550200,OTP password is 123456,outgoing,SMS",
            ]
        ),
        encoding="utf-8",
    )
    cellebrite_hash = hashlib.sha256(cellebrite.read_bytes()).hexdigest()
    (cellebrite.parent / "export-metadata.json").write_text(
        json.dumps(
            {
                "vendor_tool": "Cellebrite Physical Analyzer",
                "vendor_tool_version": "7.66",
                "parser_version": "PA-7.66-schema",
                "schema_version": "messages-v1",
                "source_sha256": cellebrite_hash,
                "original_acquisition_sha256": "c" * 64,
                "export_settings": {"timezone": "UTC", "include_deleted": True},
            }
        ),
        encoding="utf-8",
    )

    xry = root / "XRY" / "contacts_calls.json"
    xry.parent.mkdir(parents=True)
    # Acquisition-root signatures: XRY extraction file, GrayKey export
    # metadata sidecar, AXIOM case database, Android data/data tree.
    (xry.parent / "extraction.xry").write_bytes(b"XRY")
    xry.write_text(
        json.dumps(
            {
                "contacts": [{"Display Name": "Alice Example", "Phone Number": "+15550100", "Email": "alice@example.com"}],
                "calls": [{"Date": "2026-04-26T02:00:00Z", "Phone Number": "+15550200", "Call Type": "missed"}],
            }
        ),
        encoding="utf-8",
    )

    graykey = root / "GrayKey" / "apps_files.json"
    graykey.parent.mkdir(parents=True)
    (graykey.parent / "export-metadata.json").write_text(json.dumps({"vendor_tool": "GrayKey"}), encoding="utf-8")
    graykey.write_text(
        json.dumps(
            [
                {"App Name": "ChatGPT", "Package Name": "ai.openai.chatgpt", "Version": "2.0"},
                {"File Path": "/private/var/mobile/Containers/Data/Application/Documents/export.db", "SHA256": "a" * 64},
            ]
        ),
        encoding="utf-8",
    )

    axiom = root / "AXIOM" / "accounts_browser_media.json"
    axiom.parent.mkdir(parents=True)
    (axiom.parent / "Case.mfdb").write_bytes(b"")
    axiom.write_text(
        json.dumps(
            [
                {
                    "Account ID": "alice@example.com",
                    "Account Name": "Alice Example",
                    "Service": "ChatGPT",
                },
                {
                    "URL": "https://chatgpt.com/c/example",
                    "Title": "ChatGPT conversation",
                    "Browser": "Mobile Safari",
                    "Last Visited": "2026-04-26T03:00:00Z",
                },
                {
                    "Media Path": "/private/var/mobile/Media/DCIM/100APPLE/IMG_0001.JPG",
                    "MIME Type": "image/jpeg",
                    "Width": "3024",
                    "Height": "4032",
                    "SHA256": "b" * 64,
                },
            ]
        ),
        encoding="utf-8",
    )

    behavior = root / "AXIOM" / "location_health_screen_time.json"
    behavior.write_text(
        json.dumps(
            [
                {
                    "Timestamp": "2026-04-26T04:00:00Z",
                    "LatitudeE7": 374220000,
                    "LongitudeE7": -1220840575,
                    "Accuracy": "12",
                    "Source Device": "Alice iPhone",
                },
                {
                    "Timestamp": "2026-04-26T05:00:00Z",
                    "Steps": "1234",
                    "Unit": "count",
                    "Source Device": "Alice Watch",
                },
                {
                    "Timestamp": "2026-04-26T06:00:00Z",
                    "App Name": "KakaoTalk",
                    "Screen Time": "600",
                    "Source Device": "Alice iPhone",
                },
            ]
        ),
        encoding="utf-8",
    )

    chat_exports = root / "AXIOM" / "messenger_exports.jsonl"
    chat_exports.write_text(
        "\n".join(
            json.dumps(row)
            for row in [
                {
                    "Service": "KakaoTalk",
                    "Chat ID": "kakao-room-1",
                    "Chat Name": "Case Room",
                    "Message ID": "kakao-msg-1",
                    "From": "alice",
                    "To": "bob",
                    "Message": "카카오톡 사건 대화",
                    "Reaction": "👍",
                    "Media Path": "/KakaoTalk/Chats/IMG_0001.jpg",
                    "App Version": "25.7.2",
                    "Timestamp": "2026-04-26T05:00:00Z",
                },
                {
                    "Service": "WhatsApp",
                    "Conversation ID": "wa-thread-1",
                    "Message ID": "wa-msg-1",
                    "Sender": "15550100@s.whatsapp.net",
                    "Recipient": "15550200@s.whatsapp.net",
                    "Text": "WhatsApp exported chat",
                    "Media Path": "/WhatsApp/Media/IMG-0001.jpg",
                    "App Version": "2.26.1",
                    "Timestamp": "2026-04-26T05:01:00Z",
                },
                {
                    "Service": "Telegram",
                    "Conversation ID": "tg-dialog-1",
                    "Chat Title": "Ops",
                    "Message ID": "tg-msg-1",
                    "Author": "alice",
                    "Text": "Telegram desktop export",
                    "Media Path": "/Telegram Desktop/tdata/cache/photo_1.jpg",
                    "Source File": "result.json",
                    "Timestamp": "2026-04-26T05:02:00Z",
                },
                {
                    "Service": "Signal",
                    "Thread ID": "signal-thread-1",
                    "Message ID": "signal-msg-1",
                    "From": "alice",
                    "To": "signal-recipient-1",
                    "Body": "Signal backup row",
                    "Media Path": "/Signal/Attachments/voice-note.ogg",
                    "App Version": "7.45.0",
                    "Timestamp": "2026-04-26T05:03:00Z",
                },
                {
                    "Service": "LINE",
                    "Room ID": "line-room-1",
                    "Message ID": "line-msg-1",
                    "Sender": "alice",
                    "Content": "LINE export row",
                    "Media Path": "/LINE/Images/sticker-1.png",
                    "App Version": "15.1.0",
                    "Timestamp": "2026-04-26T05:04:00Z",
                },
                {
                    "Service": "Discord",
                    "Channel ID": "discord-channel-1",
                    "Message ID": "discord-msg-1",
                    "Author": "alice",
                    "Message": "Discord data package row",
                    "Attachment URL": "https://cdn.discordapp.com/attachments/example/file.pdf",
                    "Edited At": "2026-04-26T05:05:30Z",
                    "Timestamp": "2026-04-26T05:05:00Z",
                },
                {
                    "Service": "Instagram",
                    "Thread ID": "instagram-thread-1",
                    "Message ID": "ig-msg-1",
                    "Sender": "alice",
                    "Text": "Instagram direct export row",
                    "Media Path": "/instagram/messages/inbox/photo.jpg",
                    "Ephemeral": "vanish_mode_possible",
                    "Timestamp": "2026-04-26T05:06:00Z",
                },
                {
                    "Service": "Facebook Messenger",
                    "Thread ID": "fb-thread-1",
                    "Message ID": "fb-msg-1",
                    "Sender": "alice",
                    "Text": "Facebook Messenger export row",
                    "Timestamp": "2026-04-26T05:07:00Z",
                },
            ]
        ),
        encoding="utf-8",
    )

    whatsapp_db = root / "Android" / "data" / "data" / "com.whatsapp" / "databases" / "msgstore.db"
    whatsapp_db.parent.mkdir(parents=True)
    with contextlib.closing(sqlite3.connect(whatsapp_db)) as connection:
        connection.execute("CREATE TABLE messages (_id INTEGER, key_remote_jid TEXT, from_me INTEGER, data TEXT, timestamp INTEGER)")
        connection.execute("INSERT INTO messages VALUES (?, ?, ?, ?, ?)", (1, "15550100@s.whatsapp.net", 0, "redacted", 1777180000000))
        connection.commit()

    ios_backup = root / "iOS Backup"
    ios_backup.mkdir()
    (ios_backup / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "Device Name": "Alice iPhone",
                "Product Version": "18.4",
                "Last Backup Date": "2026-04-26T04:00:00Z",
                "Unique Identifier": "UDID-EXAMPLE",
            }
        )
    )
    (ios_backup / "Status.plist").write_bytes(plistlib.dumps({"SnapshotState": "finished", "IsFullBackup": True}))

    manifest = ios_backup / "Manifest.db"
    with contextlib.closing(sqlite3.connect(manifest)) as connection:
        connection.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT, flags INTEGER)")
        connection.execute(
            "INSERT INTO Files VALUES (?, ?, ?, ?)",
            ("abcdef123456", "AppDomain-com.apple.MobileSMS", "Library/SMS/sms.db", 1),
        )
        connection.commit()

    keychain = ios_backup / "keychain-2.db"
    with contextlib.closing(sqlite3.connect(keychain)) as connection:
        connection.execute("CREATE TABLE genp (agrp TEXT, svce TEXT, acct TEXT, data BLOB)")
        connection.execute("INSERT INTO genp VALUES (?, ?, ?, ?)", ("test", "example", "alice", b"secret-not-exported"))
        connection.commit()


if __name__ == "__main__":
    unittest.main()
