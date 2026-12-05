from __future__ import annotations

import json
import os
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

from rapidtriage.artifacts.email import (
    build_email_trusted_diff,
    email_core_accuracy_gates,
    is_maildir_message,
)
from rapidtriage.cli import build_parser, main


class RapidTriageEmailArtifactsTests(unittest.TestCase):
    def test_parser_exposes_email_collector_kind(self) -> None:
        parser = build_parser()
        commands = parser._subparsers._group_actions[0].choices
        self.assertIn("email", commands["artifacts"].format_help())

    def test_email_collector_parses_eml_mbox_and_mailbox_inventory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            root = Path(tmp_dir)
            write_email_fixture(root)
            output = root / "email-artifacts.json"

            exit_code = main(["artifacts", str(root), "--kind", "email", "--output", str(output)])

            self.assertEqual(exit_code, 0)
            payload = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(payload["kind"], "email")
            artifact_types = {artifact["artifact_type"] for artifact in payload["artifacts"]}
            # r2 M2: every PST/OST also gets an email-container-inventory row (tool status / reason).
            self.assertEqual(artifact_types, {"email-message", "email-mailbox", "email-container-inventory"})
            containers = [artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "email-container-inventory"]
            self.assertEqual(sorted(Path(item["path"]).name for item in containers), ["archive.pst", "offline.ost"])
            messages = [artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "email-message"]
            mailboxes = [artifact for artifact in payload["artifacts"] if artifact["artifact_type"] == "email-mailbox"]
            self.assertGreaterEqual(len(messages), 4)
            self.assertGreaterEqual(len(mailboxes), 3)

            eml = next(artifact for artifact in messages if artifact["details"]["source_format"] == "eml")
            self.assertEqual(eml["details"]["subject"], "Password review")
            self.assertEqual(eml["details"]["attachment_count"], 1)
            self.assertIn("sensitive-email-content", eml["details"]["risk_flags"])
            self.assertFalse(eml["details"]["commercial_grade_ready"])
            self.assertIn("#36", eml["details"]["email_report_grade_assessment"]["commercial_gap_ids"])
            self.assertEqual(eml["details"]["forensic_review"]["gap_id"], "#36")
            eml_review = eml["details"]["email_analyst_review_profile"]
            self.assertEqual(eml_review["profile_version"], "email-analyst-review-profile-v1")
            self.assertEqual(eml_review["gap_ids"], ["#36"])
            self.assertEqual(eml_review["artifact_type"], "email-message")
            self.assertIn("libpff/readpst/Outlook/native mailbox diff", eml_review["correlation_targets"])
            self.assertIn("complete mailbox object decoding", eml_review["not_proof_of"])
            self.assertFalse(eml_review["report_grade_ready"])
            self.assertFalse(eml["details"]["email_native_capabilities"]["native_pst_ost_msg_object_decode"])
            self.assertEqual(eml["details"]["email_format_profile"]["family"], "internet-message")
            self.assertIn("auth-signature-crypto", {item["id"] for item in eml["details"]["email_issue_matrix"]})
            eml_gate = eml["details"]["core_accuracy_gates"][0]
            self.assertEqual(eml_gate["gap_id"], "#36")
            self.assertIn("mailbox/message source profile detection", eml_gate["satisfied_checks"])
            self.assertIn("mailbox strategy profile", eml_gate["satisfied_checks"])
            self.assertIn("email expansion citation manifest", eml_gate["satisfied_checks"])
            self.assertIn("email mailbox parser manifest", eml_gate["satisfied_checks"])
            self.assertIn("email mailbox source row citation", eml_gate["satisfied_checks"])
            self.assertIn("email mailbox review viewer controls", eml_gate["satisfied_checks"])
            self.assertIn("email report-grade validation plan", eml_gate["satisfied_checks"])
            self.assertIn("email report-grade ready slots", eml_gate["satisfied_checks"])
            self.assertIn("message header/body/attachment inventory", eml_gate["satisfied_checks"])
            self.assertIn("email thread/participant profile", eml_gate["satisfied_checks"])
            self.assertIn("PST/OST native limitation warning", eml_gate["satisfied_checks"])
            self.assertIn("threading/dedup validation warning", eml_gate["satisfied_checks"])
            self.assertIn("legal privilege boundary", eml_gate["satisfied_checks"])
            eml_uplift = eml["details"]["commercial_uplift_evidence"]
            self.assertEqual(eml_uplift["batch_id"], "commercial-uplift-036-040")
            self.assertEqual(eml_uplift["item_numbers"], [36])
            self.assertEqual(eml_uplift["functional_priority_profile"]["item_number"], 49)
            self.assertEqual(eml_uplift["functional_priority_profile"]["batch_id"], "commercial-uplift-046-050")
            eml_manifest = eml["details"]["email_expansion_citation_manifest"]
            self.assertEqual(eml_manifest["manifest_version"], "email-expansion-citation-manifest-v1")
            self.assertEqual(eml_manifest["item_number"], 49)
            self.assertEqual(eml_manifest["gap_id"], "#49")
            self.assertEqual(len(eml_manifest["manifest_sha256"]), 64)
            self.assertEqual(
                eml["details"]["email_expansion_citation_manifest_hash"],
                eml_manifest["manifest_sha256"],
            )
            eml_mailbox_manifest = eml["details"]["email_mailbox_parser_manifest"]
            self.assertEqual(eml_mailbox_manifest["manifest_version"], "email-mailbox-parser-manifest-v1")
            self.assertEqual(eml_mailbox_manifest["item_number"], 36)
            self.assertEqual(eml_mailbox_manifest["gap_id"], "#36")
            self.assertEqual(eml_mailbox_manifest["artifact_type"], "email-message")
            self.assertEqual(eml_mailbox_manifest["row_citation"]["source_viewer_locator"]["viewer"], "email-message-row")
            self.assertEqual(len(eml_mailbox_manifest["row_citation"]["row_hash"]), 64)
            self.assertTrue(eml_mailbox_manifest["message_review"]["present"])
            self.assertEqual(eml_mailbox_manifest["message_review"]["participant_count"], 2)
            self.assertEqual(eml_mailbox_manifest["message_review"]["normalized_subject"], "Password review")
            self.assertTrue(eml_mailbox_manifest["large_data_controls"]["metadata_collapsed_by_default"])
            self.assertEqual(
                eml_mailbox_manifest["large_data_controls"]["viewer_default"],
                "threaded-email-or-bounded-mailbox-review",
            )
            self.assertFalse(eml_mailbox_manifest["validation"]["commercial_grade"])
            self.assertEqual(
                eml["details"]["email_mailbox_parser_manifest_hash"],
                eml_mailbox_manifest["manifest_sha256"],
            )
            eml_report_plan = eml["details"]["email_report_grade_validation_plan"]
            self.assertEqual(eml_report_plan["profile_version"], "email-report-grade-validation-plan-v1")
            self.assertEqual(eml_report_plan["item_number"], 36)
            self.assertEqual(eml_report_plan["gap_id"], "#36")
            self.assertEqual(eml_report_plan["source_format"], "eml")
            self.assertEqual(eml_report_plan["mailbox_parser_manifest_sha256"], eml_mailbox_manifest["manifest_sha256"])
            self.assertEqual(eml_report_plan["citation_manifest_sha256"], eml_manifest["manifest_sha256"])
            self.assertFalse(eml_report_plan["commercial_grade"])
            self.assertEqual(
                eml["details"]["email_report_grade_validation_plan_hash"],
                eml_report_plan["manifest_sha256"],
            )
            eml_slots = {slot["id"]: slot for slot in eml_report_plan["evidence_slots"]}
            self.assertEqual(eml_slots["source-mailbox-hash-integrity"]["status"], "complete")
            self.assertEqual(eml_slots["message-or-mailbox-row-citation"]["status"], "complete")
            self.assertEqual(eml_slots["header-body-attachment-inventory"]["status"], "complete")
            self.assertEqual(eml_slots["thread-participant-profile"]["status"], "complete")
            self.assertEqual(eml_slots["bounded-mapi-inventory-boundary"]["status"], "not-applicable")
            self.assertEqual(eml_slots["source-viewer-locator"]["status"], "complete")
            self.assertEqual(eml_slots["hash-only-body-policy"]["status"], "complete")
            self.assertEqual(eml_slots["attachment-source-locator"]["status"], "complete")
            self.assertEqual(eml_slots["trusted-mailbox-export-native-diff"]["status"], "pending-cross-tool-validate")
            self.assertEqual(eml_slots["deleted-item-recovery-corpus"]["status"], "external-corpus-required")
            self.assertEqual(eml_slots["privilege-scope-review"]["status"], "legal-review-required")
            self.assertEqual(eml_report_plan["ready_slot_count"], 7)
            self.assertEqual(eml_report_plan["blocking_slot_count"], 7)
            self.assertIn("trusted-email-mailbox-export-native-diff-required", eml_report_plan["blockers"])
            self.assertEqual(
                eml_mailbox_manifest["attachment_locator_profile"]["profile_sha256"],
                eml["details"]["email_attachment_locator_profile"]["profile_sha256"],
            )
            self.assertEqual(eml_mailbox_manifest["attachment_locator_profile"]["locator_count"], 1)
            self.assertEqual(eml["details"]["email_thread_profile"]["normalized_subject"], "Password review")
            self.assertEqual(eml["details"]["email_thread_profile"]["participant_count"], 2)
            attachment = eml["details"]["attachments"][0]
            self.assertEqual(attachment["index"], 1)
            self.assertEqual(attachment["filename"], "invoice.pdf")
            self.assertEqual(len(attachment["sha256"]), 64)
            self.assertEqual(attachment["bounded_preview_hex"], b"invoice bytes".hex())
            self.assertFalse(attachment["bounded_preview_truncated"])
            self.assertIn("trusted parser", attachment["export_warning"])
            attachment_locator = attachment["source_viewer_locator"]
            self.assertEqual(attachment_locator["profile_version"], "email-attachment-source-viewer-locator-v1")
            self.assertEqual(attachment_locator["qc_prep_item"], 10)
            self.assertEqual(attachment_locator["viewer"], "source-email-attachment")
            self.assertEqual(attachment_locator["message_index"], 1)
            self.assertEqual(attachment_locator["message_id"], "<fixture-message@example.test>")
            self.assertEqual(attachment_locator["attachment_index"], 1)
            self.assertEqual(attachment_locator["filename"], "invoice.pdf")
            self.assertEqual(attachment_locator["sha256"], attachment["sha256"])
            self.assertEqual(attachment_locator["bounded_preview_sha256"], attachment["bounded_preview_sha256"])
            self.assertIn("/api/runs/{run_id}/source-email-attachment", attachment_locator["endpoint"])
            attachment_locator_profile = eml["details"]["email_attachment_locator_profile"]
            self.assertEqual(
                attachment_locator_profile["profile_version"],
                "email-attachment-locator-profile-v1",
            )
            self.assertEqual(attachment_locator_profile["qc_prep_item"], 10)
            self.assertEqual(attachment_locator_profile["attachment_count"], 1)
            self.assertEqual(attachment_locator_profile["locator_count"], 1)
            self.assertEqual(attachment_locator_profile["locators"][0]["locator_sha256"], attachment_locator["locator_sha256"])
            self.assertEqual(len(attachment_locator_profile["profile_sha256"]), 64)
            self.assertEqual(eml_manifest["message_citation_count"], 1)
            self.assertEqual(eml_manifest["attachment_citation_count"], 1)
            self.assertIn("row_hash", eml_manifest["message_citations"][0])
            self.assertEqual(
                eml_manifest["attachment_citations"][0]["source_viewer_locator"]["profile_version"],
                "email-attachment-source-viewer-locator-v1",
            )
            self.assertEqual(eml_manifest["attachment_citations"][0]["attachment_index"], 1)
            self.assertEqual(
                eml_uplift["functional_priority_profile"]["implemented_controls"]["citation_manifest_hash"],
                eml_manifest["manifest_sha256"],
            )
            self.assertIn(
                "email-expansion-citation-manifest-emitted",
                eml_uplift["functional_priority_profile"]["passed_validation_check_ids"],
            )
            self.assertIn(
                "email-mailbox-parser-manifest-emitted",
                eml_uplift["functional_priority_profile"]["passed_validation_check_ids"],
            )
            self.assertIn(
                "email-report-grade-validation-plan-emitted",
                eml_uplift["functional_priority_profile"]["passed_validation_check_ids"],
            )
            self.assertIn(
                "email-mailbox-source-locator-emitted",
                eml_uplift["functional_priority_profile"]["passed_validation_check_ids"],
            )
            self.assertIn(
                "email-attachment-locator-profile-emitted",
                eml_uplift["functional_priority_profile"]["passed_validation_check_ids"],
            )
            self.assertEqual(
                eml_uplift["functional_priority_profile"]["implemented_controls"][
                    "email_attachment_locator_profile_hash"
                ],
                attachment_locator_profile["profile_sha256"],
            )
            self.assertEqual(
                eml_uplift["large_data_controls"]["email_attachment_locator_count"],
                1,
            )
            self.assertEqual(
                eml_uplift["functional_priority_profile"]["implemented_controls"][
                    "email_mailbox_parser_manifest_hash"
                ],
                eml_mailbox_manifest["manifest_sha256"],
            )
            self.assertEqual(
                eml_uplift["functional_priority_profile"]["implemented_controls"][
                    "email_report_grade_validation_plan_hash"
                ],
                eml_report_plan["manifest_sha256"],
            )
            self.assertTrue(
                eml_uplift["functional_priority_profile"]["implemented_controls"][
                    "email_mailbox_row_citation_present"
                ]
            )
            self.assertEqual(
                eml_uplift["large_data_controls"]["email_mailbox_parser_manifest_hash"],
                eml_mailbox_manifest["manifest_sha256"],
            )
            self.assertEqual(
                eml_uplift["large_data_controls"]["email_report_grade_validation_plan_hash"],
                eml_report_plan["manifest_sha256"],
            )
            self.assertEqual(eml_uplift["large_data_controls"]["email_report_grade_validation_ready_slot_count"], 7)
            self.assertEqual(eml_uplift["large_data_controls"]["email_report_grade_validation_blocking_slot_count"], 7)
            self.assertTrue(eml_uplift["large_data_controls"]["email_mailbox_source_row_citation_present"])
            self.assertTrue(eml_uplift["large_data_controls"]["email_mailbox_viewer_controls_present"])
            self.assertEqual(
                eml["details"]["email_mailbox_strategy_profile"]["selected_track"],
                "mime-message-parse-known-answer-validation",
            )
            self.assertEqual(
                eml_uplift["email_mailbox_strategy_profile"]["selected_track"],
                "mime-message-parse-known-answer-validation",
            )
            self.assertIn(
                "email-known-answer-corpus-not-attached",
                eml_uplift["functional_priority_profile"]["failed_validation_check_ids"],
            )
            self.assertIn("source-hash-and-basic-parse", eml_uplift["passed_validation_matrix_ids"])
            self.assertIn("thread-dedup-validation", eml_uplift["failed_validation_matrix_ids"])
            self.assertEqual(
                eml_uplift["reportability_decision"]["decision"],
                "do-not-report-mailbox-as-native-or-deleted-complete",
            )
            self.assertEqual(
                eml_uplift["reportability_decision"]["allowed_use"],
                "email-message-or-mailbox-inventory-triage-pivot",
            )
            self.assertIn(
                "mailbox-known-answer-corpus-not-attached",
                eml_uplift["reportability_decision"]["blockers"],
            )
            self.assertIn(
                "email-mailbox-trusted-diff-required",
                eml_uplift["reportability_decision"]["blockers"],
            )
            self.assertNotIn("trusted email mailbox export diff pass", eml_gate["satisfied_checks"])

            emlx = next(artifact for artifact in messages if artifact["details"]["source_format"] == "emlx")
            self.assertEqual(emlx["details"]["email_format_profile"]["family"], "apple-mail-message")

            maildir = next(artifact for artifact in messages if artifact["details"]["source_format"] == "maildir")
            self.assertEqual(maildir["details"]["subject"], "maildir fixture")

            pst = next(artifact for artifact in mailboxes if artifact["details"]["source_format"] == "pst")
            self.assertIn("alice@example.test", pst["details"]["email_candidates"])
            self.assertIn("mailbox-container-candidate", pst["details"]["risk_flags"])
            self.assertFalse(pst["details"]["validation_checks"]["native_mailbox_decoding_available"])
            self.assertTrue(pst["details"]["validation_checks"]["mapi_container_review_profile_emitted"])
            self.assertTrue(pst["details"]["validation_checks"]["bounded_candidate_inventory_present"])
            self.assertIn("#36", pst["details"]["commercial_gap_ids"])
            self.assertEqual(pst["details"]["forensic_review"]["gap_id"], "#36")
            self.assertEqual(pst["details"]["email_format_profile"]["support_tier"], "bounded-string-inventory")
            self.assertIn("mapi-native-object-decode", {item["id"] for item in pst["details"]["email_issue_matrix"]})
            pst_gate = pst["details"]["core_accuracy_gates"][0]
            self.assertEqual(pst_gate["gap_id"], "#36")
            self.assertIn("MAPI container bounded review profile", pst_gate["satisfied_checks"])
            self.assertIn("bounded mailbox candidate inventory", pst_gate["satisfied_checks"])
            self.assertIn("PST/OST native limitation warning", pst_gate["satisfied_checks"])
            self.assertIn("mailbox strategy profile", pst_gate["satisfied_checks"])
            self.assertIn("email expansion citation manifest", pst_gate["satisfied_checks"])
            self.assertIn("email mailbox parser manifest", pst_gate["satisfied_checks"])
            self.assertIn("email mailbox source row citation", pst_gate["satisfied_checks"])
            self.assertIn("email mailbox review viewer controls", pst_gate["satisfied_checks"])
            self.assertIn("email report-grade validation plan", pst_gate["satisfied_checks"])
            self.assertIn("email report-grade ready slots", pst_gate["satisfied_checks"])
            mapi_profile = pst["details"]["mapi_container_review_profile"]
            self.assertEqual(mapi_profile["profile_version"], "mapi-container-review-v1")
            self.assertEqual(mapi_profile["native_object_decode_status"], "not-implemented")
            self.assertGreaterEqual(mapi_profile["folder_path_candidate_count"], 1)
            self.assertGreaterEqual(mapi_profile["attachment_name_candidate_count"], 1)
            self.assertEqual(mapi_profile["deleted_item_recovery_status"], "not-performed")
            self.assertEqual(
                pst["details"]["email_mailbox_strategy_profile"]["selected_track"],
                "pst-libpff-or-outlook-export-diff-required",
            )
            self.assertTrue(pst["details"]["email_mailbox_strategy_profile"]["bounded_inventory_only"])
            pst_uplift = pst["details"]["commercial_uplift_evidence"]
            self.assertEqual(pst_uplift["qc_prep_item_numbers"], [42])
            self.assertEqual(pst_uplift["qc_prep_contracts"][0]["item_number"], 42)
            self.assertEqual(pst_uplift["functional_priority_profile"]["item_number"], 49)
            self.assertEqual(pst_uplift["functional_priority_profile"]["qc_prep_item_numbers"], [42])
            pst_manifest = pst["details"]["email_expansion_citation_manifest"]
            self.assertEqual(pst_manifest["manifest_version"], "email-expansion-citation-manifest-v1")
            self.assertEqual(pst_manifest["item_number"], 49)
            self.assertEqual(len(pst_manifest["manifest_sha256"]), 64)
            self.assertGreaterEqual(pst_manifest["candidate_citation_count"], 3)
            self.assertEqual(pst_manifest["candidate_citations"][0]["source_viewer_locator"]["viewer"], "bounded-container-string")
            pst_mailbox_manifest = pst["details"]["email_mailbox_parser_manifest"]
            self.assertEqual(pst_mailbox_manifest["manifest_version"], "email-mailbox-parser-manifest-v1")
            self.assertEqual(pst_mailbox_manifest["item_number"], 36)
            self.assertEqual(pst_mailbox_manifest["qc_prep_item_number"], 42)
            self.assertIn("PST/OST mailbox parsing depth", pst_mailbox_manifest["qc_prep_item_goal"])
            self.assertEqual(pst_mailbox_manifest["artifact_type"], "email-mailbox")
            self.assertEqual(pst_mailbox_manifest["row_citation"]["source_viewer_locator"]["viewer"], "email-mailbox-inventory")
            self.assertTrue(pst_mailbox_manifest["mailbox_review"]["bounded_inventory_only"])
            self.assertGreaterEqual(pst_mailbox_manifest["mailbox_review"]["candidate_email_count"], 1)
            self.assertGreaterEqual(pst_mailbox_manifest["mailbox_review"]["folder_candidate_count"], 1)
            self.assertFalse(pst_mailbox_manifest["validation"]["native_pst_ost_msg_decode_complete"])
            self.assertEqual(
                pst["details"]["email_mailbox_parser_manifest_hash"],
                pst_mailbox_manifest["manifest_sha256"],
            )
            pst_report_plan = pst["details"]["email_report_grade_validation_plan"]
            self.assertEqual(pst_report_plan["profile_version"], "email-report-grade-validation-plan-v1")
            self.assertEqual(pst_report_plan["item_number"], 36)
            self.assertEqual(pst_report_plan["source_format"], "pst")
            self.assertEqual(pst_report_plan["support_tier"], "bounded-string-inventory")
            self.assertEqual(pst_report_plan["mailbox_parser_manifest_sha256"], pst_mailbox_manifest["manifest_sha256"])
            self.assertEqual(
                pst["details"]["email_report_grade_validation_plan_hash"],
                pst_report_plan["manifest_sha256"],
            )
            pst_slots = {slot["id"]: slot for slot in pst_report_plan["evidence_slots"]}
            self.assertEqual(pst_slots["source-mailbox-hash-integrity"]["status"], "complete")
            self.assertEqual(pst_slots["message-or-mailbox-row-citation"]["status"], "complete")
            self.assertEqual(pst_slots["header-body-attachment-inventory"]["status"], "complete")
            self.assertEqual(pst_slots["thread-participant-profile"]["status"], "not-applicable")
            self.assertEqual(pst_slots["bounded-mapi-inventory-boundary"]["status"], "complete")
            self.assertEqual(pst_slots["source-viewer-locator"]["status"], "complete")
            self.assertEqual(pst_slots["hash-only-body-policy"]["status"], "complete")
            self.assertEqual(pst_slots["attachment-source-locator"]["status"], "not-applicable")
            self.assertEqual(pst_slots["native-mapi-object-decoding"]["status"], "external-native-parser-required")
            self.assertTrue(pst_slots["native-mapi-object-decoding"]["blocking"])
            self.assertEqual(pst_report_plan["ready_slot_count"], 6)
            self.assertEqual(pst_report_plan["blocking_slot_count"], 8)
            self.assertIn("native-mapi-object-decoding-or-trusted-export-required", pst_report_plan["blockers"])
            self.assertIn(
                "bounded-container-candidate-citations-emitted",
                pst_uplift["functional_priority_profile"]["passed_validation_check_ids"],
            )
            self.assertIn(
                "email-mailbox-parser-manifest-emitted",
                pst_uplift["functional_priority_profile"]["passed_validation_check_ids"],
            )
            self.assertIn(
                "email-report-grade-validation-plan-emitted",
                pst_uplift["functional_priority_profile"]["passed_validation_check_ids"],
            )
            self.assertIn(
                "pst-ost-msg-native-object-decode-not-implemented",
                pst_uplift["functional_priority_profile"]["failed_validation_check_ids"],
            )
            self.assertIn("native-container-object-decode", pst_uplift["failed_validation_matrix_ids"])
            self.assertEqual(pst_uplift["large_data_controls"]["container_scan_limit"], 16 * 1024 * 1024)
            self.assertTrue(pst_uplift["large_data_controls"]["mapi_container_review_profile_present"])
            self.assertEqual(
                pst_uplift["large_data_controls"]["email_report_grade_validation_plan_hash"],
                pst_report_plan["manifest_sha256"],
            )
            self.assertEqual(pst_uplift["large_data_controls"]["email_report_grade_validation_ready_slot_count"], 6)
            self.assertEqual(pst_uplift["large_data_controls"]["email_report_grade_validation_blocking_slot_count"], 8)
            self.assertIn(
                "native-mapi-container-decoding-not-validated",
                pst_uplift["reportability_decision"]["blockers"],
            )
            self.assertEqual(pst_uplift["reportability_decision"]["qc_prep_item_numbers"], [42])

    def test_email_trusted_diff_controls_core_accuracy_gate(self) -> None:
        rapid = [
            {
                "source_format": "eml",
                "message_id": "<m1@example.test>",
                "subject": "Case mail",
                "from": "alice@example.test",
                "to": "bob@example.test",
                "date": "Mon, 1 Apr 2024 00:00:00 +0000",
                "body_sha256": "abc",
                "attachment_count": 1,
            }
        ]
        trusted = [dict(rapid[0])]

        diff = build_email_trusted_diff(rapid, trusted, trusted_tool="eml-ground-truth")

        self.assertEqual(diff["status"], "pass")
        gate = email_core_accuracy_gates(
            source_format="eml",
            source_hashes={"sha256": "source-hash"},
            details={
                **rapid[0],
                "source_path": "fixture.eml",
                "validation_checks": {"headers_parsed": True},
                "email_trusted_diff": diff,
            },
        )[0]
        self.assertIn("trusted email mailbox export diff pass", gate["satisfied_checks"])

        mismatch = build_email_trusted_diff(
            rapid,
            [{**rapid[0], "subject": "Changed"}],
            trusted_tool="eml-ground-truth",
        )
        self.assertEqual(mismatch["status"], "fail")
        self.assertEqual(mismatch["blocker_id"], "email-mailbox-trusted-diff-required")
        self.assertEqual(mismatch["mismatched_fields"][0]["field"], "subject")


def write_email_fixture(root: Path) -> None:
    message = EmailMessage()
    message["From"] = "alice@example.test"
    message["To"] = "bob@example.test"
    message["Subject"] = "Password review"
    message["Date"] = "Mon, 1 Apr 2024 00:00:00 +0000"
    message["Message-ID"] = "<fixture-message@example.test>"
    message.set_content("password email body")
    message.add_attachment(b"invoice bytes", maintype="application", subtype="pdf", filename="invoice.pdf")
    (root / "message.eml").write_bytes(message.as_bytes())

    (root / "mailbox.mbox").write_text(
        "From alice@example.test Mon Apr 01 00:00:00 2024\n"
        "From: alice@example.test\n"
        "To: bob@example.test\n"
        "Subject: mbox fixture\n"
        "\n"
        "secret mailbox keyword\n",
        encoding="utf-8",
    )

    emlx = EmailMessage()
    emlx["From"] = "apple@example.test"
    emlx["To"] = "bob@example.test"
    emlx["Subject"] = "emlx fixture"
    emlx.set_content("apple mail body")
    emlx_bytes = emlx.as_bytes()
    (root / "message.emlx").write_bytes(str(len(emlx_bytes)).encode("ascii") + b"\n" + emlx_bytes)

    maildir_message = EmailMessage()
    maildir_message["From"] = "maildir@example.test"
    maildir_message["To"] = "bob@example.test"
    maildir_message["Subject"] = "maildir fixture"
    maildir_message.set_content("maildir body")
    maildir_cur = root / "Maildir" / "cur"
    maildir_cur.mkdir(parents=True)
    # NTFS treats ':' in a filename as an alternate data stream separator, so
    # the maildir info suffix uses '_' on Windows to keep the message readable.
    maildir_info = ":2,S" if os.name != "nt" else "_2,S"
    (maildir_cur / f"1714093200.M1P1Q1.host{maildir_info}").write_bytes(maildir_message.as_bytes())

    for name in ("archive.pst", "offline.ost", "message.msg"):
        (root / name).write_bytes(
            b"Subject: Container Fixture\r\n"
            b"alice@example.test\x00bob@example.test\x00"
            + b"IPM.Note\x00invoice.pdf\x00Inbox\x00Deleted Items\x00"
            + "secret mailbox keyword".encode("utf-16le")
        )


class MaildirDetectionTests(unittest.TestCase):
    """``cur``/``new`` 라는 폴더 이름만으로 메일이라고 보면 소스 트리가 통째로 걸린다.

    실제 사건 수집에서 ``.cargo/registry/.../libc-0.2.191/src/new/mod.rs`` 가 메일
    한 통으로 잡혔다. 제목·발신·수신·시각이 전부 빈 행이라 분석관에게는 "읽지 못한
    메일" 로 보인다.
    """

    def test_a_source_file_under_new_is_not_a_mail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "libc-0.2.191" / "src" / "new"
            source.mkdir(parents=True)
            mod = source / "mod.rs"
            mod.write_text("use crate::prelude::*;\n\npub fn new() -> i32 {\n    0\n}\n", encoding="utf-8")
            self.assertFalse(is_maildir_message(mod))

    def test_one_header_like_line_is_not_enough(self) -> None:
        """소스 주석의 ``From:`` 한 줄로 메일이 되면 안 된다."""
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "pkg" / "cur"
            source.mkdir(parents=True)
            note = source / "notes.rs"
            note.write_text("// From: upstream patch\nfn main() {}\n", encoding="utf-8")
            self.assertFalse(is_maildir_message(note))

    def test_a_real_maildir_message_is_still_read(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "Maildir" / "cur"
            folder.mkdir(parents=True)
            message = EmailMessage()
            message["Return-Path"] = "<alice@example.test>"
            message["From"] = "alice@example.test"
            message["To"] = "bob@example.test"
            message["Subject"] = "회의 자료"
            message.set_content("본문")
            name = "1714093200.M1P1Q1.host" + (":2,S" if os.name != "nt" else "_2,S")
            path = folder / name
            path.write_bytes(message.as_bytes())
            self.assertTrue(is_maildir_message(path))

    def test_an_empty_file_under_cur_is_not_a_mail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "Maildir" / "cur"
            folder.mkdir(parents=True)
            empty = folder / "1714093200.M2P2Q2.host"
            empty.write_bytes(b"")
            self.assertFalse(is_maildir_message(empty))


class EmailReadErrorTests(unittest.TestCase):
    def test_an_unreadable_message_is_reported_not_silently_dropped(self) -> None:
        from unittest import mock

        from rapidtriage.core import artifacts, collection_index

        real_open_content = collection_index.open_content

        def deny_message(path: Path):
            if Path(path).name == "locked.eml":
                raise PermissionError(13, "Permission denied", str(path))
            return real_open_content(path)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "locked.eml").write_bytes(b"Subject: locked\n\nbody\n")
            with mock.patch.object(collection_index, "open_content", deny_message):
                payload = artifacts.run_artifact_collection(root, kind="email", use_cache=False)
        self.assertEqual(payload["summary"]["collection_status"], "failed-isolated")
        self.assertEqual([error["error_type"] for error in payload["parser_errors"]], ["PermissionError"])


if __name__ == "__main__":
    unittest.main()
