from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from rapidtriage.artifacts.email_external import (
    EmailExternalParserError,
    build_email_external_command,
    email_external_export_review_profile,
    email_external_tool_family,
    parse_external_email_export,
    run_email_external_parse,
    select_email_external_tool,
)
from rapidtriage.cli import build_parser, main


class RapidTriageEmailExternalParserTests(unittest.TestCase):
    def test_email_external_parse_blocks_when_tool_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "mailbox.pst"
            source.write_bytes(b"pst fixture")

            payload = run_email_external_parse(source_path=source, output_dir=root / "out", tool_resolver=lambda _tool: None)

            self.assertTrue(Path(payload["outputs"]["json"]).is_file())
            self.assertTrue(Path(payload["outputs"]["markdown"]).is_file())

        self.assertEqual(payload["status"], "blocked")
        self.assertFalse(payload["selected_tool"]["available"])
        self.assertFalse(payload["summary"]["native_decode_attempted"])
        self.assertIn("sha256", payload["source"]["hashes"])
        self.assertEqual(payload["evidence_manifest"]["manifest_version"], "email-external-parser-evidence-manifest-v1")
        self.assertIn("manifest_sha256", payload["evidence_manifest"])
        self.assertIn("email_external_tool_available", payload["commercial_uplift_evidence"]["failed_or_blocked_checks"])
        self.assertEqual(payload["forensic_review"]["review_profile"], "email_external_parser_review_profile")

    def test_email_external_parse_records_exports_when_tool_runs(self) -> None:
        def fake_runner(command, **_kwargs):
            export_dir = Path(command[command.index("-o") + 1])
            export_dir.mkdir(parents=True, exist_ok=True)
            (export_dir / "Inbox").mkdir()
            (export_dir / "Inbox" / "message.eml").write_text(
                "Message-ID: <exported@example.test>\n"
                "From: alice@example.test\n"
                "To: bob@example.test\n"
                "Subject: Exported\n"
                "\n"
                "Body",
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "mailbox.pst"
            source.write_bytes(b"pst fixture")

            payload = run_email_external_parse(
                source_path=source,
                output_dir=root / "out",
                preferred_tool="readpst",
                tool_resolver=lambda tool: f"/usr/bin/{tool}" if tool == "readpst" else None,
                command_runner=fake_runner,
            )

        self.assertEqual(payload["status"], "complete")
        self.assertTrue(payload["selected_tool"]["available"])
        self.assertEqual(payload["summary"]["export_file_count"], 1)
        self.assertEqual(payload["summary"]["parsed_message_candidate_count"], 1)
        self.assertTrue(payload["summary"]["ready_for_trusted_diff"])
        self.assertIn("command_argv_sha256", payload["execution"])
        self.assertIn("stdout_sha256", payload["execution"])
        self.assertIn("export_inventory_sha256", payload["evidence_manifest"])
        self.assertIn("export_review_profile_sha256", payload["evidence_manifest"])
        self.assertEqual(
            payload["forensic_review"]["export_review_profile_hash"],
            payload["export_review_profile"]["profile_sha256"],
        )
        self.assertEqual(payload["export_review_profile"]["profile_version"], "email-external-export-review-profile-v2")
        self.assertEqual(payload["export_review_profile"]["message_candidate_count"], 1)
        self.assertEqual(payload["export_review_profile"]["folder_candidates"], ["Inbox"])
        self.assertEqual(
            payload["export_review_profile"]["message_samples"][0]["headers"]["message_id"],
            "<exported@example.test>",
        )
        self.assertEqual(
            payload["export_review_profile"]["message_samples"][0]["source_viewer_locator"]["viewer"],
            "external-email-export-file",
        )
        self.assertIn("email_external_trusted_diff_ready", payload["commercial_uplift_evidence"]["passed_checks"])

    def test_export_does_not_quote_a_text_attachment_as_the_senders_body(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "export.eml"
            path.write_bytes(b"Content-Type: text/plain\nContent-Disposition: attachment; filename=note.txt\n\nattached")
            sample, = parse_external_email_export(path, {})
        self.assertEqual(sample["body_preview"], "")
        self.assertEqual([(a["filename"], a["size"]) for a in sample["attachments"]], [("note.txt", 8)])

    def test_standalone_text_exports_keep_their_body_unless_attached(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "export.eml"
            for subtype in ("markdown", "enriched", "calendar"):
                for disposition, expected in (("inline", "meeting"), ("attachment", "")):
                    with self.subTest(subtype=subtype, disposition=disposition):
                        path.write_bytes(f"Content-Type: text/{subtype}\r\nContent-Disposition: {disposition}\r\n\r\nmeeting".encode())
                        row, = parse_external_email_export(path, {})
                        self.assertEqual((row["body_preview"], row["attachment_count"]), (expected, int(not expected)))

    def test_damaged_export_sample_keeps_neighboring_messages_and_error_location(self) -> None:
        raw = (b"From a\nSubject: first\n\nhello\n\nFrom b\nSubject: bad\n"
               b"Content-Disposition: attachment; filename*=utf-8\x00''file\n\nbroken\n\nFrom c\nSubject: last\n\nend")
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = root / "export.mbox"
            path.write_bytes(raw)
            review = email_external_export_review_profile(
                source_path=root / "mail.pst", source_hashes={"sha256": "abc"}, suffix="pst", export_dir=root, exports=[{"path": str(path)}])
        self.assertEqual((review["message_candidate_count"], review["message_error_count"]), (2, 1))
        self.assertEqual([(m["index"], m["headers"]["subject"]) for m in review["message_samples"]], [(1, "first"), (3, "last")])
        error, = review["message_errors"]
        self.assertEqual((error["index"], error["source_offset"]), (2, raw.index(b"Subject: bad")))

    def test_export_sample_marks_only_the_file_cut_by_its_read_limit(self) -> None:
        mail = b"Subject: file\nContent-Type: application/pdf; name=f.pdf\n\nABCDEF"
        for suffix, prefix in ((".eml", b""), (".mbox", b"From a\n" + mail + b"\nFrom b\n")):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as folder:
                path = Path(folder) / ("mail" + suffix)
                path.write_bytes(prefix + mail)
                with patch("rapidtriage.artifacts.email_external.EMAIL_EXTERNAL_REVIEW_MAX_EXPORT_BYTES", len(prefix + mail) - 3):
                    rows = parse_external_email_export(path, {})
                if prefix:
                    self.assertNotIn("incomplete", rows[0]["attachments"][0])
                self.assertTrue(rows[-1]["message_bytes_truncated"])
                part, = rows[-1]["attachments"]
                self.assertEqual((part["size"], part["hash_scope"]), (3, "available-part"))

    def test_forwarded_mail_in_export_uses_its_stored_bytes_and_file_offset(self) -> None:
        inner = b"Subject: forwarded\n\nbody"
        raw = b"From a\nSubject: first\n\nbody\n\nFrom b\nContent-Type: message/rfc822\n\n" + inner
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "export.mbox"
            path.write_bytes(raw)
            part, = parse_external_email_export(path, {})[1]["attachments"]
        self.assertEqual((part["source_byte_offset"], part["size"]), (raw.index(inner), len(inner)))
        self.assertEqual(part["sha256"], hashlib.sha256(inner).hexdigest())

    def test_email_external_parse_profiles_exported_mbox_messages(self) -> None:
        def fake_runner(command, **_kwargs):
            export_dir = Path(command[command.index("-o") + 1])
            export_dir.mkdir(parents=True, exist_ok=True)
            (export_dir / "mailbox.mbox").write_text(
                "From alice@example.test Mon Apr 01 00:00:00 2024\n"
                "Message-ID: <m1@example.test>\n"
                "From: alice@example.test\n"
                "To: bob@example.test\n"
                "Subject: First\n"
                "\n"
                "Body 1\n"
                "\n"
                "From bob@example.test Mon Apr 01 00:01:00 2024\n"
                "Message-ID: <m2@example.test>\n"
                "From: bob@example.test\n"
                "To: alice@example.test\n"
                "Subject: Re: First\n"
                "\n"
                "Body 2\n",
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "mailbox.ost"
            source.write_bytes(b"!BDNost fixture")

            payload = run_email_external_parse(
                source_path=source,
                output_dir=root / "out",
                preferred_tool="readpst",
                tool_resolver=lambda tool: f"/usr/bin/{tool}" if tool == "readpst" else None,
                command_runner=fake_runner,
            )

        review = payload["export_review_profile"]
        self.assertEqual(review["message_candidate_count"], 2)
        self.assertEqual(review["message_samples"][0]["headers"]["subject"], "First")
        self.assertEqual(review["message_samples"][1]["headers"]["message_id"], "<m2@example.test>")
        self.assertFalse(review["validation"]["commercial_grade"])
        self.assertIn("trusted-libpff-readpst-outlook-diff-required", review["validation"]["blockers"])

    @unittest.skipIf(os.name == "nt", "POSIX shell script cannot stand in for an external parser tool on Windows")
    def test_email_external_parse_supports_absolute_preferred_tool(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "message.msg"
            source.write_bytes(bytes.fromhex("d0cf11e0a1b11ae1") + b"msg fixture")
            tool = root / "fake-msg-tool"
            tool.write_text(
                "#!/bin/sh\n"
                "mkdir -p \"$2\"\n"
                "printf 'Subject: Absolute Tool\\n\\nBody' > \"$2/absolute.eml\"\n",
                encoding="utf-8",
            )
            tool.chmod(0o755)

            payload = run_email_external_parse(
                source_path=source,
                output_dir=root / "out",
                preferred_tool=str(tool),
                tool_resolver=lambda _tool: None,
            )

        self.assertEqual(payload["status"], "complete")
        self.assertEqual(payload["selected_tool"]["path"], str(tool.resolve()))
        self.assertEqual(payload["selected_tool"]["tool"], str(tool))
        self.assertEqual(payload["tool_availability_matrix"][0]["family"], "custom")
        self.assertEqual(payload["summary"]["export_file_count"], 1)

    def test_email_external_overwrite_removes_stale_exports(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "mailbox.pst"
            source.write_bytes(b"pst fixture")
            output_dir = root / "out"
            stale_export = output_dir / "export" / "stale.eml"
            stale_export.parent.mkdir(parents=True)
            stale_export.write_text("stale", encoding="utf-8")

            payload = run_email_external_parse(
                source_path=source,
                output_dir=output_dir,
                overwrite=True,
                tool_resolver=lambda _tool: None,
            )

            self.assertFalse(stale_export.exists())
            self.assertEqual(payload["status"], "blocked")
            self.assertEqual(payload["summary"]["export_file_count"], 0)

    def test_overwrite_preserves_a_source_in_the_export_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            source = output / "export" / "받은 편지함" / "사본.pst"
            source.parent.mkdir(parents=True)
            source.write_bytes(b"!BDN synthetic")
            with self.assertRaises(EmailExternalParserError):
                run_email_external_parse(source_path=source, output_dir=output, overwrite=True, tool_resolver=lambda _: None)
            self.assertEqual(source.read_bytes(), b"!BDN synthetic")

    def test_overwrite_rejects_report_aliases_before_removing_old_exports(self) -> None:
        for suffix in ("json", "md"):
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as temp:
                output = Path(temp)
                source = output / "mail.ost"
                source.write_bytes(b"!BDN synthetic")
                old = output / "export" / "previous.eml"
                old.parent.mkdir()
                old.write_bytes(b"Subject: previous")
                (output / f"email-external-parser.{suffix}").hardlink_to(source)
                with self.assertRaises(EmailExternalParserError):
                    run_email_external_parse(source_path=source, output_dir=output, overwrite=True, tool_resolver=lambda _: None)
                self.assertEqual(source.read_bytes(), b"!BDN synthetic")
                self.assertTrue(old.is_file())

    def test_overwrite_does_not_follow_a_report_link_outside_the_output(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source, output = root / "mail.pst", root / "result"
            source.write_bytes(b"!BDN synthetic")
            output.mkdir()
            other = root / "notes.md"
            other.write_text("keep", encoding="utf-8")
            try:
                (output / "email-external-parser.md").symlink_to(other)
            except OSError as exc:
                self.skipTest(str(exc))
            with self.assertRaises(EmailExternalParserError):
                run_email_external_parse(source_path=source, output_dir=output, overwrite=True, tool_resolver=lambda _: None)
            self.assertEqual(other.read_text(encoding="utf-8"), "keep")
            self.assertFalse((output / "email-external-parser.json").exists())

    def test_overwrite_preserves_intermediate_file_and_directory_links(self) -> None:
        for directory in (False, True):
            with self.subTest(directory=directory), tempfile.TemporaryDirectory() as temp:
                output = Path(temp)
                source = output / "mail.pst"
                source.write_bytes(b"synthetic")
                middle = output / "export" / "middle"
                middle.parent.mkdir()
                entry = output / "input"
                try:
                    middle.symlink_to(output if directory else source, target_is_directory=directory)
                    entry.symlink_to(middle, target_is_directory=directory)
                except OSError as exc:
                    self.skipTest(str(exc))
                supplied = entry / source.name if directory else entry
                with self.assertRaises(EmailExternalParserError):
                    run_email_external_parse(source_path=supplied, output_dir=output, overwrite=True, tool_resolver=lambda _: None)
                self.assertTrue(supplied.samefile(source))

    def test_cli_overwrite_preserves_the_supplied_source_link(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp)
            source = output / "mail.pst"
            source.write_bytes(b"synthetic")
            link = output / "export" / "mail.pst"
            link.parent.mkdir()
            try:
                link.symlink_to(source)
            except OSError as exc:
                self.skipTest(str(exc))
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(["email-external-parse", str(link), "--output-dir", str(output), "--overwrite"])
            self.assertEqual(error.exception.code, 2)
            self.assertTrue(link.samefile(source))

    def test_email_external_cli_emits_json(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["email-external-parse", "mailbox.pst", "--output-dir", "out"])
        self.assertEqual(args.command, "email-external-parse")

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "mailbox.pst"
            source.write_bytes(b"pst fixture")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(["email-external-parse", str(source), "--output-dir", str(root / "out"), "--json"])
            payload = json.loads(stdout.getvalue())

        self.assertEqual(exit_code, 0)
        self.assertIn(payload["status"], {"blocked", "failed", "complete"})

    def test_email_external_cli_returns_nonzero_when_selected_tool_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "mailbox.pst"
            source.write_bytes(b"pst fixture")
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(
                    [
                        "email-external-parse",
                        str(source),
                        "--output-dir",
                        str(root / "out"),
                        "--preferred-tool",
                        "false",
                        "--json",
                    ]
                )
            payload = json.loads(stdout.getvalue())

        self.assertEqual(exit_code, 1)
        self.assertEqual(payload["status"], "failed")

    def test_select_email_external_tool_prefers_available_tool(self) -> None:
        selected = select_email_external_tool("pst", preferred_tool="readpst", tool_resolver=lambda tool: f"/bin/{tool}")

        self.assertEqual(selected["tool"], "readpst")
        self.assertTrue(selected["available"])

    def test_windows_executables_get_the_arguments_of_their_tool(self) -> None:
        """libpff pffexport(1): ``-f format -t target source``; libpst readpst(1): ``-r -o output-directory pstfile``."""
        source, export = Path("alice.pst"), Path("out")
        for tool, family, arguments in (
            (r"C:\Program Files\libpff\pffexport.EXE", "libpff", ["-f", "all", "-t", str(export / "alice"), "alice.pst"]),
            (r"C:\Tools\ReadPST.exe", "libpst", ["-r", "-o", "out", "alice.pst"]),
            ("/usr/bin/readpst", "libpst", ["-r", "-o", "out", "alice.pst"]),
        ):
            with self.subTest(tool=tool):
                self.assertEqual(build_email_external_command(tool, source, export, "pst"), [tool, *arguments])
                self.assertEqual(email_external_tool_family(tool), family)


if __name__ == "__main__":
    unittest.main()
