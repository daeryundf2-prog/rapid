"""Supervision of an external mailbox tool (time, export and output limits) and the messages it exported."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from rapidtriage.artifacts.email_external import (
    EMAIL_EXTERNAL_OUTPUT_TAIL_BYTES,
    directory_size,
    parse_external_email_export,
    run_email_external_parse,
    run_monitored_command,
)
from rapidtriage.artifacts.email_pst import collect_outlook_container
from tests.email_pst_fixtures import PST_HEADER, fake_tool_resolver
from tests.pst_builder import PstBuilder


def run(script: str, watch: Path, **limits: object) -> tuple[subprocess.CompletedProcess[str], str]:
    options: dict[str, object] = {"timeout": 20, "max_bytes": 1 << 20, "poll_seconds": 0.05, **limits}
    return run_monitored_command([sys.executable, "-I", "-S", "-c", script, str(watch)], watch_dir=watch, **options)  # type: ignore[arg-type]


class MonitoredCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.watch = Path(folder.name)

    def test_hanging_tool_is_stopped_and_what_it_printed_is_kept(self) -> None:
        started = time.monotonic()
        completed, reason = run("import sys,time; print('item 7', flush=True); time.sleep(60)", self.watch, timeout=0.6)
        self.assertEqual(reason, "timeout")
        self.assertLess(time.monotonic() - started, 15)
        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout.strip(), "item 7")

    def test_endless_output_is_stopped_and_the_end_of_it_is_returned(self) -> None:
        script = "import sys\nwhile True:\n    sys.stderr.write('x' * 1000 + chr(10)); sys.stderr.flush()"
        completed, reason = run(script, self.watch, output_max_bytes=200_000)
        self.assertEqual(reason, "output-size-cap")
        self.assertEqual(completed.stdout, "")
        self.assertEqual(len(completed.stderr), EMAIL_EXTERNAL_OUTPUT_TAIL_BYTES)

    def test_tail_is_the_end_of_the_output(self) -> None:
        script = "import sys; sys.stdout.write('first' + '.' * 70000 + 'last'); sys.exit(3)"
        completed, reason = run(script, self.watch)
        self.assertEqual((completed.returncode, reason), (3, ""))
        self.assertEqual(len(completed.stdout), 64 * 1024)
        self.assertTrue(completed.stdout.endswith("last"))
        self.assertNotIn("first", completed.stdout)

    def test_korean_error_text_is_read_as_utf8(self) -> None:
        completed, _reason = run("import sys; sys.stderr.buffer.write('파일 손상'.encode()); sys.exit(1)", self.watch)
        self.assertEqual((completed.returncode, completed.stderr), (1, "파일 손상"))

    def test_tool_that_ends_between_two_checks_is_still_measured(self) -> None:
        """An export of exactly the limit is complete; one byte more is not, although the tool already ended."""
        script = "import pathlib,sys; p = pathlib.Path(sys.argv[1]) / 'Inbox'; p.mkdir(exist_ok=True); (p / 'mbox').write_bytes(b'x' * 4096)"
        self.assertEqual(run(script, self.watch, max_bytes=4096, poll_seconds=20)[1], "")
        self.assertEqual(run(script, self.watch, max_bytes=4095, poll_seconds=20)[1], "export-size-cap")

    def test_export_size_counts_every_level(self) -> None:
        (self.watch / "a" / "b").mkdir(parents=True)
        for name, size in (("top.bin", 5), ("a/one.bin", 70), ("a/b/two.bin", 900)):
            (self.watch / name).write_bytes(b"x" * size)
        self.assertEqual(directory_size(self.watch), 975)
        self.assertEqual(directory_size(self.watch / "missing"), 0)


class ExportedMessageTests(unittest.TestCase):
    def parse(self, name: str, data: bytes) -> list[dict[str, object]]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_bytes(data)
            return parse_external_email_export(path, {"relative_path": name, "sha256": "0" * 64})

    def test_exports_without_an_extension_are_recognised_by_their_headers(self) -> None:
        """readpst writes ``mbox`` and ``1``, ``2`` ... without extension; RFC 5322 names are case-insensitive."""
        numbered = self.parse("1", b"MIME-Version: 1.0\r\nsubject: numbered\r\nTO: b@example.com\r\n\r\nbody of 1\r\n")
        self.assertEqual([(row["headers"]["subject"], row["headers"]["to"], row["body_preview"]) for row in numbered], [("numbered", "b@example.com", "body of 1")])
        self.assertEqual(self.parse("table.bin", b"\x00\x01Subject: inside binary"), [])

        mbox = b"From a@example.com Mon Mar  4 01:02:03 2024\nSubject: one\n\nfirst body\n>From quoted\n\nFrom b@example.com Tue Mar  5 01:02:03 2024\nSubject: two\n\nsecond body\n"
        self.assertEqual(
            [(row["index"], row["headers"]["subject"], row["body_preview"]) for row in self.parse("mbox", mbox)],
            [(1, "one", "first body\n>From quoted"), (2, "two", "second body")],
        )

    def test_preview_reads_nested_alternatives_and_not_the_attached_text(self) -> None:
        """RFC 2046 5.1: multipart/alternative inside multipart/mixed; EUC-KR quoted-printable =C7=D1=B1=DB is 한글."""
        raw = (
            b"Subject: nested\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=OUT\n\n"
            b"--OUT\nContent-Type: multipart/alternative; boundary=IN\n\n"
            b"--IN\nContent-Type: text/plain; charset=euc-kr\nContent-Transfer-Encoding: quoted-printable\n\n=C7=D1=B1=DB\n--IN--\n"
            b"--OUT\nContent-Type: text/plain\nContent-Disposition: attachment; filename=memo.txt\n\nattached memo\n--OUT--\n"
        )
        row = self.parse("a.eml", raw)[0]
        self.assertEqual(row["body_preview"], "한글")
        self.assertEqual((row["attachment_count"], row["attachments"][0]["filename"]), (1, "memo.txt"))


class ExternalParseTests(unittest.TestCase):
    def test_partial_export_of_a_timed_out_tool_is_inventoried_but_not_complete(self) -> None:
        def slow(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            target = Path(command[command.index("-o") + 1])
            (target / "Inbox").mkdir()
            (target / "Inbox" / "1.eml").write_bytes(b"Subject: partial\n\nbody\n")
            raise subprocess.TimeoutExpired(command, 5)

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "a.ost"
            source.write_bytes(PST_HEADER)
            payload = run_email_external_parse(
                source_path=source, output_dir=Path(tmp) / "out", tool_resolver=lambda name: name if name == "readpst" else None, command_runner=slow, timeout_seconds=5
            )
        self.assertEqual((payload["status"], payload["execution"]["limit_exceeded"]), ("failed", "timeout"))
        self.assertEqual([row["name"] for row in payload["exports"]], ["1.eml"])
        self.assertEqual(payload["export_review_profile"]["message_samples"][0]["headers"]["subject"], "partial")
        self.assertFalse(payload["summary"]["ready_for_trusted_diff"])

    def test_message_file_must_be_a_compound_file(self) -> None:
        """[MS-CFB] 2.2: a .msg starts with D0 CF 11 E0 A1 B1 1A E1; a PST starts with "!BDN" ([MS-PST] 2.2.2.6)."""
        calls: list[list[str]] = []

        def runner(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(command)
            (Path(command[command.index("--out") + 1]) / "message.txt").write_text("Subject: real", encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp:
            statuses = {}
            for name, data in (("real.msg", bytes.fromhex("d0cf11e0a1b11ae1") + bytes(8)), ("pst.msg", PST_HEADER), ("ole.pst", bytes.fromhex("d0cf11e0a1b11ae1"))):
                source = Path(tmp) / name
                source.write_bytes(data)
                payload = run_email_external_parse(source_path=source, output_dir=Path(tmp) / f"{name}.out", tool_resolver=lambda tool: tool, command_runner=runner)
                statuses[name] = payload["status"]
        self.assertEqual(statuses, {"real.msg": "complete", "pst.msg": "blocked", "ole.pst": "blocked"})
        self.assertEqual([Path(command[-1]).name for command in calls], ["real.msg"])

    def test_a_tool_that_writes_no_file_has_not_read_the_mailbox(self) -> None:
        """readpst.c ``main`` returns 0 whatever it wrote; an exit code alone does not say that the mailbox was exported."""

        def silent(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "a.pst"
            source.write_bytes(PstBuilder().build())
            payload = run_email_external_parse(source_path=source, output_dir=Path(tmp) / "out", tool_resolver=fake_tool_resolver, command_runner=silent)
            [inventory] = collect_outlook_container(
                source, tool_resolver=fake_tool_resolver, command_runner=silent, environ={"RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS": "1"}
            )
        self.assertEqual((payload["status"], payload["summary"]["native_decode_completed"]), ("failed", False))
        self.assertEqual((inventory.details["status"], inventory.details["reader"]), ("normalized", "builtin"))
        self.assertIn("no export file", inventory.details["reason"])


if __name__ == "__main__":
    unittest.main()
