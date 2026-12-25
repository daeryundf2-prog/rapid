"""A server with per-user tokens records who took which file, and that wrong tokens were tried."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from rapidtriage.api.app import create_app, download_log
from rapidtriage.core.jobs import RunJobStore
from tests import crash_log_sandbox  # noqa: F401 - crash reports stay in a temp dir

KIM = "synthetic-kim-token-0123456789"
LEE = "synthetic-lee-token-0123456789"


class DownloadLogTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        evidence, run_dir = self.base / "evidence", self.base / "run"
        evidence.mkdir()
        run_dir.mkdir()
        self.source = evidence / "장부.txt"
        self.source.write_text("synthetic", encoding="utf-8")
        summary = run_dir / "rapidtriage-run-summary.json"
        summary.write_text(json.dumps({
            "mode": "fraud", "root": str(evidence), "output_dir": str(run_dir), "outputs": {"summary": str(summary)},
        }), encoding="utf-8")
        self.store = RunJobStore(state_path=self.base / "state" / "runs.json")
        self.run_id = self.store.import_completed_run(run_dir).run_id
        self.tokens = self.base / "tokens.txt"
        self.tokens.write_text(f"kim={KIM}\nlee={LEE}\n", encoding="utf-8")
        self.tokens.chmod(0o600)
        self.log = self.base / "state" / "evidence-downloads.jsonl"
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        for name in ("RAPIDTRIAGE_CASE_ACCESS_FILE", "RAPIDTRIAGE_AUTH_TOKEN", "RAPIDTRIAGE_TOKENS_FILE"):
            os.environ.pop(name, None)

    def client(self, token: str, **auth: object) -> TestClient:
        app = create_app(self.store, cases_db_path=self.base / "ws" / "cases.db", **auth)
        return TestClient(app, headers={"X-RapidTriage-Token": token})

    def records(self) -> list[dict[str, object]]:
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def test_each_file_taken_names_person_run_and_file(self) -> None:
        client = self.client(KIM, tokens_file=self.tokens)
        url = f"/api/runs/{self.run_id}"
        for _ in range(3):
            self.assertEqual(client.get(f"{url}/source-file", params={"path": str(self.source)}).status_code, 200)
        self.assertEqual(client.get(f"{url}/outputs/summary/file").status_code, 200)
        # WHY: on Windows a drive path is looked up below the evidence root, so it is missing (404), not outside (403).
        refused = client.get(f"{url}/source-file", params={"path": str(self.base / "elsewhere.txt")})
        self.assertIn(refused.status_code, (403, 404))
        self.assertEqual(client.get(f"{url}/summary").status_code, 200)
        lee = client.get(f"{url}/source-file", params={"path": str(self.source)}, headers={"X-RapidTriage-Token": LEE})
        self.assertEqual(lee.status_code, 200)
        records = self.records()
        self.assertEqual(
            [(row["actor"], row["run_id"], row["route"].rsplit("/", 1)[-1], row["file"]) for row in records],
            [
                ("kim", self.run_id, "source-file", str(self.source)),
                ("kim", self.run_id, "file", "summary"),
                ("lee", self.run_id, "source-file", str(self.source)),
            ],
        )
        self.assertTrue(all(row["at"] for row in records))
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.log.stat().st_mode), 0o600)

    def test_each_attachment_of_a_mail_is_its_own_record(self) -> None:
        message = EmailMessage()
        message["Subject"] = "synthetic"
        message.set_content("body")
        for name in ("one.txt", "two.txt"):
            message.add_attachment(name.encode(), maintype="application", subtype="octet-stream", filename=name)
        mail = self.source.with_name("mail.eml")
        mail.write_bytes(message.as_bytes())
        client = self.client(KIM, tokens_file=self.tokens)
        url = f"/api/runs/{self.run_id}/source-email-attachment"
        for part in ({}, {"include_content": "true"}, {"attachment_index": 2, "include_content": "true"}):
            for _ in range(2):
                self.assertEqual(client.get(url, params={"path": str(mail), **part}).status_code, 200)
        self.assertEqual(
            [(row["file"], row["message_index"], row["attachment_index"], row["include_content"]) for row in self.records()],
            [(str(mail), "1", "1", "false"), (str(mail), "1", "1", "true"), (str(mail), "1", "2", "true")],
        )

    def test_the_attachments_of_two_attached_mails_are_not_one_record(self) -> None:
        message = EmailMessage()
        message.set_content("body")
        for name in ("one.txt", "two.txt"):
            attached = EmailMessage()
            attached.set_content("inner")
            attached.add_attachment(name.encode(), maintype="application", subtype="octet-stream", filename=name)
            message.add_attachment(attached)
        mail = self.source.with_name("forwarded.eml")
        mail.write_bytes(message.as_bytes())
        client = self.client(KIM, tokens_file=self.tokens)
        url = f"/api/runs/{self.run_id}/source-email-attachment"
        taken = []
        for within in (1, 2):
            answer = client.get(url, params={"path": str(mail), "download": "true", "within": within})
            self.assertEqual(answer.status_code, 200, answer.text)
            taken.append(answer.content)
        self.assertEqual(client.get(url, params={"path": str(mail)}).status_code, 200)
        self.assertEqual(taken, [b"one.txt", b"two.txt"])
        self.assertEqual([(row["within"], row["download"]) for row in self.records()], [("1", "true"), ("2", "true"), ("", "false")])

    def test_each_hex_range_taken_is_its_own_record_with_its_offset_and_length(self) -> None:
        client = self.client(KIM, tokens_file=self.tokens)
        url = f"/api/runs/{self.run_id}/source-hex-range"
        for part in ({}, {"offset": 4, "length": 4}, {"offset": 0, "length": 4}):
            for _ in range(2):
                self.assertEqual(client.get(url, params={"path": str(self.source), **part}).status_code, 200)
        self.assertEqual(
            [(row["file"], row["offset"], row["length"]) for row in self.records()],
            [(str(self.source), "0", "256"), (str(self.source), "4", "4"), (str(self.source), "0", "4")],
        )

    def test_the_text_report_is_recorded_as_a_download(self) -> None:
        job = self.store.get(self.run_id)
        report = job.output_dir() / "report.txt"
        report.write_text("synthetic report", encoding="utf-8")
        job.summary = {**job.summary, "outputs": {**job.summary["outputs"], "report": str(report)}}
        answer = self.client(KIM, tokens_file=self.tokens).get(f"/api/runs/{self.run_id}/report")
        self.assertEqual((answer.status_code, answer.text), (200, "synthetic report"))
        self.assertEqual(
            [(row["actor"], row["route"], row["file"]) for row in self.records()],
            [("kim", "/api/runs/{run_id}/report", "report")],
        )

    def test_a_log_that_cannot_be_written_is_reported_and_the_file_still_arrives(self) -> None:
        client = self.client(KIM, tokens_file=self.tokens)
        with (
            mock.patch.object(download_log, "append_jsonl", side_effect=OSError("disk full")),
            mock.patch.object(download_log, "log_failure") as failure,
        ):
            answer = client.get(f"/api/runs/{self.run_id}/source-file", params={"path": str(self.source)})
        self.assertEqual((answer.status_code, answer.content), (200, b"synthetic"))
        failure.assert_called_once()

    def test_a_shared_token_names_nobody_and_leaves_no_record(self) -> None:
        client = self.client("shared-synthetic-token-0123456789", auth_token="shared-synthetic-token-0123456789")
        answer = client.get(f"/api/runs/{self.run_id}/source-file", params={"path": str(self.source)})
        self.assertEqual(answer.status_code, 200)
        self.assertFalse(self.log.exists())

    def test_wrong_tokens_are_logged_once_a_minute_without_the_token(self) -> None:
        client = self.client("wrong-synthetic-token", tokens_file=self.tokens)
        with self.assertLogs(download_log.LOGGER, "WARNING") as logged:
            for _ in range(20):
                self.assertEqual(client.get("/api/runs").status_code, 401)
            with mock.patch.object(download_log.time, "monotonic", return_value=download_log.time.monotonic() + 61):
                self.assertEqual(client.get("/api/runs").status_code, 401)
        messages = [record.getMessage() for record in logged.records]
        self.assertEqual([message.split()[1] for message in messages], ["1", "20"])
        self.assertNotIn("wrong-synthetic-token", " ".join(messages))


if __name__ == "__main__":
    unittest.main()
