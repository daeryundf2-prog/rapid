"""Rows say which part of the evidence a read limit left out and what the evidence does not show."""

from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.windows.browser import ai_exports, ai_storage
from rapidtriage.artifacts.windows.browser.profile_records import (
    build_browser_storage_only_artifacts,
)
from rapidtriage.artifacts.windows.recent_files.jumplist import jump_list_metadata
from rapidtriage.artifacts.windows.recent_files.lnk import parse_lnk_metadata
from rapidtriage.artifacts.windows.search_index.exports import build_search_index_entry
from rapidtriage.artifacts.windows.system.defender import collect_defender_support
from rapidtriage.artifacts.windows.system.network import collect_firewall_logs
from tests.test_parser_quality_prefetch_lnk import build_lnk, link_info_local

DAY = datetime(2026, 1, 1, tzinfo=timezone.utc)


def chat(messages: int) -> bytes:
    roles = ("user", "assistant")
    return json.dumps({"messages": [{"role": roles[number % 2], "content": f"message {number}"} for number in range(messages)]}).encode()


class RowLimitNoteTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def write(self, name: str, content: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def export_rows(self, path: Path) -> list[dict[str, object]]:
        return [row.details for row in ai_exports.collect_ai_service_export_artifacts(path.parent)]

    def test_an_ai_export_says_whether_a_read_limit_was_reached(self) -> None:
        for messages, read, reached in ((3, 3, False), (500, 200, True)):
            with self.subTest(messages=messages):
                (row,) = self.export_rows(self.write(f"{messages}/chatgpt/conversations.json", chat(messages)))
                self.assertEqual((row["ai_conversation_candidate_count"], row["conversation_limit_reached"]), (read, reached))
                self.assertIn("200 messages", row["legal_limitations"][-1])
                self.assertIn(row["privacy_legal_warning"], row["legal_limitations"])

    def test_an_ai_export_archive_says_that_entries_were_left_out(self) -> None:
        for entries, read, cut in ((2, 2, False), (46, 40, True)):
            with self.subTest(entries=entries):
                path = self.write(f"{entries}/chatgpt-export.zip", b"")
                with zipfile.ZipFile(path, "w") as archive:
                    for number in range(entries):
                        archive.writestr(f"conversations-{number:02d}.json", chat(2))
                rows = self.export_rows(path)
                self.assertEqual(len(rows), read)
                self.assertEqual((rows[0]["archive_entry_total"], rows[0]["archive_entries_truncated"]), (entries, cut))
                self.assertIn("40 entries", rows[0]["legal_limitations"][-1])

    def test_a_chat_of_browser_storage_says_whether_a_read_limit_was_reached(self) -> None:
        text = b'https://chatgpt.com {"role":"user","content":"How long is the report?"} {"role":"assistant","content":"Ten pages."}'
        for name in ("a.log", "b.log"):
            self.write(f"Default/Local Storage/leveldb/{name}", text)

        def row() -> dict[str, object]:
            records = build_browser_storage_only_artifacts(
                provider="p", user="u", browser="chrome", profile="Default", profile_dir=self.root / "Default"
            )
            return next(record.details for record in records if record.artifact_type == "browser-ai-conversation")

        self.assertFalse(row()["conversation_limit_reached"])
        self.assertIn("at most 80 storage files, 5,242,880 bytes of each file and 200 messages", row()["legal_limitations"][-1])
        for limit, value in (("MAX_AI_STORAGE_FILES", 1), ("MAX_AI_STORAGE_FILE_BYTES", len(text) - 1), ("MAX_AI_CONVERSATION_ROWS", 1)):
            with self.subTest(limit=limit), mock.patch.object(ai_storage, limit, value):
                self.assertTrue(row()["conversation_limit_reached"])

    def test_links_do_not_name_the_person_who_opened_the_file(self) -> None:
        link = build_lnk(link_info_local(1, "C", "C:\\a.txt", ""), created=DAY, accessed=DAY, modified=DAY)
        rows = (
            parse_lnk_metadata(self.write("a.lnk", link)),
            jump_list_metadata(self.write("1b4dd67f29cb1962.customDestinations-ms", link), "jumplist-custom", None),
        )
        for row in rows:
            with self.subTest(artifact_type=row["artifact_type"]):
                self.assertIn("does not show which person opened the target file", row["legal_limitations"][0])

    def test_firewall_and_defender_logs_say_what_they_do_not_show(self) -> None:
        self.write(
            "Windows/System32/LogFiles/Firewall/pfirewall.log",
            b"#Fields: date time action protocol src-ip dst-ip\r\n2026-01-01 00:00:00 DROP TCP 10.0.0.1 10.0.0.2\r\n",
        )
        self.write("ProgramData/Microsoft/Windows Defender/Support/MPLog-1.log", b"2026-01-01 threat found\r\n")
        (firewall,) = collect_firewall_logs(self.root)
        (defender,) = collect_defender_support(self.root)
        self.assertEqual((firewall.details["blocked_count"], defender.details["interesting_entry_count"]), (1, 1))
        self.assertIn("which firewall rule applied", firewall.details["legal_limitations"][0])
        self.assertIn("not a final verdict", defender.details["legal_limitations"][0])

    def test_an_exported_search_entry_does_not_prove_the_file(self) -> None:
        path = self.write("index.csv", b"")
        row = build_search_index_entry(path, {"System.ItemPathDisplay": "C:\\a.txt"}, 0, {}, "utf-8").details
        self.assertEqual(row["item_path"], "C:\\a.txt")
        self.assertIn("does not show that the file existed", row["legal_limitations"][0])
        self.assertIn("deleted", row["legal_limitations"][1])

    def test_the_browser_storage_list_says_how_much_of_a_file_was_searched(self) -> None:
        self.write("Default/Preferences", b"{}")
        self.write("Default/Local Storage/leveldb/a.log", b'{"key": 1}')
        (row,) = build_browser_storage_only_artifacts(
            provider="p", user="u", browser="chrome", profile="Default", profile_dir=self.root / "Default"
        )
        self.assertEqual(row.artifact_type, "browser-storage-inventory")
        self.assertIn("262,144 characters (extension manifest) or 4,096 bytes", row.details["legal_limitations"][-1])
        self.assertIn(row.details["privacy_legal_warning"], row.details["legal_limitations"])


if __name__ == "__main__":
    unittest.main()
