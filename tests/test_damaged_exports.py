"""A damaged export or an unknown event name: what can be read stays, and the rest is named."""

from __future__ import annotations

import json
import unittest

from rapidtriage.artifacts import clear_collect_cache
from tests import cloud_sync_fixtures
from tests.test_damaged_evidence_rows import DamagedEvidenceTest, database, write


class DamagedJsonTests(DamagedEvidenceTest):
    def messages(self, *numbers: int) -> list[dict[str, object]]:
        return [{"role": "user", "content": f"question number {number}"} for number in numbers]

    def conversation_texts(self, rows: list[dict]) -> str:
        return json.dumps([row["details"] for row in rows if row["artifact_type"] == "ai-service-export-conversation"])

    def test_a_cut_ai_export_keeps_the_messages_before_the_break(self) -> None:
        text = json.dumps([{"title": "t", "messages": self.messages(1, 2, 3)}])
        write(self.root / "chatgpt/conversations.json", text[: text.index("number 3") + 8])

        kept, summary, rows = self.collect("cloud-export")

        self.assertEqual((kept["ai-service-export-conversation"], summary["collection_status"]), (1, "unreadable-partial"))
        [notice] = self.unread(rows)
        self.assertIn("conversations.json", notice)
        self.assertIn("메시지 2개는 읽었고", notice)
        found = self.conversation_texts(rows)
        self.assertEqual([f"question number {number}" in found for number in (1, 2, 3)], [True, True, False])

    def test_a_damaged_line_of_an_ai_export_is_named(self) -> None:
        lines = [json.dumps({"title": "t", "messages": self.messages(number)}) for number in (1, 2, 3)]
        lines[1] = lines[1][:20]
        for name in ("chatgpt/a.jsonl", "chatgpt/a.json"):
            with self.subTest(name=name):
                write(self.root / name, "\n".join(lines))
                clear_collect_cache()
                _kept, _summary, rows = self.collect("cloud-export")
                [notice] = self.unread(rows)
                self.assertIn("2번째 줄", notice)
                found = self.conversation_texts(rows)
                self.assertEqual([f"question number {number}" in found for number in (1, 2, 3)], [True, False, True])
                (self.root / name).unlink()

    def test_a_byte_order_mark_is_no_damage(self) -> None:
        for name in ("chatgpt/conversations.json", "chatgpt/a.jsonl"):
            with self.subTest(name=name):
                write(self.root / name, "\ufeff" + json.dumps({"title": "t", "messages": self.messages(1, 2)}))
                clear_collect_cache()
                kept, _summary, rows = self.collect("cloud-export")
                self.assertEqual((kept["ai-service-export-conversation"], self.unread(rows)), (1, []))
                self.assertIn("question number 2", self.conversation_texts(rows))
                (self.root / name).unlink()

    def test_a_settings_file_that_is_no_json_is_no_missing_conversation(self) -> None:
        write(self.root / "claude/settings.json", '{\n  // comment\n  "theme": "dark",\n}\n')
        kept, summary, _rows = self.collect("cloud-export")
        self.assertEqual((kept["collection-error"], summary["collection_status"]), (0, "completed"))

    def test_a_cut_filesystem_export_keeps_the_rows_before_the_break(self) -> None:
        text = json.dumps([{"EntryNumber": number, "FileName": f"{number}.txt"} for number in (50, 51, 52)] + ["note"])
        for name, content, expected, reason in (
            ("mft.json", text[: text.index("52.txt")], 2, "끝까지 읽지 못함"),
            ("mft2.json", text, 3, "4번째 레코드"),
            ("mft3.jsonl", '{"EntryNumber": 50, "FileName": "a"}\n"note"\n', 1, "2번째 줄"),
        ):
            with self.subTest(name=name):
                write(self.root / name, content)
                clear_collect_cache()
                kept, _summary, rows = self.collect("windows-filesystem")
                self.assertEqual(kept["mft-record"], expected)
                [notice] = self.unread(rows)
                self.assertIn(reason, notice)
                (self.root / name).unlink()


class DropboxEventNameTests(DamagedEvidenceTest):
    def test_an_event_of_unknown_name_is_kept_and_counted(self) -> None:
        paths = cloud_sync_fixtures.build_dropbox(self.root)
        database(
            paths["sync_history"],
            "UPDATE sync_history SET file_event_type = 'restored', direction = '' WHERE id IN (1, 2)",
        )

        kept, _summary, rows = self.collect("cloud-sync")

        self.assertEqual(kept["cloud-sync-event"], 5)
        events = [row["details"] for row in rows if row["artifact_type"] == "cloud-sync-event"]
        unknown = [event for event in events if "operation" not in event]
        self.assertEqual([event["event_type_raw"] for event in unknown], ["restored", "restored"])
        self.assertEqual({event["operation_label"] for event in unknown}, {"알 수 없는 동작"})
        self.assertTrue(all(event["item_path"] and event["timestamp"] for event in unknown))
        [inventory] = [row["details"] for row in rows if row["artifact_type"] == "cloud-sync-inventory"]
        self.assertTrue(any("restored 2건" in reason for reason in inventory["inventory_reasons"]), inventory["inventory_reasons"])


if __name__ == "__main__":
    unittest.main()
