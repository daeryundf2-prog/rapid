"""Prompt rows of local language-model applications: who wrote a message, when, and where it is stored."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rapidtriage.artifacts.generic import local_llm


def database_rows(*statements: str | tuple[str, list[tuple]]) -> list[dict]:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "chat.db"
        connection = sqlite3.connect(path)
        for statement in statements:
            if isinstance(statement, tuple):
                connection.executemany(*statement)
            else:
                connection.execute(statement)
        connection.commit()
        connection.close()
        return [record.details for record in local_llm.collect_local_llm_prompt_candidates(path=path, product="Example", source_hashes={"sha256": "0" * 64})]


class DatabaseRowTests(unittest.TestCase):
    def test_role_time_and_row_position(self) -> None:
        """1709600000 s after 1970-01-01 is 2024-03-05T00:53:20Z; the same instant in ms and in microseconds."""
        rows = database_rows(
            "CREATE TABLE messages (uuid TEXT PRIMARY KEY, role TEXT, content TEXT, created_at)",
            (
                "INSERT INTO messages VALUES (?, ?, ?, ?)",
                [
                    ("a", "user", "계약 요약해줘", 1709600000),
                    ("b", "assistant", "요약입니다", 1709600000500),
                    ("c", "system", "be brief", 1709600000000000),
                    ("d", "user", "   ", 1709600001),
                    ("e", "tool", b"\xec\xb2\xa8\xeb\xb6\x80", "2024-03-05 09:53:20"),
                    ("f", "user", "last", None),
                ],
            ),
        )
        self.assertEqual([row["content_preview"] for row in rows], ["계약 요약해줘", "요약입니다", "be brief", "첨부", "last"])
        self.assertEqual([row["rowid"] for row in rows], [1, 2, 3, 5, 6])
        self.assertEqual(
            [row["direction"] for row in rows],
            ["user-prompt-candidate", "assistant-response-candidate", "system-message-candidate", "local-llm-message-candidate", "user-prompt-candidate"],
        )
        self.assertEqual(
            [row["created_at"] for row in rows],
            ["2024-03-05T00:53:20+00:00", "2024-03-05T00:53:20.500000+00:00", "2024-03-05T00:53:20+00:00", "2024-03-05 09:53:20", ""],
        )
        # WHY: the text names no offset, so 09:53:20 is no UTC time; the numbers are instants.
        self.assertEqual([row.get("created_at_timezone") for row in rows], [None, None, None, "local-unknown", None])

    def test_prompt_and_response_columns_name_the_writer(self) -> None:
        rows = database_rows(
            "CREATE TABLE history (prompt TEXT)", "INSERT INTO history VALUES ('question')",
            "CREATE TABLE outputs (response TEXT)", "INSERT INTO outputs VALUES ('answer')",
            "CREATE TABLE settings (name TEXT, value TEXT)", "INSERT INTO settings VALUES ('theme', 'dark')",
        )  # fmt: skip
        self.assertEqual(
            {(row["source_table"], row["direction"]) for row in rows},
            {("history", "user-prompt-candidate"), ("outputs", "assistant-response-candidate")},
        )

    def test_row_limit_spans_tables(self) -> None:
        with mock.patch.object(local_llm, "LOCAL_LLM_PROMPT_ROW_LIMIT", 3):
            rows = database_rows(
                "CREATE TABLE a (content TEXT)", ("INSERT INTO a VALUES (?)", [("a1",), ("a2",)]),
                "CREATE TABLE b (content TEXT)", ("INSERT INTO b VALUES (?)", [("b1",), ("b2",)]),
            )  # fmt: skip
        self.assertEqual([(row["source_table"], row["content_preview"], row["source_index"]) for row in rows], [("a", "a1", 0), ("a", "a2", 1), ("b", "b1", 2)])

    def test_damaged_database_yields_no_rows(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "chat.sqlite"
            path.write_bytes(b"SQLite format 3\x00" + b"\xff" * 2000)
            self.assertEqual(list(local_llm.collect_local_llm_prompt_candidates(path=path, product="", source_hashes={})), [])


class LogTextTests(unittest.TestCase):
    def test_json_lines_keep_byte_offsets_past_damaged_lines(self) -> None:
        """One JSON value per line; the offset is counted in UTF-8 bytes, so Korean text before a line counts three per syllable."""
        lines = [
            json.dumps({"role": "user", "content": "계약서 요약"}, ensure_ascii=False),
            '{"role": "user", "content": "cut',
            '["not", "a", "message"]',
            json.dumps({"role": "assistant", "content": [{"type": "text", "text": {"value": "한 줄"}}, {"type": "image"}, {"type": "text", "text": "둘째  줄"}]}, ensure_ascii=False),
            json.dumps({"role": "user", "content": None}),
        ]
        text = "\r\n".join(lines)
        self.assertEqual(
            local_llm.local_llm_jsonl_prompt_fragments(text),
            [(0, "user: 계약서 요약"), (text.encode().index(b'{"role": "assistant"'), "assistant: 한 줄 둘째 줄")],
        )

    def test_writer_is_the_role_of_the_line_not_a_label_in_its_text(self) -> None:
        for line, expected in (
            ({"role": "assistant", "content": "Set user: admin"}, "assistant-response-candidate"),
            ({"role": "system", "content": "Answer the user: be brief"}, "system-message-candidate"),
            ({"role": "tool", "content": "user: admin"}, "local-llm-message-candidate"),
            ({"role": "user", "content": "what does assistant: mean"}, "user-prompt-candidate"),
        ):
            with self.subTest(line=line):
                fragment = local_llm.local_llm_jsonl_prompt_fragments(json.dumps(line))[0][1]
                self.assertEqual(local_llm.local_llm_prompt_direction(fragment), expected)

    def test_unescaped_separator_characters_stay_inside_a_json_string(self) -> None:
        """RFC 8259 7: only the quotation mark, the backslash and U+0000-U+001F must be escaped."""
        for char in "\u2028\u2029\x85":
            line = json.dumps({"role": "user", "content": f"one{char}two"}, ensure_ascii=False)
            with self.subTest(char=ascii(char)):
                following = '{"role": "user", "content": "next"}'
                self.assertEqual(
                    local_llm.local_llm_jsonl_prompt_fragments(f"{line}\r\n{following}\n"),
                    [(0, "user: one two"), (len(line.encode()) + 2, "user: next")],
                )

    def test_offsets_are_positions_in_the_file(self) -> None:
        """Korean text counts three bytes per syllable in UTF-8 and two in CP949, which is not valid UTF-8."""
        message = '{"role": "user", "content": "계약"}\n'
        for name, head, tail, marker in (
            ("a.log", "로그 시작\n", "user: summarise the contract\n", b"user"),
            ("a.jsonl", "로그 시작\n", message, b"{"),
            ("a.log", "계약\n" + "x" * 4000 + " ", "prompt: summarise the attached contract for me", b"prompt"),
        ):
            for codec in ("utf-8", "cp949"):
                data = (head + tail).encode(codec)
                with self.subTest(name=name, codec=codec, marker=marker), tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / name
                    path.write_bytes(data)
                    rows = [record.details for record in local_llm.collect_local_llm_prompt_candidates(path=path, product="", source_hashes={})]
                    self.assertEqual([row["source_offset"] for row in rows], [data.index(marker)])
                    rows[0]["content_preview"].encode("utf-8")

    def test_plain_log_lines(self) -> None:
        text = "시작\nshort\n2024-03-05 user: 계약 요약\nmodel loaded in 3 ms without errors\nassistant: 요약입니다 끝\n"
        self.assertEqual(
            local_llm.local_llm_text_prompt_fragments(text),
            [(text.encode().index(b"2024"), "2024-03-05 user: 계약 요약"), (text.encode().index(b"assistant"), "assistant: 요약입니다 끝")],
        )

    def test_prompt_inside_one_very_long_line(self) -> None:
        text = "x" * 4000 + ' "prompt": "' + "summarise the attached contract for me" + '"'
        fragments = local_llm.local_llm_text_prompt_fragments(text)
        self.assertEqual([offset for offset, _fragment in fragments], [text.index("prompt")])
        self.assertIn("summarise the attached contract", fragments[0][1])


class ModelFileTests(unittest.TestCase):
    def test_signatures(self) -> None:
        """GGUF magic; safetensors: 64-bit little-endian header length, then a JSON object that starts with "{"."""
        header = b'{"__metadata__":{}}'
        for data, expected in (
            (b"GGUF\x03\x00\x00\x00" + bytes(8), "gguf"),
            (len(header).to_bytes(8, "little") + header, "safetensors"),
            (len(header).to_bytes(8, "big") + header, ""),
            (len(header).to_bytes(8, "little") + b"[" + header[1:], ""),
            (b"GGU", ""),
            (b"", ""),
        ):
            with self.subTest(data=data[:12]), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "m.bin"
                path.write_bytes(data)
                self.assertEqual(local_llm.local_llm_model_magic(path), expected)


if __name__ == "__main__":
    unittest.main()
