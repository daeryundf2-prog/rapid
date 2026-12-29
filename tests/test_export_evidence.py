import unittest


class EvidenceTests(unittest.TestCase):

    def read(self, data):
        import json
        import tempfile
        from pathlib import Path

        from rapidtriage.artifacts.windows.browser.ai_exports import (
            ai_service_export_file_records,
        )

        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "conversations.json"
            path.write_text(json.dumps(data, ensure_ascii=False))
            return list(ai_service_export_file_records(path, root=path.parent))[-1].details

    def test_short_structured_messages(self):
        rows = self.read({"messages": [{"role": role, "content": content} for role, content in
                                      zip(["user", "assistant"] * 2, ["승인?", "보류", "언제?", "2025-01-01"])]})
        self.assertEqual([p["answer"] for p in rows["transcript_pairs"]], ["보류", "2025-01-01"])

    def test_idless_containers_remain_separate(self):
        rows = self.read([{"messages": [{"role": role, "content": "확인합니다"}]} for role in ("user", "assistant")])
        self.assertEqual(rows["transcript_pairs"], [])
        self.assertEqual((rows["orphan_question_count"], rows["orphan_answer_count"]), (1, 1))

    def test_reply_parent_precedes_storage_order(self):
        mapping = {key: {"parent": parent, "message": {"role": "assistant" if parent else "user", "content": key}}
                   for key, parent in [("qa", None), ("qb", None), ("aa", "qa"), ("ab", "qb"), ("ac", "missing")]}
        rows = self.read({"mapping": mapping})
        self.assertEqual([(p["question"], p["answer"]) for p in rows["transcript_pairs"]], [("qa", "aa"), ("qb", "ab")])
        self.assertEqual(rows["orphan_answer_count"], 1)

    def test_same_prefix_preserves_each_turn(self):
        questions = ["가" * 240 + end for end in ("요청", "취소", "요청")]
        rows = self.read({"messages": [{"role": "user", "content": text} for text in questions]})
        self.assertEqual([r["text"] for r in rows["conversation_candidates"]], questions)

    def test_hash_uses_full_message(self):
        import hashlib

        text = "확인 " * 600 + "보류"
        row = self.read({"messages": [{"role": "assistant", "content": text}]})["conversation_candidates"][0]
        self.assertEqual(row["text_sha256"], hashlib.sha256(text.encode()).hexdigest())
        self.assertEqual(row["text"], text)
        self.assertTrue(row["preview_truncated"])
        self.assertEqual(len(row["text_preview"]), 1500)

    def test_named_author_keeps_explicit_role(self):
        row = self.read({"messages": [{"role": "user", "author": {"name": "작성자"}, "content": "문의"}]})
        self.assertEqual(row["question_count"], 1)
        self.assertEqual(row["conversation_candidates"][0]["author_name"], "작성자")

    def test_title_and_time_stay_at_their_own_level(self):
        row = self.read({"title": "회의", "create_time": 1735689600, "messages": [
            {"role": "user", "name": "작성자", "content": "문의"}]})["conversation_candidates"][0]
        self.assertEqual(row["conversation_title"], "회의")
        self.assertIsNone(row["timestamp"])

    def test_repeated_text_has_no_ambiguous_offset(self):
        rows = self.read({"messages": [{"role": role, "content": "회신해 주세요"} for role in ("user", "assistant")]})
        self.assertEqual([r["source_offset"] for r in rows["conversation_candidates"]], [None, None])
        self.assertEqual(len({r["source_json_pointer"] for r in rows["conversation_candidates"]}), 2)

    def test_unreadable_turn_breaks_sequence(self):
        rows = self.read({"messages": [{"role": "user", "content": "문의"}, {"role": "assistant", "content": ""},
                                      {"role": "assistant", "content": "다른 답"}]})
        self.assertEqual(rows["transcript_pairs"], [])

    def test_full_message_is_indexable(self):
        from pathlib import Path

        from rapidtriage.core.search_index.flatteners import flatten_artifact_row
        from rapidtriage.core.search_index.row_values import BuildContext

        text = "기록 " * 600 + "결론 보류"
        details = self.read({"messages": [{"role": "assistant", "content": text}]})
        ctx = BuildContext(Path(), [], lambda *_: "", {})
        doc, = flatten_artifact_row(ctx, "browser", 0, {"artifact_type": "ai-service-export-conversation", "details": details})
        self.assertIn(text, doc.body)
