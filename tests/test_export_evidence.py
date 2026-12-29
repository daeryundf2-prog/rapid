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
        image = [{"type": "image_url", "image_url": {"url": "file-1"}}]
        for turn in ({"role": "user", "content": ""}, {"role": "user", "content": image}, {"role": "assistant", "content": image}):
            with self.subTest(turn=turn):
                rows = self.read({"messages": [{"role": "user", "content": "문의"}, turn, {"role": "assistant", "content": "다른 답"}]})
                self.assertEqual(rows["transcript_pairs"], [])

    def test_tool_turns_stay_between_question_and_answer(self):
        call = [{"type": "tool_use", "id": "t1", "name": "search", "input": {"q": "재고"}}]
        for turn in ({"role": "assistant", "content": None}, {"role": "assistant", "content": ""}, {"role": "assistant", "content": call}):
            with self.subTest(turn=turn):
                rows = self.read({"messages": [{"role": "user", "content": "재고?"}, turn, {"role": "tool", "content": "12"},
                                              {"role": "assistant", "content": "열두 개"}]})
                self.assertEqual([(p["question"], p["answer"]) for p in rows["transcript_pairs"]], [("재고?", "열두 개")])

    def test_reply_parent_passes_system_and_tool_nodes(self):
        def node(parent, role, text):
            return {"parent": parent, "message": {"author": {"role": role}, "content": {"content_type": "text", "parts": [text]}}}

        rows = self.read({"mapping": {
            "q": node("root", "user", "날씨?"), "call": node("q", "assistant", ""), "tool": node("call", "tool", "결과"),
            "a": node("tool", "assistant", "비"), "image": node("a", "user", ""), "b": node("image", "assistant", "그림"),
            "x": node("y", "system", ""), "y": node("x", "system", ""), "c": node("x", "assistant", "순환")}})
        self.assertEqual([(p["question"], p["answer"]) for p in rows["transcript_pairs"]], [("날씨?", "비")])
        self.assertEqual(rows["orphan_answer_count"], 2)

    def test_wrapper_keeps_message_time_and_title(self):
        stamp = "2025-02-01T01:02:03Z"
        row = self.read([{"timestamp": stamp, "message": {"role": "user", "content": "문의"}}])["conversation_candidates"][0]
        self.assertEqual(row["timestamp"], stamp)
        row = self.read({"title": "회의", "conversation": {"messages": [{"role": "user", "content": "문의"}]}})["conversation_candidates"][0]
        self.assertEqual(row["conversation_title"], "회의")

    def test_nested_content_is_one_turn(self):
        rows = self.read({"messages": [{"role": "user", "content": {"role": "user", "content": "문의"}}]})
        self.assertEqual(rows["question_count"], 1)

    def test_token_usage_is_not_a_conversation(self):
        rows = self.read({"messages": [{"role": "assistant", "content": "답", "usage": {"input": 12, "output": 40, "prompt": 12, "completion": 40}}]})
        self.assertEqual((rows["question_count"], rows["answer_count"]), (0, 1))

    def test_browser_storage_files_pair_with_lower_confidence(self):
        from rapidtriage.artifacts.windows.browser.ai_transcript import (
            build_ai_transcript_summary,
        )

        rows = [{"direction": direction, "text": direction, "source_path": name, "source_sha256": name, "confidence": 0.82}
                for direction, name in (("question", "000003.log"), ("answer", "000005.ldb"))]
        pair, = build_ai_transcript_summary(rows)["pairs"]
        self.assertEqual(pair["pairing_confidence"], "medium-candidate")

    def test_full_message_is_indexable(self):
        from pathlib import Path

        from rapidtriage.core.search_index.flatteners import flatten_artifact_row
        from rapidtriage.core.search_index.row_values import BuildContext

        text = "기록 " * 600 + "결론 보류"
        details = self.read({"messages": [{"role": "assistant", "content": text}]})
        ctx = BuildContext(Path(), [], lambda *_: "", {})
        doc, = flatten_artifact_row(ctx, "browser", 0, {"artifact_type": "ai-service-export-conversation", "details": details})
        self.assertIn(text, doc.body)

    def test_comparison_and_preview_follow_the_record(self):
        from rapidtriage.core.case_db.helpers import artifact_nested_preview
        from rapidtriage.core.cross_tool.nested_rows import nested_ai_transcript_rows

        details = self.read([{"messages": [{"role": role, "content": "확인합니다 " * 400}]} for role in ("user", "assistant")])
        self.assertEqual(list(nested_ai_transcript_rows({"details": details}, {})), [])
        self.assertEqual(len(artifact_nested_preview(details)), 1500)
