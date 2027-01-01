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
            path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            return list(ai_service_export_file_records(path, root=path.parent))[-1].details

    def test_idless_containers_remain_separate(self):
        rows = self.read([{"messages": [{"role": role, "content": "확인합니다"}]} for role in ("user", "assistant")])
        self.assertEqual(rows["transcript_pairs"], [])
        self.assertEqual((rows["orphan_question_count"], rows["orphan_answer_count"]), (1, 1))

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

    def test_repeated_text_has_no_ambiguous_offset(self):
        rows = self.read({"messages": [{"role": role, "content": "회신해 주세요 오늘까지"} for role in ("user", "assistant")]})
        self.assertEqual([r["source_offset"] for r in rows["conversation_candidates"]], [None, None])
        self.assertEqual(len({r["source_json_pointer"] for r in rows["conversation_candidates"]}), 2)

    def test_texts_with_the_same_start_have_their_own_offsets(self):
        texts = ["가" * 130 + end for end in ("요청", "취소")]
        rows = self.read({"messages": [{"role": "user", "content": text} for text in texts]})["conversation_candidates"]
        self.assertEqual(rows[1]["source_offset"] - rows[0]["source_offset"], len(texts[0]) + len('"}, {"role": "user", "content": "'))

    def test_a_message_with_its_role_inside_and_outside_is_one_turn(self):
        rows = self.read({"messages": [
            {"role": "user", "message": {"role": "user", "content": "보고서 제출 기한을 알려 주세요"}},
            {"role": "user", "input": "양식은 어디에 있나요 알려 주세요", "content": "양식은 어디에 있나요 알려 주세요"},
        ]})
        self.assertEqual([r["source_json_pointer"] for r in rows["conversation_candidates"]], ["/messages/0/message/content", "/messages/1/input"])
        self.assertEqual((rows["question_count"], rows["answer_count"]), (2, 0))

    def test_nested_content_is_one_turn(self):
        rows = self.read({"messages": [{"role": "user", "content": {"role": "user", "content": "보고서 제출 기한을 알려 주세요"}}]})
        self.assertEqual(rows["question_count"], 1)

    def test_browser_storage_files_pair_with_lower_confidence(self):
        from rapidtriage.artifacts.windows.browser.ai_transcript import (
            build_ai_transcript_summary,
        )

        rows = [
            {"direction": direction, "text": direction, "source_path": name, "source_sha256": name, "confidence": 0.82}
            for direction, name in (("question", "000003.log"), ("answer", "000005.ldb"))
        ]
        (pair,) = build_ai_transcript_summary(rows)["pairs"]
        self.assertEqual(pair["pairing_confidence"], "medium-candidate")
