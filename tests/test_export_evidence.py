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
