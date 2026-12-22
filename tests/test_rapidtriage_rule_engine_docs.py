from __future__ import annotations

import unittest
from pathlib import Path

from rapidtriage.core.rules import _RuleEvaluator, build_context, load_rule_set

REPO_ROOT = Path(__file__).resolve().parent.parent
README_PATH = REPO_ROOT / "README.md"
RULE_ENGINE_DOC = REPO_ROOT / "docs" / "rapidtriage-rule-engine.md"
RULE_SAMPLE_PATH = REPO_ROOT / "docs" / "samples" / "rapidtriage-rules.sample.yaml"


class RapidTriageRuleEngineDocsTests(unittest.TestCase):
    def test_rule_engine_doc_exists_and_covers_requested_conditions(self) -> None:
        text = RULE_ENGINE_DOC.read_text(encoding="utf-8")
        self.assertIn("rule engine and IOC lookup", text)
        self.assertIn("matched_rules", text)
        self.assertIn("ioc_hits", text)
        for token in ("ext", "path", "date", "artifact", "keyword", "hash", "domain", "url"):
            self.assertIn(f"`{token}`", text)

    def test_rule_engine_sample_exists_and_covers_requested_condition_blocks(self) -> None:
        text = RULE_SAMPLE_PATH.read_text(encoding="utf-8")
        for token in ("ext:", "path:", "date:", "artifact:", "keyword:", "hash:", "domain:", "url:"):
            self.assertIn(token, text)
        self.assertIn("rules:", text)

    def test_rule_engine_sample_loads_and_its_rules_match(self) -> None:
        rule_set = load_rule_set(RULE_SAMPLE_PATH)
        self.assertEqual(
            [rule.id for rule in rule_set.rules],
            ["suspicious-download-bundle", "credential-doc-hit", "browser-history-domain", "watched-url", "known-malware-hash",
             "persistence-script"],
        )
        evaluator = _RuleEvaluator(rule_set)
        for expected, context in (
            ("suspicious-download-bundle", {"path": "/Users/kim/Downloads/a.zip", "extension": ".zip", "timestamp": "2026-05-01T00:00:00+00:00"}),
            ("credential-doc-hit", {"path": "/a.txt", "extension": ".txt", "text_values": ["reset your Password"]}),
            ("browser-history-domain", {"path": "/History", "extension": "", "artifact_type": "browser-history", "text_values": ["https://www.evil.example/x"]}),
            ("watched-url", {"path": "/History", "extension": "", "text_values": ["https://evil.example/login?a=1"]}),
            ("persistence-script", {"path": "C:\\Users\\kim\\Startup\\run.bat", "extension": ".bat"}),
        ):
            with self.subTest(rule=expected):
                self.assertEqual(evaluator.evaluate_context(build_context(**context))[0], [expected])

    def test_readme_links_rule_engine_doc_and_sample(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        self.assertIn("docs/rapidtriage-rule-engine.md", readme)
        self.assertIn("docs/samples/rapidtriage-rules.sample.yaml", readme)


if __name__ == "__main__":
    unittest.main()
