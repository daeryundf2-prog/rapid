from __future__ import annotations

import re
import unittest
from pathlib import Path

from rapidtriage.core.rules import (
    _RuleEvaluator,
    build_context,
    load_rule_set,
    loading,
    parse_rule_set,
)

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

    def test_every_rule_example_loads_completely(self) -> None:
        text = RULE_ENGINE_DOC.read_text(encoding="utf-8")
        examples = [(Path(f"example.{kind}"), body) for kind, body in re.findall(r"^```(\w+)\n(.*?)^```", text, re.DOTALL | re.MULTILINE)]
        self.assertEqual([path.suffix for path, _ in examples], [".yaml", ".yara"])
        samples = sorted(RULE_SAMPLE_PATH.parent.glob("*rules*"))
        self.assertEqual(len(samples), 2)
        for path, body in [*examples, *((path, path.read_text(encoding="utf-8")) for path in samples)]:
            with self.subTest(path=path.name):
                rule_set = parse_rule_set(path, body)
                self.assertTrue(rule_set.rules)
                self.assertEqual(rule_set.skipped_rules, ())

    def test_rule_engine_doc_names_exactly_the_keys_the_loader_reads(self) -> None:
        text = RULE_ENGINE_DOC.read_text(encoding="utf-8")
        table = re.findall(r"^\| (`\w+`) \| (`[^|]*) \|", text.split("## YARA text rules")[0], re.MULTILINE)
        self.assertEqual(set(re.findall(r"`(\w+)`", " ".join(" ".join(row) for row in table))), loading._CONDITION_KEYS)
        (described,) = re.findall(r"^These keys only describe.*?: (.*?)\. They", text, re.MULTILINE)
        self.assertEqual(set(re.findall(r"`(\w+)`", described)), loading._DESCRIPTIVE_KEYS)

    def test_readme_links_rule_engine_doc_and_sample(self) -> None:
        readme = README_PATH.read_text(encoding="utf-8")
        self.assertIn("docs/rapidtriage-rule-engine.md", readme)
        self.assertIn("docs/samples/rapidtriage-rules.sample.yaml", readme)


if __name__ == "__main__":
    unittest.main()
