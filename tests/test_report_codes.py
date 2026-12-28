"""Every limit, truncation and skip key a producer can record has a Korean sentence for the report."""

from __future__ import annotations

import ast
import re
import unittest
from collections import defaultdict
from collections.abc import Iterator
from functools import cache
from pathlib import Path

from rapidtriage.artifacts.windows.eventlog.constants import (
    EVENTLOG_TRIAGE_IDENTITY_KEYS,
    EVENTLOG_TRIAGE_PIVOT_KEYS,
)
from rapidtriage.core.report_codes import (
    limit_sentence,
    limit_sentences,
    message_sentences,
    reasons_text,
    row_cut_sentences,
)
from rapidtriage.core.rules import RuleSet, skipped_rules_message
from rapidtriage.core.rules.model import SkippedRule

PACKAGE = Path(__file__).resolve().parents[1] / "rapidtriage"
BARE = {"truncated", "limit_reached"}
CUT_SUFFIXES = ("_truncated", "_incomplete", "limit_reached", "_cap_reached", "_capped", "_limited")
PRODUCERS = ("artifacts", "core/files", "core/docs", "core/timeline", "core/indicators", "core/artifacts", "core/run")
STEP_CODE = re.compile(r"(?:docs|indicators|scan-coverage|ntfs-scan|row-truncation):[a-z][a-z-]*")


def text_of(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def has_bare_flag(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Dict) and any(text_of(key) in BARE for key in node.keys)


def returns_bare_flag(function: ast.AST) -> bool:
    nodes = list(ast.walk(function))
    held = {
        target.id for node in nodes if isinstance(node, ast.Assign) and has_bare_flag(node.value)
        for target in node.targets if isinstance(target, ast.Name)
    }
    return any(
        isinstance(node, ast.Return) and (has_bare_flag(node.value) or (isinstance(node.value, ast.Name) and node.value.id in held))
        for node in nodes
    )


def called_name(node: ast.AST) -> str:
    if not isinstance(node, ast.Call):
        return ""
    return getattr(node.func, "id", "") or getattr(node.func, "attr", "")


def producer_trees() -> Iterator[tuple[str, ast.Module]]:
    for producer in PRODUCERS:
        path = PACKAGE / producer
        for file in [path.with_suffix(".py")] if not path.is_dir() else sorted(path.rglob("*.py")):
            yield file.relative_to(PACKAGE).as_posix(), ast.parse(file.read_text(encoding="utf-8"))


@cache
def recorded_codes() -> dict[str, set[str]]:
    """``{code: files that record it}``: flag names, owners of a bare flag, and codes of a step."""
    codes: dict[str, set[str]] = defaultdict(set)
    trees = list(producer_trees())
    flagging = {
        node.name for _file, tree in trees for node in ast.walk(tree)
        if isinstance(node, ast.FunctionDef) and returns_bare_flag(node)
    }
    for key in (*EVENTLOG_TRIAGE_IDENTITY_KEYS, *EVENTLOG_TRIAGE_PIVOT_KEYS):
        codes[f"{key}_truncated"].add("artifacts/windows/eventlog/triage_projection.py")
    for file, tree in trees:
        for node in ast.walk(tree):
            text = text_of(node)
            if text.isidentifier() and text not in BARE and not text.startswith("_") and text.endswith(CUT_SUFFIXES):
                codes[text].add(file)
            if STEP_CODE.fullmatch(text):
                codes[text].add(file)
            if called_name(node) == "cap_list_field" and text_of(node.args[1]):
                codes[f"{text_of(node.args[1])}_truncated"].add(file)
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values, strict=True):
                    if text_of(key) and (has_bare_flag(value) or called_name(value) in flagging):
                        codes[f"{text_of(key)}.truncated"].add(file)
    return codes


class ReportCodeTests(unittest.TestCase):
    def test_every_recorded_limit_key_has_a_korean_text(self) -> None:
        codes = recorded_codes()
        self.assertGreater(len(codes), 100)
        missing = {code: sorted(files) for code, files in codes.items() if limit_sentence(code) is None}
        self.assertEqual(missing, {}, "core/report_codes.py: a new limit key needs a Korean text")

    def test_the_sentence_never_shows_the_key(self) -> None:
        for code in recorded_codes():
            with self.subTest(code=code):
                sentence = limit_sentence(code) or ""
                self.assertRegex(sentence, r"[가-힣].*\.$")
                self.assertNotIn(code.rsplit(".", 1)[0] if "." in code else code, sentence)
                self.assertNotRegex(sentence, r"\w+_\w+")

    def test_an_unknown_key_is_returned_for_the_appendix(self) -> None:
        sentences, unknown = limit_sentences(["summary.fuzzy_text_duplicates_truncated", "summary.brand_new_truncated"])
        self.assertEqual(len(sentences), 1)
        self.assertEqual(unknown, ["summary.brand_new_truncated"])
        shown, codes = reasons_text({"too-large": 3, "brand-new-reason": 2})
        self.assertEqual((shown, codes), ("크기 상한 초과 3건, 그 밖의 사유 2건", ["brand-new-reason"]))
        cut, codes = row_cut_sentences({"windows-registry.value_truncated": 4, "x.brand_new_truncated": 1}, 5)
        self.assertRegex(" ".join(cut), "4건")
        self.assertEqual(codes, ["x.brand_new_truncated"])

    def test_several_cut_lists_make_one_sentence(self) -> None:
        sentences, unknown = limit_sentences(["a.event_data_items_truncated", "a.extracted_strings_truncated", "docs:too-large"])
        self.assertEqual((len(sentences), unknown), (2, []))

    def test_rules_that_were_not_applied_are_counted_and_their_syntax_errors_go_to_the_appendix(self) -> None:
        rule_set = RuleSet(path="r.yar", format="yara-lite", rules=(), skipped_rules=(SkippedRule("Bad", "line 3: $a is a hex string"),))
        sentences, codes = message_sentences(skipped_rules_message(rule_set), "indicators")
        self.assertEqual(sentences, ["탐지 규칙 1개는 지원하지 않는 구문이 있어 적용하지 않았습니다."])
        self.assertEqual(codes, ["Bad: line 3: $a is a hex string"])

    def test_a_message_without_korean_is_not_shown_as_a_sentence(self) -> None:
        sentences, unknown = message_sentences("vendor parser said: no luck", "artifacts-email")
        self.assertNotIn("vendor", " ".join(sentences))
        self.assertIn("vendor", " ".join(unknown))


if __name__ == "__main__":
    unittest.main()
