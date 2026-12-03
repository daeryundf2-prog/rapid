"""Focused synthetic rule fixtures for the row comparison reader."""

from __future__ import annotations

import textwrap
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from tests.rule_value_reads import compared_values


class RuleReadTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.rules = Path(directory.name)

    def write_rule(self, source, module="probe.py"):
        path = self.rules / module
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(source).strip() + "\n", encoding="utf-8")

    def comparisons(self):
        return [(item.value, item.keys[0], item.module, item.line) for item in compared_values(self.rules)]

    def test_follows_local_read_and_named_literals(self):
        self.write_rule("""
            def match(row):
                kind = row.text("redirect_kind")
                alias = kind
                choices = {"synthetic-typo"}
                return alias in choices
        """)
        self.assertEqual(self.comparisons(), [("synthetic-typo", "redirect_kind", "probe.py", 5)])

    def test_follows_method_receiver(self):
        self.write_rule("""
            def match(row):
                return row.get("redirect_kind").strip().lower() != "synthetic-typo"
        """)
        self.assertEqual(self.comparisons(), [("synthetic-typo", "redirect_kind", "probe.py", 2)])

    def test_recurses_into_rule_packages(self):
        self.write_rule('def match(row): return "synthetic-typo" == row.text("redirect_kind")', "nested/probe.py")
        self.assertEqual(self.comparisons(), [("synthetic-typo", "redirect_kind", "nested/probe.py", 1)])

    def test_reads_bound_catalog_parameter(self):
        self.write_rule("""
            @register("sample.match")
            class Match:
                def apply(self, row, ctx):
                    choices = {str(item) for item in self.param("choices", [])}
                    return row.text("category") in choices
        """)
        (self.rules / "catalog").mkdir()
        (self.rules / "catalog" / "sample.yaml").write_text(
            textwrap.dedent("""
            families:
              - {id: sample, label: Sample, core_columns: []}
            rules:
              - id: sample.match
                family: sample
                grade: B
                label_ko: Sample
                rationale_ko: Sample
                false_positive_ko: Sample
                sources: [https://example.invalid]
                version: 1
                status: provisional
                params: {choices: [synthetic-typo], unrelated: [other]}
        """),
            encoding="utf-8",
        )
        self.assertEqual(self.comparisons(), [("synthetic-typo", "category", "probe.py", 5)])

    def test_ignores_unrelated_receivers_reassigned_names_and_substrings(self):
        self.write_rule("""
            def first(row, settings):
                kind = row.text("redirect_kind")
                kind = settings.get("redirect_kind")
                return kind == "unrelated" or settings.get("redirect_kind") == "other"
            def second(row, kind):
                return kind == "unrelated" or "prefix" in row.text("redirect_kind")
        """)
        self.assertEqual(self.comparisons(), [])

    def test_fallback_keys_and_normalization(self):
        self.write_rule("""
            def match(row):
                text = row.text("first_key", "fallback_key").casefold()
                return "mixed" == text
        """)
        (comparison,) = compared_values(self.rules)
        self.assertEqual(comparison.keys, ("first_key", "fallback_key"))
        self.assertEqual(comparison.normalize("  MiXeD  "), comparison.value)

    def test_accepts_only_whole_values_in_a_membership_test(self):
        self.write_rule("""
            def match(row):
                return "marker" in as_list(row.get("flags")) and "part" in row.text("label")
        """)
        self.assertEqual(self.comparisons(), [("marker", "flags", "probe.py", 2)])

    def test_row_view_event_id_converts_source_value(self):
        self.write_rule("""
            def match(row):
                return row.event_id() == "123"
        """)
        (comparison,) = compared_values(self.rules)
        self.assertEqual(comparison.keys, ("event_id", "eventId", "EventID"))
        self.assertEqual(comparison.normalize(" 123.0 "), comparison.value)

    def test_compares_in_class_selector_types_only(self):
        self.write_rule("""
            CHOICE = select(types={"sample-b", "sample-c"})
            class Direct:
                selector = select(types={"sample-a"})
                def apply(self, row, ctx):
                    return row.text("category") == "a"
            class Alias:
                selector = CHOICE
                def apply(self, row, ctx):
                    return row.text("category") == "b"
            def outside(row):
                return row.text("category") == "c"
        """)
        reads = compared_values(self.rules)
        self.assertEqual([read.types for read in reads], [("sample-a",), ("sample-b", "sample-c"), ()])

    def test_marks_text_reads_and_explicit_empty_string_defaults(self):
        self.write_rule("""
            def match(row):
                a = row.text("kind").lower() == ""
                b = row.ev_text("name") == ""
                c = (row.get("kind") or "").strip() == ""
                d = row.get("kind") == ""
                e = row.raw("name") == ""
                f = row.channel() == ""
                return a or b or c or d or e or f
        """)
        self.assertEqual(
            [read.empty_text for read in compared_values(self.rules)],
            [True, True, True, False, False, True],
        )
