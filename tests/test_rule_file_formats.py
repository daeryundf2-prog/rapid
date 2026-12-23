"""Analyst rule files: the text of a YARA or YAML rule must become exactly the terms the author wrote.

YARA syntax: "Writing YARA rules" (strings, escapes, comments, conditions). YAML: YAML 1.2.2.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from rapidtriage.core.rules.loading import load_rule_set
from rapidtriage.core.rules.matching import _RuleEvaluator, build_context
from rapidtriage.core.rules.model import Rule, RuleConfigError
from rapidtriage.core.rules.simple_yaml import parse_simple_yaml
from rapidtriage.core.rules.values import matches_timestamp


class RuleFileCase(unittest.TestCase):
    def load(self, name: str, text: str):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text, encoding="utf-8")
            return load_rule_set(path)

    def matched(self, rule_set, text: str) -> list[str]:
        return _RuleEvaluator(rule_set).evaluate_context(build_context(path="/x.txt", extension=".txt", text_values=[text]))[0]


class YaraTextRuleTests(RuleFileCase):
    def test_comments_are_removed_but_not_inside_strings(self) -> None:
        rules = self.load("r.yar", """
            // rule Disabled { strings: $x = "line comment" condition: $x }
            /* rule AlsoDisabled { strings: $x = "block
               comment" condition: $x } */
            rule Active : tag1 tag2 {
              meta:
                description = "drops // a \\"file\\""   // trailing
              strings:
                $url = "http://bad.example/a//b" nocase  // note
                $brace = "if (x) { /* not a comment */ }"
              condition:
                any of them
            }
            private rule Second { strings: $s = "second text" condition: $s }
            rule Third {
              strings:
                $q = "odd \\" // quote"
                $o = "open { only"
              condition:
                any of them
            }
        """).rules
        self.assertEqual({rule.id for rule in rules}, {"Active", "Second", "Third"})
        self.assertEqual({rule.urls for rule in rules if rule.urls}, {("http://bad.example/a//b",)})
        self.assertEqual({rule.keywords for rule in rules if rule.keywords}, {("if (x) { /* not a comment */ }",), ("second text",), ('odd " // quote',), ("open { only",)})
        self.assertEqual(rules[0].description, 'drops // a "file"')

    def test_string_escapes(self) -> None:
        r"""YARA text strings know \" \\ \t \n \r and \xdd."""
        rules = self.load("r.yar", r'''rule E { strings:
            $a = "c:\\temp\\x.exe"
            $b = "say \"hi\"\tnow"
            $c = "\x41\x42c\x2Ed"
            condition: any of them }''').rules
        self.assertEqual([rule.keywords[0] if rule.keywords else rule.domains[0] for rule in rules], ["c:\\temp\\x.exe", 'say "hi"\tnow', "abc.d"])

    def test_only_strings_the_condition_names_are_used(self) -> None:
        text = 'rule S {\n strings:\n $a = "first term"\n $b = "second term" wide\n $unused = "third term"\n condition:\n $a or $b\n}'
        rules = self.load("r.yar", text)
        self.assertEqual([self.matched(rules, term) for term in ("a FIRST term", "second term", "third term", "first-term")], [["S"], ["S"], [], []])

    def test_values_are_sorted_by_kind(self) -> None:
        md5, sha256 = "0123456789abcdef" * 2, "0123456789abcdef" * 4
        text = f'rule K {{ strings:\n $a = "{md5.upper()}"\n $b = "{sha256}"\n $c = "evil.example"\n $d = "https://evil.example/p"\n $e = "evil.example/p"\n condition: all of them }}'
        (rule,) = self.load("r.yar", text).rules
        self.assertEqual((rule.hashes, rule.domains, rule.urls, rule.keywords),
                         ((md5, sha256), ("evil.example",), ("https://evil.example/p",), ("evil.example/p",)))

    def test_all_of_them_needs_terms_of_every_kind(self) -> None:
        rules = self.load("r.yar", 'rule A { strings:\n $k = "stage two"\n $d = "evil.example"\n condition: all of them }')
        self.assertEqual(self.matched(rules, "stage two from https://evil.example/x"), ["A"])
        self.assertEqual(self.matched(rules, "stage two from https://good.example/x"), [])
        self.assertEqual(self.matched(rules, "https://evil.example/x"), [])

    def test_conditions_decide_which_strings_are_needed(self) -> None:
        """Writing YARA rules, "Conditions" and "Sets of strings": and, or, any/all/N of them or of ($a*, $b)."""
        strings = '$a1 = "alpha one"\n $a2 = "alpha two"\n $b = "beta three"'
        for condition, text, expected in (
            ("all of them", "only alpha one", False),
            ("all of them", "alpha one, alpha two and beta three", True),
            ("$a1 and $a2", "alpha one", False),
            ("$a1 and $a2", "alpha two alpha one", True),
            ("any of ($a*)", "beta three", False),
            ("any of ($a*)", "alpha two", True),
            ("all of ($a*) or $b", "alpha two", False),
            ("all of ($a*) or $b", "beta three", True),
            ("2 of them", "alpha two", False),
            ("2 of them", "alpha two, beta three", True),
            ("1 of ($a1, $b)", "alpha two", False),
            ("$b and ($a1 or $a2)", "beta three", False),
            ("$b and ($a1 or $a2)", "beta three alpha two", True),
            ("$a1 or $a2 and $b", "alpha one", True),
            ("$a1 or $a2 and $b", "alpha two", False),
        ):
            with self.subTest(condition=condition, text=text):
                rules = self.load("r.yar", f"rule R {{\n strings:\n {strings}\n condition:\n {condition}\n}}")
                self.assertEqual(self.matched(rules, text), ["R"] if expected else [])

    def test_layout_and_anonymous_strings(self) -> None:
        """White space does not matter; ``$`` alone declares a string that only ``them`` or ``$*`` can name."""
        for text in (
            'rule R { strings: $a = "alpha one" $b = "beta two" condition: any of them }',
            'rule R{strings:$="alpha one"$="beta two"condition:any of them}',
            'rule R\n{\nstrings\n:\n$a\n=\n"alpha one"\nnocase\n$b="beta two"wide ascii condition\n:\nany\nof\n($*)\n}',
        ):
            with self.subTest(text=text):
                rules = self.load("r.yar", text)
                self.assertEqual([self.matched(rules, value) for value in ("alpha one", "beta two", "other")], [["R"], ["R"], []])

    def test_a_rule_with_an_unsupported_construct_is_skipped_and_named(self) -> None:
        def rule(strings: str, condition: str) -> str:
            return f"rule Bad {{ strings: {strings} condition: {condition} }}"

        before, after = 'import "pe" rule First { strings: $k = "keep this" condition: $k } ', ' rule Last { strings: $k = "and this" condition: $k }'

        plain = '$a = "alpha one" $b = "beta two"'
        for text, reason in (
            (rule('$a = "alpha one" $r = /x="[a-z]+/i', "any of them"), "regular expression"),
            (rule("$h = { 4D 5A [2-4] ?? }", "any of them"), "hex string"),
            (rule('$a = "alpha one" fullword', "$a"), "fullword"),
            (rule('$a = "alpha one" xor(1-255)', "$a"), "xor"),
            (rule('$a = "C:\\Users"', "$a"), "escape"),
            (rule('$a = ""', "$a"), "empty"),
            (rule('$a = "x y" $a = "z z"', "$a"), "twice"),
            (rule(plain, "$a and not $b"), "'not'"),
            (rule(plain, "any of them and filesize < 10KB"), "'filesize'"),
            (rule(plain, "$a at 0"), "'at'"),
            (rule(plain, "#a > 2"), "'#'"),
            (rule(plain, "none of them"), "'none'"),
            (rule(plain, "50% of them"), "'%'"),
            (rule(plain, "3 of them"), "3 of 2"),
            (rule(plain, "$c"), r"\$c"),
            (rule(plain, "Ok and $a"), "'Ok'"),
            (rule(plain, "pe.is_dll()"), "'pe'"),
            ("rule Bad { condition: true }", "'true'"),
            ('rule Bad { strings: $a = "x y" }', "condition"),
            (rule("$h = { 7B 7D // }\n 4D }", "any of them"), "hex string"),
            (rule('$a = "x y"', "$a and /[{}\"]/"), "is not supported"),
            (rule('$a = "x y"', "(" * 5000 + "$a" + ")" * 5000), "nested"),
        ):
            with self.subTest(text=text[-80:]):
                rules = self.load("r.yar", before + text + after)
                self.assertEqual([rule.id for rule in rules.rules], ["First", "Last"])
                self.assertEqual([item.rule for item in rules.skipped_rules], ["Bad"])
                self.assertRegex(rules.skipped_rules[0].reason, reason)
                with self.assertRaisesRegex(RuleConfigError, "did not contain supported.*Bad: .*" + reason):
                    self.load("r.yar", text)

    def test_file_level_constructs(self) -> None:
        usable = 'rule Ok { strings: $k = "keep this" condition: $k } '
        rules = self.load("r.yar", 'include "other.yar" ' + usable)
        self.assertEqual([(rule.id) for rule in rules.rules], ["Ok"])
        self.assertEqual([item.rule for item in rules.skipped_rules], ['include "other.yar"'])
        for text, reason in (
            (usable + 'global rule G { strings: $a = "x y" condition: $a }', "global rule limits every other"),
            (usable + 'rule Cut { strings: $a = "x y" condition: not $a', "'Cut' is not a whole rule"),
            ("rule Head " + usable, "'Head' is not a whole rule"),
            (usable + "}", "expected a rule"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(RuleConfigError, reason):
                self.load("r.yar", text)

    def test_condition_size_is_bounded(self) -> None:
        strings = " ".join(f'$s{index} = "value {index}"' for index in range(3000))
        rules = self.load("r.yar", f"rule Many {{ strings: {strings} condition: any of them }}")
        self.assertEqual(rules.rule_count, 3000)
        with self.assertRaisesRegex(RuleConfigError, "too many combinations"):
            self.load("r.yar", f"rule Many {{ strings: {strings} condition: 5 of them }}")

    def test_unusable_files_are_refused(self) -> None:
        for text in ('rule Cut { strings: $a = "x y" condition: $a', "rule HexOnly { strings: $h = { 4D 5A } condition: $h }", "// nothing"):
            with self.subTest(text=text), self.assertRaises(RuleConfigError):
                self.load("r.yar", text)


class DomainRuleTests(RuleFileCase):
    def test_a_domain_term_is_a_whole_name_or_a_parent_domain(self) -> None:
        """RFC 1034 3.1, 3.5: a domain name is a sequence of labels, so ``t.co`` is no part of ``microsoft.com``."""
        rules = self.load("r.yaml", "- id: a\n  domain: t.co\n")
        for text, expected in (
            ("https://t.co/x", True), ("https://a.t.co:443/x", True), ("see T.CO.", True), ("mail k@t.co now", True),
            ("t.co\uc5d0\uc11c \ubc1b\uc74c", True), ("https://good.example/?next=t.co", True), ("t.co_saved", True),
            ("https://microsoft.com/index", False), ("microsoft.com", False), ("https://t.co.example/", False),
            ("t.com", False), ("my-t.co", False), ("at.co", False),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.matched(rules, text), ["a"] if expected else [])

    def test_a_domain_term_without_a_dot_is_one_whole_label(self) -> None:
        rules = self.load("r.yaml", "- id: a\n  domain: naver\n")
        for text, expected in (
            ("https://naver.com/", True), ("https://mail.naver.com/x", True), ("mail.NAVER.com", True), ("naver.com\uc5d0\uc11c", True),
            ("https://navercorp.com/", False), ("https://my-naver.com/", False), ("mynaver.com", False),
        ):
            with self.subTest(text=text):
                self.assertEqual(self.matched(rules, text), ["a"] if expected else [])


class YamlRuleTests(RuleFileCase):
    def test_nested_rule_file(self) -> None:
        text = """
# header comment
rules:
  - id: lure            # trailing comment
    description: "invoice #7: overdue"
    ext: [.docx, pdf]
    keywords:
      - wire transfer
      - 'pay #1'
      - https://pay.example/x:y
    date:
      after: 2024-01-01
      before: 2024-02-01
  - id: by-hash
    conditions:
      sha256: """ + "ab" * 32 + "\n"
        first, second = self.load("rules.yml", text).rules
        self.assertEqual((first.id, first.description, first.ext), ("lure", "invoice #7: overdue", (".docx", ".pdf")))
        self.assertEqual(first.keywords, ("wire transfer", "pay #1", "https://pay.example/x:y"))
        self.assertEqual((first.date_after, first.date_before, first.date_on), ("2024-01-01", "2024-02-01", None))
        self.assertEqual((second.id, second.hashes), ("by-hash", ("ab" * 32,)))

    def test_scalars(self) -> None:
        """YAML 1.2.2 10.3.2, core schema tag resolution."""
        parsed = parse_simple_yaml(
            "a: 12\nb: -3\nc: 1.5\nd: true\ne: False\nf: null\ng: ~\nh: '12'\ni: \"true\"\nj: 10.0.0.1\nk: a#b\nl: []\nm: {\"x\": [1]}\nn: 2024-01-01"
        )
        self.assertEqual(parsed, {"a": 12, "b": -3, "c": 1.5, "d": True, "e": False, "f": None, "g": None, "h": "12", "i": "true",
                                  "j": "10.0.0.1", "k": "a#b", "l": [], "m": {"x": [1]}, "n": "2024-01-01"})
        self.assertIsInstance(parsed["d"], bool)

    def test_yaml_forms(self) -> None:
        r"""YAML 1.2.2: 5.7 escapes, 7.3 flow scalars, 7.4 flow collections, 6.6 comments, 8.2.1 block sequences."""
        for text, expected in (
            ('path: "C:\\\\Users\\t\\x41\\u00e9"', {"path": "C:\\Users\tA\u00e9"}),
            ("path: 'C:\\Users'", {"path": "C:\\Users"}),
            ("k: 'it''s'", {"k": "it's"}),
            ('k: ["a,b", c, \'d, e\']', {"k": ["a,b", "c", "d, e"]}),
            ('k:\n  - "cmd: whoami"\n  - {"x": "y: z"}', {"k": ["cmd: whoami", {"x": "y: z"}]}),
            ("k: o'brien # note", {"k": "o'brien"}),
            ('k: "a # b" # note', {"k": "a # b"}),
            ("rules:\n- id: a\n  k: b\n- id: c", {"rules": [{"id": "a", "k": "b"}, {"id": "c"}]}),
            ("k:\n  -\n    a: 1", {"k": [{"a": 1}]}),
            ("k:\n    - a\n    - b", {"k": ["a", "b"]}),
            ("k:\nj: 1", {"k": None, "j": 1}),
            ("k: |\n  a b\n  c", {"k": "a b\nc"}),
        ):
            with self.subTest(text=text):
                self.assertEqual(parse_simple_yaml(text), expected)

    def test_text_that_only_looks_like_a_number_or_a_word_value_stays_text(self) -> None:
        """YAML 1.2.2 10.3.2: only null/Null/NULL/~ and true/false are words; rule terms keep their digits as written."""
        for text in ("infinity", "nan", "none", "yes", "off", "1_000", "007", "01012345678", "1.50", "1e5", "0x1F", "12:30:45", "9" * 5000):
            with self.subTest(text=text[:20]):
                self.assertEqual(parse_simple_yaml(f"a: {text}"), {"a": text})

    def test_text_that_yaml_does_not_allow_is_refused(self) -> None:
        for text in ("k: [a, b", 'k: "a', "k: 'a' b", "k: *.exe", 'k: "C:\\Users"', "k: a\nk: b", "\tk: a\n\t- b", "a: 1\n---\nb: 2", "k: !!python/name:os.system x", "k: " + "[" * 100_000):
            with self.subTest(text=text[:20]), self.assertRaises(RuleConfigError):
                parse_simple_yaml(text)

    def test_refusal_says_how_to_write_the_value(self) -> None:
        for text, advice in (("a: 1\nk: *.exe", r"line 2: .*single quotes, for example '\*\.exe'"), ('k: "C:\\Users"', r"line 1: .*single quotes, for example 'C:\\Users'"),
                             ('k: "\\d+"', "backslash in double quotes")):
            with self.subTest(text=text), self.assertRaisesRegex(RuleConfigError, advice):
                parse_simple_yaml(text)

    def test_dedent_ends_nested_blocks(self) -> None:
        text = "a:\n  - x: 1\n    y:\n      - 2\n      - 3\n    z: 4\n  - 5\nb:\n  c:\n    d: 6\ne: 7"
        self.assertEqual(parse_simple_yaml(text), {"a": [{"x": 1, "y": [2, 3], "z": 4}, 5], "b": {"c": {"d": 6}}, "e": 7})

    def test_first_key_of_a_list_item_may_hold_a_block(self) -> None:
        self.assertEqual(parse_simple_yaml("- date:\n    after: 1\n    before: 2\n  id: a"), [{"date": {"after": 1, "before": 2}, "id": "a"}])
        with self.assertRaises(RuleConfigError):
            parse_simple_yaml("id: a\n  keyword: x\n")

    def test_broken_structure_is_an_error_not_a_shorter_rule_set(self) -> None:
        for text in ("rules:\n  - id: a\n     keyword: x\n", "rules:\n  - id: a\n    keyword x\n", "rules:\n  - id: a\n   - id: b\n",
                     "rules: 5\n", "rules:\n  - just text\n", "rules: []\n", "- id: a\n  x: {bad\n  y: {bad}\n"):
            with self.subTest(text=text), self.assertRaises(RuleConfigError):
                self.load("rules.yaml", text)

    def test_a_rule_part_that_would_not_be_checked_is_refused(self) -> None:
        """A condition left out makes a rule match more, up to every record."""
        for text, reason in (
            ("- id: a\n  keywrods: zzz\n", "keywrods"),
            ("- id: a\n  keyword: x\n  match: any\n", "match"),
            ("- id: a\n", "no condition"),
            ("- id: a\n  keyword:\n", "no condition"),
            ("- id: a\n  keyword: {any_of: [x]}\n", "'keyword' must be"),
            ("- id: a\n  keyword: [x, [y]]\n", "'keyword' must be"),
            ("- id: a\n  keyword: x\n  keywords: [y]\n", "mean the same"),
            ("- id: a\n  keyword: x\n  conditions: {keyword: y}\n", "both"),
            ("- id: a\n  keyword: x\n  conditions: [ext]\n", "'conditions' must be"),
            ("- id: a\n  keyword: x\n  date: 2024-01-01\n", "'date' must be"),
            ("- id: a\n  keyword: x\n  date: {modified_after: 2024-01-01}\n", "modified_after"),
            ("rules:\n  - id: a\n    keyword: x\niocs: [y]\n", "iocs"),
        ):
            with self.subTest(text=text), self.assertRaisesRegex(RuleConfigError, reason):
                self.load("rules.yaml", text)
        (rule,) = self.load("r.yaml", "version: 1\nrules:\n  - id: a\n    severity: high\n    tags: [x]\n    keyword: k\n    url: []\n").rules
        self.assertEqual((rule.keywords, rule.urls), (("k",), ()))

    def test_wrong_hash_is_an_error(self) -> None:
        with self.assertRaises(RuleConfigError):
            self.load("rules.yaml", "- id: a\n  sha256: " + "ab" * 31 + "\n")

    def test_the_word_rule_in_a_description_does_not_change_the_format(self) -> None:
        text = "this rule finds x"
        rows = [{"id": "a", "description": text, "keyword": "k"}, {"id": "b", "keyword": "k"}]
        for name in ("r.json", "r.yaml", "r.txt"):
            with self.subTest(name=name):
                rule_set = self.load(name, json.dumps(rows))
                self.assertEqual((rule_set.format, [rule.id for rule in rule_set.rules]), ("json", ["a", "b"]))
        for name in ("r.yaml", "r.txt"):
            with self.subTest(name=name):
                rule_set = self.load(name, f"- id: a\n  description: {text}\n  keyword: 'if (k) {{'\n")
                self.assertEqual((rule_set.format, rule_set.rules[0].keywords), ("yaml", ("if (k) {",)))

    def test_format_follows_the_content_when_the_name_does_not_tell(self) -> None:
        for name, text, expected in (
            ("rules.txt", '[{"id": "a", "keyword": "kw one"}]', "json"), ("rules.yaml", ' {"rules": [{"id": "a", "keyword": "kw one"}]}', "json"),
            ("rules.txt", "- id: a\n  keyword: kw one\n", "yaml"), ("rules.txt", 'rule a { strings: $s = "kw one" condition: $s }', "yara-lite"),
        ):
            with self.subTest(name=name, expected=expected):
                rule_set = self.load(name, text)
                self.assertEqual((rule_set.format, rule_set.rules[0].id, rule_set.rules[0].keywords), (expected, "a", ("kw one",)))


class RuleTimeWindowTests(unittest.TestCase):
    def check(self, timestamp: str | None, **window: str) -> bool:
        return matches_timestamp(timestamp, Rule(id="r", description="", **window))

    def test_window_is_compared_as_instants(self) -> None:
        window = {"date_after": "2024-03-01", "date_before": "2024-03-02T00:00:00+00:00"}
        for timestamp, inside in (
            ("2024-03-01T00:00:00+00:00", True), ("2024-02-29T23:59:59+00:00", False),
            ("2024-03-01T08:59:59+09:00", False), ("2024-03-01T09:00:00+09:00", True),
            ("2024-03-02T08:59:00+09:00", True), ("2024-03-02T00:00:01+00:00", False), ("2024-03-01 12:00:00", True),
        ):
            with self.subTest(timestamp=timestamp):
                self.assertIs(self.check(timestamp, **window), inside)

    def test_day_is_the_utc_day(self) -> None:
        self.assertTrue(self.check("2024-03-02T08:30:00+09:00", date_on="2024-03-01"))
        self.assertFalse(self.check("2024-03-01T08:30:00+09:00", date_on="2024-03-01"))

    def test_unknown_times_never_fall_inside_a_window(self) -> None:
        self.assertFalse(self.check(None, date_after="2000-01-01"))
        self.assertFalse(self.check("yesterday", date_after="2000-01-01"))
        self.assertFalse(self.check("2024-03-01", date_before="soon"))
        self.assertTrue(self.check(None))


if __name__ == "__main__":
    unittest.main()
