"""Check each rule comparison against values produced for the fields it reads."""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from tests.rule_value_reads import Comparison, compared_values
from tests.rule_value_sources import (
    Domains,
    can_emit,
    collector_values,
    literal_field_values,
)

RULES_DIR = Path(__file__).resolve().parents[1] / "rapidtriage/core/triage_rules"


def unemitted(comparisons: list[Comparison], known: Domains) -> list[Comparison]:
    return [item for item in comparisons if not can_emit(item, known)]


class RuleValuesExistTests(unittest.TestCase):
    def test_every_compared_value_is_one_a_collector_emits(self) -> None:
        unknown = unemitted(compared_values(RULES_DIR), collector_values())
        diagnostics = [
            f"{c.module}:{c.line} {', '.join(c.keys)} == {c.value!r}" for c in unknown
        ]
        if diagnostics:
            self.fail("\n" + "\n".join(sorted(diagnostics)))

    def test_the_check_actually_reads_rules(self) -> None:
        values = compared_values(RULES_DIR)
        self.assertGreater(len(values), 5)
        self.assertIn(
            (("redirect_kind",), "loopback-or-null"),
            {(c.keys, c.value) for c in values},
        )

    def test_a_value_no_collector_emits_is_caught(self) -> None:
        def collect():
            yield {"redirect_kind": "local", "other_field": "external-address"}

        known = {
            key: literal_field_values(collect, key)
            for key in ("redirect_kind", "other_field")
        }
        self.assertEqual(
            known, {"redirect_kind": {"local"}, "other_field": {"external-address"}}
        )
        with TemporaryDirectory() as tmp:
            rules = Path(tmp)
            (rules / "probe.py").write_text(
                "def match(row):\n"
                '    kind = row.text("redirect_kind")\n'
                '    return kind.strip() in {"local", "external-address"}\n',
                encoding="utf-8",
            )
            unknown = unemitted(compared_values(rules), known)
        self.assertEqual(
            [(c.module, c.line, c.keys, c.value) for c in unknown],
            [
                ("probe.py", 3, ("redirect_kind",), "external-address"),
            ],
        )


if __name__ == "__main__":
    unittest.main()
