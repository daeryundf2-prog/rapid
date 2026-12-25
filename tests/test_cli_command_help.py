from __future__ import annotations

import shlex
import unittest

from rapidtriage.cli import HANDLERS, build_parser
from rapidtriage.cli.parser.command_help import (
    COMMAND_GROUPS,
    DEVELOPER_COMMANDS,
    EXAMPLES,
)


class CommandHelpTests(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = build_parser()
        self.commands = set(self.parser.command_actions.choices)
        self.help = self.parser.format_help()
        self.listed = {line.split()[0] for line in self.help.splitlines() if line.startswith("  ")}

    def test_help_lists_every_command_except_developer_ones(self) -> None:
        self.assertEqual(self.commands, set(HANDLERS))
        self.assertLessEqual(DEVELOPER_COMMANDS, self.commands)
        self.assertLessEqual(self.commands - DEVELOPER_COMMANDS, self.listed)
        self.assertFalse(DEVELOPER_COMMANDS & self.listed)

    def test_every_described_command_exists_once(self) -> None:
        described = [name for _, entries in COMMAND_GROUPS for name, _ in entries]
        self.assertEqual(len(described), len(set(described)))
        self.assertLessEqual(set(described), self.commands)

    def test_a_command_without_a_description_is_still_listed(self) -> None:
        self.parser.command_actions.add_parser("new-command", help="Something new")
        self.assertIn("new-command", self.parser.format_help())

    def test_examples_parse(self) -> None:
        for example, _ in EXAMPLES:
            with self.subTest(example):
                self.parser.parse_args(shlex.split(example.replace("\\", "/")))

    def test_options_no_other_test_passes_are_parsed(self) -> None:
        for command, expected in (
            ("carve case --output-dir out --max-candidates 7", {"max_candidates": 7}),
            (
                "case-search case.db --case-id C -k a --keyword-pack network --keyword-pack execution --cursor next --metadata user=kim",
                {"keyword_pack": ["network", "execution"], "cursor": "next", "metadata": ["user=kim"]},
            ),
            ("case-db-report case.db --case-id C --include-all", {"include_all": True}),
            ("case-export-uco case.db --case-id C --max-rows 7 --output uco.jsonld", {"max_rows": 7, "output": "uco.jsonld"}),
            ("cross-case-correlate a.db b.db --case-id A --case-id B", {"databases": ["a.db", "b.db"], "case_id": ["A", "B"]}),
            ("cloud-collect plan.json --output-dir out --bearer-token-env TOKEN", {"bearer_token_env": "TOKEN"}),
            ("compare a.txt b.txt --no-text-diff", {"no_text_diff": True}),
            ("timeline-export out --event-type logon", {"event_type": "logon"}),
            ("run case --memory-cap-bytes 7", {"memory_cap_bytes": 7}),
            ("benchmark --output-dir out --resume", {"resume": True}),
            ("files case --modified-after 2025-01-01", {"modified_after": "2025-01-01"}),
            ("docs case -k a --limit 7", {"limit": 7}),
        ):
            with self.subTest(command):
                parsed = vars(self.parser.parse_args(shlex.split(command)))
                self.assertEqual({name: parsed[name] for name in expected}, expected)


if __name__ == "__main__":
    unittest.main()
