from __future__ import annotations

import io
import shlex
import unittest
from contextlib import redirect_stdout

from rapidtriage import __version__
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

    def test_version_needs_no_command(self) -> None:
        with redirect_stdout(io.StringIO()) as printed, self.assertRaises(SystemExit) as stopped:
            self.parser.parse_args(["--version"])
        self.assertEqual((stopped.exception.code, printed.getvalue()), (0, f"rapidtriage {__version__}\n"))
        self.assertIn("--version", self.listed)

    def test_examples_parse(self) -> None:
        for example, _ in EXAMPLES:
            with self.subTest(example):
                self.parser.parse_args(shlex.split(example.replace("\\", "/")))


if __name__ == "__main__":
    unittest.main()
