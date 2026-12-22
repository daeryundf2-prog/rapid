"""PSReadLine ConsoleHost_history.txt lines (PowerShell/PSReadLine ``History.cs``: StreamReader.ReadLine ends a line at CR or LF only)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from rapidtriage.artifacts.windows.execution.powershell_history import (
    POWERSHELL_HISTORY,
    collect_powershell_history,
)


class HistoryLineTests(unittest.TestCase):
    def commands(self, data: bytes) -> list[tuple[object, ...]]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "Users", "alice", *POWERSHELL_HISTORY)
            path.parent.mkdir(parents=True)
            path.write_bytes(data)
            rows = [record.details for record in collect_powershell_history(Path(tmp))]
        return [(row["source_line_start"], row["source_line_end"], row["command_line"]) for row in rows]

    def test_unicode_separators_do_not_split_a_command(self) -> None:
        command = "echo 'a\u2028b\u0085c\x0cd'"
        data = f"dir\r\n{command}\nwhoami\n".encode()
        self.assertEqual(self.commands(data), [(1, 1, "dir"), (2, 2, command), (3, 3, "whoami")])

    def test_unfinished_last_command_ends_at_the_last_line(self) -> None:
        self.assertEqual(self.commands(b"dir\nGet-Item `\n"), [(1, 1, "dir"), (2, 2, "Get-Item")])


if __name__ == "__main__":
    unittest.main()
