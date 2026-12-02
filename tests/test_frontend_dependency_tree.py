"""Frontend dependencies must be installed locally, never supplied by the Git tree."""

import subprocess
import unittest
from pathlib import Path


class FrontendDependencyTreeTests(unittest.TestCase):
    def test_node_modules_is_untracked(self):
        root = Path(__file__).resolve().parents[1]
        if not (root / ".git").exists():
            self.skipTest("requires the repository index")
        paths = subprocess.check_output(
            ["git", "ls-files", "-z", "--", "frontend/node_modules"], cwd=root
        )
        self.assertEqual(paths, b"")
