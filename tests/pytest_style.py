"""Runs the tests ``python -m unittest discover -s tests`` cannot see: test functions outside a ``TestCase``.

``python -m tests.pytest_style [pytest options]`` finds the files itself, so a new one needs no list entry.
CI runs it after unittest discover; tests/test_every_test_runs.py checks that together they run every test.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def is_test_function(node: ast.stmt) -> bool:
    return isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test")


def pytest_style_files(folder: Path = TESTS) -> list[Path]:
    """Files with a test function at module level."""
    return [
        path
        for path in sorted(folder.rglob("test_*.py"))
        if any(is_test_function(node) for node in ast.parse(path.read_text(encoding="utf-8")).body)
    ]


def main(options: list[str]) -> int:
    import pytest

    files = pytest_style_files()
    print(f"{len(files)} files with pytest-style tests", flush=True)
    return int(pytest.main(["-q", "-p", "no:cacheprovider", *options, *map(str, files)]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
