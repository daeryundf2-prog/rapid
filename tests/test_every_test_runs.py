"""Every test in tests/ is run by one of the two commands of the CI job.

218 pytest-style tests once ran in no CI job, because ``unittest discover`` skips them without a word.
"""

from __future__ import annotations

import ast
import re
import tempfile
import textwrap
import unittest
from pathlib import Path

from tests.pytest_style import TESTS, is_test_function, pytest_style_files

WORKFLOW = TESTS.parent / ".github" / "workflows" / "rapidtriage-ci.yml"
UNITTEST_BASES = {"TestCase", "IsolatedAsyncioTestCase"}


def module_classes(body: list[ast.stmt]) -> list[ast.ClassDef]:
    """Classes of a module, also under ``if`` and ``try`` and inside other classes; none of a function's."""
    found = [node for node in body if isinstance(node, ast.ClassDef)]
    for node in body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for part in ("body", "orelse", "finalbody"):
                found += module_classes(getattr(node, part, []))
            for handler in getattr(node, "handlers", []):
                found += module_classes(handler.body)
    return found


def unseen_tests(folder: Path) -> list[str]:
    """Tests that neither ``unittest discover`` nor ``tests.pytest_style`` runs, with the reason."""
    problems = []
    classes: list[tuple[str, ast.ClassDef]] = []
    for path in sorted(folder.rglob("*.py")):
        name = path.relative_to(folder).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found = module_classes(tree.body)
        classes += [(name, node) for node in found]
        if not any(map(is_test_function, tree.body)) and not any(is_test_function(item) for node in found for item in node.body):
            continue
        if not path.name.startswith("test_"):
            problems.append(f"{name}: the file name does not start with test_")
        packages = path.relative_to(folder).parents
        if not all((folder / package / "__init__.py").is_file() for package in packages if package != Path()):
            problems.append(f"{name}: unittest does not enter a folder without __init__.py")

    runnable = set(UNITTEST_BASES)
    bases = [(node.name, {ast.unparse(base).rpartition(".")[2] for base in node.bases}) for _name, node in classes]
    while grown := {name for name, parents in bases if parents & runnable} - runnable:
        runnable |= grown
    # WHY: evidence of coverage: A mixin's tests run through the TestCase that inherits it.
    inherited = {parent for name, parents in bases if name in runnable for parent in parents}
    problems += [
        f"{name}: {node.name} has tests but is no TestCase"
        for name, node in classes
        if any(map(is_test_function, node.body)) and node.name not in runnable | inherited
    ]
    return problems


class EveryTestRunsTests(unittest.TestCase):
    def test_no_test_is_left_out(self) -> None:
        self.assertEqual(unseen_tests(TESTS), [])

    def test_the_ci_job_runs_both_commands_on_every_system(self) -> None:
        job = WORKFLOW.read_text(encoding="utf-8").split("\n  test:\n", 1)[1]
        job = re.split(r"\n  [\w-]+:\n", job, maxsplit=1)[0]
        for command in ("python -m unittest discover -s tests", "python -m tests.pytest_style"):
            steps = [step for step in job.split("\n      - ") if re.search(rf"run: {re.escape(command)}$", step.rstrip(), re.MULTILINE)]
            self.assertEqual(len(steps), 1, command)
            self.assertNotRegex(steps[0], r"\n        (if|continue-on-error):", command)
        self.assertIn('\'["ubuntu-latest","windows-latest"]\'', job)

    def test_tests_nobody_would_run_are_named(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name, source in {
                "test_functions.py": "def test_a(): pass",
                "test_cases.py": """
                    import unittest
                    class Shared:
                        def test_shared(self): pass
                    class Cases(Shared, unittest.TestCase):
                        def test_b(self): pass
                """,
                "helpers.py": "def test_c(): pass",
                "test_plain_class.py": """
                    class TestPlain:
                        def test_d(self): pass
                """,
                "deep/test_folder.py": "import unittest\nclass Deep(unittest.TestCase):\n    def test_e(self): pass",
            }.items():
                path = folder / name
                path.parent.mkdir(exist_ok=True)
                path.write_text(textwrap.dedent(source), encoding="utf-8")
            self.assertEqual([path.name for path in pytest_style_files(folder)], ["test_functions.py"])
            self.assertEqual(
                [problem.partition(":")[0] for problem in unseen_tests(folder)],
                ["deep/test_folder.py", "helpers.py", "test_plain_class.py"],
            )


if __name__ == "__main__":
    unittest.main()
