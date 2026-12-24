"""``rapidtriage.core.case_db`` names every public name explicitly, and exactly its submodules' public names."""

from __future__ import annotations

import ast
import importlib
import unittest
from pathlib import Path

from rapidtriage.core import case_db
from rapidtriage.core.case_db import integrity

PACKAGE = Path(case_db.__file__).parent
# WHY: the submodules whose public names (the case SQLite API) the package re-exports; ``integrity`` is a facade over the last four.
SUBMODULES = (
    "base", "case_memory", "constants", "database", "fts", "helpers", "report_bulk_action", "reporting", "review",
    "review_conflict", "review_schema", "review_tools", "review_undo", "review_verdict", "schema", "search",
    "trusted_diffs", "acquisition", "audit_trail", "custody", "time_analysis",
)


def _star_imports(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return [
        str(node.module)
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names)
    ]


class CaseDbExportTests(unittest.TestCase):
    def test_the_facades_import_no_wildcard(self) -> None:
        self.assertEqual(_star_imports(PACKAGE / "__init__.py"), [])
        self.assertEqual(_star_imports(PACKAGE / "integrity.py"), [])

    def test_the_package_exports_exactly_its_submodules_public_names(self) -> None:
        expected: dict[str, object] = {}
        for name in SUBMODULES:
            module = importlib.import_module(f"rapidtriage.core.case_db.{name}")
            expected.update({public: getattr(module, public) for public in module.__all__})
        self.assertEqual(sorted(case_db.__all__), sorted(expected))
        self.assertEqual([name for name, value in expected.items() if getattr(case_db, name) is not value], [])

    def test_the_integrity_facade_keeps_its_names(self) -> None:
        missing = [name for name in integrity.__all__ if getattr(case_db, name, None) is not getattr(integrity, name)]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
