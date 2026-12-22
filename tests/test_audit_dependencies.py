from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load():
    spec = importlib.util.spec_from_file_location("audit_dependencies", REPO_ROOT / "scripts" / "audit-dependencies.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


AUDIT = _load()


def _finding(vuln_id: str, *, package: str = "pillow", fixes: tuple[str, ...] = (), aliases: tuple[str, ...] = ()):
    return [
        {
            "name": package,
            "version": "13.0.0",
            "vulns": [{"id": vuln_id, "fix_versions": list(fixes), "aliases": list(aliases)}],
        }
    ]


class AuditDependenciesTests(unittest.TestCase):
    def test_reviewed_advisory_without_a_fix_passes_under_its_id_or_alias(self) -> None:
        for finding in (_finding("CVE-2026-137940"), _finding("GHSA-rr9w-vmjp-9cg9", aliases=("CVE-2026-137940",))):
            failures, accepted = AUDIT.review_findings(finding)
            self.assertEqual(failures, [])
            self.assertEqual(len(accepted), 1)

    def test_exception_ends_when_a_fixed_release_exists(self) -> None:
        failures, _ = AUDIT.review_findings(_finding("CVE-2026-137940", fixes=("13.0.1",)))
        self.assertEqual(failures, ["pillow 13.0.0: CVE-2026-137940 is fixed in 13.0.1"])

    def test_unknown_advisory_or_other_package_fails(self) -> None:
        for finding in (_finding("CVE-2099-1"), _finding("CVE-2026-137940", package="numpy")):
            failures, accepted = AUDIT.review_findings(finding)
            self.assertEqual((len(failures), accepted), (1, []))

    def test_exception_ends_when_shipped_code_uses_the_function(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "rapidtriage" / "x.py"
            source.parent.mkdir()
            source.write_text("import os\nfrom PIL import ImageMath\n", encoding="utf-8")
            failures, _ = AUDIT.review_findings(_finding("CVE-2026-137940"), Path(tmp))
        self.assertEqual(len(failures), 1)
        self.assertIn("rapidtriage/x.py:2", failures[0])


if __name__ == "__main__":
    unittest.main()
