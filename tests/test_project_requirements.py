from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import project_requirements as subject

PYPROJECT = """
[project]
name = "rapidtriage"
dependencies = ["alpha>=2", "only-elsewhere; sys_platform == 'nowhere'"]

[project.optional-dependencies]
web = ["Beta.Pkg<3"]
stt = ["huge"]
"""


class InstalledCheckout:
    """An installed distribution whose dist-info lies in the parent folder of the checkout under test."""

    def __init__(self, root: Path, *, version: str = "1.2.3", editable: bool = True) -> None:
        self.version = version
        self.site_packages = root.parent / "site-packages"
        record = self.site_packages / f"rapidtriage-{version}.dist-info" / "direct_url.json"
        record.parent.mkdir(parents=True, exist_ok=True)
        origin = {"url": root.as_uri(), "dir_info": {"editable": editable}}
        record.write_text(json.dumps(origin), encoding="utf-8")

    def locate_file(self, path: str) -> Path:
        return self.site_packages / path


class InstallationProblemsTests(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve() / "설치 폴더"
        (self.root / "rapidtriage").mkdir(parents=True)
        (self.root / "rapidtriage" / "__init__.py").write_text('__version__ = "1.2.3"\n', encoding="utf-8")
        (self.root / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")

    def problems(self, installed: InstalledCheckout, versions: dict[str, str]) -> list[str]:
        with (
            patch.object(subject.importlib.metadata, "distribution", return_value=installed),
            patch.object(subject, "_installed_version", versions.get),
        ):
            return subject.installation_problems(["web"], self.root)

    def test_a_complete_install_needs_no_pip(self) -> None:
        self.assertEqual(self.problems(InstalledCheckout(self.root), {"alpha": "2.1", "beta-pkg": "2.9"}), [])

    def test_each_reason_to_reinstall_is_reported(self) -> None:
        complete = {"alpha": "2.1", "beta-pkg": "2.9"}
        cases = {
            "version": ({"root": self.root, "version": "1.2.2"}, complete, "1.2.2"),
            "wheel, not this checkout": ({"root": self.root, "editable": False}, complete, "editable"),
            "another checkout": ({"root": self.root.parent / "other"}, complete, "editable"),
            "missing": ({"root": self.root}, {"alpha": "2.1"}, "Beta.Pkg is missing"),
            "too old": ({"root": self.root}, {**complete, "alpha": "1.9"}, "alpha 1.9"),
        }
        for name, (arguments, versions, expected) in cases.items():
            with self.subTest(name):
                (problem,) = self.problems(InstalledCheckout(**arguments), versions)
                self.assertIn(expected, problem)


if __name__ == "__main__":
    unittest.main()
