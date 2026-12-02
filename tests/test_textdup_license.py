import hashlib
import unittest
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


class TextdupLicenseTests(unittest.TestCase):
    def test_crate_and_wheel_ship_the_cpython_port_notice(self):
        root = Path(__file__).resolve().parents[1]
        crate = root / "engines/rust/crates/rapid-textdup"
        package = tomllib.loads((crate / "Cargo.toml").read_text(encoding="utf-8"))["package"]
        self.assertIn("license-file", package)
        notice = crate / package["license-file"]
        content = notice.read_bytes()
        upstream = content[content.index(b"A. HISTORY OF THE SOFTWARE"):]
        self.assertEqual(
            hashlib.sha256(upstream).hexdigest(),
            "3b2f81fe21d181c499c59a256c8e1968455d6689d269aa85373bfb6af41da3bf",
        )
        self.assertIn(b"https://github.com/python/cpython/blob/v3.12.12/Lib/difflib.py", content)
        self.assertIn(b"SequenceMatcher", content)
        project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        wheel = project["tool"]["hatch"]["build"]["targets"]["wheel"]
        self.assertEqual(wheel["force-include"][notice.relative_to(root).as_posix()], "rapidtriage/licenses/rapid-textdup.txt")
