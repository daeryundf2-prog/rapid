"""``scripts/third-party-notices.py``: what goes in the notice and which licences stop a release."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[1]


def load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("third_party_notices", ROOT / "scripts" / "third-party-notices.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


notices = load_script()
BSD2 = "Redistribution and use in source and binary forms, with or without\nmodification, are permitted"
BSD3 = BSD2 + "\nNeither the name of the holder nor"


def install(site: Path, name: str, metadata: str, files: dict[str, str], version: str = "1.0") -> None:
    info = f"{name.replace('-', '_')}-{version}.dist-info"
    entries = {f"{info}/METADATA": f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\n{metadata}\n", **{
        path.replace("INFO", info): text for path, text in files.items()
    }}
    for path, text in entries.items():
        target = site / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    (site / info / "RECORD").write_text("".join(f"{path},,\n" for path in (*entries, f"{info}/RECORD")), encoding="utf-8")


class ThirdPartyNoticesTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.site = Path(temp.name) / "site-packages"
        self.site.mkdir()
        self.output = Path(temp.name) / "out" / "NOTICES.txt"

    def run_script(self, *extra: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = notices.main(["--site-packages", str(self.site), "--output", str(self.output), *extra])
        return code, out.getvalue(), err.getvalue()

    def test_allowed_packages_are_listed_with_full_texts(self) -> None:
        install(self.site, "good-mit", "License-Expression: MIT", {"INFO/licenses/LICENSE": "허가 MIT full text\n저작권 홍길동"})
        install(self.site, "rapidtriage", "", {})
        code, _out, err = self.run_script()
        self.assertEqual((code, err), (0, ""))
        text = self.output.read_text(encoding="utf-8")
        self.assertIn("good-mit 1.0\n  라이선스: MIT", text)
        self.assertIn("허가 MIT full text\n저작권 홍길동", text)
        self.assertNotIn("rapidtriage 1.0", text)
        for bundled in ("react 19", "pretendard", "SIL OPEN FONT LICENSE", "pyo3 0.22", "Rust standard library", "CPython difflib", "TinyASR"):
            self.assertIn(bundled, text)

    def test_an_agpl_package_stops_the_release_and_is_still_in_the_notice(self) -> None:
        install(self.site, "good-mit", "License-Expression: MIT", {"INFO/licenses/LICENSE": "MIT text"})
        install(self.site, "copyleft-walker", "License-Expression: AGPL-3.0-or-later", {"INFO/licenses/COPYING": "AGPL text"})
        code, out, err = self.run_script("--json")
        self.assertEqual(code, 1)
        self.assertIn("copyleft-walker 1.0", err)
        self.assertNotIn("good-mit", err)
        report = json.loads(out)
        self.assertEqual(report["problems"], ["copyleft-walker 1.0"])
        self.assertIn("AGPL text", self.output.read_text(encoding="utf-8"))

    def test_unknown_or_missing_licenses_stop_the_release(self) -> None:
        install(self.site, "silent", "", {})
        install(self.site, "custom", "License: Ask Our Sales Team", {})
        install(self.site, "contradicting", "License: MIT\nClassifier: License :: OSI Approved :: GNU General Public License v3 (GPLv3)", {})
        install(self.site, "broken-expression", "License-Expression: MIT OR", {})
        code, out, _err = self.run_script("--json")
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["problems"], ["broken-expression 1.0", "contradicting 1.0", "custom 1.0", "silent 1.0"])

    def test_lgpl_is_allowed_only_for_a_replaceable_extension_module(self) -> None:
        lgpl = "License-Expression: LGPL-3.0-or-later"
        install(self.site, "lgpl-binding", lgpl, {"binding.cp311-win_amd64.pyd": "x", "INFO/licenses/COPYING": "LGPL text"})
        install(self.site, "lgpl-python", lgpl, {"lgpl_python.py": "x = 1", "INFO/licenses/COPYING": "LGPL text"})
        code, out, _err = self.run_script("--json")
        self.assertEqual((code, json.loads(out)["problems"]), (1, ["lgpl-python 1.0"]))

    def test_older_metadata_is_read_from_names_classifiers_and_texts(self) -> None:
        install(self.site, "two-clause", "Classifier: License :: OSI Approved :: BSD License", {"INFO/LICENSE.txt": BSD2})
        install(self.site, "three-clause", "License: BSD", {"INFO/LICENSE.txt": BSD3})
        install(self.site, "psf", "License: PSFL", {"INFO/LICENSE": "psf"})
        install(self.site, "bsd-without-text", "License: BSD", {})
        code, out, _err = self.run_script("--json")
        found = {row["name"]: row["license"] for row in json.loads(out)["packages"] if row["ecosystem"] == "python"}
        self.assertEqual({key: found[key] for key in ("two-clause", "three-clause", "psf")}, {"two-clause": "BSD-2-Clause", "three-clause": "BSD-3-Clause", "psf": "PSF-2.0"})
        self.assertEqual((code, json.loads(out)["problems"]), (1, ["bsd-without-text 1.0"]))

    def install_with_sbom(self, name: str, components: list[dict[str, object]], binary: str = "x") -> None:
        sbom = json.dumps({"components": components})
        install(self.site, name, "License-Expression: MIT", {
            "INFO/licenses/LICENSE": "MIT text", "INFO/sboms/inner.cdx.json": sbom, f"{name}/_native.pyd": binary,
        })

    def test_crates_inside_a_package_are_listed_with_their_texts(self) -> None:
        known = next(row for row in json.loads(notices.DATA_FILE.read_text(encoding="utf-8"))["packages"] if row["ecosystem"] == "embedded")
        crate = {"name": known["name"], "version": known["version"], "purl": f"pkg:cargo/{known['name']}@{known['version']}"}
        self.install_with_sbom("holder", [crate])
        code, out, _err = self.run_script("--json")
        rows = [row for row in json.loads(out)["packages"] if row["ecosystem"] == "embedded"]
        self.assertEqual((code, [(row["name"], row["version"], row["license"]) for row in rows]), (0, [(known["name"], known["version"], known["license"])]))
        self.assertTrue(rows[0]["license_files"])
        self.assertIn("들어 있는 곳: holder 1.0", self.output.read_text(encoding="utf-8"))

    def test_a_crate_without_license_data_stops_the_release(self) -> None:
        self.install_with_sbom("holder", [{"name": "unheard-of", "version": "9.9.9", "purl": "pkg:cargo/unheard-of@9.9.9"}])
        code, out, _err = self.run_script("--json")
        self.assertEqual((code, json.loads(out)["problems"]), (1, ["unheard-of 9.9.9"]))

    def test_rust_code_without_a_crate_list_stops_the_release(self) -> None:
        install(self.site, "opaque", "License-Expression: MIT", {"INFO/licenses/LICENSE": "MIT text", "opaque.pyd": "/rustc/0123/library"})
        code, out, _err = self.run_script("--json")
        self.assertEqual((code, json.loads(out)["problems"]), (1, ["opaque 1.0"]))

    def test_another_version_of_a_package_with_cpp_libraries_stops_the_release(self) -> None:
        for version, stopped in (("27.0.0", []), ("1.0", ["pyarrow 1.0"])):
            install(self.site, "pyarrow", "License-Expression: Apache-2.0", {"INFO/licenses/LICENSE": "text"}, version)
            _code, out, _err = self.run_script("--json")
            self.assertEqual(json.loads(out)["problems"], stopped)
            shutil.rmtree(self.site / f"pyarrow-{version}.dist-info")

    def test_a_gpl_library_inside_a_package_stops_the_release_unless_the_build_left_it_out(self) -> None:
        gpl = {"name": "libimagequant", "version": "4", "licenses": [{"license": {"id": "GPL-3.0-or-later"}}]}
        self.install_with_sbom("pictures", [gpl])
        self.assertEqual(self.run_script("--json")[0], 0)
        self.install_with_sbom("pictures", [gpl], binary="HAVE_LIBIMAGEQUANT imagequant_version")
        code, out, _err = self.run_script("--json")
        self.assertEqual((code, json.loads(out)["problems"]), (1, ["pictures 1.0"]))
        self.install_with_sbom("pictures", [{**gpl, "name": "another-library"}])
        self.assertEqual(self.run_script("--json")[0], 1)

    def test_the_notice_says_where_the_source_of_an_lgpl_library_is(self) -> None:
        install(self.site, "lgpl-binding", "License-Expression: LGPL-3.0-or-later", {"binding.pyd": "x", "INFO/licenses/COPYING": "LGPL text"})
        self.assertEqual(self.run_script()[0], 0)
        self.assertIn("https://pypi.org/project/lgpl-binding/1.0/#files", self.output.read_text(encoding="utf-8"))

    def test_a_package_without_a_license_file_is_named(self) -> None:
        install(self.site, "textless", "License-Expression: MIT", {})
        code, out, err = self.run_script("--json")
        self.assertEqual((code, json.loads(out)["missing_license_text"]), (0, ["textless 1.0"]))
        self.assertIn("textless 1.0", err)

    def test_an_empty_or_missing_folder_writes_nothing(self) -> None:
        self.assertEqual(self.run_script()[0], 2)
        self.site.rmdir()
        code, _out, err = self.run_script()
        self.assertEqual(code, 2)
        self.assertIn("--site-packages", err)
        self.assertFalse(self.output.exists())

    def test_spdx_operators_decide_what_is_allowed(self) -> None:
        cases = {
            "MIT": True,
            "GPL-3.0-only OR MIT": True,
            "GPL-3.0-only AND MIT": False,
            "MIT OR GPL-2.0-only AND GPL-3.0-only": True,
            "(MIT OR GPL-2.0-only) AND GPL-3.0-only": False,
            "MIT AND (Apache-2.0 OR AGPL-3.0-only)": True,
            "Apache-2.0 WITH LLVM-exception": True,
            "GPL-3.0-only WITH GCC-exception-3.1": False,
            "LGPL-3.0-or-later": False,
            "LicenseRef-Proprietary": False,
        }
        for expression, allowed in cases.items():
            with self.subTest(expression):
                self.assertEqual(notices.allowed_expression(expression), allowed)
        self.assertTrue(notices.allowed_expression("LGPL-3.0-or-later", allow_lgpl=True))
        self.assertFalse(notices.allowed_expression("AGPL-3.0-or-later", allow_lgpl=True))


class BundledLicenseDataTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data = json.loads(notices.DATA_FILE.read_text(encoding="utf-8"))

    def test_every_lock_file_entry_has_license_data(self) -> None:
        missing = [f"{package.ecosystem} {package.name} {package.version}" for package in notices.missing_bundled(self.data)]
        self.assertEqual(missing, [], "run scripts/third-party-notices.py --update-bundled")

    def test_every_bundled_package_is_allowed_and_has_its_text(self) -> None:
        packages = notices.bundled_packages(self.data)
        self.assertEqual([package.name for package in packages if package.problem or not all(text for _name, text in package.texts)], [])
        self.assertIn(notices.RUST_STD, {package.name for package in packages})

    def test_crate_lists_written_by_hand_are_for_the_bundled_versions(self) -> None:
        lock = (ROOT / "scripts" / "windows-bundle" / "requirements-cp312-win_amd64.txt").read_text(encoding="utf-8")
        known = {(package.name, package.version) for package in notices.bundled_packages(self.data) if package.ecosystem == notices.EMBEDDED}
        for (name, version), crates in (*notices.CRATES_WITHOUT_SBOM.items(), *notices.CPP_LIBRARIES.items()):
            self.assertIn(f"{notices.canonicalize_name(name)}=={version} ", lock)
            self.assertLessEqual(set(crates), known)

    def test_a_changed_version_is_reported_as_missing(self) -> None:
        entry = next(entry for entry in self.data["packages"] if entry["name"] == "react")
        entry["version"] = "0.0.0"
        self.assertEqual([package.name for package in notices.missing_bundled(self.data)], ["react"])


if __name__ == "__main__":
    unittest.main()
