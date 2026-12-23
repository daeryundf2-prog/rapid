"""Input handling: lookups, paths, links, databases, archives and property lists of a source stay within set bounds."""

from __future__ import annotations

import contextlib
import functools
import hashlib
import io
import json
import ntpath
import os
import plistlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import tracemalloc
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest import mock

import dashcam_tools
from rapidtriage.artifacts import ai_agent_cataly
from rapidtriage.artifacts.android.apk_archive import parse_apk_zip
from rapidtriage.artifacts.email.sources import emlx_trailer_metadata
from rapidtriage.artifacts.email_clients.readers import _walk
from rapidtriage.artifacts.generic.zip_document import zip_document_profile
from rapidtriage.artifacts.macos import list_strings, parse_launch_agent_plist
from rapidtriage.artifacts.mobile.ios.backup import sanitize_ios_plist
from rapidtriage.artifacts.windows.messenger.files import _walk_files
from rapidtriage.artifacts.windows.system.webshell import resolve_iis_physical_path
from rapidtriage.core import e01_lazy
from rapidtriage.core.app_data_coverage import scan_unclaimed_app_data
from rapidtriage.core.artifacts import run_artifact_collection
from rapidtriage.core.case_db.database import CaseDatabase
from rapidtriage.core.case_db.schema import assert_supported_existing_schema_version
from rapidtriage.core.cross_case import _open_readonly
from rapidtriage.core.doc_text.hwp import extract_hwpx_text
from rapidtriage.core.doc_text.inflate import TextTooLarge
from rapidtriage.core.files import guarded_evidence_root
from rapidtriage.core.large_case_readiness.case_db_profile import profile_case_db
from rapidtriage.core.rules.text_extract import extract_text_for_rule_matching
from rapidtriage.core.sqlite_snapshot import open_sqlite_snapshot

REPO_ROOT = Path(__file__).resolve().parents[1]


class LookupTests(unittest.TestCase):
    """Programs and modules are found the same way from every working folder."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)

    def run_python(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        environment = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
        return subprocess.run(
            [sys.executable, *arguments], cwd=self.folder, env=environment, capture_output=True, text=True, timeout=120
        )

    def test_module_lookup(self) -> None:
        """Python documentation, ``sys.path``."""
        for name in ("csv", "sqlite3", "yaml"):
            (self.folder / f"{name}.py").write_text("raise SystemExit('local module')\n", encoding="utf-8")
        result = self.run_python("-m", "rapidtriage", "--help")
        self.assertNotIn("local module", result.stderr)
        self.assertEqual(result.returncode, 0, result.stderr[-500:])

    @unittest.skipUnless(hasattr(sys.flags, "safe_path"), "Python 3.11")
    def test_module_lookup_with_a_safe_path(self) -> None:
        """Python documentation, ``-P``: the first entry is then the standard library."""
        code = "import sys; before = list(sys.path); sys.argv[0] = '-m'; import rapidtriage; print(before == sys.path)"
        self.assertEqual(self.run_python("-P", "-c", code).stdout.strip(), "True")

    @unittest.skipUnless(os.name == "nt", "Windows lookup rules")
    def test_program_and_library_lookup(self) -> None:
        """Microsoft Learn: NeedCurrentDirectoryForExePathW, SetDllDirectoryW."""
        system = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        shutil.copy(system / "cmd.exe", self.folder / "rtprobe.exe")
        shutil.copy(system / "version.dll", self.folder / "rtprobe.dll")
        for name in ("", "relative", "tools"):
            (self.folder / name).mkdir(exist_ok=True)
            (self.folder / name / "fls.cmd").write_text("@echo local\n", encoding="ascii")
        result = self.run_python(
            "-c",
            "import ctypes, rapidtriage, shutil, subprocess\n"
            "print(shutil.which('rtprobe'), shutil.which('fls', path='relative;.'), bool(shutil.which('cmd')))\n"
            "import os; tools = os.path.abspath('tools')\n"
            "print(all(shutil.which('fls', path=p + tools) == os.path.join(tools, 'fls.CMD') for p in ('.;', ';', 'relative;')))\n"
            "print(bool(ctypes.windll.kernel32.LoadLibraryW('rtprobe.dll')))\n"
            "try: subprocess.run(['rtprobe', '/c', 'echo local'])\n"
            "except FileNotFoundError: print('not found')\n",
        )
        self.assertEqual(result.stdout.split(), ["None", "None", "True", "True", "False", "not", "found"], result.stderr[-500:])

    @unittest.skipUnless(sys.version_info >= (3, 11), "worker processes need Python 3.11")
    def test_worker_processes(self) -> None:
        """Python documentation, multiprocessing "Contexts and start methods" and ``-P``."""
        for name in ("multiprocessing", "rapidtriage"):
            (self.folder / name).mkdir()
            (self.folder / name / "__init__.py").write_text("open('imported', 'w').close()\n", encoding="utf-8")
        script = self.folder / "tool" / "pool.py"
        script.parent.mkdir()
        script.write_text(
            "from concurrent.futures import ProcessPoolExecutor\n"
            "from rapidtriage.core.run.artifact_processes import worker_context\n"
            "if __name__ == '__main__':\n"
            "    with ProcessPoolExecutor(1, mp_context=worker_context()) as pool:\n"
            "        print(pool.submit(len, 'abc').result())\n",
            encoding="utf-8",
        )
        result = self.run_python(str(script))
        self.assertEqual(result.stdout.strip(), "3", result.stderr[-500:])
        self.assertFalse((self.folder / "imported").exists())

    def test_tree_server_process(self) -> None:
        (self.folder / "stage").mkdir()
        with mock.patch("rapidtriage.core.e01_lazy.subprocess.Popen") as started:
            e01_lazy._launch(self.folder / "stage" / ".." / "tree")
        command, options = started.call_args.args[0], started.call_args.kwargs
        self.assertEqual((Path(options["cwd"]), Path(command[-1])), (REPO_ROOT, self.folder / "tree"))

    @unittest.skipUnless(sys.version_info >= (3, 11), "-P")
    def test_dashcam_commands(self) -> None:
        (self.folder / "dashcam_tools").mkdir()
        (self.folder / "dashcam_tools" / "__init__.py").write_text("raise SystemExit('local module')\n", encoding="utf-8")
        result = subprocess.run(
            [*dashcam_tools.module_command("rename"), "--help"], cwd=self.folder, env=dashcam_tools.module_environment(),
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr[-500:])

    @unittest.skipUnless(os.name == "nt", "batch files")
    def test_launcher_files(self) -> None:
        """Microsoft Learn, NeedCurrentDirectoryForExePathW."""
        (self.folder / "scripts").mkdir()
        (self.folder / "where.bat").write_text("@echo local\n", encoding="ascii")
        (self.folder / "powershell.bat").write_text("@echo local\n", encoding="ascii")
        for name in ("start-rapidtriage", "smoke-test-rapidtriage"):
            with self.subTest(name):
                launcher = self.folder / "scripts" / f"{name}.bat"
                shutil.copy(REPO_ROOT / "scripts" / "windows" / launcher.name, launcher)
                launcher.with_suffix(".ps1").write_text("Write-Output started\n", encoding="ascii")
                shell = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "cmd.exe")
                result = subprocess.run([shell, "/d", "/c", str(launcher)], cwd=self.folder, capture_output=True, text=True, timeout=120)
                self.assertEqual(result.stdout.split(), ["started"], result.stderr[-500:])


@unittest.skipUnless(os.name == "nt", "NTFS junctions")
class LinkTests(unittest.TestCase):
    """docs/rapidtriage-known-limitations.md: links that leave the run root are not followed."""

    def test_collectors(self) -> None:
        import _winapi

        history = "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
        with tempfile.TemporaryDirectory() as name:
            outside, root = Path(name) / "outside", Path(name) / "root"
            for home in (outside / "Users/other", root / "Users/kim"):
                (home / history).parent.mkdir(parents=True)
                (home / history).write_text("Get-Date\n", encoding="utf-8")
            _winapi.CreateJunction(str(outside / "Users/other"), str(root / "Users/other"))
            _winapi.CreateJunction(str(root / "Users/kim"), str(root / "Users/alias"))
            records = Path(name) / "rows.jsonl"
            for options in ({}, {"records_path": records}):
                with self.subTest(streamed=bool(options)):
                    payload = run_artifact_collection(root, kind="windows-execution", **options)
                    lines = records.read_text(encoding="utf-8").splitlines() if options else []
                    rows = [json.loads(line) for line in lines] or payload["artifacts"]
                    users = {row["details"]["user"] for row in rows if "history" in row["artifact_type"]}
                    self.assertEqual(users, {"kim", "alias"})

    def test_folder_walks(self) -> None:
        import _winapi

        with tempfile.TemporaryDirectory() as name:
            outside, root = Path(name) / "outside", Path(name) / "root"
            local = root / "Users/kim/AppData/Local"
            for folder in (outside / "Other", local / "Vendor", root / "moved"):
                folder.mkdir(parents=True)
                (folder / "store.db").write_bytes(b"x")
            _winapi.CreateJunction(str(outside), str(local / "Application Data"))
            _winapi.CreateJunction(str(root / "moved"), str(local / "Vendor/inside"))
            for walk in (_walk, _walk_files):
                with self.subTest(walk=walk.__name__):
                    found = {path.relative_to(root).as_posix() for path in walk(guarded_evidence_root(root) / "Users", 100)}
                    self.assertIn("Users/kim/AppData/Local/Vendor/store.db", found)
                    self.assertFalse([path for path in found if "Application Data" in path])
            self.assertEqual(scan_unclaimed_app_data(root), {"Vendor": 1})


UNC_FORMS = (r"\\rt-host\share\Users\kim\a.txt", "//rt-host/share/a.txt", r"\\?\UNC\rt-host\share\a.txt", r"\\.\pipe\rt-host")


@unittest.skipUnless(os.name == "nt", "UNC paths")
class PathTextTests(unittest.TestCase):
    """Paths in rows of a source are compared by their spelling; only the roots of the run are opened."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.opened: list[str] = []
        self.reachable = False
        for owner, name in ((ntpath, "_getfinalpathname"), (os, "stat"), (os, "lstat"), (os, "open"), (io, "open")):
            original = getattr(owner, name)
            patcher = mock.patch.object(owner, name, functools.partial(self.watch, original))
            patcher.start()
            self.addCleanup(patcher.stop)

    def watch(self, original, path, *args, **kwargs):
        text = "" if isinstance(path, int) else os.fsdecode(path).lower().replace("/", "\\")
        if text.startswith("\\\\") and "rt-host" in text:
            self.opened.append(os.fsdecode(path))
            if self.reachable:
                return path
            raise FileNotFoundError(2, "no such host", os.fsdecode(path))
        return original(path, *args, **kwargs)

    def test_source_lookup(self) -> None:
        from rapidtriage.core.source_paths import (
            candidate_source_paths,
            resolve_source_path_in_roots,
            source_path_resolution_diagnostics,
        )

        copy = self.root / "Users" / "kim" / "a.txt"
        copy.parent.mkdir(parents=True)
        copy.write_text("x", encoding="utf-8")
        for text in UNC_FORMS:
            with self.subTest(text):
                for candidate in candidate_source_paths(text, [self.root]):
                    self.assertTrue(candidate.is_relative_to(self.root), candidate)
                resolve_source_path_in_roots(text, [self.root])
                source_path_resolution_diagnostics(text, [self.root])
        self.assertEqual(self.opened, [])
        self.assertEqual(resolve_source_path_in_roots(UNC_FORMS[0], [self.root]), copy)

    def test_source_lookup_on_a_run_root(self) -> None:
        """Sources may lie on a file server."""
        from rapidtriage.core.source_paths import candidate_source_paths

        self.reachable = True
        candidates = candidate_source_paths(r"\\rt-host\share\case\a.txt", [Path(r"\\RT-HOST\share\case")])
        self.assertIn(Path(r"\\rt-host\share\case\a.txt"), candidates)

    def test_case_database_import(self) -> None:
        database = CaseDatabase(self.root / "case.sqlite")
        for text in UNC_FORMS:
            self.assertIsNone(database._file_id_for(text))
        self.assertEqual(self.opened, [])

    def test_file_extraction(self) -> None:
        from fastapi import HTTPException

        from rapidtriage.api.app.models import RunExtractRequest
        from rapidtriage.api.app.routes_runs.extract import _extract_items

        for text in UNC_FORMS:
            with self.subTest(text), self.assertRaises(HTTPException) as refused:
                _extract_items(RunExtractRequest(rows=[{"path": text}]), [self.root])
            self.assertEqual(refused.exception.status_code, 403)
        self.assertEqual(self.opened, [])

    def test_site_folders(self) -> None:
        """IIS configuration reference, ``virtualDirectory``: ``physicalPath`` may be local, relative or a share."""
        for text, expected in (
            (r"\\server\share", None), ("//server/share", None), ("/srv/web", self.root / "srv" / "web"),
            (r"%windir%\Web", self.root / "Windows" / "Web"), (r"D:\web", self.root / "web"),
        ):
            with self.subTest(text):
                self.assertEqual(resolve_iis_physical_path(self.root, text), expected)

    def test_extension_locale(self) -> None:
        """Chrome for Developers, "chrome.i18n": default_locale names a folder below ``_locales``."""
        from rapidtriage.artifacts.windows.browser.chromium_profile import (
            resolve_extension_message,
        )

        extension = self.root / "extension"
        outside = self.root / "other"
        for folder, message in ((outside, "outside"), (extension / "_locales/pt_BR", "inside")):
            folder.mkdir(parents=True)
            (folder / "messages.json").write_text(json.dumps({"n": {"message": message}}), encoding="utf-8")
        found = [resolve_extension_message("__MSG_n__", extension, name) for name in ("pt_BR", "../../other", str(outside), r"\\rt-host\share")]
        self.assertEqual(found, ["inside", "__MSG_n__", "__MSG_n__", "__MSG_n__"])
        self.assertEqual(self.opened, [])


class LimitTests(unittest.TestCase):
    """Reading one source file takes a bounded amount of time and memory."""

    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_database_views(self) -> None:
        """SQLite documentation: "The WITH Clause", sqlite3_set_authorizer."""
        path = self.root / "History"
        with contextlib.closing(sqlite3.connect(path)) as connection:
            connection.executescript(
                "CREATE TABLE visits(id INTEGER); INSERT INTO visits VALUES (7);"
                "CREATE VIEW urls AS WITH RECURSIVE r(id) AS (SELECT 1 UNION ALL SELECT id + 1 FROM r) SELECT max(id) AS id FROM r;"
            )
        with open_sqlite_snapshot(path) as connection:
            timer = threading.Timer(5, connection.interrupt)
            timer.start()
            self.addCleanup(timer.cancel)
            with self.assertRaisesRegex(sqlite3.DatabaseError, "not authorized"):
                connection.execute("SELECT id FROM urls").fetchall()
            self.assertEqual(connection.execute("SELECT id FROM visits").fetchone()[0], 7)

    def write_zip(self, name: str, member: str, others: dict[str, bytes]) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
            for other, data in others.items():
                archive.writestr(other, data)
            with archive.open(member, "w") as handle:
                for _ in range(80):
                    handle.write(bytes(1024 * 1024))
        return path

    def measure(self, call):
        tracemalloc.start()
        try:
            result = call()
            return result, tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

    def test_document_parts(self) -> None:
        """APPNOTE.TXT 4.4.9 (uncompressed size)."""
        part = self.write_zip("a.odt", "meta.xml", {"mimetype": b"application/vnd.oasis.opendocument.text"})
        profile, peak = self.measure(lambda: zip_document_profile(part, ".odt"))
        self.assertLess(peak, 8 << 20)
        self.assertEqual((profile["analysis_status"], profile["properties"]), ("parsed", {}))

        apk = self.write_zip("a.apk", "lib/arm64-v8a/libx.so", {"classes.dex": b"dex\n035\0 http://host.example/x"})
        with zipfile.ZipFile(apk) as archive:
            parsed, peak = self.measure(lambda: parse_apk_zip(archive))
        self.assertLess(peak, 16 << 20)
        digests = {row["entry"]: (row["size"], row["sha256"]) for row in parsed["entry_hashes"]}
        self.assertEqual(digests["lib/arm64-v8a/libx.so"], (80 << 20, hashlib.sha256(bytes(80 << 20)).hexdigest()))
        manifest = self.write_zip("b.apk", "AndroidManifest.xml", {})
        with zipfile.ZipFile(manifest) as archive:
            self.assertEqual(parse_apk_zip(archive)["manifest_format"], "unreadable")

        docx = self.write_zip("a.docx", "word/document.xml", {})
        self.assertLess(self.measure(lambda: extract_text_for_rule_matching(docx))[1], 8 << 20)
        hwpx = self.write_zip("a.hwpx", "Preview/PrvText.txt", {"mimetype": b"application/hwp+zip"})
        with self.assertRaises(TextTooLarge):
            extract_hwpx_text(hwpx)

        stream = zlib.compress(bytes(8 << 20) + b"(late)")
        pdf = self.root / "a.pdf"
        pdf.write_bytes(b"%PDF-1.4\n" + b"1 0 obj\nstream\n" + zlib.compress(b"(first)") + b"\nendstream\n"
                        + (b"stream\n" + stream + b"\nendstream\n") * 20)
        with mock.patch("rapidtriage.core.rules.text_extract.PDF_INFLATED_TOTAL_BYTES", 1 << 20):
            text, peak = self.measure(lambda: extract_text_for_rule_matching(pdf))
        self.assertIn("first", text[0])
        self.assertNotIn("late", text[0])
        self.assertLess(peak, 8 << 20)

    def test_property_lists(self) -> None:
        """Apple CFBinaryPList.c, launchd.plist(5): one text is expected for each of these keys."""
        nested: list[object] = ["x"]
        for _ in range(22):
            nested = [nested, nested]
        document = {"Device Name": nested, "ProgramArguments": ["/bin/sh", nested], "RunAtLoad": nested, "Product Type": "iPhone15,2"}
        data = plistlib.dumps(document, fmt=plistlib.FMT_BINARY)
        loaded = parse_launch_agent_plist(data)
        source = mock.Mock()
        with mock.patch.object(ai_agent_cataly, "listed", side_effect=lambda row, *_: row):
            list(ai_agent_cataly.service(source, loaded))
        self.assertEqual(source.row.call_args.kwargs["run_at_load"], "")
        self.assertEqual(list_strings(loaded["ProgramArguments"]), ["/bin/sh"])
        ios = sanitize_ios_plist(loaded)
        self.assertEqual((ios["device_name"], ios["product_type"]), ("", "iPhone15,2"))
        self.assertEqual(emlx_trailer_metadata(data), {"trailer_format": "unparsed"})
        self.assertEqual(emlx_trailer_metadata(plistlib.dumps({"flags": [1, 2]}))["trailer_metadata"], {"flags": [1, 2]})


class CaseFolderNameTests(unittest.TestCase):
    def test_case_folder_name(self) -> None:
        """SQLite documentation, "Uniform Resource Identifiers"."""
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name).resolve() / "case #1 100%41"
            folder.mkdir()
            path = folder / "case.db"
            CaseDatabase(path).initialize()
            self.assertGreater(profile_case_db(path)["table_count"], 0)
            with contextlib.closing(sqlite3.connect(path)) as connection:
                connection.execute("UPDATE schema_info SET value = '99999' WHERE key = 'schema_version'")
                connection.commit()
            with self.assertRaisesRegex(Exception, "99999"):
                assert_supported_existing_schema_version(path)
            with self.assertRaisesRegex(Exception, "99999"):
                _open_readonly(path)
            plan = folder / "plan.db"
            e01_lazy.write_plan(plan, [(0, None, "", "", 1, "", 0, None, None), (1, 0, "a", "A", 0, "a", 3, None, None)], {"k": 1})
            self.assertEqual(e01_lazy.read_plan_meta(plan), {"k": 1})
            tree = e01_lazy.PlanTree(plan, lambda: None)
            self.assertEqual(tree._by_name[(0, "A")].size, 3)
            self.assertEqual(sorted(item.name for item in folder.parent.iterdir()), [folder.name])


if __name__ == "__main__":
    unittest.main()
