from __future__ import annotations

import contextlib
import hashlib
import importlib
import importlib.util
import io
import json
import os
import queue
import socket
import struct
import tempfile
import unittest
import zipfile
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from unittest.mock import patch

from rapidtriage.core.native_engines import ENGINES
from scripts.build_release.windows import REQUIRED_ZIP_ENTRIES

REPO_ROOT = Path(__file__).resolve().parent.parent


def load(path: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(Path(path).stem.replace("-", "_"), REPO_ROOT / path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load("scripts/build-windows-bundle.py")
launcher = load("scripts/windows-bundle/launcher.py")
release = load("scripts/build-release.py")
evidence = load("scripts/verify-release-evidence.py")


def pe_importing(dll: str) -> bytes:
    """The parts of a 64-bit PE file the import-table reader uses: one section, one imported DLL."""
    image = bytearray(0x400)
    struct.pack_into("<I", image, 0x3C, 0x40)
    struct.pack_into("<H12xH", image, 0x46, 1, 240)
    struct.pack_into("<I", image, 0x58 + 112 + 8, 0x1000)
    struct.pack_into("<4I", image, 0x58 + 240 + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", image, 0x200 + 12, 0x1100)
    image[0x300 : 0x300 + len(dll) + 1] = dll.encode("ascii") + b"\0"
    return bytes(image)


class TemporaryFolderTestCase(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)


class BundleBuilderTests(TemporaryFolderTestCase):
    def wheel(self, name: str, members: list[str]) -> Path:
        path = self.root / name
        with zipfile.ZipFile(path, "w") as archive:
            for member in members:
                archive.writestr(member, member)
        return path

    def distribution(self, name: str, version: str, *requires: str) -> None:
        folder = self.root / f"{name}-{version}.dist-info"
        folder.mkdir()
        lines = ["Metadata-Version: 2.1", f"Name: {name}", f"Version: {version}", *(f"Requires-Dist: {r}" for r in requires)]
        (folder / "METADATA").write_text("\n".join(lines) + "\n", encoding="utf-8")

    def test_the_lock_file_covers_pyproject(self) -> None:
        lock = builder.read_lock(builder.LOCK_FILE.read_text(encoding="utf-8"))
        self.assertEqual(builder.lock_problems(lock), [])

    def test_a_requirement_missing_from_the_lock_is_named(self) -> None:
        lock = builder.read_lock(builder.LOCK_FILE.read_text(encoding="utf-8"))
        del lock["pillow"]
        lock["openpyxl"] = ("2.0", lock["openpyxl"][1])
        problems = " ".join(builder.lock_problems(lock))
        self.assertIn("Pillow is missing", problems)
        self.assertIn("openpyxl 2.0", problems)

    def test_only_a_wheel_for_the_bundled_python_with_every_engine_is_accepted(self) -> None:
        engines = sorted({f"rapidtriage/native/{engine.module}.cp312-win_amd64.pyd" for engine in ENGINES})
        accepted = self.wheel("rapidtriage-1.2.3-cp312-cp312-win_amd64.whl", engines)
        self.assertEqual(builder.check_project_wheel(accepted), "1.2.3")
        for name, members, reason in (
            ("rapidtriage-1.2.3-cp311-cp311-win_amd64.whl", engines, "py3.12"),
            ("rapidtriage-1.2.3-py3-none-any.whl", engines, "py3.12"),
            ("rapidtriage-1.2.4-cp312-cp312-win_amd64.whl", engines[1:], Path(engines[0]).name),
        ):
            with self.subTest(name), self.assertRaisesRegex(builder.BundleError, reason):
                builder.check_project_wheel(self.wheel(name, members))

    def test_wheel_members_stay_inside_site_packages(self) -> None:
        self.assertEqual(builder.wheel_target("pkg-1.data/platlib/pkg/a.pyd"), "pkg/a.pyd")
        self.assertIsNone(builder.wheel_target("pkg-1.data/scripts/pkg.exe"))
        self.assertIsNone(builder.wheel_target("pyarrow/include/arrow/api.h"))
        for name in ("arrow_s3.dll", "_gcsfs.cp312-win_amd64.pyd", "arrow_python_flight.dll"):
            self.assertIsNone(builder.wheel_target(f"pyarrow/{name}"))
        for name in ("arrow.dll", "arrow_dataset.dll", "_fs.cp312-win_amd64.pyd", "parquet.dll"):
            self.assertEqual(builder.wheel_target(f"pyarrow/{name}"), f"pyarrow/{name}")
        for name in ("../evil.py", "/evil.py", "C:/evil.py", "pkg\\..\\..\\evil.py", "pkg/../../evil.py"):
            with self.subTest(name), self.assertRaises(builder.BundleError):
                builder.wheel_target(name)

    def test_two_wheels_may_not_ship_the_same_file(self) -> None:
        site_packages = self.root / "site-packages"
        builder.unpack_wheel(self.wheel("one.whl", ["shared.py"]), site_packages)
        with self.assertRaisesRegex(builder.BundleError, "shared.py"):
            builder.unpack_wheel(self.wheel("two.whl", ["shared.py"]), site_packages)

    def test_an_unmet_requirement_of_a_dependency_is_found_through_its_extra(self) -> None:
        self.distribution("rapidtriage", "1", "server[fast]>=2", "elsewhere; sys_platform == 'linux'")
        self.distribution("server", "2.1", "loop>=3; extra == 'fast'", "unused; extra == 'slow'")
        (problem,) = builder.closure_problems(self.root)
        self.assertIn("loop is missing", problem)
        self.distribution("loop", "3.0")
        # WHY: the folder listing is kept until the folder's timestamp changes, which two writes in one clock tick do not do.
        importlib.invalidate_caches()
        self.assertEqual(builder.closure_problems(self.root), [])

    def test_a_library_needing_the_visual_cpp_redistributable_is_refused(self) -> None:
        (self.root / "engine.pyd").write_bytes(pe_importing("MSVCP140.dll"))
        (self.root / "plain.pyd").write_bytes(pe_importing("KERNEL32.dll"))
        self.assertEqual(builder.missing_vc_runtime(self.root), ["engine.pyd needs msvcp140.dll"])
        (self.root / "msvcp140.dll").write_bytes(pe_importing("KERNEL32.dll"))
        self.assertEqual(builder.missing_vc_runtime(self.root), [])

    def test_a_download_that_is_not_the_pinned_file_is_deleted_and_refused(self) -> None:
        source = self.root / "server" / "python.zip"
        source.parent.mkdir()
        source.write_bytes(b"replaced")
        with self.assertRaisesRegex(builder.BundleError, "Do not use this download"):
            builder.fetch(source.as_uri(), hashlib.sha256(b"original").hexdigest(), self.root)
        self.assertFalse((self.root / "python.zip").exists())
        source.write_bytes(b"original")
        self.assertEqual(builder.fetch(source.as_uri(), hashlib.sha256(b"original").hexdigest(), self.root).read_bytes(), b"original")

    def test_a_file_that_names_the_computer_it_was_built_on_is_found(self) -> None:
        engines = self.root / "app" / "site-packages" / "rapidtriage" / "native"
        engines.mkdir(parents=True)
        home = str(Path.home())
        for name, text in (("a.pyd", home.upper()), ("b.pyd", home.replace("\\", "/") + "/x"), ("c.pyd", "cargo/registry")):
            (engines / name).write_bytes(b"\0" + text.encode() + b"\0")
        (self.root / "manual.md").write_text(home, encoding="utf-8")
        (self.root / "url.json").write_text(json.dumps(str(REPO_ROOT / "build")), encoding="utf-8")
        found = [Path(name).name for name in builder.files_naming_this_computer(self.root)]
        self.assertEqual(found, ["a.pyd", "b.pyd", "url.json"])

    def test_engines_of_another_commit_are_refused(self) -> None:
        current = builder.crate_source_digest("rapidcore")
        statuses = [
            {"engine": "evtx", "crate": "rapidcore", "loaded": True, "source_digest": current, "fallback_reason": "", "build_commit": "new"},
            {"engine": "ntfs", "crate": "rapid-ntfs", "loaded": True, "source_digest": current, "fallback_reason": "", "build_commit": "new"},
            {"engine": "collect", "crate": "rapid-collect", "loaded": False, "source_digest": None, "fallback_reason": "ABI", "build_commit": None},
        ]
        self.assertEqual([line.split(":")[0] for line in builder.engine_problems(statuses, "new")], ["collect", "ntfs"])
        statuses[0]["build_commit"] = "old"
        self.assertIn("evtx: names commit old, this checkout is new", " ".join(builder.engine_problems(statuses, "new")))

    def test_the_same_folder_gives_the_same_zip(self) -> None:
        source = self.root / "RapidTriage-1"
        source.mkdir()
        (source / "a.txt").write_text("a", encoding="utf-8")
        digests = []
        for number in (1, 2):
            os.utime(source / "a.txt", (number * 10**9, number * 10**9))
            target = self.root / f"{number}.zip"
            builder.write_zip(source, target, (2026, 1, 1, 0, 0, 0))
            digests.append(builder.sha256_file(target))
        self.assertEqual(digests[0], digests[1])

    @unittest.skipUnless(os.name == "nt", "the build runs on Windows only")
    def test_no_bundle_is_built_without_the_licence_notices(self) -> None:
        errors = io.StringIO()
        with (
            patch.object(builder, "NOTICES_SCRIPT", builder.REPO_ROOT / "scripts" / "absent.py"),
            contextlib.redirect_stderr(errors),
        ):
            code = builder.main(["--wheel", "any.whl", "--work-dir", str(self.root), "--output-dir", str(self.root)])
        self.assertEqual(code, 1)
        self.assertIn("scripts/absent.py is missing", errors.getvalue())
        self.assertEqual(list(self.root.iterdir()), [])


class ReleaseWithBundleTests(TemporaryFolderTestCase):
    def bundle(self, entries: list[str]) -> Path:
        path = self.root / "rapidtriage-1.2.3-windows-x64.zip"
        with zipfile.ZipFile(path, "w") as archive:
            for entry in entries:
                archive.writestr(f"RapidTriage-1.2.3/{entry}", "")
        return path

    def test_the_release_check_wants_a_bundle_that_holds_the_program(self) -> None:
        check = evidence.check_windows_bundle
        self.assertEqual(check(self.root, required=False)["status"], "skip")
        self.assertEqual(check(self.root, required=True)["status"], "fail")
        complete = REQUIRED_ZIP_ENTRIES
        self.bundle(complete)
        self.assertEqual(check(self.root, required=True)["status"], "pass")
        self.bundle([entry for entry in complete if entry != "app/python/python.exe"])
        result = check(self.root, required=False)
        self.assertEqual(result["status"], "fail")
        self.assertIn("app/python/python.exe", result["detail"])

    def test_build_release_takes_only_a_bundle_built_by_the_bundle_script(self) -> None:
        other = self.root / "rapidtriage-portable.zip"
        other.write_bytes(b"")
        with contextlib.redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit):
            release.main(["--skip-build", "--output-dir", str(self.root / "release"), "--windows-bundle", str(other)])
        self.assertIn("--windows-bundle is not a ZIP built by", errors.getvalue())
        self.assertFalse((self.root / "release").exists())


class BundleLauncherTests(TemporaryFolderTestCase):
    def test_a_lock_device_error_or_missing_port_does_not_advertise_a_console(self) -> None:
        failure = OSError(5, "장치 I/O 오류")
        failure.winerror = 1117
        unsupported = OSError("unsupported")
        unsupported.winerror = 50
        with patch.object(os, "O_BINARY", getattr(os, "O_BINARY", 0), create=True), patch.object(launcher, "msvcrt") as crt:
            for problem, detail in ((failure, "장치 I/O 오류"), (PermissionError(13, "busy"), "포트 번호"), (unsupported, "잠금 미지원")):
                crt.locking.side_effect = problem
                code, errors = self.run_launcher("start", "--no-browser")
                self.assertEqual(code, 1)
                self.assertIn(detail, errors)
                self.assertNotIn("http://", errors)
                self.assertNotIn("이미 실행 중", errors)

    def test_missing_and_altered_files_are_listed(self) -> None:
        lines = []
        for name in ("정상.txt", "altered.txt", "missing.txt"):
            lines.append(f"{hashlib.sha256(name.encode()).hexdigest()}  {name}\n")
            (self.root / name).write_bytes(name.encode())
        (self.root / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")
        self.assertEqual(launcher.damaged_files(self.root), (3, []))
        (self.root / "altered.txt").write_bytes(b"other")
        (self.root / "missing.txt").unlink()
        count, damaged = launcher.damaged_files(self.root)
        self.assertEqual(count, 3)
        self.assertEqual(damaged, ["altered.txt (내용이 다름)", "missing.txt (없음)"])

    def run_launcher(self, *args: str, app: Callable[[list[str]], int] = lambda argv: 0) -> tuple[int, str]:
        """The exit code and error output of the launcher, with ``app`` in place of the program."""
        errors, output = (io.TextIOWrapper(io.BytesIO(), encoding="utf-8") for _ in range(2))
        previous = os.getcwd()
        try:
            with (
                patch("rapidtriage.core.doctor.default_app_data_dir", return_value=self.root / "data"),
                patch("rapidtriage.cli.app_main", side_effect=app),
                patch.dict(os.environ),
                contextlib.redirect_stdout(output),
                contextlib.redirect_stderr(errors),
            ):
                code = launcher.main(list(args))
        finally:
            os.chdir(previous)
        errors.seek(0)
        return code, errors.read()

    @unittest.skipUnless(os.name == "nt", "the bundle launcher runs on Windows only")
    def test_a_busy_port_is_skipped_unless_it_was_asked_for(self) -> None:
        calls: list[list[str]] = []
        with socket.socket() as busy:
            busy.bind((launcher.HOST, 0))
            busy.listen()
            port = busy.getsockname()[1]
            code, errors = self.run_launcher("start", "--port", str(port), app=lambda argv: calls.append(argv) or 0)
            self.assertEqual((code, calls), (1, []))
            self.assertIn(f"포트 {port}번이 사용 중", errors)
            self.assertIn("[조치]", errors)
            with patch.object(launcher, "DEFAULT_PORT", port):
                code, errors = self.run_launcher("start", app=lambda argv: calls.append(argv) or 0)
        self.assertEqual((code, errors), (0, ""))
        self.assertGreater(int(calls[0][-1]), port)

    def test_the_installer_waits_for_the_mutex_the_launcher_holds(self) -> None:
        script = (REPO_ROOT / "scripts" / "windows-bundle" / "installer.iss").read_text(encoding="utf-8")
        self.assertIn(f"\nAppMutex={launcher.CONSOLE_MUTEX}\n", script)

    @unittest.skipUnless(os.name == "nt", "the bundle launcher runs on Windows only")
    def test_a_second_start_names_the_running_console(self) -> None:
        second: list[tuple[int, str]] = []
        ports: list[str] = []

        def app(argv: list[str]) -> int:
            ports.append(argv[-1])
            second.append(self.run_launcher("start", "--no-browser"))
            return 0

        self.assertEqual(self.run_launcher("start", app=app)[0], 0)
        ((code, errors),) = second
        self.assertEqual(code, 1)
        self.assertIn(f"이미 실행 중입니다(http://127.0.0.1:{ports[0]}/)", errors)
        self.assertEqual(self.run_launcher("start")[0], 0)

    @unittest.skipUnless(os.name == "nt", "the bundle launcher runs on Windows only")
    def test_a_second_start_opens_the_running_console_and_leaves_no_token_behind(self) -> None:
        opened: queue.Queue[str] = queue.Queue()
        seen: list[object] = []

        def app(argv: list[str]) -> int:
            os.environ["RAPIDTRIAGE_AUTH_TOKEN"] = "synthetic-token"
            with socket.create_server((launcher.HOST, int(argv[-1]))):
                seen.append(self.run_launcher("start"))
                seen.append(opened.get(timeout=30))
            seen.append(argv[-1])
            return 0

        with patch.dict(os.environ), patch.object(launcher.webbrowser, "open", side_effect=opened.put):
            os.environ.pop("RAPIDTRIAGE_NO_BROWSER", None)
            self.assertEqual(self.run_launcher("start", app=app)[0], 0)
        self.assertEqual(seen, [(0, ""), f"http://127.0.0.1:{seen[2]}/#token=synthetic-token", seen[2]])
        for path in (self.root / "data").rglob("*"):
            self.assertNotIn(b"synthetic-token", path.read_bytes())

    @unittest.skipUnless(os.name == "nt", "the bundle launcher runs on Windows only")
    def test_a_failure_of_the_program_keeps_its_code_and_says_what_to_do(self) -> None:
        def refused(argv: list[str]) -> int:
            raise SystemExit(3)

        def broken(argv: list[str]) -> int:
            raise RuntimeError("원인")

        code, errors = self.run_launcher("start", app=refused)
        self.assertEqual(code, 3)
        self.assertIn("check-rapidtriage.bat", errors)
        code, errors = self.run_launcher("start", app=broken)
        self.assertEqual(code, 1)
        self.assertIn("예상하지 못한 오류로 끝났습니다: 원인", errors)

    def test_an_empty_or_cut_off_file_list_does_not_pass_the_check(self) -> None:
        (self.root / "안내.txt").write_bytes(b"v1")
        line = f"{hashlib.sha256(b'v1').hexdigest()}  안내.txt\n"
        with patch.object(launcher, "BUNDLE_ROOT", self.root):
            for text, expected in ((line, 0), ("", 1), ("\n", 1), (line + line[:30], 1)):
                with self.subTest(text=text):
                    (self.root / "SHA256SUMS").write_text(text, encoding="utf-8")
                    code, errors = self.run_launcher("check")
                    self.assertEqual(code, expected)
                    self.assertEqual("SHA256SUMS가 비었거나 손상" in errors, bool(expected))


if __name__ == "__main__":
    unittest.main()
