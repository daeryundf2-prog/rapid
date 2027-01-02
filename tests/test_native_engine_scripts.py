"""Install and build scripts of the Rust engines, and the wheel's macOS platform tag.

- scripts/install-native-engines.py runs cargo whenever it is available, also when every engine
  loads already (a loading build may be stale; cargo rebuilds only what changed);
- scripts/build-native-accel.py builds the committed Cargo.lock (``--locked``) and compiles the
  crate's source digest into the module;
- hatch_build.py tags a macOS wheel for the deployment target, not the build machine's OS.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import sysconfig
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path
from types import ModuleType

from rapidtriage.core import native_engines

REPO_ROOT = Path(__file__).resolve().parents[1]


def load_script(relative: str, name: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_hatch_build() -> ModuleType:
    """hatch_build.py with a stand-in hatchling base class (hatchling is a build-time dependency)."""
    stub = types.ModuleType("hatchling.builders.hooks.plugin.interface")
    stub.BuildHookInterface = type("BuildHookInterface", (), {})  # type: ignore[attr-defined]
    names = ("hatchling", "hatchling.builders", "hatchling.builders.hooks", "hatchling.builders.hooks.plugin")
    with unittest.mock.patch.dict(sys.modules, {**{name: types.ModuleType(name) for name in names}, stub.__name__: stub}):
        return load_script("hatch_build.py", "hatch_build_under_test")


def statuses(loaded: bool) -> list[dict[str, object]]:
    return [
        {"engine": spec.key, "label": spec.label, "module": spec.module, "loaded": loaded, "path": "x", "fallback_reason": "" if loaded else "missing"}
        for spec in native_engines.ENGINES
    ]


class InstallNativeEnginesTests(unittest.TestCase):
    def run_main(self, script: ModuleType, *args: str) -> None:
        with unittest.mock.patch.object(sys, "argv", ["install-native-engines.py", "--json", *args]), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(script.main(), 0)

    def test_cargo_rebuilds_even_when_every_engine_loads(self) -> None:
        script = load_script("scripts/install-native-engines.py", "install_native_engines_under_test")
        with unittest.mock.patch.multiple(
            script,
            engine_statuses=unittest.mock.Mock(return_value=statuses(True)),
            find_cargo=unittest.mock.Mock(return_value="/opt/cargo/bin/cargo"),
            build_with_cargo=unittest.mock.Mock(return_value=""),
            install_from_wheel=unittest.mock.Mock(return_value=""),
        ):
            self.run_main(script, "--wheel", "ci.whl")
            script.build_with_cargo.assert_called_once_with("/opt/cargo/bin/cargo")
            # Every engine loads after the build: the wheel is not needed.
            script.install_from_wheel.assert_not_called()

            script.build_with_cargo.reset_mock()
            self.run_main(script, "--no-build")
            script.build_with_cargo.assert_not_called()

    def test_without_cargo_a_wheel_replaces_engines_that_do_not_load(self) -> None:
        script = load_script("scripts/install-native-engines.py", "install_native_engines_under_test")
        with unittest.mock.patch.multiple(
            script,
            engine_statuses=unittest.mock.Mock(side_effect=[statuses(False), statuses(True)]),
            find_cargo=unittest.mock.Mock(return_value=None),
            build_with_cargo=unittest.mock.Mock(return_value=""),
            install_from_wheel=unittest.mock.Mock(return_value=""),
        ):
            self.run_main(script, "--wheel", "ci.whl")
            script.install_from_wheel.assert_called_once_with(Path("ci.whl"))
            script.build_with_cargo.assert_not_called()


class BuildNativeAccelTests(unittest.TestCase):
    def test_builds_the_locked_dependencies_and_the_source_digest(self) -> None:
        script = load_script("scripts/build-native-accel.py", "build_native_accel_under_test")
        failed = subprocess.CompletedProcess(args=[], returncode=101, stdout="", stderr="stop")
        with unittest.mock.patch.object(script.subprocess, "run", return_value=failed) as run:
            result = script.build_crate("rapid-registry")
        self.assertEqual((result["ok"], result["stage"]), (False, "cargo"))
        argv = run.call_args.args[0]
        self.assertEqual(argv[:3], ["cargo", "build", "--locked"])
        digest = run.call_args.kwargs["env"][native_engines.SOURCE_DIGEST_ENV]
        self.assertEqual(digest, native_engines.crate_source_digest("rapid-registry", REPO_ROOT / "engines" / "rust"))
        self.assertRegex(digest, "^[0-9a-f]{64}$")

    def test_locked_extension_survives_failed_stage_and_can_be_retried(self) -> None:
        script = load_script("scripts/build-native-accel.py", "build_native_accel_locked")
        crate = "rapid-ntfs"
        completed = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        locked = PermissionError("Access is denied")
        locked.winerror = 5
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            native = workspace / "native"
            native.mkdir()
            target = native / script.staged_name(crate)
            target.write_bytes(b"old")
            produced = workspace / "target" / "release" / script.cargo_output_name(crate)
            produced.parent.mkdir(parents=True)
            produced.write_bytes(b"new")
            with (
                unittest.mock.patch.multiple(script, RUST_ROOT=workspace, NATIVE_DIR=native),
                unittest.mock.patch.dict(os.environ, {"CARGO_TARGET_DIR": "target"}),
                unittest.mock.patch.object(script.subprocess, "run", return_value=completed),
            ):
                with unittest.mock.patch.object(script.os, "replace", side_effect=locked):
                    failure = script.build_crate(crate)
                self.assertFalse(failure["ok"])
                self.assertEqual(failure["stage"], "stage")
                self.assertIn("Close Rapid and retry", failure["stderr"])
                self.assertEqual(target.read_bytes(), b"old")
                self.assertEqual(list(native.iterdir()), [target])
                self.assertTrue(script.build_crate(crate)["ok"])
                self.assertEqual(target.read_bytes(), b"new")

    def test_an_engine_is_built_without_the_folders_of_the_computer(self) -> None:
        script = load_script("scripts/build-native-accel.py", "build_native_accel_flags")
        given = {"RUSTFLAGS": "-C dlltool=x", "CARGO_HOME": "/home/some one/.cargo", "RUSTUP_HOME": "/opt/rustup"}
        with unittest.mock.patch.dict(os.environ, given), unittest.mock.patch.object(script.subprocess, "run") as run:
            script.cargo_build("rapid-ntfs", "", "")
        flags = run.call_args.kwargs["env"]["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
        self.assertEqual(flags[:2], ["-C", "dlltool=x"])
        remapped = {name: Path(folder) for folder, name in (flag.split("=", 1)[1].rsplit("=", 1) for flag in flags[2:])}
        self.assertEqual(remapped, {"cargo": Path("/home/some one/.cargo"), "rustup": Path("/opt/rustup"), "rapid": REPO_ROOT})
        self.assertEqual(script.rust_flags({"CARGO_ENCODED_RUSTFLAGS": "-A\x1fb c"}).split("\x1f")[:2], ["-A", "b c"])

    def test_staging_preserves_an_identical_build_and_restamps_changed_output(self) -> None:
        script = load_script("scripts/build-native-accel.py", "build_native_accel_provenance")
        crate = "rapid-ntfs"
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            native = workspace / "native"
            produced = workspace / "output" / "release" / script.cargo_output_name(crate)
            produced.parent.mkdir(parents=True)
            target = native / script.staged_name(crate)
            compiler = "compiler-1"
            stamps = []

            def compile_artifact(_crate, digest, commit):
                stamps.append(commit)
                produced.write_bytes(f"{digest} {compiler} {commit}".encode("ascii"))
                return subprocess.CompletedProcess([], 0, stdout="", stderr="")

            first, second = "1" * 40, "2" * 40
            with (
                unittest.mock.patch.multiple(script, RUST_ROOT=workspace, NATIVE_DIR=native),
                unittest.mock.patch.dict(os.environ, {"CARGO_TARGET_DIR": "output"}),
                unittest.mock.patch.object(script, "cargo_build", side_effect=compile_artifact),
                unittest.mock.patch.object(script, "crate_source_digest", return_value="a" * 64) as digest,
                unittest.mock.patch.object(script, "checkout_commit", return_value=first) as head,
            ):
                self.assertTrue(script.build_crate(crate)["ok"])
                original = target.read_bytes()
                head.return_value = second
                produced.unlink()  # Fresh Cargo output, with the staged extension still loaded.
                with unittest.mock.patch.object(script.os, "replace", side_effect=AssertionError("unexpected replace")):
                    self.assertTrue(script.build_crate(crate)["ok"])
                self.assertEqual(stamps, [first, first])
                self.assertEqual(target.read_bytes(), original)

                compiler = "compiler-2"
                self.assertTrue(script.build_crate(crate)["ok"])
                self.assertEqual(stamps[2:], [first, second])
                self.assertEqual(target.read_bytes(), f"{digest.return_value} {compiler} {second}".encode())
                digest.return_value = "b" * 64
                self.assertTrue(script.build_crate(crate)["ok"])
                self.assertEqual(stamps[4:], [second])
                self.assertEqual(target.read_bytes(), produced.read_bytes())


class HatchBuildTagTests(unittest.TestCase):
    def test_standalone_helper_does_not_pin_the_python_abi(self) -> None:
        hook_module = load_hatch_build()
        with tempfile.TemporaryDirectory() as tmp:
            native = Path(tmp) / "rapidtriage" / "native"
            native.mkdir(parents=True)
            helper = native / ("rapid-tinyasr.exe" if sys.platform == "win32" else "rapid-tinyasr")
            license_file = native / "tinyasr-LICENSE.txt"
            license_file.write_bytes(b"license")
            hook = hook_module.NativeEnginesBuildHook()
            hook.target_name, hook.root = "wheel", tmp
            build_data: dict[str, object] = {"force_include": {}}
            hook.initialize("standard", build_data)
            self.assertEqual(build_data, {"force_include": {}})
            helper.touch()
            with unittest.mock.patch.dict("os.environ", {"MACOSX_DEPLOYMENT_TARGET": "11.0"}):
                hook.initialize("standard", build_data)
            self.assertEqual(build_data["force_include"], {
                str(path): f"rapidtriage/native/{path.name}" for path in (helper, license_file)
            })
            self.assertFalse(build_data["pure_python"])
            if sys.platform == "darwin":
                self.assertRegex(str(build_data["tag"]), r"^py3-none-macosx_11_0_(arm64|x86_64)$")
            else:
                platform_tag = sysconfig.get_platform().replace("-", "_").replace(".", "_")
                self.assertEqual(build_data["tag"], f"py3-none-{platform_tag}")
            license_file.unlink()
            with self.assertRaisesRegex(RuntimeError, "no staged license"):
                hook.initialize("standard", {"force_include": {}})

    def test_macos_tag_is_the_deployment_target(self) -> None:
        hook = load_hatch_build()
        self.assertEqual(hook.macos_platform_tag("arm64", None), "macosx_11_0_arm64")
        self.assertEqual(hook.macos_platform_tag("arm64", "11.0"), "macosx_11_0_arm64")
        # pip matches only <major>_0 from macOS 11 on.
        self.assertEqual(hook.macos_platform_tag("arm64", "14.2"), "macosx_14_0_arm64")
        self.assertEqual(hook.macos_platform_tag("x86_64", None), "macosx_10_12_x86_64")
        self.assertEqual(hook.macos_platform_tag("x86_64", "10.13"), "macosx_10_13_x86_64")

    def test_platform_wheel_tag(self) -> None:
        hook_module = load_hatch_build()
        with tempfile.TemporaryDirectory() as tmp:
            native = Path(tmp) / "rapidtriage" / "native"
            native.mkdir(parents=True)
            (native / f"rapid_registry_native{sysconfig.get_config_var('EXT_SUFFIX')}").write_bytes(b"")
            hook = hook_module.NativeEnginesBuildHook()
            hook.target_name, hook.root = "wheel", tmp
            build_data: dict[str, object] = {"force_include": {}}
            with unittest.mock.patch.dict("os.environ", {"MACOSX_DEPLOYMENT_TARGET": "11.0"}):
                if sys.platform == "darwin" and importlib.util.find_spec("packaging") is None:
                    self.skipTest("packaging (a hatchling dependency) not installed")
                hook.initialize("standard", build_data)
        self.assertFalse(build_data["pure_python"])
        if sys.platform == "darwin":
            # Not the build machine's macOS version (packaging's first tag): the deployment target.
            self.assertRegex(str(build_data["tag"]), r"^cp\d+-cp\d+t?-macosx_11_0_(arm64|x86_64)$")
            self.assertNotIn("infer_tag", build_data)
        else:
            self.assertEqual((build_data["infer_tag"], "tag" in build_data), (True, False))


class IndicatorWorkerBuildTests(unittest.TestCase):
    def test_redirected_cargo_output_is_staged_for_worker_lookup(self) -> None:
        from rapidtriage.core import indicator_kernel

        script = load_script("scripts/build-native-accel.py", "build_indicator_worker_under_test")
        completed = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp) / "체크아웃" / "engines" / "rust"
            release = workspace / "target" / "release"
            name = "rapid-indicators.exe" if sys.platform == "win32" else "rapid-indicators"
            for target_dir in (Path(tmp) / "cargo-output", Path("relative-output")):
                with self.subTest(target_dir=target_dir):
                    produced = workspace / target_dir / "release" / name
                    produced.parent.mkdir(parents=True)
                    produced.write_bytes(b"synthetic indicator worker")
                    produced.chmod(0o755)
                    with (
                        unittest.mock.patch.object(script, "RUST_ROOT", workspace),
                        unittest.mock.patch.dict("os.environ", {"CARGO_TARGET_DIR": str(target_dir)}),
                        unittest.mock.patch.object(script.subprocess, "run", return_value=completed),
                    ):
                        result = script.build_crate("rapid-indicators")
                    with unittest.mock.patch.object(indicator_kernel, "_RELEASE_DIR", release):
                        self.assertEqual(indicator_kernel.worker_path(), release / name)
                    self.assertEqual(result["staged"], str(release / name))
                    self.assertEqual((release / name).read_bytes(), produced.read_bytes())
                    (release / name).unlink()


if __name__ == "__main__":
    unittest.main()
