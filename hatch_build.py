"""Hatch build hook: ship the staged Rust engines in a platform wheel.

``python scripts/build-native-accel.py`` stages the PyO3 engines as
``rapidtriage/native/<module><EXT_SUFFIX>`` (gitignored). When any is staged, the wheel carries
them and is tagged for this interpreter and platform (``cp312-cp312-win_amd64``, ...), so pip
never installs it on a Python the engines were not built for. ``scripts/build-tinyasr.py``
stages a standalone helper, with no Python ABI requirement (``py3-none-<platform>`` if staged
alone). Without staged engines the wheel stays pure Python (``py3-none-any``). Editable installs
load the engines from the checkout and skip this hook.

On macOS the platform tag names the engines' minimum OS (``MACOSX_DEPLOYMENT_TARGET``, which cargo
also reads, else rustc's default for the architecture), not the build machine's OS version: a wheel
built on macOS 26 is ``macosx_11_0_arm64`` and installs on macOS 11 and later.
"""

from __future__ import annotations

import os
import platform
import sys
import sysconfig
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

NATIVE_SUFFIXES = (".pyd", ".so")
# rustc's default macOS deployment target per architecture (used when MACOSX_DEPLOYMENT_TARGET is unset).
RUSTC_DEFAULT_MACOS_TARGET = {"arm64": "11.0", "x86_64": "10.12"}


def macos_platform_tag(machine: str, deployment_target: str | None) -> str:
    """``macosx_<major>_<minor>_<machine>`` for the oldest macOS the engines run on.

    From macOS 11 on, pip matches only ``<major>_0`` tags, so the minor version is dropped there."""
    target = deployment_target or RUSTC_DEFAULT_MACOS_TARGET.get(machine, "11.0")
    major, _, minor = target.partition(".")
    minor = minor.split(".", 1)[0] or "0"
    return f"macosx_{major}_{'0' if int(major) >= 11 else minor}_{machine}"


class NativeEnginesBuildHook(BuildHookInterface):
    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if self.target_name != "wheel" or version == "editable":
            return
        native_dir = Path(self.root) / "rapidtriage" / "native"
        staged = sorted(path for path in native_dir.glob("*") if path.suffix in NATIVE_SUFFIXES)
        helper = native_dir / ("rapid-tinyasr.exe" if sys.platform == "win32" else "rapid-tinyasr")
        has_helper = helper.is_file()
        if not staged and not has_helper:
            return
        suffix = str(sysconfig.get_config_var("EXT_SUFFIX"))
        foreign = [path.name for path in staged if not path.name.endswith(suffix)]
        if foreign:
            # A wheel tagged for this interpreter must not carry modules that cannot import on it.
            raise RuntimeError(
                f"rapidtriage/native holds engines built for another interpreter ({', '.join(foreign)}); this build "
                f"expects *{suffix}. Rebuild them with this Python: python scripts/build-native-accel.py"
            )
        has_extensions = bool(staged)
        if has_helper:
            license_file = native_dir / "tinyasr-LICENSE.txt"
            if not license_file.is_file():
                msg = "rapid-tinyasr has no staged license. Rebuild with python scripts/build-tinyasr.py --source <checkout>"
                raise RuntimeError(msg)
            staged.extend((helper, license_file))
        for path in staged:
            build_data["force_include"][str(path)] = f"rapidtriage/native/{path.name}"
        build_data["pure_python"] = False
        if sys.platform == "darwin":
            platform_tag = macos_platform_tag(platform.machine(), os.environ.get("MACOSX_DEPLOYMENT_TARGET"))
            if has_extensions:
                from packaging.tags import sys_tags  # a hatchling dependency

                best = next(iter(sys_tags()))
                build_data["tag"] = f"{best.interpreter}-{best.abi}-{platform_tag}"
            else:
                build_data["tag"] = f"py3-none-{platform_tag}"
        elif has_extensions:
            build_data["infer_tag"] = True
        else:
            platform_tag = sysconfig.get_platform().replace("-", "_").replace(".", "_")
            build_data["tag"] = f"py3-none-{platform_tag}"
