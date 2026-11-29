"""Hatch build hook: ship the staged Rust engines in a platform wheel.

``python scripts/build-native-accel.py`` stages the PyO3 engines as
``rapidtriage/native/<module><EXT_SUFFIX>`` (gitignored). When any is staged, the wheel carries
them and is tagged for this interpreter and platform (``cp312-cp312-win_amd64``, ...), so pip
never installs it on a Python the engines were not built for; without staged engines the wheel
stays pure Python (``py3-none-any``) as before. Editable installs load the engines from the
checkout and skip this hook.
"""

from __future__ import annotations

import sysconfig
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

NATIVE_SUFFIXES = (".pyd", ".so")


class NativeEnginesBuildHook(BuildHookInterface):
    PLUGIN_NAME = "custom"

    def initialize(self, version: str, build_data: dict[str, Any]) -> None:
        if self.target_name != "wheel" or version == "editable":
            return
        native_dir = Path(self.root) / "rapidtriage" / "native"
        staged = sorted(path for path in native_dir.glob("*") if path.suffix in NATIVE_SUFFIXES) if native_dir.is_dir() else []
        if not staged:
            return
        suffix = str(sysconfig.get_config_var("EXT_SUFFIX"))
        foreign = [path.name for path in staged if not path.name.endswith(suffix)]
        if foreign:
            # A wheel tagged for this interpreter must not carry modules that cannot import on it.
            raise RuntimeError(
                f"rapidtriage/native holds engines built for another interpreter ({', '.join(foreign)}); this build "
                f"expects *{suffix}. Rebuild them with this Python: python scripts/build-native-accel.py"
            )
        for path in staged:
            build_data["force_include"][str(path)] = f"rapidtriage/native/{path.name}"
        build_data["pure_python"] = False
        build_data["infer_tag"] = True
