#!/usr/bin/env python3
"""Install the Rust engines into this checkout (run by the start scripts after `pip install -e`).

Steps, stopping when every engine loads:

1. cargo on PATH (or in ~/.cargo/bin): build the engines (``scripts/build-native-accel.py``), even
   when they load already: a loading build may predate this checkout's Rust sources, and cargo
   rebuilds only what changed (an unchanged build is left as it is);
2. ``--wheel PATH`` (or ``RAPIDTRIAGE_NATIVE_WHEEL``) when an engine still does not load: copy the
   engines of a platform wheel built by CI (the ``native-wheels`` job of
   .github/workflows/rapidtriage-ci.yml) for this Python into rapidtriage/native/;
3. otherwise warn: rapidtriage runs the parsers whose engine is missing or stale (built from other
   Rust sources than this checkout's) on Python (same rows, slower) and logs that at run time;
   ``rapidtriage doctor`` shows it.

Each step is checked in a fresh interpreter (``rapidtriage.core.native_engines.engine_statuses``).
Exit status 0 unless ``--require`` is given and some engine still does not load (CI).

Usage: python scripts/install-native-engines.py [--wheel PATH] [--no-build] [--require] [--json]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import sysconfig
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
NATIVE_DIR = REPO_ROOT / "rapidtriage" / "native"
WHEEL_ENV = "RAPIDTRIAGE_NATIVE_WHEEL"
STATUS_PROBE = (
    "import json; from rapidtriage.core.native_engines import engine_statuses; print(json.dumps(engine_statuses()))"
)


def engine_statuses() -> list[dict[str, object]]:
    """Engine statuses from a fresh interpreter (modules loaded here would be cached)."""
    probe = subprocess.run(
        [sys.executable, "-c", STATUS_PROBE],
        cwd=REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if probe.returncode != 0:
        raise SystemExit(f"rapidtriage import failed (pip install -e . first): {probe.stderr.strip()[-2000:]}")
    return json.loads(probe.stdout)


def missing_engines(statuses: list[dict[str, object]]) -> list[dict[str, object]]:
    return [status for status in statuses if not status["loaded"]]


def install_from_wheel(wheel: Path) -> str:
    """Copy this interpreter's engines out of ``wheel``; '' on success, else the problem."""
    suffix = str(sysconfig.get_config_var("EXT_SUFFIX"))
    try:
        with zipfile.ZipFile(wheel) as archive:
            members = [
                name
                for name in archive.namelist()
                if name.startswith("rapidtriage/native/") and name.endswith(suffix) and name.count("/") == 2
            ]
            if not members:
                return f"{wheel.name}에 이 Python({suffix})용 Rust 엔진이 없습니다(Python 버전·플랫폼이 같은 wheel 필요)"
            NATIVE_DIR.mkdir(parents=True, exist_ok=True)
            for name in members:
                target = NATIVE_DIR / Path(name).name
                staging = target.with_name(f".{target.name}.staging")
                staging.write_bytes(archive.read(name))
                # Atomic rename: overwriting a loaded, signed Mach-O in place gets processes killed on macOS.
                os.replace(staging, target)
    except (OSError, zipfile.BadZipFile) as exc:
        return f"wheel을 읽지 못했습니다({wheel}): {exc}"
    return ""


def find_cargo() -> str | None:
    found = shutil.which("cargo")
    if found:
        return found
    candidate = Path.home() / ".cargo" / "bin" / ("cargo.exe" if os.name == "nt" else "cargo")
    return str(candidate) if candidate.is_file() else None


def build_with_cargo(cargo: str) -> str:
    """Build every engine; '' on success, else the tail of the failure."""
    env = {**os.environ, "PATH": f"{Path(cargo).parent}{os.pathsep}{os.environ.get('PATH', '')}"}
    build = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "build-native-accel.py"), "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        check=False,
    )
    if build.returncode == 0:
        return ""
    try:
        results = json.loads(build.stdout)["results"]
        failed = [f"{result['crate']}: {str(result.get('stderr') or result.get('expected'))[-600:]}" for result in results if not result["ok"]]
        return "; ".join(failed)
    except (ValueError, KeyError, TypeError):
        return (build.stderr or build.stdout).strip()[-1200:]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--wheel", type=Path, default=os.environ.get(WHEEL_ENV) or None, help="CI-built platform wheel")
    parser.add_argument("--no-build", action="store_true", help="Never run cargo")
    parser.add_argument("--require", action="store_true", help="Exit 1 when an engine still does not load")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    steps: list[dict[str, str]] = []
    cargo = None if args.no_build else find_cargo()
    if cargo is not None:
        problem = build_with_cargo(cargo)
        steps.append({"step": "cargo", "source": cargo, "problem": problem})
    statuses = engine_statuses()
    if missing_engines(statuses) and args.wheel:
        problem = install_from_wheel(Path(args.wheel))
        steps.append({"step": "wheel", "source": str(args.wheel), "problem": problem})
        statuses = engine_statuses()
    if missing_engines(statuses) and cargo is None and not args.no_build:
        steps.append({"step": "cargo", "problem": "cargo를 찾지 못했습니다(Rust 툴체인 없음)"})

    missing = missing_engines(statuses)
    payload = {"ok": not missing, "python": sys.executable, "steps": steps, "engines": statuses}
    if args.json:
        print(json.dumps(payload, ensure_ascii=False))
    else:
        for step in steps:
            if step["problem"]:
                print(f"  {step['step']}: {step['problem']}")
        for status in statuses:
            where = status["path"] if status["loaded"] else status["fallback_reason"]
            print(f"  {status['label']} ({status['module']}): {'Rust' if status['loaded'] else 'Python'} — {where}")
        if missing:
            labels = ", ".join(str(status["label"]) for status in missing)
            print(
                f"WARNING: Rust 엔진 없이 계속합니다 — Python 엔진으로 처리: {labels} (결과는 같고 느립니다). "
                "CI가 만든 wheel이 있으면 `-NativeWheel <rapidtriage-*.whl>`(PowerShell) 또는 "
                "`python scripts/install-native-engines.py --wheel <wheel>`로, Rust 툴체인(https://rustup.rs, "
                "Windows는 Visual Studio Build Tools의 C++ 도구 포함)이 있으면 다시 실행하면 빌드합니다."
            )
        else:
            print("Rust 엔진이 모두 준비되었습니다.")
    return 1 if missing and args.require else 0


if __name__ == "__main__":
    raise SystemExit(main())
