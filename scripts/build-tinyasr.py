#!/usr/bin/env python3
"""Build/stage the standalone speech helper without fetching source, crates, or models.

On macOS or Windows, install Git and the native stable Rust toolchain via rustup
(first install Visual Studio C++ Build Tools for Windows MSVC). From the checkout:

    python scripts/build-tinyasr.py --source /path/to/local/tinyasr-git-checkout
    python -m build --wheel --no-isolation

The second step needs Hatchling already installed. Build both steps on the same
host/architecture, and use the same MACOSX_DEPLOYMENT_TARGET for both if set.
The Windows bundle can use that wheel if it also contains the required PyO3
engines built with the bundle's Python. Models are never staged here.
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "engines" / "tinyasr"
UPSTREAM = (ENGINE / "REVISION").read_text(encoding="ascii").strip()
NAME = "rapid-tinyasr"


def prepare(source: Path, work: Path) -> None:
    """Use only the pinned commit's tracked library files; not the working copy or models."""
    upstream = work / "upstream"
    upstream.mkdir()
    # WHY: `git archive` also asks for files outside its paths, which the blobless clone in docs/offline-transcription.md does not have.
    subprocess.run(
        ["git", "-c", "protocol.allow=never", "-c", "core.autocrlf=false", f"--work-tree={upstream}", "checkout", "--quiet",
         UPSTREAM, "--", "Cargo.toml", "src", "LICENSE"],
        cwd=source,
        env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_INDEX_FILE": str(work / "index")},
        check=True,
    )
    shutil.copytree(ENGINE / "src", work / "src")
    for name in ("Cargo.toml", "Cargo.lock", "REVISION"):
        shutil.copyfile(ENGINE / name, work / name)


def build(source: Path, stage_dir: Path, *, test: bool = False) -> Path:
    cargo_home = Path(os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    rustup = shutil.which("rustup") or str(cargo_home / "bin" / "rustup")
    toolchain = [rustup, "run", "stable"]
    target = subprocess.check_output([*toolchain, "rustc", "--print", "host-tuple"], text=True).strip()
    if sys.platform == "win32":
        arch = {"win-amd64": "x86_64", "win-arm64": "aarch64", "win32": "i686"}.get(sysconfig.get_platform())
        expected = f"{arch}-pc-windows-msvc"
    elif sys.platform == "darwin":
        arch = "aarch64" if platform.machine() == "arm64" else platform.machine()
        expected = f"{arch}-apple-darwin"
    else:
        expected = target
    if expected != target:
        msg = f"stable Rust must match this wheel's host: expected {expected}, got {target}"
        raise ValueError(msg)
    executable = NAME + (".exe" if sys.platform == "win32" else "")
    with tempfile.TemporaryDirectory(prefix="rapid-tinyasr-") as tmp:
        work = Path(tmp).resolve()
        prepare(source, work)
        # WHY: artifact: the distributed executable must not name folders of the machine that built it.
        env = dict(os.environ)
        encoded = env.get("CARGO_ENCODED_RUSTFLAGS")
        flags = encoded.split("\x1f") if encoded else env.get("RUSTFLAGS", "").split()
        flags.append(f"--remap-path-prefix={work}=rapid-tinyasr")
        if sys.platform == "win32":
            flags.append("-Ctarget-feature=+crt-static")
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
        target_dir = work / "target"
        for command in (["test"] if test else []) + ["build"]:
            subprocess.run(
                [*toolchain, "cargo", command, "--offline", "--locked", "--release",
                 "--target", target, "--target-dir", str(target_dir)],
                cwd=work,
                env=env,
                check=True,
            )
        stage_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(work / "upstream" / "LICENSE", stage_dir / "tinyasr-LICENSE.txt")
        return Path(shutil.copy2(target_dir / target / "release" / executable, stage_dir / executable))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, required=True, help=f"local TinyASR Git checkout containing {UPSTREAM}")
    parser.add_argument("--stage-dir", type=Path, default=ROOT / "rapidtriage" / "native")
    parser.add_argument("--test", action="store_true", help="run the helper's own tests first")
    args = parser.parse_args()
    try:
        print(build(args.source, args.stage_dir, test=args.test))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"build-tinyasr: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
