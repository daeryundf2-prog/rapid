#!/usr/bin/env python3
"""Build the Rust (PyO3) engines and stage them under rapidtriage/native/.

Runs `cargo build --locked -p <crate> --features python --release` in `engines/rust/` for each
selected crate against the interpreter running this script (``PYO3_PYTHON``), then copies the
cdylib to `rapidtriage/native/<module><EXT_SUFFIX>`. The suffix carries the interpreter tag
(`.cp312-win_amd64.pyd`, `.cpython-312-darwin.so`), so another Python version never imports
the build. Each build carries the digest of the crate's sources (``RAPID_NATIVE_SOURCE_DIGEST``
-> ``SOURCE_DIGEST``), and rapidtriage refuses a build whose digest is not the checkout's (stale).
`rapidtriage.core.native_engines` lists the engines; each is used by default (``auto``) when it
loads, and `rapidtriage doctor` shows which one runs:

- `rapidcore` -> `rapidcore_native`: EVTX decoder (`RAPIDTRIAGE_EVTX_ENGINE`);
- `rapid-registry` -> `rapid_registry_native`: registry hive reader (`RAPIDTRIAGE_REGISTRY_ENGINE`);
- `rapid-ntfs` -> `rapid_ntfs_native`: $MFT / $UsnJrnl:$J parsers (`RAPIDTRIAGE_NTFS_ENGINE`);
- `rapid-extract` -> `rapid_extract_native`: E01 -> NTFS extraction (`RAPIDTRIAGE_E01_EXTRACT_ENGINE`);
- `rapid-memscan` -> `rapid_memscan_native`: hiberfil/pagefile residue scan (`RAPIDTRIAGE_MEMSCAN_ENGINE`).

The staged files are gitignored (rebuild after checkout); a wheel built afterwards carries them
(hatch_build.py). Without `--crate`, every engine is built.

Usage: python scripts/build-native-accel.py [--crate rapid-registry ...] [--json]
"""

from __future__ import annotations

import argparse
import contextlib
import filecmp
import json
import os
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RUST_ROOT = REPO_ROOT / "engines" / "rust"
NATIVE_DIR = REPO_ROOT / "rapidtriage" / "native"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rapidtriage.core.native_engines import (
    SOURCE_DIGEST_ENV,
    checkout_commit,
    crate_source_digest,
)

# crate -> (cdylib stem, Python module name); mirrors rapidtriage.core.native_engines.ENGINES.
EXTENSION_CRATES = {
    "rapidcore": ("rapidcore", "rapidcore_native"),
    "rapid-registry": ("rapid_registry", "rapid_registry_native"),
    "rapid-ntfs": ("rapid_ntfs", "rapid_ntfs_native"),
    "rapid-extract": ("rapid_extract", "rapid_extract_native"),
    "rapid-memscan": ("rapid_memscan", "rapid_memscan_native"),
}


def cargo_output_name(crate: str) -> str:
    stem = EXTENSION_CRATES[crate][0]
    if sys.platform == "win32":
        return f"{stem}.dll"
    if sys.platform == "darwin":
        return f"lib{stem}.dylib"
    return f"lib{stem}.so"


def staged_name(crate: str) -> str:
    return EXTENSION_CRATES[crate][1] + str(sysconfig.get_config_var("EXT_SUFFIX"))


def build_crate(crate: str) -> dict[str, object]:
    worker = crate == "rapid-indicators"
    features = [] if worker else ["--features", "python"]
    build = subprocess.run(
        # --locked: build the dependency versions of the committed Cargo.lock, never re-resolve them.
        ["cargo", "build", "--locked", "-p", crate, *features, "--release"],
        cwd=RUST_ROOT,
        capture_output=True,
        # cargo writes UTF-8; the locale codec (cp949 on Korean Windows) crashed the reader thread.
        encoding="utf-8",
        errors="replace",
        # pyo3 otherwise links against whichever `python` is first on PATH (another version, or
        # one newer than pyo3 supports), and the staged module would not import here.
        env={
            **os.environ, "PYO3_PYTHON": sys.executable,
            SOURCE_DIGEST_ENV: crate_source_digest(crate, RUST_ROOT) or "",
            "RAPID_NATIVE_BUILD_COMMIT": checkout_commit(REPO_ROOT) or "",
        },
    )
    if build.returncode != 0:
        return {"crate": crate, "ok": False, "stage": "cargo", "stderr": build.stderr[-4000:]}

    # CARGO_TARGET_DIR moves the build output (needed when the checkout path is not ASCII:
    # the MinGW linker cannot write to such a path). cargo resolves a relative value against its
    # cwd (RUST_ROOT); joining onto RUST_ROOT does the same and leaves absolute values unchanged.
    target_dir = RUST_ROOT / (os.environ.get("CARGO_TARGET_DIR") or "target")
    name = crate + (".exe" if os.name == "nt" else "") if worker else cargo_output_name(crate)
    produced = target_dir / "release" / name
    if not produced.exists():
        return {"crate": crate, "ok": False, "stage": "locate", "expected": str(produced)}
    if worker:
        # worker_path() also needs to find this build after CARGO_TARGET_DIR is unset.
        target = RUST_ROOT / "target" / "release" / name
    else:
        module = EXTENSION_CRATES[crate][1]
        target = NATIVE_DIR / staged_name(crate)
        # Untagged copies staged by earlier versions of this script would be imported by any Python
        # (a tagged file wins the import when one stays behind, e.g. locked by a running process).
        for legacy in (NATIVE_DIR / f"{module}.pyd", NATIVE_DIR / f"{module}.so"):
            if legacy != target:
                with contextlib.suppress(OSError):
                    legacy.unlink(missing_ok=True)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_file() and filecmp.cmp(produced, target, shallow=False):
        # Already staged (cargo rebuilt nothing): leave a loaded module alone (Windows locks it).
        return {"crate": crate, "ok": True, "staged": str(target), "bytes": target.stat().st_size}
    # Stage through a new file and an atomic rename: overwriting a loaded, signed Mach-O in place
    # makes macOS kill every process that maps it afterwards (CODESIGNING "Invalid Page").
    staging = target.with_name(f".{target.name}.staging")
    shutil.copy2(produced, staging)
    os.replace(staging, target)
    return {"crate": crate, "ok": True, "staged": str(target), "bytes": target.stat().st_size}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", action="store_true")
    parser.add_argument(
        "--crate",
        action="append",
        choices=sorted([*EXTENSION_CRATES, "rapid-indicators"]),
        help="Crate to build (repeatable; default: all Python extensions)",
    )
    args = parser.parse_args()

    crates = args.crate or list(EXTENSION_CRATES)
    results = [build_crate(crate) for crate in crates]
    ok = all(result["ok"] for result in results)
    if args.json:
        print(json.dumps({"ok": ok, "python": sys.executable, "results": results}))
    else:
        for result in results:
            if result["ok"]:
                print(f"staged {result['staged']} ({result['bytes']} bytes) for {sys.executable}")
            else:
                print(f"FAILED {result['crate']} ({result['stage']}): {result.get('stderr') or result.get('expected')}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
