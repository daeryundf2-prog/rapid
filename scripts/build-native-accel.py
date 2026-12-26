#!/usr/bin/env python3
"""Build the Rust (PyO3) engines and stage them under rapidtriage/native/.

Runs `cargo build --locked -p <crate> --features python --release` in `engines/rust/` for each
selected crate against the interpreter running this script (``PYO3_PYTHON``), then copies the
cdylib to `rapidtriage/native/<module><EXT_SUFFIX>`. The suffix carries the interpreter tag
(`.cp312-win_amd64.pyd`, `.cpython-312-darwin.so`), so another Python version never imports
the build. Each build carries the digest of the crate's sources (``RAPID_NATIVE_SOURCE_DIGEST``
-> ``SOURCE_DIGEST``), and rapidtriage refuses a build whose digest is not the checkout's (stale).
Collection uses the original Python walk by default. Set RAPIDTRIAGE_COLLECTION_INDEX=1 to enable
the index and RAPIDTRIAGE_COLLECT_ENGINE=rust to select its Rust backend. The other engines use auto selection.
`rapidtriage.core.native_engines` lists the engines and `rapidtriage doctor` shows which one runs.

- `rapidcore` -> `rapidcore_native`: EVTX decoder (`RAPIDTRIAGE_EVTX_ENGINE`);
- `rapid-registry` -> `rapid_registry_native`: registry hive reader (`RAPIDTRIAGE_REGISTRY_ENGINE`);
- `rapid-ntfs` -> `rapid_ntfs_native`: $MFT / $UsnJrnl:$J parsers (`RAPIDTRIAGE_NTFS_ENGINE`);
- `rapid-extract` -> `rapid_extract_native`: E01 -> NTFS extraction (`RAPIDTRIAGE_E01_EXTRACT_ENGINE`);
- `rapid-memscan` -> `rapid_memscan_native`: hiberfil/pagefile residue scan (`RAPIDTRIAGE_MEMSCAN_ENGINE`);
- `rapid-collect` -> `rapid_collect_native`: shared collection index (`RAPIDTRIAGE_COLLECT_ENGINE`)
  and bounded image profiles (`RAPIDTRIAGE_MEDIASCAN_ENGINE`, independent of the index);
- `rapid-textdup` -> `rapid_textdup_native`: files-stage near-duplicate text pairs (`RAPIDTRIAGE_TEXTDUP_ENGINE`).

The staged files are gitignored (rebuild after checkout); a wheel built afterwards carries them
(hatch_build.py). Without `--crate`, every engine is built.

Usage: python scripts/build-native-accel.py [--crate rapid-registry ...] [--json]
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from collections.abc import Mapping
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
    "rapid-collect": ("rapid_collect", "rapid_collect_native"),
    "rapid-textdup": ("rapid_textdup", "rapid_textdup_native"),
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


def rust_flags(environment: Mapping[str, str]) -> str:
    """``CARGO_ENCODED_RUSTFLAGS``: the caller's own flags, and names in place of this computer's folders.

    rustc writes the path of every source file with a panic message into the engine, so the account name of whoever
    built it would be handed out with the program."""
    encoded = environment.get("CARGO_ENCODED_RUSTFLAGS")
    flags = encoded.split("\x1f") if encoded else environment.get("RUSTFLAGS", "").split()
    folders = (
        (Path(environment.get("CARGO_HOME") or Path.home() / ".cargo"), "cargo"),
        (Path(environment.get("RUSTUP_HOME") or Path.home() / ".rustup"), "rustup"),
        (REPO_ROOT, "rapid"),
    )
    return "\x1f".join([*flags, *(f"--remap-path-prefix={folder}={name}" for folder, name in folders)])


def cargo_build(crate: str, digest: str, commit: str) -> subprocess.CompletedProcess[str]:
    worker = crate == "rapid-indicators"
    features = [] if worker else ["--features", "python"]
    return subprocess.run(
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
            "CARGO_ENCODED_RUSTFLAGS": rust_flags(os.environ),
            SOURCE_DIGEST_ENV: digest,
            "RAPID_NATIVE_BUILD_COMMIT": commit,
        },
    )


def read_identity(path: Path) -> dict[str, object]:
    try:
        record = json.loads(path.read_bytes())
    except (FileNotFoundError, ValueError):
        return {}
    return record if isinstance(record, dict) else {}


def atomic_write(target: Path, data: bytes, *, mode_from: Path | None = None) -> None:
    # Never overwrite a mapped Mach-O or .pyd in place. Each concurrent caller owns its temp.
    with tempfile.NamedTemporaryFile(dir=target.parent, prefix=f".{target.name}.", delete=False) as temp:
        staging = Path(temp.name)
    try:
        staging.write_bytes(data)
        if mode_from is not None:
            shutil.copymode(mode_from, staging)
        os.replace(staging, target)
    finally:
        staging.unlink(missing_ok=True)


def build_crate(crate: str) -> dict[str, object]:
    worker = crate == "rapid-indicators"
    # CARGO_TARGET_DIR moves the build output (needed when the checkout path is not ASCII:
    # the MinGW linker cannot write to such a path). cargo resolves a relative value against its
    # cwd (RUST_ROOT); joining onto RUST_ROOT does the same and leaves absolute values unchanged.
    target_dir = RUST_ROOT / (os.environ.get("CARGO_TARGET_DIR") or "target")
    name = crate + (".exe" if os.name == "nt" else "") if worker else cargo_output_name(crate)
    produced = target_dir / "release" / name
    target = RUST_ROOT / "target" / "release" / name if worker else NATIVE_DIR / staged_name(crate)
    identity_path = target.with_name(f".{target.name}.build.json")
    digest = crate_source_digest(crate, RUST_ROOT) or ""
    head = checkout_commit(REPO_ROOT) or ""
    try:
        previous = read_identity(identity_path)
        # Reuse the previous stamp only if Cargo reproduces the exact artifact. The
        # filename scopes the record to the interpreter ABI. Cargo still checks its
        # own inputs, including the toolchain, target, features and compiler flags.
        commit = head
        prior_commit = previous.get("build_commit")
        if (
            digest and previous.get("source_digest") == digest and isinstance(prior_commit, str)
            and re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", prior_commit)
        ):
            commit = prior_commit
        while True:
            build = cargo_build(crate, digest, commit)
            if build.returncode != 0:
                return {"crate": crate, "ok": False, "stage": "cargo", "stderr": build.stderr[-4000:]}
            if not produced.is_file():
                return {"crate": crate, "ok": False, "stage": "locate", "expected": str(produced)}
            data = produced.read_bytes()
            sha256 = hashlib.sha256(data).hexdigest()
            if commit == head or sha256 == previous.get("sha256"):
                break
            # Same sources but a different build (e.g. linker flags): stamp this checkout.
            commit = head

        target.parent.mkdir(parents=True, exist_ok=True)
        if produced != target and (
            not target.is_file() or (worker and not os.access(target, os.X_OK)) or target.read_bytes() != data
        ):
            atomic_write(target, data, mode_from=produced)
        record = {"build_commit": commit, "source_digest": digest, "sha256": sha256}
        if record != previous:
            atomic_write(identity_path, json.dumps(record, sort_keys=True).encode("ascii"))
    except OSError as exc:
        message = str(exc)
        if getattr(exc, "winerror", None) in (5, 32, 33):
            message += ". Close Rapid and retry the build."
        return {"crate": crate, "ok": False, "stage": "stage", "stderr": message}

    if not worker:
        # A successfully staged tagged module takes precedence over older untagged copies.
        module = EXTENSION_CRATES[crate][1]
        for legacy in (NATIVE_DIR / f"{module}.pyd", NATIVE_DIR / f"{module}.so"):
            if legacy != target:
                with contextlib.suppress(OSError):
                    legacy.unlink(missing_ok=True)
    return {"crate": crate, "ok": True, "staged": str(target), "bytes": len(data)}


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
