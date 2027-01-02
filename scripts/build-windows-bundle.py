#!/usr/bin/env python3
"""Build the self-contained Windows bundle: a folder and a ZIP that need no Python, pip or internet.

    python scripts/build-windows-bundle.py --wheel rapidtriage-<version>-cp312-cp312-win_amd64.whl

Contents: python.org's embeddable CPython (SHA-256 pinned below), every runtime dependency unpacked
from the wheels of the hashed lock file, the given rapidtriage wheel with its Rust engines, the
.bat launchers of ``scripts/windows-bundle``, the user docs, THIRD-PARTY-NOTICES.txt and SHA256SUMS.
Bytecode is compiled here with hash-based ``unchecked`` caches, so a run from the bundle never
writes a ``__pycache__``, whatever happened to file times on the way.

The result is started once with a bare PATH before it is zipped: the version, every Rust engine and
the native libraries must load, and the folder must be unchanged afterwards.

The build needs Windows, the ``packaging`` package and internet access (python.org, PyPI); downloads
are kept in the work folder. ``--update-lock`` resolves the dependencies again and rewrites the lock
file; commit the result.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from collections.abc import Iterator
from pathlib import Path, PurePosixPath

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from rapidtriage.core.native_engines import (
    ENGINES,
    checkout_commit,
    crate_source_digest,
)
from scripts.project_requirements import (
    project_requirements,
    project_version,
    requirement_problems,
)

# WHY: 3.12.10 is the last 3.12 release with Windows binaries (later 3.12 releases are source only). The SHA-256
# is the digest in python.org's Sigstore signature: https://www.python.org/ftp/python/3.12.10/python-3.12.10-embed-amd64.zip.sigstore
PYTHON_VERSION = "3.12.10"
PYTHON_URL = f"https://www.python.org/ftp/python/{PYTHON_VERSION}/python-{PYTHON_VERSION}-embed-amd64.zip"
PYTHON_SHA256 = "4acbed6dd1c744b0376e3b1cf57ce906f9dc9e95e68824584c8099a63025a3c3"
PYTHON_LICENCES_URL = f"https://raw.githubusercontent.com/python/cpython/v{PYTHON_VERSION}/Doc/license.rst"
PYTHON_LICENCES_SHA256 = "341832873fd316a37927e79385093fbbfd40a467428480835fe435a80cadf4e5"
SQLITE_NOTICE = "SQLite (sqlite3.dll): public domain. https://www.sqlite.org/copyright.html"
PYTHON_TAG = "cp312"
PLATFORM_TAG = "win_amd64"
TARGET_ENVIRONMENT = {
    "implementation_name": "cpython",
    "implementation_version": PYTHON_VERSION,
    "os_name": "nt",
    "platform_machine": "AMD64",
    "platform_python_implementation": "CPython",
    "platform_system": "Windows",
    "python_full_version": PYTHON_VERSION,
    "python_version": "3.12",
    "sys_platform": "win32",
}
TINYASR_FILES = {"rapidtriage/native/rapid-tinyasr.exe", "rapidtriage/native/tinyasr-LICENSE.txt"}
EXTRAS = ("web", "columnar", "kakaotalk", "native-e01")

BUNDLE_FILES = REPO_ROOT / "scripts" / "windows-bundle"
LAUNCHERS = ("start-rapidtriage.bat", "check-rapidtriage.bat", "rapidtriage.bat")
LOCK_FILE = BUNDLE_FILES / f"requirements-{PYTHON_TAG}-{PLATFORM_TAG}.txt"
NOTICES_SCRIPT = REPO_ROOT / "scripts" / "third-party-notices.py"
NOTICES_NAME = "THIRD-PARTY-NOTICES.txt"
GUIDE_NAME = "처음 쓰는 분께.txt"
SUMS_NAME = "SHA256SUMS"
DOCS = (
    "rapidtriage-windows-quickstart.md",
    "rapidtriage-user-guide-ko.md",
    "rapidtriage-user-guide.md",
    "rapidtriage-sample-case.md",
    "rapidtriage-e01-workflow.md",
    "rapidtriage-known-limitations.md",
    "rapidtriage-parser-coverage.md",
    "rapidtriage-admin-deployment-guide.md",
    "rapidtriage-security-policy.md",
)
# WHY: format: Rapid reads and writes local Parquet files only; the network parts hold the cloud libraries of four vendors, 28 MB.
TRIMMED = re.compile(
    r"pyarrow/(?:(?:include|src|tests)/|[^/]+\.lib$|arrow_(?:azure|flight|gcs|python_flight|s3|substrait)\.dll$"
    r"|_(?:azurefs|flight|gcsfs|s3fs|substrait)\.[^/]+\.pyd$)"
)
VC_RUNTIME = re.compile(r"(?:msvcp|vcruntime|vccorlib|concrt|vcomp|mfc|atl)\d+[^/]*\.dll")
MAX_RELATIVE_PATH = 150

SMOKE = """
import json
import openpyxl, pyarrow.parquet, pyewf, uvicorn, yaml
import Crypto.Cipher.AES
from PIL import Image
import rapidtriage.api.app
from rapidtriage.core.native_engines import ENGINES, engine_statuses
print(json.dumps(engine_statuses(diagnostics=True)[:len(ENGINES)]))
"""


class BundleError(Exception):
    """The bundle cannot be built; the message names the cause and the next step."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_lock(text: str) -> dict[str, tuple[str, str]]:
    """``{canonical name: (version, wheel sha256)}`` of the lock file."""
    pins = re.findall(r"(?m)^([A-Za-z0-9._-]+)==(\S+) \\\n    --hash=sha256:([0-9a-f]{64})$", text)
    return {canonicalize_name(name): (version, digest) for name, version, digest in pins}


def lock_problems(lock: dict[str, tuple[str, str]]) -> list[str]:
    """What pyproject.toml asks for that the lock file does not pin."""
    return requirement_problems(
        project_requirements(EXTRAS), lambda name: lock.get(name, (None,))[0], TARGET_ENVIRONMENT
    )


def pip(*args: str) -> None:
    command = [sys.executable, "-m", "pip", "--disable-pip-version-check", *args]
    if subprocess.run(command, check=False).returncode:
        raise BundleError(f"pip failed: {' '.join(args)}")


TARGET_WHEELS = (
    "--only-binary=:all:", "--implementation", "cp", "--python-version", TARGET_ENVIRONMENT["python_version"],
    "--platform", PLATFORM_TAG,
)


def update_lock() -> None:
    """Resolve the bundle's dependencies for the target Python and pin each wheel by SHA-256."""
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "report.json"
        wanted = Path(folder) / "requirements.txt"
        wanted.write_text(
            "\n".join(map(str, project_requirements(EXTRAS))) + "\n", encoding="utf-8"
        )
        pip(
            "install", "--quiet", "--dry-run", "--ignore-installed", "--target", str(Path(folder) / "unused"),
            "--report", str(report), *TARGET_WHEELS, "--requirement", str(wanted),
        )
        resolved = json.loads(report.read_text(encoding="utf-8"))["install"]
    pins = sorted(
        (canonicalize_name(item["metadata"]["name"]), item["metadata"]["version"],
         item["download_info"]["archive_info"]["hashes"]["sha256"])
        for item in resolved
    )
    header = (
        "# Runtime dependencies of the Windows bundle. Generated; do not edit:\n"
        "#   python scripts/build-windows-bundle.py --update-lock\n"
        f"# CPython {TARGET_ENVIRONMENT['python_version']} {PLATFORM_TAG}, extras: {', '.join(EXTRAS)}\n"
    )
    lines = [f"{name}=={version} \\\n    --hash=sha256:{digest}\n" for name, version, digest in pins]
    LOCK_FILE.write_text(header + "".join(lines), encoding="utf-8", newline="\n")
    print(f"Wrote {LOCK_FILE} ({len(pins)} packages)")


def fetch(url: str, sha256: str, downloads: Path) -> Path:
    """``url``, kept in ``downloads`` and refused when it is not the pinned file."""
    path = downloads / url.rsplit("/", 1)[1]
    if not path.is_file() or sha256_file(path) != sha256:
        with urllib.request.urlopen(url, timeout=60) as response:
            path.write_bytes(response.read())
    actual = sha256_file(path)
    if actual != sha256:
        path.unlink()
        raise BundleError(f"{url} has SHA-256 {actual}, expected {sha256}. Do not use this download.")
    return path


def fetch_wheels(downloads: Path) -> list[Path]:
    """The locked wheels; pip refuses one whose SHA-256 is not the lock file's."""
    folder = downloads / f"wheels-{sha256_file(LOCK_FILE)[:12]}"
    pip("download", "--quiet", "--require-hashes", "--no-deps", "--dest", str(folder), *TARGET_WHEELS,
        "--requirement", str(LOCK_FILE))
    wheels = sorted(folder.glob("*.whl"))
    lock = read_lock(LOCK_FILE.read_text(encoding="utf-8"))
    if {sha256_file(wheel) for wheel in wheels} != {digest for _, digest in lock.values()}:
        raise BundleError(f"{folder} does not hold exactly the locked wheels. Delete it and build again.")
    return wheels


def check_project_wheel(wheel: Path) -> str:
    """The version of the rapidtriage wheel; it must be built for the bundle's Python with every engine."""
    name, version, _, tags = parse_wheel_filename(wheel.name)
    if name != "rapidtriage" or {str(tag) for tag in tags} != {f"{PYTHON_TAG}-{PYTHON_TAG}-{PLATFORM_TAG}"}:
        raise BundleError(
            f"{wheel.name} is not a rapidtriage {PYTHON_TAG}-{PLATFORM_TAG} wheel. Use the CI artifact "
            "rapidtriage-wheel-windows-latest-py3.12 of the commit being released."
        )
    with zipfile.ZipFile(wheel) as archive:
        shipped = set(archive.namelist())
    wanted = {f"rapidtriage/native/{engine.module}.{PYTHON_TAG}-{PLATFORM_TAG}.pyd" for engine in ENGINES} | TINYASR_FILES
    if wanted - shipped:
        raise BundleError(f"{wheel.name} lacks Rust engines: {', '.join(sorted(wanted - shipped))}")
    return str(version)


def wheel_target(name: str) -> str | None:
    """Where a wheel member goes below site-packages; ``None`` for one the bundle does not need: console
    scripts, and pyarrow's C++ headers, sources, import libraries, tests and network file systems."""
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
        raise BundleError(f"unsafe path in a wheel: {name}")
    if path.parts[0].endswith(".data"):
        if path.parts[1] not in ("purelib", "platlib"):
            return None
        path = PurePosixPath(*path.parts[2:])
    return None if TRIMMED.match(str(path)) else str(path)


def unpack_wheel(wheel: Path, site_packages: Path) -> None:
    with zipfile.ZipFile(wheel) as archive:
        for member in archive.infolist():
            target = None if member.is_dir() else wheel_target(member.filename)
            if target is None:
                continue
            destination = site_packages / target
            if destination.exists():
                raise BundleError(f"two wheels ship {target} (second: {wheel.name})")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(archive.read(member))


def closure_problems(site_packages: Path) -> list[str]:
    """Unmet requirements of rapidtriage[EXTRAS] and, through extras, of everything it needs."""
    installed = {
        canonicalize_name(dist.metadata["Name"]): dist for dist in importlib.metadata.distributions(path=[str(site_packages)])
    }
    problems: list[str] = []
    pending = [("rapidtriage", extra) for extra in ("", *EXTRAS)]
    seen = set(pending)
    while pending:
        name, extra = pending.pop()
        environment = {**TARGET_ENVIRONMENT, "extra": extra}
        needed = [
            requirement
            for requirement in map(Requirement, installed[name].requires or ())
            if not requirement.marker or requirement.marker.evaluate(environment)
        ]
        problems += requirement_problems(
            needed, lambda key: installed[key].version if key in installed else None, environment
        )
        for requirement in needed:
            key = canonicalize_name(requirement.name)
            for item in ((key, wanted) for wanted in ("", *requirement.extras)):
                if key in installed and item not in seen:
                    seen.add(item)
                    pending.append(item)
    return sorted(set(problems))


def imported_dlls(image: bytes) -> Iterator[str]:
    """Lower-case names in the import and delay-import tables of a 64-bit PE file."""
    header = struct.unpack_from("<I", image, 0x3C)[0]
    section_count, optional_size = struct.unpack_from("<H12xH", image, header + 6)
    optional = header + 24
    sections = [struct.unpack_from("<4I", image, optional + optional_size + 40 * i + 8) for i in range(section_count)]

    def offset(address: int) -> int:
        for size, start, raw_size, raw in sections:
            if start <= address < start + max(size, raw_size):
                return address - start + raw
        raise BundleError("malformed PE import table")

    for directory, entry_size, name_field in ((1, 20, 12), (13, 32, 4)):
        table = struct.unpack_from("<I", image, optional + 112 + 8 * directory)[0]
        entry = offset(table) if table else 0
        while table and (name := struct.unpack_from("<I", image, entry + name_field)[0]):
            start = offset(name)
            yield image[start : image.index(b"\0", start)].decode("ascii").lower()
            entry += entry_size


def missing_vc_runtime(app: Path) -> list[str]:
    """Visual C++ runtime DLLs a bundled library loads that only an installed redistributable would supply."""
    binaries = [path for path in sorted(app.rglob("*")) if path.suffix.lower() in (".dll", ".exe", ".pyd")]
    shipped = {path.name.lower() for path in binaries}
    return [
        f"{path.relative_to(app).as_posix()} needs {dll}"
        for path in binaries
        for dll in imported_dlls(path.read_bytes())
        if VC_RUNTIME.fullmatch(dll) and dll not in shipped
    ]


def tree_hashes(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): sha256_file(path) for path in sorted(root.rglob("*")) if path.is_file()
    }


def bundle_environment(home: Path) -> dict[str, str]:
    """A customer PC without Python: the Windows folders only, no proxy, an empty user profile."""
    windows = os.environ["SystemRoot"]
    return {
        "SystemRoot": windows,
        "PATH": f"{windows}\\System32;{windows}",
        "TEMP": str(home),
        "TMP": str(home),
        "USERPROFILE": str(home),
        "LOCALAPPDATA": str(home / "AppData" / "Local"),
        "RAPIDTRIAGE_NO_PAUSE": "1",
    }


def run_bundle(command: list[str], home: Path) -> str:
    result = subprocess.run(
        command, cwd=home, env=bundle_environment(home), capture_output=True, encoding="utf-8", errors="replace", check=False
    )
    if result.returncode:
        raise BundleError(f"{' '.join(command[:4])} exited {result.returncode}:\n{(result.stdout + result.stderr)[-4000:]}")
    return result.stdout


def engine_problems(statuses: list[dict[str, object]], commit: str) -> list[str]:
    """Engines of the bundle that do not load, come from other Rust sources than this checkout's or name another commit."""
    problems = [f"{status['engine']}: {status['fallback_reason']}" for status in statuses if not status["loaded"]]
    return problems + [
        f"{status['engine']}: built from other Rust sources; use the wheel of the CI run of this commit"
        for status in statuses
        if status["loaded"] and status["source_digest"] != crate_source_digest(str(status["crate"]))
    ] + [
        f"{status['engine']}: names commit {status['build_commit']}, this checkout is {commit}; delete rapidtriage/native "
        "and engines/rust/target, then build the engines and the wheel again"
        for status in statuses
        if status["loaded"] and status["build_commit"] != commit
    ]


def files_naming_this_computer(root: Path) -> list[str]:
    """Files that hold the path of this checkout, and Rust engines that hold the home folder of whoever builds them.

    Only the engines are searched for the home folder: the sources and the manual have invented ones as examples."""

    def spellings(folder: Path) -> list[bytes]:
        text = str(folder).lower()
        return [spelling.encode() for spelling in (text, text.replace("\\", "/"), text.replace("\\", "\\\\"))]

    engines = root / "app" / "site-packages" / "rapidtriage" / "native"
    checkout, home = spellings(REPO_ROOT), spellings(Path.home())
    found = []
    for path in sorted(root.rglob("*")):
        if path.is_file():
            content = path.read_bytes().lower()
            if any(text in content for text in (*checkout, *(home if path.is_relative_to(engines) else ()))):
                found.append(path.relative_to(root).as_posix())
    return found


def smoke_test(root: Path, version: str) -> None:
    """Start the finished bundle as a customer would and require its version, engines and libraries."""
    python = str(root / "app" / "python" / "python.exe")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        home = Path(folder)
        shell = str(Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe")
        printed = run_bundle([shell, "/d", "/c", str(root / "rapidtriage.bat"), "--version"], home).strip()
        if printed != f"rapidtriage {version}":
            raise BundleError(f"the bundle prints {printed!r} for --version, expected rapidtriage {version}")
        statuses = json.loads(run_bundle([python, "-B", "-c", SMOKE], home).splitlines()[-1])
        problems = engine_problems(statuses, checkout_commit(REPO_ROOT) or "")
    if problems:
        raise BundleError("the wheel's Rust engines cannot be released:\n  " + "\n  ".join(problems))


def write_text(path: Path, text: str) -> None:
    """Korean text old Notepad versions read: UTF-8 with a BOM and CRLF."""
    path.write_text(text, encoding="utf-8-sig", newline="\r\n")


def assemble(root: Path, project_wheel: Path, downloads: Path, edition: str) -> None:
    """Everything of the bundle except SHA256SUMS."""
    app = root / "app"
    python_dir, site_packages = app / "python", app / "site-packages"
    site_packages.mkdir(parents=True)
    with zipfile.ZipFile(fetch(PYTHON_URL, PYTHON_SHA256, downloads)) as archive:
        archive.extractall(python_dir)
    (path_file,) = python_dir.glob("python*._pth")
    path_file.write_text(f"{path_file.stem}.zip\n.\n..\\site-packages\n", encoding="ascii")
    for wheel in (*fetch_wheels(downloads), project_wheel):
        unpack_wheel(wheel, site_packages)
    problems = closure_problems(site_packages) + missing_vc_runtime(app)
    if problems:
        raise BundleError("the bundle is incomplete:\n  " + "\n  ".join(problems))

    shutil.copy2(BUNDLE_FILES / "launcher.py", app / "launcher.py")
    shutil.copy2(LOCK_FILE, app / LOCK_FILE.name)
    for name in LAUNCHERS:
        (root / name).write_bytes((BUNDLE_FILES / name).read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
    write_text(root / "README.txt", (BUNDLE_FILES / "README.txt").read_text(encoding="utf-8"))
    guide = (BUNDLE_FILES / "first-steps-ko.txt").read_text(encoding="utf-8")
    write_text(root / GUIDE_NAME, guide.replace("{edition}", edition).replace("{zip}", bundle_name(root.name.partition("-")[2])))
    write_text(root / "LICENSE.txt", (REPO_ROOT / "LICENSE").read_text(encoding="utf-8"))
    (root / "docs").mkdir()
    for name in DOCS:
        shutil.copy2(REPO_ROOT / "docs" / name, root / "docs" / name)

    compiled = subprocess.run(
        [str(python_dir / "python.exe"), "-m", "compileall", "-q", "-j", "2", "--invalidation-mode", "unchecked-hash",
         "-s", str(root), str(site_packages)],
        check=False, capture_output=True, encoding="utf-8", errors="replace",
    )
    if compiled.returncode:
        raise BundleError(f"compiling the bundled packages failed:\n{(compiled.stdout + compiled.stderr)[-4000:]}")
    notices = subprocess.run(
        [sys.executable, str(NOTICES_SCRIPT), "--site-packages", str(site_packages), "--output", str(root / NOTICES_NAME)],
        check=False,
    )
    if notices.returncode or not (root / NOTICES_NAME).is_file():
        raise BundleError("third-party-notices.py refused the bundled packages; see its message above.")
    add_interpreter_licences(
        root / NOTICES_NAME,
        python_dir / "LICENSE.txt",
        fetch(PYTHON_LICENCES_URL, PYTHON_LICENCES_SHA256, downloads),
    )
    check_path_lengths(root)


def add_interpreter_licences(notices: Path, *licences: Path) -> None:
    """Append CPython's licences: the LICENSE.txt of the Windows build (with bzip2, libffi, OpenSSL and the
    Visual C++ runtime) and the documentation's list of incorporated software (expat, libmpdec, zlib, ...)."""
    rule = "=" * 78
    with notices.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"\n{rule}\nPython 인터프리터 (CPython {PYTHON_VERSION}, {PYTHON_URL})\n{rule}\n\n{SQLITE_NOTICE}\n")
        for licence in licences:
            handle.write(f"\n[{licence.name}] {'-' * 60}\n\n{licence.read_text(encoding='utf-8')}\n")


def check_path_lengths(root: Path) -> None:
    """Windows opens paths up to 260 characters unless long paths are switched on: leave room for the install folder."""
    longest = max((path.relative_to(root.parent).as_posix() for path in root.rglob("*")), key=len)
    if len(longest) > MAX_RELATIVE_PATH:
        raise BundleError(f"path too long for Windows below a normal folder ({len(longest)} characters): {longest}")


def write_zip(root: Path, target: Path, moment: tuple[int, int, int, int, int, int]) -> None:
    """Zip ``root`` with fixed order and times: the same inputs give the same bytes."""
    partial = target.with_suffix(".partial")
    with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path in sorted(root.rglob("*")):
            if path.is_file():
                entry = zipfile.ZipInfo(path.relative_to(root.parent).as_posix(), moment)
                entry.compress_type = zipfile.ZIP_DEFLATED
                archive.writestr(entry, path.read_bytes())
    os.replace(partial, target)


def bundle_name(version: str) -> str:
    return f"rapidtriage-{version}-windows-x64.zip"


def build(wheel: Path, work_dir: Path, output_dir: Path, *, trial: bool = False) -> Path:
    if sys.platform != "win32":
        raise BundleError("the bundle is compiled and started with its own Windows Python: build it on Windows.")
    if not NOTICES_SCRIPT.is_file():
        raise BundleError(
            f"{NOTICES_SCRIPT.relative_to(REPO_ROOT).as_posix()} is missing. The bundle must carry the licences of "
            "what it ships and is not built without it."
        )
    version = check_project_wheel(wheel)
    if version != project_version():
        raise BundleError(f"{wheel.name} is version {version}, this checkout is {project_version()}.")
    problems = lock_problems(read_lock(LOCK_FILE.read_text(encoding="utf-8")))
    if problems:
        raise BundleError(
            f"{LOCK_FILE.name} does not match pyproject.toml; run this script with --update-lock and commit the file:\n  "
            + "\n  ".join(problems)
        )
    downloads = work_dir / "downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    root = work_dir / f"RapidTriage-{version}"
    if root.exists():
        shutil.rmtree(root)
    with zipfile.ZipFile(wheel) as archive:
        moment = max(member.date_time for member in archive.infolist())
    committed = subprocess.run(
        ["git", "log", "-1", "--format=%cs"], cwd=REPO_ROOT, capture_output=True, encoding="utf-8", check=True
    ).stdout.strip()
    assemble(root, wheel, downloads, f"{'시험판' if trial else version}, {committed}")
    if named := files_naming_this_computer(root):
        raise BundleError(
            f"these files name a folder of this computer: {', '.join(named[:10])}. "
            "Build the engines with scripts/build-native-accel.py and the wheel again."
        )
    before = tree_hashes(root)
    (root / SUMS_NAME).write_text("".join(f"{digest}  {name}\n" for name, digest in before.items()), encoding="utf-8", newline="\n")
    smoke_test(root, version)
    after = tree_hashes(root)
    del after[SUMS_NAME]
    if after != before:
        changed = sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))
        raise BundleError(f"running the bundle changed its own folder: {', '.join(changed[:10])}")
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / bundle_name(version)
    write_zip(root, target, moment)
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--wheel", type=Path, help=f"rapidtriage wheel with the Rust engines ({PYTHON_TAG}-{PLATFORM_TAG})")
    action.add_argument("--update-lock", action="store_true", help=f"Resolve again and rewrite {LOCK_FILE.name}")
    parser.add_argument("--trial", action="store_true", help=f"Say in {GUIDE_NAME} that this is a trial version")
    parser.add_argument("--work-dir", type=Path, default=REPO_ROOT / "build" / "windows-bundle", help="Downloads and the unzipped bundle")
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "release", help="Where the ZIP goes")
    args = parser.parse_args(argv)
    started = time.monotonic()
    try:
        if args.update_lock:
            update_lock()
            return 0
        target = build(args.wheel.resolve(), args.work_dir.resolve(), args.output_dir.resolve(), trial=args.trial)
    except BundleError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Built {target} ({target.stat().st_size / 1_000_000:.1f} MB) in {time.monotonic() - started:.0f} s")
    print(f"SHA-256 {sha256_file(target)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
