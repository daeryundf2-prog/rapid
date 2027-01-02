#!/usr/bin/env python3
"""Write the third-party licence notice of a Rapid distribution and block licences we cannot ship.

The notice covers every Python distribution installed in ``--site-packages`` (metadata and licence
files), the Rust crates and C++ libraries compiled into those distributions, the npm packages and fonts bundled in the
console, and the Rust crates in the engines. The console and crate licences come from
``scripts/third-party-licenses.json``, which must name every runtime entry of
``frontend/package-lock.json`` and ``engines/rust/Cargo.lock`` and every embedded crate.

Exit codes: 0 notice written; 1 notice written, but a package has an unknown or disallowed licence
or is missing from the data file (each is listed on stderr); 2 nothing written.

Usage:
    python scripts/third-party-notices.py --site-packages DIR --output THIRD-PARTY-NOTICES.txt [--json]
    python scripts/third-party-notices.py --update-bundled --site-packages DIR --cargo-registry DIR --rust-toolchain DIR

The second form rebuilds the data file after a lock file changed. It reads an installed
``frontend/node_modules`` (``--node-modules``), ``~/.cargo/registry/src/<index>`` filled by
``cargo fetch --locked``, and ``~/.rustup/toolchains/<toolchain>`` with its documentation. The
licence files of the crates embedded in the Python packages are downloaded from crates.io.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import importlib.metadata
import io
import json
import re
import sys
import tarfile
import urllib.request
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression
from packaging.utils import canonicalize_name

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_FILE = REPO_ROOT / "scripts" / "third-party-licenses.json"
PACKAGE_LOCK = REPO_ROOT / "frontend" / "package-lock.json"
CARGO_LOCK = REPO_ROOT / "engines" / "rust" / "Cargo.lock"
# WHY: provenance: core-js 3.51.0 is compiled into the build of pdf.js that the console serves; its package does not hold this text.
CORE_JS_LICENSE = REPO_ROOT / "frontend" / "src" / "assets" / "LICENSE-core-js.txt"
PRETENDARD_LICENSE = REPO_ROOT / "frontend" / "src" / "assets" / "fonts" / "LICENSE-Pretendard.txt"
CID_MAPS_LICENSE = REPO_ROOT / "rapidtriage" / "core" / "pdf_cid_maps" / "LICENSE.txt"
TINYASR = REPO_ROOT / "engines" / "tinyasr"
TEXTDUP_LICENSE = REPO_ROOT / "engines" / "rust" / "crates" / "rapid-textdup" / "LICENSE.txt"
OWN_DISTRIBUTION = "rapidtriage"

PYTHON, EMBEDDED, NPM, CARGO, SOURCE = "python", "embedded", "npm", "cargo", "source"
SECTIONS = (
    (PYTHON, "Python 패키지"),
    (EMBEDDED, "Python 패키지 안에 든 Rust 크레이트와 C++ 라이브러리"),
    (NPM, "콘솔에 포함된 npm 패키지와 글꼴"),
    (CARGO, "Rust 엔진에 포함된 크레이트와 표준 라이브러리"),
    (SOURCE, "옮겨 쓴 코드와 자료"),
)
PDFJS_LICENSE = "Apache-2.0 AND BSD-3-Clause AND BSD-2-Clause AND MIT"
PDFJS_LICENSES = ("cmaps/LICENSE", "standard_fonts/LICENSE_FOXIT", "wasm/LICENSE_JBIG2", "wasm/LICENSE_OPENJPEG", "wasm/LICENSE_PDFJS_JBIG2", "wasm/LICENSE_PDFJS_OPENJPEG")
"""Of what the console serves beside pdf.js (``PDF_ASSETS`` in frontend/vite.config.ts)."""
BUNDLED_DEV_PACKAGES = ("@fontsource-variable/jetbrains-mono", "pretendard", "rolldown", "vite")
VITE_TOOLCHAIN_HEADING = "# Licenses of bundled dependencies"
RUST_STD = "Rust standard library"
RUST_STD_LICENSE = "(MIT OR Apache-2.0) AND Unicode-3.0 AND Apache-2.0 WITH LLVM-exception"
RUST_STD_TEXTS = ("Apache-2.0.txt", "LLVM-exception.txt", "MIT.txt", "Unicode-3.0.txt")
RUST_STD_CRATES = ("addr2line", "adler2", "cfg-if", "gimli", "hashbrown", "memchr", "miniz_oxide", "object", "rustc-demangle")

RUST_BUILD_MARK = b"/rustc/"
CRATE_URL = "https://static.crates.io/crates/{name}/{name}-{version}.crate"
# WHY: provenance: dissect/util/_native.src/Cargo.lock of the dissect_util-3.24 source archive on PyPI; the wheel has no SBOM.
CRATES_WITHOUT_SBOM = {
    ("dissect.util", "3.24"): (
        ("autocfg", "1.4.0"), ("byteorder", "1.5.0"), ("cfg-if", "1.0.0"), ("heck", "0.5.0"), ("indoc", "2.0.5"),
        ("libc", "0.2.161"), ("lz4_flex", "0.11.3"), ("lzokay-native", "0.1.0"), ("memoffset", "0.9.1"),
        ("once_cell", "1.21.3"), ("portable-atomic", "1.9.0"), ("proc-macro2", "1.0.89"), ("pyo3", "0.26.0"),
        ("pyo3-build-config", "0.26.0"), ("pyo3-ffi", "0.26.0"), ("pyo3-macros", "0.26.0"),
        ("pyo3-macros-backend", "0.26.0"), ("quote", "1.0.37"), ("static_assertions", "1.1.0"), ("syn", "2.0.85"),
        ("target-lexicon", "0.13.2"), ("thiserror", "1.0.65"), ("thiserror-impl", "1.0.65"), ("twox-hash", "1.6.3"),
        ("unicode-ident", "1.0.13"), ("unindent", "0.2.3"),
    ),
}
# WHY: provenance: the wheel's LICENSE.txt leaves these out. The versions are those of .env (vcpkg baseline) and
# cpp/thirdparty/versions.txt of apache-arrow-27.0.0; the names are in the DLLs the bundle ships, or their code is needed by them.
CPP_LIBRARIES = {
    ("pyarrow", "27.0.0"): (
        ("abseil-cpp", "20260107.1"), ("bzip2", "1.0.8"), ("curl", "8.23.0"), ("mimalloc", "3.4.1"), ("nlohmann-json", "3.12.0"),
        ("simdjson", "5.3.0"), ("uriparser", "1.0.3"), ("utf8proc", "2.12.0"), ("xsimd", "14.3.0"),
    ),
}
# WHY: provenance: these leave no version in the DLLs; those of the others were read there.
CPP_VERSIONS_NOT_IN_FILES = frozenset({"mimalloc", "uriparser", "utf8proc", "xsimd"})
GITHUB = "https://raw.githubusercontent.com"
CPP_LICENSES = {
    "abseil-cpp": ("Apache-2.0", f"{GITHUB}/abseil/abseil-cpp/{{version}}/LICENSE"),
    "bzip2": ("bzip2-1.0.6", "https://sourceware.org/git/?p=bzip2.git;a=blob_plain;f=LICENSE;hb=bzip2-{version}"),
    "curl": ("curl", f"{GITHUB}/curl/curl/curl-{{version_}}/COPYING"),
    "mimalloc": ("MIT", f"{GITHUB}/microsoft/mimalloc/v{{version}}/LICENSE"),
    "nlohmann-json": ("MIT", f"{GITHUB}/nlohmann/json/v{{version}}/LICENSE.MIT"),
    "simdjson": ("Apache-2.0", f"{GITHUB}/simdjson/simdjson/v{{version}}/LICENSE"),
    "uriparser": ("BSD-3-Clause", f"{GITHUB}/uriparser/uriparser/uriparser-{{version}}/COPYING.BSD-3-Clause"),
    "utf8proc": ("MIT AND Unicode-DFS-2015", f"{GITHUB}/JuliaStrings/utf8proc/v{{version}}/LICENSE.md"),
    "xsimd": ("BSD-3-Clause", f"{GITHUB}/xtensor-stack/xsimd/{{version}}/LICENSE"),
}
WEBASSEMBLY_CRATES = frozenset({"wasi", "wit-bindgen-rt"})
# WHY: provenance: Pillow's SBOM names every library it can use. A build with libimagequant has this attribute
# name in PIL._imaging; FriBiDi is loaded from its own library file and is never compiled in.
OPTIONAL_COMPONENTS = {"libimagequant": b"imagequant_version", "FriBiDi": b""}

ALLOWED_LICENSES = frozenset(
    {
        "0BSD", "Apache-2.0", "BlueOak-1.0.0", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0", "CC0-1.0", "FTL", "HPND", "IJG", "ISC",
        "MIT", "MIT-0", "MIT-CMU", "MPL-2.0", "OFL-1.1", "PSF-2.0", "Python-2.0", "Python-2.0.1", "Unicode-3.0",
        "Unicode-DFS-2015", "Unicode-DFS-2016", "Unlicense", "X11", "Zlib", "bzip2-1.0.6", "curl", "libtiff",
    }
)
ALLOWED_EXCEPTIONS = frozenset({"LLVM-exception"})
LGPL_LICENSES = frozenset(
    f"LGPL-{version}{suffix}" for version in ("2.0", "2.1", "3.0") for suffix in ("", "-only", "-or-later")
)

BSD_UNSPECIFIED = "BSD"
LICENSE_NAMES = {
    "apache 2.0": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "bsd": BSD_UNSPECIFIED,
    "bsd license": BSD_UNSPECIFIED,
    "mit license": "MIT",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "psf": "PSF-2.0",
    "psfl": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
    "isc license (iscl)": "ISC",
    "the mit license (mit)": "MIT",
    "the unlicense (unlicense)": "Unlicense",
    "zlib/libpng license": "Zlib",
}
LICENSE_NAME_MAX_CHARS = 100
LICENSE_FILE = re.compile(r"^(?:un)?licen[cs]es?\b|^(?:un)?licen[cs]e[-_.]|^(?:copying|copyright|notice|authors|third.?party)", re.IGNORECASE)
CODE_SUFFIXES = frozenset({".py", ".pyc", ".pyi", ".pyd", ".so", ".dll", ".json", ".js", ".rs"})


class NoticeError(Exception):
    """``str(exc)`` is the Korean reason no notice can be written."""


@dataclass
class Package:
    ecosystem: str
    name: str
    version: str
    license: str
    texts: list[tuple[str, str]]
    problem: str = ""
    note: str = ""
    crates: tuple[tuple[str, str], ...] = ()

    def summary(self) -> dict[str, object]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "license": self.license,
            "license_files": [name for name, _text in self.texts],
            "allowed": not self.problem,
            "problem": self.problem,
        }


@dataclass
class LicenseFacts:
    """An SPDX expression, or why none could be stated."""

    expression: str = ""
    problem: str = ""
    declared: list[str] = field(default_factory=list)


def allowed_expression(expression: str, *, allow_lgpl: bool = False) -> bool:
    """Whether a canonical SPDX expression can be satisfied with allowed licenses only
    (``OR``: one side is enough, ``AND``: both sides, ``WITH``: an allowed license and an exception
    that only adds permissions)."""
    tokens = expression.replace("(", " ( ").replace(")", " ) ").split()

    def operand() -> bool:
        token = tokens.pop(0)
        if token == "(":
            result = either()
            tokens.pop(0)
            return result
        name = token.removesuffix("+")
        result = name in ALLOWED_LICENSES or (allow_lgpl and name in LGPL_LICENSES)
        if tokens and tokens[0] == "WITH":
            tokens.pop(0)
            result = tokens.pop(0) in ALLOWED_EXCEPTIONS and result
        return result

    def both() -> bool:
        result = operand()
        while tokens and tokens[0] == "AND":
            tokens.pop(0)
            result = operand() and result
        return result

    def either() -> bool:
        result = both()
        while tokens and tokens[0] == "OR":
            tokens.pop(0)
            result = both() or result
        return result

    return either()


def spdx_from_name(name: str, texts: Iterable[tuple[str, str]]) -> str:
    """SPDX expression of a ``License`` value or license classifier; empty when not recognised."""
    collapsed = " ".join(name.split())
    known = LICENSE_NAMES.get(collapsed.lower())
    if known == BSD_UNSPECIFIED:
        bodies = " ".join(" ".join(text.split()).lower() for _name, text in texts)
        if "redistribution and use in source and binary forms" not in bodies:
            return ""
        return "BSD-3-Clause" if re.search(r"neither the names? of", bodies) else "BSD-2-Clause"
    if known:
        return known
    try:
        return canonicalize_license_expression(collapsed)
    except InvalidLicenseExpression:
        return ""


def license_facts(metadata: importlib.metadata.PackageMetadata, texts: list[tuple[str, str]]) -> LicenseFacts:
    """The license a distribution declares. ``License-Expression`` decides alone; otherwise the
    ``License`` name and every license classifier must be recognised, and all of them apply."""
    expression = " ".join(str(metadata.get("License-Expression") or "").split())
    if expression:
        try:
            return LicenseFacts(canonicalize_license_expression(expression), declared=[expression])
        except InvalidLicenseExpression:
            return LicenseFacts(problem=f"SPDX 식을 해석할 수 없음: {expression}", declared=[expression])
    names = [
        value.split("::")[-1].strip()
        for value in metadata.get_all("Classifier") or []
        if value.startswith("License ::") and value.strip() != "License :: OSI Approved"
    ]
    stated = str(metadata.get("License") or "").strip()
    if stated and stated.upper() != "UNKNOWN" and (len(stated) <= LICENSE_NAME_MAX_CHARS or not names):
        names.insert(0, stated)
    if not names:
        return LicenseFacts(problem="라이선스 표시가 없음")
    found = [spdx_from_name(name, texts) for name in names]
    unknown = [" ".join(name.split())[:LICENSE_NAME_MAX_CHARS] for name, spdx in zip(names, found, strict=True) if not spdx]
    if unknown:
        return LicenseFacts(problem=f"알 수 없는 라이선스: {', '.join(unknown)}", declared=names)
    unique = list(dict.fromkeys(found))
    joined = unique[0] if len(unique) == 1 else " AND ".join(f"({spdx})" for spdx in unique)
    return LicenseFacts(joined, declared=names)


def read_text(path: Path) -> str:
    return decode_text(path.read_bytes())


def decode_text(data: bytes) -> str:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp1252", errors="replace")
    return text.replace("\r\n", "\n").strip("\n")


def is_license_file(name: str) -> bool:
    path = PurePosixPath(name)
    return bool(LICENSE_FILE.search(path.name)) and path.suffix.lower() not in CODE_SUFFIXES


def distribution_files(distribution: importlib.metadata.Distribution) -> list[tuple[str, Path]]:
    """Installed files as (path relative to site-packages, location), scripts outside it left out."""
    return [
        (str(PurePosixPath(*entry.parts)), Path(str(distribution.locate_file(entry))))
        for entry in distribution.files or []
        if ".." not in entry.parts
    ]


def component_licenses(component: Mapping[str, object]) -> list[str]:
    """SPDX expressions of a CycloneDX component; all of them apply."""
    names = []
    for entry in component.get("licenses") or []:  # type: ignore[attr-defined]
        stated = entry.get("license") or {}
        names.append(str(entry.get("expression") or stated.get("id") or stated.get("name") or ""))
    return names


def is_left_out(component: str, files: list[tuple[str, Path]]) -> bool:
    """Whether an optional library the SBOM names is absent from the installed files."""
    if component not in OPTIONAL_COMPONENTS:
        return False
    if any(component.lower() in path.name.lower() for _name, path in files):
        return False
    mark = OPTIONAL_COMPONENTS[component]
    return not mark or not any(mark in path.read_bytes() for _name, path in files if path.suffix.lower() in {".pyd", ".so"})


def embedded_code(name: str, version: str, files: list[tuple[str, Path]]) -> tuple[tuple[tuple[str, str], ...], str]:
    """Rust crates and C++ libraries compiled into a distribution, from its SBOM or the lists above, and why the
    code inside cannot be shipped or stated."""
    crates = set()
    problems = []
    for relative, path in files:
        if PurePosixPath(relative).parent.name != "sboms" or path.suffix.lower() != ".json":
            continue
        for component in json.loads(path.read_text(encoding="utf-8")).get("components") or []:
            inner = str(component.get("name") or "")
            if str(component.get("purl") or "").startswith("pkg:cargo/"):
                crates.add((inner, str(component["version"])))
                continue
            licenses = component_licenses(component)
            allowed = licenses and all(is_allowed_name(license_name) for license_name in licenses)
            if not allowed and not is_left_out(inner, files):
                problems.append(f"안에 든 {inner}의 라이선스가 허용 목록에 없음: {', '.join(licenses) or '표시 없음'}")
    if not crates:
        crates.update(CRATES_WITHOUT_SBOM.get((name, version), ()))
    libraries = CPP_LIBRARIES.get((name, version), ())
    if not libraries and name in {listed for listed, _version in CPP_LIBRARIES}:
        problems.append("이 버전에 든 C++ 라이브러리의 목록이 없음")
    if not crates and any(RUST_BUILD_MARK in path.read_bytes() for _name, path in files if path.suffix.lower() in {".pyd", ".so"}):
        problems.append("Rust 코드가 들어 있지만 크레이트 목록이 없음")
    crates.update(libraries)
    return tuple(sorted(crate for crate in crates if crate[0] not in WEBASSEMBLY_CRATES)), "; ".join(problems)


def is_allowed_name(expression: str) -> bool:
    try:
        return allowed_expression(canonicalize_license_expression(expression))
    except InvalidLicenseExpression:
        return False


def python_package(distribution: importlib.metadata.Distribution) -> Package:
    """One installed distribution. LGPL passes only for an extension module, which the user can
    replace with another build as LGPL section 4 requires."""
    files = distribution_files(distribution)
    declared = {PurePosixPath(name).name for name in distribution.metadata.get_all("License-File") or []}
    texts: list[tuple[str, str]] = []
    for name, path in sorted(files):
        in_metadata = PurePosixPath(name).parts[0].endswith(".dist-info")
        if (is_license_file(name) or (in_metadata and path.name in declared)) and path.is_file():
            text = read_text(path)
            if text and all(text != seen for _name, seen in texts):
                texts.append((name, text))
    facts = license_facts(distribution.metadata, texts)
    is_extension = any(path.suffix.lower() in {".pyd", ".so"} for _name, path in files)
    problem = facts.problem
    if not problem and not allowed_expression(facts.expression, allow_lgpl=is_extension):
        problem = "허용 목록에 없는 라이선스"
    name = str(distribution.metadata["Name"])
    crates, inner_problem = embedded_code(name, distribution.version, files)
    note = ""
    if "LGPL" in facts.expression:
        note = (
            f"소스: https://pypi.org/project/{name}/{distribution.version}/#files 의 소스 묶음(.tar.gz). "
            "이 라이브러리의 파일은 직접 고쳐 만든 것으로 바꿔 넣을 수 있습니다."
        )
    return Package(
        PYTHON,
        name,
        distribution.version,
        facts.expression or ", ".join(" ".join(name.split())[:LICENSE_NAME_MAX_CHARS] for name in facts.declared) or "표시 없음",
        texts,
        "; ".join(part for part in (problem, inner_problem) if part),
        note,
        crates,
    )


def python_packages(site_packages: Path) -> list[Package]:
    if not site_packages.is_dir():
        raise NoticeError(f"site-packages 폴더가 없습니다: {site_packages}. 패키지를 설치한 폴더를 --site-packages로 지정하십시오.")
    found: dict[str, Package] = {}
    for distribution in importlib.metadata.distributions(path=[str(site_packages)]):
        name = distribution.metadata["Name"] if distribution.metadata else None
        if not name:
            raise NoticeError(f"이름 없는 패키지 메타데이터가 있습니다: {site_packages}. 패키지를 다시 설치하십시오.")
        if canonicalize_name(name) != OWN_DISTRIBUTION:
            found[canonicalize_name(name)] = python_package(distribution)
    if not found:
        raise NoticeError(f"설치된 패키지가 없습니다: {site_packages}. 패키지를 설치한 폴더를 --site-packages로 지정하십시오.")
    return [found[name] for name in sorted(found)]


def npm_lock_entries(lock: Path = PACKAGE_LOCK) -> set[tuple[str, str]]:
    """(name, version) of every npm package whose code or font files are in the built console: the
    runtime dependencies and the ``BUNDLED_DEV_PACKAGES`` that leave files or helpers in it."""
    entries = set()
    for path, entry in json.loads(lock.read_text(encoding="utf-8"))["packages"].items():
        name = path.rpartition("node_modules/")[2]
        # WHY: provenance: an optional package is one that Node.js needs, as the canvas of pdfjs-dist; none is in the console.
        if name and (not (entry.get("dev") or entry.get("devOptional") or entry.get("optional")) or name in BUNDLED_DEV_PACKAGES):
            entries.add((name, str(entry["version"])))
    return entries


def cargo_lock_entries(lock: Path = CARGO_LOCK) -> set[tuple[str, str]]:
    """(name, version) of every crates.io package of the workspace. Cargo.lock does not tell build
    tools from linked crates, so both are listed; crates without a source are our own."""
    packages = tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
    return {(str(entry["name"]), str(entry["version"])) for entry in packages if "source" in entry}


def bundled_packages(data: Mapping[str, object]) -> list[Package]:
    texts: Mapping[str, str] = data["texts"]  # type: ignore[assignment]
    packages = []
    for entry in data["packages"]:  # type: ignore[attr-defined]
        expression = canonicalize_license_expression(entry["license"])
        packages.append(
            Package(
                entry["ecosystem"],
                entry["name"],
                entry["version"],
                expression,
                [(name, texts[digest]) for name, digest in entry["files"].items()],
                "" if allowed_expression(expression) else "허용 목록에 없는 라이선스",
            )
        )
    return packages


def missing_bundled(
    data: Mapping[str, object], *, package_lock: Path = PACKAGE_LOCK, cargo_lock: Path = CARGO_LOCK
) -> list[Package]:
    """Lock file entries the committed licence data does not cover (name and exact version)."""
    known = {(entry["ecosystem"], entry["name"], entry["version"]) for entry in data["packages"]}  # type: ignore[attr-defined]
    locked = {NPM: npm_lock_entries(package_lock), CARGO: cargo_lock_entries(cargo_lock)}
    return [
        Package(ecosystem, name, version, "표시 없음", [], f"{DATA_FILE.name}에 라이선스 정보가 없음(--update-bundled로 갱신)")
        for ecosystem, entries in locked.items()
        for name, version in sorted(entries)
        if (ecosystem, name, version) not in known
    ]


def embedded_packages(data: Mapping[str, object], hosts: Iterable[Package]) -> list[Package]:
    """The crates compiled into ``hosts``, each with the packages that hold it."""
    held: dict[tuple[str, str], list[str]] = {}
    for host in hosts:
        for crate in host.crates:
            held.setdefault(crate, []).append(f"{host.name} {host.version}")
    known = {(package.name, package.version): package for package in bundled_packages(data) if package.ecosystem == EMBEDDED}
    unknown = f"{DATA_FILE.name}에 라이선스 정보가 없음(--update-bundled로 갱신)"
    packages = []
    for crate, names in sorted(held.items()):
        package = known.get(crate) or Package(EMBEDDED, *crate, "표시 없음", [], unknown)
        package.note = f"들어 있는 곳: {', '.join(names)}"
        if crate[0] in CPP_VERSIONS_NOT_IN_FILES:
            package.note += ". 버전은 그 패키지의 공개 빌드 설정에 적힌 것이며, 실행 파일에서는 확인하지 못했습니다"
        packages.append(package)
    return packages


def ported_sources() -> list[Package]:
    return [
        Package(SOURCE, "CPython difflib (rapid-textdup)", "3.12.12", "Python-2.0", [("LICENSE.txt", read_text(TEXTDUP_LICENSE))]),
        Package(SOURCE, "TinyASR (rapid-tinyasr)", read_text(TINYASR / "REVISION").strip()[:7], "Apache-2.0", [("LICENSE", read_text(TINYASR / "LICENSE.txt"))]),
        Package(SOURCE, "Adobe mapping-resources-pdf (PDF 문자표)", "2dd5e53", "BSD-3-Clause", [("LICENSE.txt", read_text(CID_MAPS_LICENSE))]),
    ]


def render_notice(packages: list[Package]) -> str:
    """The notice: an index, then each package with its license texts (a text shared by several
    packages is printed once and referred to by number)."""
    rule = "=" * 78
    lines = [
        "Rapid 제3자 라이선스 고지 (Third-Party Notices)",
        "",
        "Rapid 배포물에 들어 있는 제3자 소프트웨어와 글꼴의 이름, 버전, 라이선스입니다.",
        "라이선스 전문은 뒤의 '라이선스 전문'에 있고, 대괄호 번호가 그 전문을 가리킵니다.",
    ]
    numbers: dict[str, int] = {}
    for ecosystem, title in SECTIONS:
        members = [package for package in packages if package.ecosystem == ecosystem]
        if not members:
            continue
        lines += ["", rule, f"{title} ({len(members)})", rule]
        for package in members:
            lines += ["", f"{package.name} {package.version}", f"  라이선스: {package.license}"]
            if package.note:
                lines.append(f"  {package.note}")
            for name, text in package.texts:
                number = numbers.setdefault(text, len(numbers) + 1)
                lines.append(f"  전문: [{number}] {name}")
            if not package.texts:
                lines.append("  전문: 패키지에 라이선스 파일이 없습니다")
    lines += ["", rule, f"라이선스 전문 ({len(numbers)})", rule]
    for text, number in numbers.items():
        lines += ["", f"[{number}] " + "-" * 70, "", text]
    return "\n".join(lines) + "\n"


def write_notice(site_packages: Path, output: Path, *, as_json: bool) -> int:
    data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    installed = python_packages(site_packages)
    bundled = [package for package in bundled_packages(data) if package.ecosystem != EMBEDDED]
    packages = [*installed, *embedded_packages(data, installed), *bundled, *missing_bundled(data), *ported_sources()]
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_notice(packages), encoding="utf-8", newline="\n")
    problems = [package for package in packages if package.problem]
    without_text = [package for package in packages if not package.texts and not package.problem]
    if as_json:
        report = {
            "output": str(output),
            "packages": [package.summary() for package in packages],
            "problems": [f"{package.name} {package.version}" for package in problems],
            "missing_license_text": [f"{package.name} {package.version}" for package in without_text],
        }
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"{output}: 패키지 {len(packages)}개, 문제 {len(problems)}개")
    for package in without_text:
        print(f"주의 {package.name} {package.version}: 라이선스 파일이 없어 전문을 싣지 못했습니다({package.license})", file=sys.stderr)
    for package in problems:
        print(f"배포 불가 {package.name} {package.version}: {package.problem} ({package.license})", file=sys.stderr)
    if problems:
        print("위 패키지를 배포물에서 빼거나, 라이선스를 검토한 뒤 허용 목록 또는 데이터 파일을 고치십시오.", file=sys.stderr)
    return 1 if problems else 0


def license_files_in(folder: Path) -> dict[str, str]:
    return {path.name: read_text(path) for path in sorted(folder.iterdir()) if path.is_file() and is_license_file(path.name)}


def npm_license(name: str, version: str, node_modules: Path) -> tuple[str, dict[str, str]]:
    """License and texts of an installed npm package. Of Vite only a preload helper is in the console,
    so the licenses of the build tool's own dependencies are left out."""
    folder = node_modules / name
    manifest = json.loads((folder / "package.json").read_text(encoding="utf-8")) if folder.is_dir() else {}
    if manifest.get("version") != version:
        raise NoticeError(f"{folder}에 {name} {version}이 없습니다(설치됨: {manifest.get('version')}). frontend에서 npm ci를 실행하십시오.")
    files = license_files_in(folder)
    if name == "pdfjs-dist":
        files |= {part: read_text(folder / part) for part in PDFJS_LICENSES}
        files[CORE_JS_LICENSE.name] = read_text(CORE_JS_LICENSE)
        return PDFJS_LICENSE, files
    if name == "pretendard":
        files = {PRETENDARD_LICENSE.name: read_text(PRETENDARD_LICENSE)}
    if name == "vite":
        files = {key: text.partition(VITE_TOOLCHAIN_HEADING)[0].rstrip() for key, text in files.items()}
    return str(manifest.get("license") or ""), files


def cargo_license(name: str, version: str, registry: Path) -> tuple[str, dict[str, str]]:
    """License and texts of an unpacked crate; older manifests write a choice as ``MIT/Apache-2.0``."""
    folder = registry / f"{name}-{version}"
    if not folder.is_dir():
        raise NoticeError(f"{folder}가 없습니다. engines/rust에서 `cargo fetch --locked`를 실행하십시오.")
    manifest = tomllib.loads((folder / "Cargo.toml").read_text(encoding="utf-8"))
    return str(manifest["package"].get("license") or "").replace("/", " OR "), license_files_in(folder)


def crate_archive_license(name: str, version: str) -> tuple[str, dict[str, str]]:
    """License and texts of a crate published on crates.io."""
    with urllib.request.urlopen(CRATE_URL.format(name=name, version=version), timeout=60) as response:
        archive = tarfile.open(fileobj=io.BytesIO(response.read()))
    folder = f"{name}-{version}"
    files = {}
    manifest = ""
    for member in archive.getmembers():
        path = PurePosixPath(member.name)
        handle = archive.extractfile(member) if path.parent.name == folder and len(path.parts) == 2 else None
        if handle is None or not (path.name == "Cargo.toml" or is_license_file(path.name)):
            continue
        text = decode_text(handle.read())
        if path.name == "Cargo.toml":
            manifest = text
        else:
            files[path.name] = text
    return str(tomllib.loads(manifest)["package"].get("license") or "").replace("/", " OR "), files


def cpp_license(name: str, version: str) -> tuple[str, dict[str, str]]:
    """License and text of a C++ library at the tag of its version."""
    expression, template = CPP_LICENSES[name]
    url = template.format(version=version, version_=version.replace(".", "_"))
    with urllib.request.urlopen(url, timeout=60) as response:
        return expression, {url.rpartition("/")[2] if name != "bzip2" else "LICENSE": decode_text(response.read())}


def rust_std_license(toolchain: Path) -> tuple[str, str, dict[str, str]]:
    """Version, license and texts of the standard library every engine links statically. Of the crates
    in the toolchain's notice only ``RUST_STD_CRATES`` are compiled into it on the supported platforms;
    the others are its test and build tools."""
    manifest = toolchain / "lib" / "rustlib" / "multirust-channel-manifest.toml"
    documents = toolchain / "share" / "doc" / "rust"
    notice = documents / "COPYRIGHT-library.html"
    if not manifest.is_file() or not notice.is_file():
        raise NoticeError(f"{toolchain}에 Rust 도구 체인 문서가 없습니다. `rustup component add rust-docs`를 실행하십시오.")
    version = re.search(r'^\[pkg\.rustc\]\s*^version = "(\S+)', manifest.read_text(encoding="utf-8"), re.MULTILINE)
    if version is None:
        raise NoticeError(f"{manifest}에서 rustc 버전을 읽지 못했습니다.")
    files = {name: read_text(documents / "licenses" / name) for name in RUST_STD_TEXTS}
    for section in read_text(notice).split("<h3>")[1:]:
        crate = html.unescape(section.partition("</h3>")[0]).split()[-1]
        if crate.rpartition("-")[0] in RUST_STD_CRATES:
            for name, text in re.findall(r"<summary><code>(.*?)</code></summary>\s*<pre>(.*?)</pre>", section, re.DOTALL):
                files[f"{crate}/{html.unescape(name)}"] = html.unescape(text).strip("\n").rstrip()
    return version[1], RUST_STD_LICENSE, files


def update_bundled(node_modules: Path, registry: Path, toolchain: Path, site_packages: Path) -> int:
    """Rebuild ``DATA_FILE`` for the current lock files, Rust toolchain and Python packages."""
    rows = [(CARGO, RUST_STD, *rust_std_license(toolchain))]
    rows += [(NPM, name, version, *npm_license(name, version, node_modules)) for name, version in npm_lock_entries()]
    rows += [(CARGO, name, version, *cargo_license(name, version, registry)) for name, version in cargo_lock_entries()]
    embedded = {crate for package in python_packages(site_packages) for crate in package.crates}
    rows += [
        (EMBEDDED, name, version, *(cpp_license if name in CPP_LICENSES else crate_archive_license)(name, version))
        for name, version in sorted(embedded)
    ]
    texts: dict[str, str] = {}
    packages = []
    for ecosystem, name, version, license_name, files in sorted(rows, key=lambda row: row[:3]):
        if not files:
            raise NoticeError(f"{name} {version}: 라이선스 파일이 없습니다. 배포처에서 전문을 확인하십시오.")
        digests = {}
        for file_name, text in files.items():
            digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
            texts[digest] = text
            digests[file_name] = digest
        packages.append(
            {"ecosystem": ecosystem, "name": name, "version": version, "license": canonicalize_license_expression(license_name), "files": digests}
        )
    payload = {"packages": packages, "texts": dict(sorted(texts.items()))}
    DATA_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{DATA_FILE}: 패키지 {len(packages)}개, 전문 {len(texts)}개")
    return 0


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="제3자 라이선스 고지를 만들고 배포할 수 없는 라이선스를 막습니다.")
    parser.add_argument("--site-packages", type=Path, help="배포물에 들어갈 Python 패키지가 설치된 폴더")
    parser.add_argument("--output", type=Path, help="만들 고지 파일(UTF-8)")
    parser.add_argument("--json", action="store_true", help="패키지별 판정을 JSON으로 출력")
    parser.add_argument("--update-bundled", action="store_true", help=f"잠금 파일에 맞춰 {DATA_FILE.name} 갱신")
    parser.add_argument("--node-modules", type=Path, default=REPO_ROOT / "frontend" / "node_modules")
    parser.add_argument("--cargo-registry", type=Path, help="~/.cargo/registry/src/<index> 폴더")
    parser.add_argument("--rust-toolchain", type=Path, help="엔진을 빌드한 ~/.rustup/toolchains/<toolchain> 폴더")
    args = parser.parse_args(argv)
    try:
        if args.update_bundled:
            if args.cargo_registry is None or args.rust_toolchain is None or args.site_packages is None:
                parser.error("--update-bundled에는 --site-packages, --cargo-registry, --rust-toolchain이 필요합니다")
            return update_bundled(args.node_modules, args.cargo_registry, args.rust_toolchain, args.site_packages)
        if args.site_packages is None or args.output is None:
            parser.error("--site-packages와 --output이 필요합니다")
        return write_notice(args.site_packages, args.output, as_json=args.json)
    except (NoticeError, OSError) as exc:
        print(f"라이선스 고지를 만들지 못했습니다: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
