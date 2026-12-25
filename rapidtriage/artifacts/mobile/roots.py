"""Mobile acquisition-root detection.

Rows are only classified inside a detected mobile acquisition root. A
Windows triage tree (AppData, browser extension ``_locales`` folders, Task
Manager settings, ...) carries JSON/CSV files whose generic keys look like
mobile rows; without an acquisition signature none of them is mobile data.

Signatures (structure/magic based, never absolute-path substrings):

* iOS backup: ``Manifest.db`` (SQLite magic) / ``Manifest.plist`` /
  ``Manifest.mbdb`` together with ``Info.plist`` or ``Status.plist`` in the
  same directory.
* Android data tree: path segments ``data/data/<package>`` or
  ``data/user/<n>/<package>`` or ``data/user_de/<n>/<package>`` (device-protected storage).
* Android adb backup: ``.ab`` file starting with ``ANDROID BACKUP`` (R5 L3: its tar members
  are unpacked in memory by ``adb_backup.collect_adb_backup``; R6 S2: with a run output, its
  SQLite members are copied to ``<output>/mobile-inner/`` and handed to the app parsers with
  :func:`adb_inner_hint` as the token-matching hint).
* Cellebrite UFED: ``.ufd`` / ``.ufdr`` / ``.ufdx`` or a report XML carrying
  the Cellebrite report namespace.
* Magnet AXIOM: ``.mfdb`` case database or ``Case Information`` file naming
  AXIOM/Magnet.
* Oxygen Forensic: ``.ofb`` / ``.ofbr`` or a report XML naming Oxygen.
* MSAB XRY: ``.xry`` / ``.xrep``.
* iOS file system: path segments ``var/mobile/Library|Containers|Media|Applications`` (the root is the folder above
  ``private`` or ``var``), or ``Library/SMS/sms.db`` when the examiner chose a folder inside.
* A Cellebrite or MD-RED report on its own: an XLSX, CSV or TSV with the columns or sheets of that tool (single file).
* ALEAPP / iLEAPP: the ``_TSV Exports`` folder of a report.
* Vendor export metadata sidecar (``export-metadata.json`` /
  ``export_manifest.json`` / ``*.export-metadata.json``) whose tool field
  names a known mobile vendor.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from ...core.evidence_json import evidence_json
from .._shared import JSON_READ_ERRORS
from .workbooks import is_cellebrite_header, workbook_tool

NO_MOBILE_ACQUISITION_NOTICE = "모바일 추출물 없음"

_SQLITE_MAGIC = b"SQLite format 3\x00"
_ADB_BACKUP_MAGIC = b"ANDROID BACKUP"
_IOS_MANIFEST_NAMES = {"manifest.db", "manifest.plist", "manifest.mbdb"}
_IOS_COMPANION_NAMES = {"info.plist", "status.plist"}
_VENDOR_SIDECAR_NAMES = {"export-metadata.json", "export_manifest.json", "export-manifest.json"}
_VENDOR_TOOL_KEYS = ("vendor_tool", "tool_name", "vendor", "tool", "source_tool", "acquisition_tool")
_VENDOR_TOKENS = (
    ("cellebrite", ("cellebrite", "ufed", "physical analyzer")),
    ("xry", ("xry", "msab")),
    ("graykey", ("graykey", "grayshift")),
    ("axiom", ("axiom", "magnet")),
    ("oxygen", ("oxygen",)),
    ("md-red", ("md-red", "mdred", "gmdsoft")),
    ("leapp", ("aleapp", "ileapp")),
)
ANDROID_TREE = "android-data-tree"
IOS_TREE = "ios-file-system"
_ANDROID_USER_MOUNTS = frozenset({"sdcard", "media_rw", "user", "runtime", "pass_through", "expand"})
_IOS_MOBILE_FOLDERS = frozenset({"library", "containers", "media", "applications"})
# WHY: format: the top folders of an Android system (system/core/rootdir) and of the mirror that Magisk keeps.
_ANDROID_TOP_FOLDERS = frozenset({
    "acct", "apex", "bin", "cache", "config", "d", "data", "data_mirror", "debug_ramdisk", "dev", "efs", "etc", "keydata", "lib", "linkerconfig",
    "metadata", "mnt", "odm", "odm_dlkm", "oem", "omr", "persist", "postinstall", "prism", "proc", "product", "res", "sbin", "sdcard", "second_stage_resources",
    "spu", "storage", "sys", "system", "system_ext", "system_root", "vendor", "vendor_dlkm",
})  # fmt: skip
_HEAD_BYTES = 8192
_PACKAGE_RE = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$", re.IGNORECASE)


@dataclass(frozen=True)
class MobileAcquisitionRoot:
    path: Path
    kind: str
    source_tool: str
    signature: str
    single_file: bool = False

    def contains(self, candidate: Path) -> bool:
        if self.single_file:
            return candidate == self.path
        try:
            candidate.relative_to(self.path)
        except ValueError:
            return False
        return True

    def device_file_owner(self, candidate: Path) -> str:
        """``app`` or ``system`` for a file of the phone's apps or system; empty for one its user stored or an examiner put there."""
        if self.kind not in (ANDROID_TREE, IOS_TREE) or not self.contains(candidate):
            return ""
        parts = [part.lower() for part in candidate.relative_to(self.path).parts]
        if self.kind == IOS_TREE:
            if parts[0] not in ("private", "var", "library", "containers", "system", "applications"):
                return ""
            if "file provider storage" in parts or "media" in parts and "downloads" in parts:
                return ""
            return "app" if "containers" in parts or "applications" in parts[1:] else "system"
        if parts[0] in ("sdcard", "storage") or parts[:2] == ["data", "media"] or parts[0] == "mnt" and parts[1] in _ANDROID_USER_MOUNTS:
            return "app" if any(pair in (("android", "data"), ("android", "obb")) for pair in zip(parts, parts[1:], strict=False)) else ""
        if parts[0] == "data" and parts[1:2] in (["data"], ["user"], ["user_de"]):
            return "app"
        return "system" if parts[0] in _ANDROID_TOP_FOLDERS else ""

    def relative_hint(self, candidate: Path) -> Path:
        """Root-relative hint path used for token matching (never absolute)."""

        if self.single_file:
            return Path(candidate.name)
        try:
            return Path(self.path.name) / candidate.relative_to(self.path)
        except ValueError:
            return Path(candidate.name)

    def to_details(self, walk_root: Path) -> dict[str, object]:
        try:
            relative = self.path.relative_to(walk_root).as_posix() or "."
        except ValueError:
            relative = str(self.path)
        return {
            "mobile_acquisition_root": relative,
            "mobile_acquisition_root_kind": self.kind,
            "mobile_acquisition_root_signature": self.signature,
        }


def _read_head(path: Path, size: int = _HEAD_BYTES) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(size)
    except OSError:
        return b""


def _sqlite_or_unreadable(path: Path) -> bool:
    """An unreadable ``Manifest.db`` keeps its backup root, so that collecting it reports the failure."""
    try:
        with path.open("rb") as handle:
            return handle.read(len(_SQLITE_MAGIC)) == _SQLITE_MAGIC
    except OSError:
        return True


def _vendor_from_text(text: str) -> str:
    lowered = text.lower()
    for vendor, tokens in _VENDOR_TOKENS:
        if any(token in lowered for token in tokens):
            return vendor
    return ""


def _vendor_sidecar_tool(path: Path) -> str:
    try:
        payload = evidence_json(path.read_bytes().decode("utf-8", errors="replace"))
    except (OSError, *JSON_READ_ERRORS):
        return ""
    if not isinstance(payload, Mapping):
        return ""
    for key in _VENDOR_TOOL_KEYS:
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            vendor = _vendor_from_text(value)
            if vendor:
                return vendor
    return ""


def _android_data_root(relative_parts: Sequence[str], walk_root: Path) -> Path | None:
    lowered = [part.lower() for part in relative_parts]
    for index in range(len(lowered) - 2):
        if lowered[index] != "data":
            continue
        if lowered[index + 1] == "data" and _PACKAGE_RE.match(relative_parts[index + 2]):
            return walk_root.joinpath(*relative_parts[:index]) if index else walk_root
        if (
            lowered[index + 1] in ("user", "user_de")
            and index + 3 < len(lowered)
            and lowered[index + 2].isdigit()
            and _PACKAGE_RE.match(relative_parts[index + 3])
        ):
            return walk_root.joinpath(*relative_parts[:index]) if index else walk_root
    return None


def _ios_file_system_root(relative_parts: Sequence[str], walk_root: Path) -> Path | None:
    lowered = [part.lower() for part in relative_parts]
    for index in range(len(lowered) - 2):
        if lowered[index : index + 2] == ["var", "mobile"] and lowered[index + 2] in _IOS_MOBILE_FOLDERS:
            top = index - 1 if index and lowered[index - 1] == "private" else index
            return walk_root.joinpath(*relative_parts[:top])
    if lowered[-3:] == ["library", "sms", "sms.db"]:
        return walk_root.joinpath(*relative_parts[:-3])
    return None


def _file_signature(path: Path, walk_root: Path) -> MobileAcquisitionRoot | None:
    name = path.name.lower()
    suffix = path.suffix.lower()
    parent = path.parent
    if name in _IOS_MANIFEST_NAMES:
        if name == "manifest.db" and not _sqlite_or_unreadable(path):
            return None
        siblings = {child.name.lower() for child in _safe_iterdir(parent)}
        if siblings & _IOS_COMPANION_NAMES:
            return MobileAcquisitionRoot(parent, "ios-backup", "ios-backup", path.name)
        return None
    if suffix == ".ab" and _read_head(path, len(_ADB_BACKUP_MAGIC)) == _ADB_BACKUP_MAGIC:
        return MobileAcquisitionRoot(path, "android-adb-backup", "android-adb-backup", path.name, single_file=True)
    if suffix in {".ufd", ".ufdr", ".ufdx"}:
        return MobileAcquisitionRoot(parent, "cellebrite-ufed", "cellebrite", path.name)
    if suffix == ".mfdb":
        return MobileAcquisitionRoot(parent, "magnet-axiom", "axiom", path.name)
    if suffix in {".ofb", ".ofbr"}:
        return MobileAcquisitionRoot(parent, "oxygen-forensic", "oxygen", path.name)
    if suffix in {".xry", ".xrep"}:
        return MobileAcquisitionRoot(parent, "msab-xry", "xry", path.name)
    if path.stem.lower().startswith("case information") and suffix in {".txt", ".xml"}:
        vendor = _vendor_from_text(_read_head(path).decode("utf-8", errors="replace"))
        if vendor == "axiom":
            return MobileAcquisitionRoot(parent, "magnet-axiom", "axiom", path.name)
        return None
    if suffix == ".xlsx":
        tool = workbook_tool(path)
        return MobileAcquisitionRoot(path, f"{tool}-workbook", tool, path.name, single_file=True) if tool else None
    if suffix == ".tsv" and parent.name.lower() == "_tsv exports":
        return MobileAcquisitionRoot(parent, "leapp-report", "leapp", parent.name)
    if suffix in {".csv", ".tsv"}:
        if is_cellebrite_header(_read_head(path).decode("utf-8", errors="replace").partition("\n")[0]):
            return MobileAcquisitionRoot(path, "cellebrite-table", "cellebrite", path.name, single_file=True)
        return None
    if suffix == ".xml" and (name == "report.xml" or _vendor_from_text(path.stem)):
        head = _read_head(path).decode("utf-8", errors="replace").lower()
        if "pa.cellebrite.com" in head or ("cellebrite" in head and "<project" in head):
            return MobileAcquisitionRoot(parent, "cellebrite-ufed-report", "cellebrite", path.name)
        if "oxygen forensic" in head:
            return MobileAcquisitionRoot(parent, "oxygen-forensic-report", "oxygen", path.name)
        return None
    if name in _VENDOR_SIDECAR_NAMES or name.endswith(".export-metadata.json"):
        vendor = _vendor_sidecar_tool(path)
        if vendor:
            return MobileAcquisitionRoot(parent, f"{vendor}-export-manifest", vendor, path.name)
    return None


def _safe_iterdir(directory: Path) -> list[Path]:
    try:
        return list(directory.iterdir())
    except OSError:
        return []


def detect_mobile_acquisition_roots(walk_root: Path, files: Iterable[Path]) -> list[MobileAcquisitionRoot]:
    roots: dict[tuple[str, str], MobileAcquisitionRoot] = {}
    for path in files:
        try:
            relative_parts = path.relative_to(walk_root).parts
        except ValueError:
            relative_parts = path.parts
        android_root = _android_data_root(relative_parts[:-1], walk_root)
        if android_root is not None:
            key = (str(android_root), ANDROID_TREE)
            roots.setdefault(key, MobileAcquisitionRoot(android_root, ANDROID_TREE, "android-data", "data/data"))
        ios_root = _ios_file_system_root(relative_parts, walk_root)
        if ios_root is not None:
            roots.setdefault((str(ios_root), IOS_TREE), MobileAcquisitionRoot(ios_root, IOS_TREE, "ios-file-system", "var/mobile"))
        root = _file_signature(path, walk_root)
        if root is not None:
            roots.setdefault((str(root.path), root.kind), root)
    return sorted(roots.values(), key=lambda item: (len(item.path.parts), str(item.path).lower()))


def adb_inner_hint(package: str, domain: str, member_path: str, *, safe: Callable[..., str]) -> PurePosixPath:
    """Root-relative hint ``apps/<package>/<domain>/<path>`` of an adb backup inner database (R6 S2).

    The extracted copy lives under a hashed run-output folder, so the app parsers' token matching
    (``is_chat_app_database_candidate`` / ``detect_chat_service``, data categories) uses this hint
    instead. It is never a filesystem path: every component goes through ``safe`` (the adb
    ``safe_component`` rule), so ``..``, drives and ``:`` never appear."""
    parts = [safe(part, fallback="_") for part in member_path.replace("\\", "/").split("/") if part]
    return PurePosixPath("apps", safe(package, fallback="_"), safe(domain, fallback="_"), *(parts or ["member.db"]))


def root_for_path(path: Path, roots: Sequence[MobileAcquisitionRoot]) -> MobileAcquisitionRoot | None:
    """Return the deepest acquisition root that contains ``path``."""

    best: MobileAcquisitionRoot | None = None
    for root in roots:
        if root.contains(path) and (best is None or len(root.path.parts) >= len(best.path.parts)):
            best = root
    return best
