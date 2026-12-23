"""Client installation scopes and their path signatures."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .constants import (
    BROWSER_SEGMENTS,
    DRIVE_LOG_NAME_RE,
    EXECUTABLE_TRACES,
    INSTALL_ANCHORS,
    MAX_CLIENT_FILES,
    MAX_SOURCE_ERRORS,
    NAVER_CLIENT_SEGMENTS,
    ODL_SUFFIXES,
    SOURCE_SUFFIX_EXCLUDED,
)

# --- walk / classification ---------------------------------------------------------


@dataclass
class ClientInstance:
    """One client installation scope (OneDrive account folder, DriveFS account, Dropbox data dir, …)."""

    client: str
    key: str
    root: str
    user_profile: str = ""
    account_folder: str = ""
    files: list[tuple[Path, str]] = field(default_factory=list)  # (path, role)
    file_count: int = 0
    total_bytes: int = 0
    files_truncated: bool = False
    role_counts: dict[str, int] = field(default_factory=dict)  # every discovered file, listed or not
    source_errors: list[dict[str, str]] = field(default_factory=list)
    unparsed: list[str] = field(default_factory=list)
    sqlite_inventory: list[dict[str, object]] = field(default_factory=list)
    encrypted: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)
    sync_roots: list[str] = field(default_factory=list)
    accounts: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, path: Path, role: str) -> None:
        self.file_count += 1
        self.role_counts[role] = self.role_counts.get(role, 0) + 1
        try:
            self.total_bytes += path.stat().st_size
        except OSError:
            pass
        if len(self.files) < MAX_CLIENT_FILES:
            self.files.append((path, role))
        else:
            self.files_truncated = True

    def error(self, path: Path, exc: BaseException | str) -> None:
        if len(self.source_errors) < MAX_SOURCE_ERRORS:
            self.source_errors.append({"source": str(path), "error": str(exc)[:300]})

    def bump(self, name: str, amount: int = 1) -> None:
        self.counts[name] = self.counts.get(name, 0) + amount

    @property
    def primary_account(self) -> str:
        return self.accounts[0] if self.accounts else ""


def _parts(path: Path) -> list[str]:
    return [part.lower() for part in path.parts]


def user_profile_of(parts: Sequence[str], original: Sequence[str]) -> str:
    for index, part in enumerate(parts[:-1]):
        if part in ("users", "documents and settings") and index + 1 < len(parts):
            return original[index + 1]
    return ""


def _index_of(parts: Sequence[str], name: str, previous: Sequence[str] | None = None) -> int:
    for index, part in enumerate(parts):
        if part == name and (previous is None or (index > 0 and parts[index - 1] in previous)):
            return index
    return -1


def profile_for(path: Path, root: Path | None) -> str:
    r"""The evidence user of ``path``: the ``Users\<name>`` segment below the evidence root, else the
    last one of the full path (a root that is itself a profile or ``AppData`` folder). The location of
    an evidence copy (``C:\Users\<examiner>\AppData\Local\Temp\case``) is never the profile when the
    copy holds its own ``Users`` folder."""
    if root is not None:
        try:
            relative = list(path.relative_to(root).parts)
        except ValueError:
            relative = []
        found = user_profile_of([part.lower() for part in relative], relative)
        if found:
            return found
    original = list(path.parts)
    parts = [part.lower() for part in original]
    for index in range(len(parts) - 2, -1, -1):
        if parts[index] in ("users", "documents and settings"):
            return original[index + 1]
    return ""


def classify_client_path(path: Path, root: Path | None = None) -> tuple[str, str, str, str] | None:
    """``(client, instance key, instance root, role)`` of a client file, else ``None``.

    Roles: ``sqlite`` (decided later by header), ``ini``, ``odl``, ``obfuscation-map``,
    ``keystore``, ``info-json``, ``host-db``, ``dbx``, ``content-cache``, ``drive-log``,
    ``sync-root``, ``other``.
    """
    prefix = Path()
    original = list(path.parts)
    parts = [part.lower() for part in original]
    if not parts:
        return None
    name = parts[-1]
    if any(part in BROWSER_SEGMENTS for part in parts):
        return None
    profile = profile_for(path, root)
    # --- OneDrive ---------------------------------------------------------------
    index = _index_of(parts, "onedrive", ("microsoft",))
    if index > 0 and "appdata" in parts[:index]:
        sub = parts[index + 1 : -1]
        base = prefix.joinpath(*original[: index + 1])
        if sub[:1] == ["settings"] and len(sub) >= 2:
            account = original[index + 2]
            scope_root = str(base / original[index + 1] / account)
            if name.endswith(".ini"):
                role = "ini"
            elif name.endswith((".db", ".dat", ".sqlite")) and not name.endswith(SOURCE_SUFFIX_EXCLUDED):
                role = "sqlite"
            else:
                role = "other"
            return "onedrive", f"onedrive|{profile}|{account.lower()}", scope_root, role
        if sub[:1] == ["logs"]:
            account = original[index + 2] if len(sub) >= 2 else "logs"
            if name == "obfuscationstringmap.txt":
                role = "obfuscation-map"
            elif name == "general.keystore":
                role = "keystore"
            elif name.endswith(ODL_SUFFIXES):
                role = "odl"
            else:
                role = "other"
            # Logs belong to the account folder of the same name (Personal / Business1);
            # Common / root logs go to the client's "logs" instance.
            key_account = account.lower() if len(sub) >= 2 and account.lower() not in ("common",) else "logs"
            scope_root = str(base / "logs" / account) if len(sub) >= 2 else str(base / "logs")
            return "onedrive", f"onedrive|{profile}|{key_account}", scope_root, role
        return "onedrive", f"onedrive|{profile}|client", str(base), "other"
    # --- Dropbox ----------------------------------------------------------------
    index = _index_of(parts, "dropbox", ("local", "roaming"))
    if index > 1 and parts[index - 2] == "appdata":
        base = prefix.joinpath(*original[: index + 1])
        if name == "info.json":
            role = "info-json"
        elif name == "host.db":
            role = "host-db"
        elif name.endswith(".dbx"):
            role = "dbx"
        elif name.endswith((".db", ".sqlite", ".sqlite3")) and not name.endswith(SOURCE_SUFFIX_EXCLUDED):
            role = "sqlite"
        else:
            role = "other"
        return "dropbox", f"dropbox|{profile}", str(base), role
    # --- Google Drive (DriveFS / Backup and Sync) ----------------------------------
    index = _index_of(parts, "drivefs", ("google",))
    if index > 0:
        base = prefix.joinpath(*original[: index + 1])
        sub = parts[index + 1 : -1]
        if not sub:
            role = "sqlite" if name.endswith((".db", "_db", ".sqlite")) else "other"
            return "google-drive", f"google-drive|{profile}|drivefs", str(base), role
        account = original[index + 1]
        if account.lower() in ("logs", "crashpad", "cef_cache"):
            return "google-drive", f"google-drive|{profile}|drivefs", str(base), "other"
        if "content_cache" in sub:
            role = "content-cache"
        elif name.endswith(("_sqlite_db", ".db", ".sqlite")) and not name.endswith(SOURCE_SUFFIX_EXCLUDED) and len(sub) == 1:
            role = "sqlite"
        else:
            role = "other"
        return "google-drive", f"google-drive|{profile}|{account.lower()}", str(base / account), role
    index = _index_of(parts, "drive", ("google",))
    if index > 0 and "appdata" in parts[:index] and index + 1 < len(parts) - 1 and parts[index + 1].startswith("user_default"):
        base = prefix.joinpath(*original[: index + 2])
        role = "sqlite" if name in ("sync_config.db", "snapshot.db") else "drive-log" if DRIVE_LOG_NAME_RE.match(name) else "other"
        return "google-drive", f"google-drive|{profile}|backup-and-sync", str(base), role
    # --- Naver MYBOX ---------------------------------------------------------------
    for index, part in enumerate(parts[:-1]):
        if part in NAVER_CLIENT_SEGMENTS and (
            part.startswith("naver") or (index > 0 and parts[index - 1] in ("naver", "naver corp", "navercorp"))
        ):
            if not any(anchor in parts[:index] for anchor in INSTALL_ANCHORS):
                return None
            base = prefix.joinpath(*original[: index + 1])
            role = "sqlite" if not name.endswith(SOURCE_SUFFIX_EXCLUDED) else "other"
            return "naver-mybox", f"naver-mybox|{profile}|{str(base).lower()}", str(base), role
    # --- iCloud for Windows -------------------------------------------------------
    for index, part in enumerate(parts[:-1]):
        if part.startswith("appleinc.icloud"):
            base = prefix.joinpath(*original[: index + 1])
            return "icloud", f"icloud|{profile}", str(base), "sqlite"
        if part in ("iclouddrive", "icloud drive") and index > 0 and (
            parts[index - 1] == profile.lower() or (index > 1 and parts[index - 2] == "users")
        ):
            base = prefix.joinpath(*original[: index + 1])
            return "icloud", f"icloud|{profile}", str(base), "sync-root"
        if part in ("apple inc", "apple computer") and "mobilesync" not in parts:
            rest = parts[index + 1 : -1]
            if rest and any("icloud" in item or "clouddocs" in item or item == "cloudkit" for item in rest):
                base = prefix.joinpath(*original[: index + 2])
                return "icloud", f"icloud|{profile}", str(base), "sqlite"
    return None


def icloud_sync_root(folder: Path, root: Path | None) -> tuple[str, str]:
    r"""``(sync root, path_basis)`` of an ``iCloudDrive`` folder found in an evidence copy.

    The root is anchored at the ``Users\<name>`` segment (``\Users\bob\iCloudDrive``) so that the
    copy's own location (``C\Users\bob`` exported as a folder, the examiner's temp path) never
    becomes part of it. Without a ``Users`` segment (the evidence root *is* the profile) the
    machine location is unknown: the folder is reported relative to the evidence root with no
    leading separator, which ``within_user_profile`` treats as unknown, not as outside a profile.
    """
    try:
        relative = list(folder.relative_to(root).parts) if root is not None else list(folder.parts)
    except ValueError:
        relative = list(folder.parts[1:])  # never the drive / UNC anchor
    lowered = [part.lower() for part in relative]
    for index in range(len(lowered) - 2, -1, -1):
        if lowered[index] in ("users", "documents and settings"):
            return "\\" + "\\".join(relative[index:]), "evidence-root-relative"
    return "\\".join(relative) or folder.name, "evidence-root-relative-unanchored"


def executable_trace_client(path: Path) -> str | None:
    if path.parent.name.lower() != "prefetch" or not path.name.lower().endswith(".pf"):
        return None
    upper = path.name.upper()
    for client, prefixes in EXECUTABLE_TRACES:
        if upper.startswith(prefixes) and ".EXE-" in upper:
            return client
    return None
