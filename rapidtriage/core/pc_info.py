"""What the evidence says of the PC itself: its name, its Windows, its time zone and its users, each with the records that say so."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from .artifact_profiles import (
    PROFILE_REF_KEY,
    PROFILES_PAYLOAD_KEY,
    expand_profile,
    payload_record_count,
    resolve_records_path,
)
from .client_waiting import raise_if_client_gone

REGISTRY_KIND = "windows-registry"
ACCOUNT_KIND = "windows-os-account"
EVENT_KIND = "eventlog"
TYPES = {
    REGISTRY_KIND: ("windows-os-version", "windows-computer-name", "windows-timezone", "windows-control-set", "windows-profile-list-entry"),
    ACCOUNT_KIND: ("windows-sam-account", "windows-user-profile"),
}
FACTS = (
    ("computer_name", "컴퓨터 이름"),
    ("log_name", "이벤트 로그에 적힌 이름"),
    ("domain", "도메인"),
    ("os", "운영체제"),
    ("install_date", "Windows 설치일"),
    ("registered_owner", "등록된 소유자"),
    ("time_zone", "시간대"),
    ("last_shutdown", "마지막 종료"),
)
_TIMES = frozenset({"install_date", "last_shutdown"})
# WHY: format: Windows 10 and 11 write InstallDate again at every feature update.
INSTALL_DATE_NOTE = "Windows 10과 11은 큰 업데이트를 할 때마다 이 날짜를 새로 적습니다. 처음 설치한 날보다 늦을 수 있습니다."
LOG_NAME_NOTE = "이름을 바꾸기 전의 기록이나 다른 PC에서 온 로그가 있으면 컴퓨터 이름과 다릅니다."
_LOG_FOLDER = re.compile(r"[\\/]windows[\\/]system32[\\/](?:winevt[\\/]logs|config)[\\/][^\\/]+$", re.IGNORECASE)
_HIVE_FOLDER = re.compile(r"[\\/]windows[\\/]system32[\\/]config(?P<backup>[\\/]regback)?[\\/][^\\/]+$", re.IGNORECASE)
_USER_FOLDER = re.compile(r"[\\/](?:users|documents and settings)[\\/][^\\/]+$", re.IGNORECASE)
_CHECK_EVERY = 20_000


@dataclass(frozen=True)
class Source:
    """The artifact row that gave a value."""

    kind: str
    type: str
    index: int
    path: str
    key_path: str
    backup: bool

    def as_dict(self) -> dict[str, object]:
        return {"kind": self.kind, "type": self.type, "index": self.index, "path": self.path, "key_path": self.key_path, "backup": self.backup}


@dataclass
class Value:
    text: str
    sources: list[Source] = field(default_factory=list)
    count: int = 0
    """How many event records say so; 0 for a value that is no event's."""

    def as_dict(self) -> dict[str, object]:
        # WHY: provenance: RegBack is a copy Windows made earlier; a value only it holds is an older one.
        return {"text": self.text, "count": self.count, "backup_only": all(source.backup for source in self.sources), "sources": [source.as_dict() for source in sorted(self.sources, key=lambda source: source.backup)]}


@dataclass
class User:
    names: dict[str, Value] = field(default_factory=dict)
    folders: dict[str, Value] = field(default_factory=dict)
    sid: str = ""
    last_logon: str = ""
    logon_count: int | None = None
    disabled: bool = False
    builtin: bool = False
    admin: bool = False
    account: bool = False
    from_backup: bool = True

    def as_dict(self) -> dict[str, object]:
        return {
            "names": [value.as_dict() for value in _live_first(self.names)],
            "folders": [value.as_dict() for value in _live_first(self.folders)],
            "sid": self.sid,
            "last_logon_at": self.last_logon,
            "logon_count": self.logon_count,
            "disabled": self.disabled,
            "builtin": self.builtin,
            "admin": self.admin,
            "account": self.account,
        }


@dataclass
class Windows:
    """One installed Windows: the folder that holds its ``Windows`` folder, and what its records say."""

    root: str
    facts: dict[str, dict[str, Value]] = field(default_factory=lambda: {name: {} for name, _label in FACTS})
    users: dict[str, User] = field(default_factory=dict)
    renews_install_date: bool = False

    def add(self, name: str, text: object, source: Source) -> None:
        said = str(text or "").strip()
        if said:
            _add(self.facts[name], said, source)

    def _note(self, name: str) -> str:
        if name == "install_date":
            return INSTALL_DATE_NOTE if self.renews_install_date else ""
        return LOG_NAME_NOTE if name == "log_name" else ""

    def as_dict(self) -> dict[str, object]:
        return {
            "root": self.root,
            "facts": [
                {
                    "id": name,
                    "label": label,
                    "time": name in _TIMES,
                    "note": self._note(name) if self.facts[name] else "",
                    "values": [value.as_dict() for value in _live_first(self.facts[name])],
                }
                for name, label in FACTS
            ],
            "users": [user.as_dict() for user in sorted(self.users.values(), key=_user_order)],
        }


def _add(values: dict[str, Value], text: str, source: Source, count: int = 0) -> None:
    value = values.setdefault(text.casefold(), Value(text))
    value.count += count
    if source not in value.sources:
        value.sources.append(source)


def _live_first(values: Mapping[str, Value]) -> list[Value]:
    return sorted(values.values(), key=lambda value: (all(source.backup for source in value.sources), -value.count))


def _user_order(user: User) -> tuple[bool, bool, bool, str]:
    name = next(iter(user.names.values())).text if user.names else ""
    return user.builtin, user.disabled, not user.last_logon, name.casefold()


def pc_info(rows: Iterable[tuple[str, int, Mapping[str, object]]]) -> list[dict[str, object]]:
    """The Windows installations that ``rows`` (kind, row number, artifact row) speak of, the one with the most records first."""
    found: dict[str, Windows] = {}
    folders: list[tuple[Windows, str, Source]] = []
    for kind, index, row in rows:
        details = row.get("details")
        path = str(row.get("path") or "")
        if not isinstance(details, Mapping):
            continue
        root, backup = _windows_of(path)
        windows = found.setdefault(root.casefold(), Windows(root))
        source = Source(kind, str(row.get("artifact_type") or ""), index, path, str(details.get("key_path") or ""), backup)
        if kind == EVENT_KIND:
            if name := str(details.get("computer") or ""):
                _add(windows.facts["log_name"], name, source, int(str(details.get("count") or 1)))
        elif row.get("artifact_type") == "windows-user-profile":
            folders.append((windows, str(details.get("user_name") or ""), source))
        else:
            _read(windows, str(row.get("artifact_type")), details, source)
    for windows, name, source in folders:
        _folder(windows, name, source)
    ordered = sorted(found.values(), key=lambda windows: (-_records(windows), len(windows.root), windows.root))
    return [windows.as_dict() for windows in ordered]


def _records(windows: Windows) -> int:
    return sum(bool(values) for values in windows.facts.values()) + bool(windows.users)


def _windows_of(path: str) -> tuple[str, bool]:
    if match := _HIVE_FOLDER.search(path):
        return path[: match.start()], bool(match["backup"])
    if match := _LOG_FOLDER.search(path) or _USER_FOLDER.search(path):
        return path[: match.start()], False
    # WHY: provenance: a hive that was copied out of its place belongs with the ones beside it.
    return re.split(r"[\\/][^\\/]*$", path)[0], False


def _read(windows: Windows, artifact_type: str, details: Mapping[str, object], source: Source) -> None:
    if artifact_type == "windows-computer-name":
        for name in ("computer_name", "active_computer_name", "tcpip_hostname"):
            windows.add("computer_name", details.get(name), source)
        windows.add("domain", details.get("tcpip_domain"), source)
    elif artifact_type == "windows-os-version":
        build = str(details.get("current_build") or "")
        name = str(details.get("os_name") or details.get("product_name") or "")
        parts = (name, details.get("display_version"), details.get("service_pack"), f"(빌드 {build})" if build else "")
        windows.add("os", " ".join(str(part) for part in parts if part), source)
        windows.add("install_date", details.get("install_date"), source)
        windows.add("registered_owner", details.get("registered_owner"), source)
        windows.renews_install_date = windows.renews_install_date or build.isdigit() and int(build) >= 10240
    elif artifact_type == "windows-timezone":
        name = str(details.get("time_zone_label_ko") or details.get("time_zone_key_name") or details.get("standard_name") or "")
        offset = str(details.get("utc_offset") or "")
        windows.add("time_zone", f"{name} (UTC{offset})" if name and offset and offset not in name else name, source)
    elif artifact_type == "windows-control-set":
        windows.add("last_shutdown", details.get("last_shutdown_at"), source)
    elif artifact_type == "windows-profile-list-entry":
        sid, folder = str(details.get("sid") or ""), str(details.get("profile_image_path") or "")
        # WHY: format: S-1-5-18 to -20 are Windows itself; a person's SID is of a PC, a domain (S-1-5-21) or Entra ID (S-1-12-1).
        if sid.upper().startswith(("S-1-5-21-", "S-1-12-1-")):
            user = _user(windows, sid)
            _add(user.folders, folder or sid, source)
            if not user.names:
                user.sid = sid
    elif artifact_type == "windows-sam-account":
        _account(_user(windows, str(details.get("sid") or f"RID {details.get('rid')}")), details, source)


def _user(windows: Windows, sid: str) -> User:
    user = windows.users.setdefault(sid.casefold(), User())
    user.sid = user.sid or sid
    return user


def _account(user: User, details: Mapping[str, object], source: Source) -> None:
    if name := str(details.get("user_name") or details.get("names_key_name") or ""):
        _add(user.names, name, source)
    if source.backup and not user.from_backup:
        return
    flags = details.get("acb_flag_names")
    count = details.get("logon_count")
    rid = details.get("rid")
    user.account = True
    user.from_backup = source.backup
    user.last_logon = str(details.get("last_logon_at") or "")
    user.logon_count = count if isinstance(count, int) else None
    user.disabled = isinstance(flags, list) and "ACB_DISABLED" in flags
    user.admin = bool(details.get("admin_member"))
    user.builtin = isinstance(rid, int) and rid < 1000


def _folder(windows: Windows, name: str, source: Source) -> None:
    """A user folder on the disk: of the user whose profile path ends in it, else of the account of that name, else of nobody known."""
    wanted = name.casefold()
    for user in windows.users.values():
        if any(re.split(r"[\\/]", folder)[-1] == wanted for folder in user.folders):
            for key, value in user.folders.items():
                if re.split(r"[\\/]", key)[-1] == wanted:
                    value.sources.append(source)
            return
    _add(windows.users.setdefault(f"folder:{wanted}", User()).folders, name, source)


def read_pc_info(outputs: Mapping[str, str]) -> tuple[list[dict[str, object]], dict[str, str]]:
    """:func:`pc_info` of a run's recorded output files (kind -> path), and why a kind could not be read whole."""
    unread: dict[str, str] = {}

    def rows() -> Iterator[tuple[str, int, Mapping[str, object]]]:
        for kind, path in outputs.items():
            try:
                found = _log_names(Path(path)) if kind == EVENT_KIND else _typed_rows(Path(path), TYPES[kind])
                yield from ((kind, index, row) for index, row in found)
            except (OSError, ValueError, KeyError) as exc:
                unread[kind] = type(exc).__name__

    return pc_info(rows()), unread


def _typed_rows(payload_path: Path, types: tuple[str, ...]) -> Iterator[tuple[int, dict[str, object]]]:
    """Rows of ``types`` with their row numbers. WHY: format: a registry output has half a million rows of which these are
    twenty, so a line is parsed only when it names one of the types."""
    named = re.compile(rb'"artifact_type":\s*"(?:' + b"|".join(re.escape(name.encode()) for name in types) + rb')"')
    for index, line, whole in _lines(payload_path):
        if named.search(line):
            row = whole(line)
            if row.get("artifact_type") in types:
                yield index, row


def _log_names(payload_path: Path) -> Iterator[tuple[int, dict[str, object]]]:
    """The first event row of every computer name in every log, with ``count`` rows that hold the name."""
    first: dict[tuple[bytes | None, ...], tuple[int, dict[str, object]]] = {}
    counts: dict[tuple[bytes | None, ...], int] = {}
    # WHY: format: a value that many rows share is written once in the profile, and a row holds its number there.
    parts = [re.compile(rb'"' + name + rb'":\s*("(?:[^"\\]|\\.)*"|\d+)') for name in (b"path", PROFILE_REF_KEY.encode(), b"computer")]
    for index, line, whole in _lines(payload_path):
        if b'"eventlog-event"' not in line:
            continue
        key = tuple(match[1] if (match := part.search(line)) else None for part in parts)
        counts[key] = counts.get(key, 0) + 1
        if key not in first:
            first[key] = index, whole(line)
    for key, (index, row) in first.items():
        details = row.get("details")
        if isinstance(details, Mapping):
            yield index, {**row, "details": {"computer": details.get("computer"), "count": counts[key]}}


def _lines(payload_path: Path) -> Iterator[tuple[int, bytes, Callable[[bytes], dict[str, object]]]]:
    """``(row number, JSON text, its reader)`` of each row of an output file."""
    payload = json.loads(payload_path.read_text(encoding="utf-8"))
    profiles = payload.get(PROFILES_PAYLOAD_KEY)
    records = resolve_records_path(payload, payload_path)

    def whole(line: bytes) -> dict[str, object]:
        return _whole(json.loads(line), profiles)

    if records is None:
        for index, row in enumerate(payload.get("artifacts") or ()):
            yield index, json.dumps(row).encode(), whole
        return
    index = 0
    with open(records, "rb", buffering=1 << 20) as handle:
        for number, line in enumerate(handle):
            if number % _CHECK_EVERY == 0:
                raise_if_client_gone()
            if line.lstrip().startswith(b"{"):
                yield index, line, whole
                index += 1
    if index < payload_record_count(payload):
        raise ValueError("rows are missing")


def _whole(row: dict[str, object], profiles: object) -> dict[str, object]:
    if isinstance(profiles, Mapping) and row.get(PROFILE_REF_KEY):
        return expand_profile(row, profiles, copy_templates=False)
    return row
