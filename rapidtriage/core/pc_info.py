"""What the evidence says of the PC itself: its name, its Windows, its time zone and its users, each with the records that say so."""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Container, Iterable, Iterator, Mapping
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
    ACCOUNT_KIND: ("windows-sam-account", "windows-user-profile", "windows-os-account-summary"),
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
ELSEWHERE = (
    ("log_name", "Windows 폴더 밖의 이벤트 로그에 적힌 이름"),
    ("reg_name", "내보낸 레지스트리 파일(.reg)의 컴퓨터 이름"),
    ("reg_zone", "내보낸 레지스트리 파일(.reg)의 시간대"),
    ("reg_shutdown", "내보낸 레지스트리 파일(.reg)의 마지막 종료"),
)
_TIMES = frozenset({"install_date", "last_shutdown", "reg_shutdown"})
# WHY: format: Windows 10 and 11 write InstallDate again at every feature update.
INSTALL_DATE_NOTE = "Windows 10과 11은 큰 업데이트를 할 때마다 이 날짜를 새로 적습니다. 처음 설치한 날보다 늦을 수 있습니다."
LOG_NAME_NOTE = "도메인에 든 PC는 이름 뒤에 도메인이 붙습니다. 이름을 바꾸기 전의 기록이나 다른 PC에서 온 로그가 있어도 컴퓨터 이름과 다릅니다."
_LOG_FOLDER = re.compile(r"[\\/]windows[\\/]system32[\\/](?:winevt[\\/]logs[\\/].+|config[\\/][^\\/]+)$", re.IGNORECASE)
# WHY: provenance: RegBack, and ``repair`` in Windows XP, hold copies that Windows made earlier.
_HIVE_FOLDER = re.compile(r"[\\/]windows[\\/](?:system32[\\/]config|(?P<backup>system32[\\/]config[\\/]regback|repair))[\\/][^\\/]+$", re.IGNORECASE)
_UPLOADED_DRIVE = re.compile(r"uploads[\\/][^\\/]+[\\/](?:%5C%5C[.?]%5C)?([A-Z])%3A(?=$|[\\/])", re.IGNORECASE)
_SERVICE_SID = re.compile(r"S-1-5-(?:8\d|9\d)-", re.IGNORECASE)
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
    by_name: bool = False
    """A folder on the disk that is taken for the user's because it is called like the account; no record ties them."""

    def as_dict(self) -> dict[str, object]:
        # WHY: provenance: RegBack is a copy Windows made earlier; a value only it holds is an older one.
        return {"text": self.text, "count": self.count, "by_name": self.by_name, "backup_only": all(source.backup for source in self.sources), "sources": [source.as_dict() for source in sorted(self.sources, key=lambda source: source.backup)]}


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

    def _note(self, local: str, installed: str) -> str:
        """What is known of a user without a live account record. ``local``: the SID that this PC's accounts begin with, empty
        when the account list was not read whole, so that a missing account says nothing."""
        if self.account and self.builtin and "" < self.last_logon < installed:
            # WHY: timestamp: Microsoft signs on as Administrator while it makes the installation image.
            return "Windows 설치일보다 앞선 로그온. 설치 이미지를 만들 때의 기록일 수 있음"
        if self.account:
            return ("백업본에만 있는 계정" if local else "백업본에서 읽은 계정 기록") if self.from_backup else ""
        if not self.sid:
            return "사용자 폴더만 있음"
        if _SERVICE_SID.match(self.sid):
            return "Windows나 프로그램의 서비스 계정"
        if self.sid.upper().startswith("S-1-12-1-"):
            return "Entra ID(회사나 학교) 계정"
        if not local:
            return "계정 목록(SAM)을 읽지 못해 어떤 계정인지 알 수 없음"
        if self.sid.rpartition("-")[0].casefold() == local:
            return "이 PC의 계정 목록(SAM)에 없음. 지운 계정일 수 있음"
        return "이 PC의 계정 목록(SAM)과 SID가 다름. 도메인 계정이거나 예전 Windows의 계정일 수 있음"

    def as_dict(self, local: str, installed: str) -> dict[str, object]:
        return {
            "note": self._note(local, installed),
            "names": [value.as_dict() for value in _live_first(self.names)],
            "folders": [value.as_dict() for value in _live_first(self.folders)],
            "sid": self.sid,
            "last_logon_at": self.last_logon,
            "logon_count": self.logon_count,
            "disabled": self.disabled,
            "builtin": self.builtin or bool(_SERVICE_SID.match(self.sid)),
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
    accounts_whole: bool = True

    def add(self, name: str, text: object, source: Source) -> None:
        said = str(text or "").strip()
        if said:
            _add(self.facts[name], said, source)

    def _note(self, name: str) -> str:
        if name == "install_date":
            return INSTALL_DATE_NOTE if self.renews_install_date else ""
        return LOG_NAME_NOTE if name == "log_name" else ""

    def as_dict(self) -> dict[str, object]:
        local = next((user.sid.rpartition("-")[0].casefold() for user in self.users.values() if self.accounts_whole and user.account and not user.from_backup), "")
        installed = min((value.text for value in self.facts["install_date"].values()), default="")
        _join_short_name(self.facts["computer_name"])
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
            "users": [user.as_dict(local, installed) for user in sorted(self.users.values(), key=_user_order)],
        }


def _add(values: dict[str, Value], text: str, source: Source, count: int = 0) -> None:
    value = values.setdefault(text.casefold(), Value(text))
    value.count += count
    if source not in value.sources:
        value.sources.append(source)


def _live_first(values: Mapping[str, Value]) -> list[Value]:
    return sorted(values.values(), key=lambda value: (all(source.backup for source in value.sources), -value.count))


def _join_short_name(names: dict[str, Value]) -> None:
    """WHY: format: a NetBIOS name is the first 15 bytes of a longer computer name, so the two do not differ."""
    for full in list(names):
        short = full.encode("cp949", "replace")[:15].decode("cp949", "ignore")
        if short != full and full in names and short in names:
            names[full].sources.extend(source for source in names.pop(short).sources if source not in names[full].sources)


def _user_order(user: User) -> tuple[bool, bool, bool, bool, str]:
    name = next(iter(user.names.values())).text if user.names else ""
    return bool(_SERVICE_SID.match(user.sid)), user.builtin, user.disabled, not user.last_logon, name.casefold()


@dataclass
class PcInfo:
    """``elsewhere``: names in event logs and exported registry files that lie in no Windows folder, so of a PC that is not known.
    ``silent``: kinds that were collected but hold no row of the wanted types, as in a run of an older version."""

    windows: list[dict[str, object]]
    elsewhere: list[dict[str, object]]
    silent: list[str]
    unread: dict[str, str] = field(default_factory=dict)


def pc_info(rows: Iterable[tuple[str, int, Mapping[str, object]]], kinds: Iterable[str] = (), unread: Container[str] = ()) -> PcInfo:
    """What ``rows`` (kind, row number, artifact row) of the collected ``kinds`` say, one entry for each installed Windows.
    ``unread``: kinds that turned out to lack rows, known once ``rows`` is read."""
    found: dict[str, Windows] = {}
    folders: list[tuple[Windows, str, Source]] = []
    elsewhere: dict[str, dict[str, Value]] = {name: {} for name, _label in ELSEWHERE}
    told: set[str] = set()
    for kind, index, row in rows:
        details = row.get("details")
        path = str(row.get("path") or "")
        artifact_type = str(row.get("artifact_type") or "")
        if not isinstance(details, Mapping):
            continue
        place = _windows_of(path)
        source = Source(kind, artifact_type, index, path, str(details.get("key_path") or ""), place.backup)
        if artifact_type == "windows-os-account-summary" or path.lower().endswith(".reg"):
            _read_export(elsewhere, details, source)
            if artifact_type != "windows-os-account-summary":
                told.add(kind)
            continue
        if artifact_type != "windows-user-profile":
            told.add(kind)
        if kind == EVENT_KIND and not place.known:
            _add(elsewhere["log_name"], str(details.get("computer")), source, _count(details))
            continue
        windows = found.setdefault(place.key, Windows(place.root))
        if kind == EVENT_KIND:
            _add(windows.facts["log_name"], str(details.get("computer")), source, _count(details))
        elif artifact_type == "windows-user-profile":
            folders.append((windows, str(details.get("user_name") or ""), source))
        else:
            _read(windows, artifact_type, details, source)
    for windows, name, source in folders:
        _folder(windows, name, source)
    for windows in found.values():
        windows.accounts_whole = ACCOUNT_KIND not in unread
    ordered = sorted(found.values(), key=lambda windows: (_earlier(windows.root), -_records(windows), len(windows.root), windows.root))
    return PcInfo(
        [windows.as_dict() for windows in ordered],
        [{"id": name, "label": label, "time": name in _TIMES, "values": [value.as_dict() for value in _live_first(elsewhere[name])]} for name, label in ELSEWHERE if elsewhere[name]],
        [kind for kind in kinds if kind not in told],
    )


def _count(details: Mapping[str, object]) -> int:
    return int(str(details.get("count") or 1))


def _records(windows: Windows) -> int:
    return sum(bool(values) for values in windows.facts.values()) + bool(windows.users)


def _earlier(root: str) -> bool:
    return any(part.startswith("windows.old") for part in re.split(r"[\\/]", root.casefold()))


@dataclass(frozen=True)
class Place:
    root: str
    backup: bool = False
    known: bool = True

    @property
    def key(self) -> str:
        # WHY: provenance: Velociraptor puts the files of one drive under a folder for each way it read them.
        return _UPLOADED_DRIVE.sub(r"uploads/\1:", self.root).casefold()


def _windows_of(path: str) -> Place:
    if match := _HIVE_FOLDER.search(path):
        return Place(path[: match.start()], bool(match["backup"]))
    if match := _LOG_FOLDER.search(path) or _USER_FOLDER.search(path):
        return Place(path[: match.start()])
    # WHY: provenance: a hive that was copied out of its place belongs with the ones beside it.
    return Place(re.split(r"[\\/][^\\/]*$", path)[0], known=False)


def _read_export(elsewhere: Mapping[str, dict[str, Value]], details: Mapping[str, object], source: Source) -> None:
    said = {
        "reg_name": [details.get("computer_name"), *_listed(details.get("computer_names"))],
        "reg_zone": [_zone(details)],
        "reg_shutdown": [details.get("last_shutdown_at"), *_listed(details.get("shutdown_times"))],
    }
    for name, texts in said.items():
        for text in filter(None, texts):
            _add(elsewhere[name], str(text), source)


def _listed(value: object) -> list[object]:
    return value if isinstance(value, list) else []


def _zone(details: Mapping[str, object]) -> str:
    name = str(details.get("time_zone_label_ko") or details.get("time_zone_key_name") or details.get("standard_name") or "")
    offset = str(details.get("utc_offset") or "")
    # WHY: timestamp: the offset is the one in force when Windows last wrote it, in summer that of daylight saving time.
    return " ".join(filter(None, (name, f"(기록 당시 UTC{offset})" if offset and offset not in name else "")))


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
        windows.add("time_zone", _zone(details), source)
    elif artifact_type == "windows-control-set":
        windows.add("last_shutdown", details.get("last_shutdown_at"), source)
    elif artifact_type == "windows-profile-list-entry":
        sid, folder = str(details.get("sid") or ""), str(details.get("profile_image_path") or "")
        # WHY: format: S-1-5-18 to -20 are Windows itself; ``.bak`` marks the profile that Windows set aside for a temporary one.
        if sid and sid.upper() not in {"S-1-5-18", "S-1-5-19", "S-1-5-20"}:
            _add(_user(windows, re.sub(r"\.bak$", "", sid, flags=re.IGNORECASE)).folders, folder or sid, source)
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
    paths = [value for user in windows.users.values() for key, value in user.folders.items() if re.split(r"[\\/]", key)[-1] == wanted]
    # WHY: provenance: with the same folder name on two drives the row does not say whose folder it is.
    if paths and len({value.text.casefold() for value in paths}) == 1:
        for value in paths:
            value.sources.append(source)
        return
    # WHY: provenance: an account with a profile path of its own has that folder, not another one called like it.
    named = [user for user in windows.users.values() if wanted in user.names and not user.folders]
    owner = named[0] if len(named) == 1 else windows.users.setdefault(f"folder:{wanted}", User())
    _add(owner.folders, name, source)
    owner.folders[wanted].by_name = bool(owner.names)


def read_pc_info(outputs: Mapping[str, str]) -> PcInfo:
    """:func:`pc_info` of a run's recorded output files (kind -> path), and why a kind could not be read whole."""
    unread: dict[str, str] = {}

    def rows() -> Iterator[tuple[str, int, Mapping[str, object]]]:
        for kind, path in outputs.items():
            try:
                found = _log_names(Path(path)) if kind == EVENT_KIND else _typed_rows(Path(path), TYPES[kind])
                yield from ((kind, index, row) for index, row in found)
            except (OSError, ValueError, KeyError) as exc:
                unread[kind] = str(exc) if isinstance(exc, RowsMissing) else type(exc).__name__

    info = pc_info(rows(), outputs, unread)
    info.unread = unread
    info.silent = [kind for kind in info.silent if kind not in unread and _has_rows(Path(outputs[kind]))]
    # WHY: evidence: the user folders of a Mac are account rows too, and no Windows account list is missing there.
    if info.silent == [ACCOUNT_KIND] and not any(fact["values"] for windows in info.windows for fact in windows["facts"]):  # type: ignore[attr-defined]
        info.silent = []
    return info


def _has_rows(payload_path: Path) -> bool:
    """Whether the output has any row; evidence that is no Windows PC gives none, and that is no lack of the run."""
    payload = json.loads(payload_path.read_text(encoding="utf-8"))
    return payload_record_count(payload) > 0


class RowsMissing(ValueError):
    """The rows that can be read were given; others are cut off or broken."""


def _typed_rows(payload_path: Path, types: tuple[str, ...]) -> Iterator[tuple[int, dict[str, object]]]:
    """Rows of ``types`` with their row numbers. WHY: format: a registry output has half a million rows of which these are
    twenty, so a line is parsed only when it names one of the types."""
    named = re.compile(rb'"artifact_type":\s*"(?:' + b"|".join(re.escape(name.encode()) for name in types) + rb')"')
    broken = 0
    for index, line, whole in _lines(payload_path):
        if named.search(line):
            try:
                row = whole(line)
            except ValueError:
                broken += 1
                continue
            if row.get("artifact_type") in types:
                yield index, row
    if broken:
        raise RowsMissing(f"{broken} broken rows")


def _log_names(payload_path: Path) -> Iterator[tuple[int, dict[str, object]]]:
    """The first event row of every computer name in every log, with ``count`` rows that hold the name."""
    first: dict[tuple[bytes | None, ...], tuple[int, dict[str, object]]] = {}
    counts: dict[tuple[bytes | None, ...], int] = {}
    # WHY: format: a value that many rows share is written once in the profile, and a row holds its number there.
    parts = [re.compile(rb'"' + name + rb'":\s*("(?:[^"\\]|\\.)*"|\d+)') for name in (b"path", PROFILE_REF_KEY.encode(), b"computer")]
    missing: ValueError | None = None
    try:
        for index, line, whole in _lines(payload_path):
            if b'"eventlog-event"' not in line:
                continue
            key = tuple(match[1] if (match := part.search(line)) else None for part in parts)
            if key not in first:
                try:
                    first[key] = index, whole(line)
                except ValueError as exc:
                    missing = exc
                    continue
            counts[key] = counts.get(key, 0) + 1
    except RowsMissing as exc:
        missing = exc
    for key, (index, row) in first.items():
        details = row.get("details")
        if isinstance(details, Mapping) and details.get("computer"):
            yield index, {**row, "details": {"computer": details["computer"], "count": counts[key]}}
    if missing is not None:
        raise RowsMissing("broken rows") from missing


def _lines(payload_path: Path) -> Iterator[tuple[int, bytes, Callable[[bytes], dict[str, object]]]]:
    """``(row number, JSON text, its reader)`` of each row of an output file."""
    payload = json.loads(payload_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("not an artifact output")
    profiles = payload.get(PROFILES_PAYLOAD_KEY)
    records = resolve_records_path(payload, payload_path)

    def whole(line: bytes) -> dict[str, object]:
        return _whole(json.loads(line), profiles)

    if records is None:
        for index, row in enumerate(payload.get("artifacts") or ()):
            yield index, json.dumps(row).encode(), whole
        return
    index = broken = 0
    with open(records, "rb", buffering=1 << 20) as handle:
        for number, line in enumerate(handle):
            if number % _CHECK_EVERY == 0:
                raise_if_client_gone()
            if line.lstrip().startswith(b"{"):
                if line.rstrip().endswith(b"}"):
                    yield index, line, whole
                else:
                    broken += 1
                index += 1
    if broken or index < payload_record_count(payload):
        raise RowsMissing("fewer rows than recorded")


def _whole(row: dict[str, object], profiles: object) -> dict[str, object]:
    if isinstance(profiles, Mapping) and row.get(PROFILE_REF_KEY):
        return expand_profile(row, profiles, copy_templates=False)
    return row
