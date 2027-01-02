"""Client-owned message files, Thunderbird accounts and mbox messages."""

from __future__ import annotations

import datetime as dt
import email
import hashlib
import json
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path
from zoneinfo import ZoneInfo

from ...core.evidence_volumes import windows_volumes
from ...core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from .._mbox import MboxBoundaries, MboxMessage, lines_with_next
from ..windows.common import iter_windows_user_homes
from .constants import (
    _SECRET_MARKERS,
    EMAIL_RE,
    LIVE_MAIL,
    LIVECOMM,
    LIVECOMM_PARTS,
    MAX_ADDRESS_CANDIDATES,
    MAX_MESSAGE_BYTES,
    MAX_MESSAGES_PER_ROOT,
    PREF_PREFIXES,
    PREF_RE,
    PRTIME_DIVISOR,
    THUNDERBIRD,
    THUNDERBIRD_PROFILES,
    WINDOWS_LIVE_MAIL,
    WINDOWS_MAIL,
)
from .readers import _child_dirs, _path_key, _walk

# --- path ownership (shared with the generic email provider) ----------------------------------


def client_mail_path_filter(root: Path) -> Callable[[Path], str]:
    """``path → client`` for the ``email`` provider: which client root (if any) owns a file under ``root``.

    Mirrors :func:`iter_windows_user_homes`: ``root\\Users\\<user>\\…`` or a profile root
    holding ``AppData``. Returns ``""`` for files no client provider reads.
    """
    try:
        users = (root / "Users").is_dir()
        profile = not users and (root / "AppData").is_dir()
        drives = [
            tuple(part.lower() for part in volume.path.relative_to(root).parts)
            for volume in windows_volumes(root)[1:]
            if (volume.path / "Users").is_dir()
        ]
    except OSError:
        users = profile = False
        drives = []
    if not users and not profile and not drives:
        return lambda _path: ""
    root_parts = len(root.parts)

    def owner(path: Path) -> str:
        parts = [part.lower() for part in path.parts[root_parts:]]
        drive = next((drive for drive in drives if tuple(parts[: len(drive)]) == drive), None)
        if drive is not None:
            parts = parts[len(drive) :]
        if users or drive is not None:
            if len(parts) < 3 or parts[0] != "users":
                return ""
            parts = parts[2:]
        if tuple(parts[: len(LIVECOMM)]) == LIVECOMM:
            return WINDOWS_MAIL
        if tuple(parts[: len(LIVE_MAIL)]) == LIVE_MAIL:
            return WINDOWS_LIVE_MAIL
        if tuple(parts[: len(THUNDERBIRD_PROFILES)]) == THUNDERBIRD_PROFILES:
            return THUNDERBIRD
        return ""

    return owner


def windows_mail_eml_paths(livecomm: Path) -> list[Path]:
    """``.eml`` files of a Windows Mail ``LiveComm`` root in the order :meth:`EmailClientsProvider._windows_mail` reads them."""
    return [path for account_dir in _child_dirs(livecomm) for path in _walk(account_dir) if path.suffix.lower() == ".eml"]


def live_mail_eml_paths(live_mail: Path) -> list[Path]:
    """``.eml`` files of a Windows Live Mail root in the order :meth:`EmailClientsProvider._live_mail` reads them."""
    paths = sorted(live_mail.glob("*.eml"), key=lambda item: item.name.lower())
    paths.extend(path for account_dir in _child_dirs(live_mail) for path in _walk(account_dir) if path.suffix.lower() == ".eml")
    return paths


def client_consumed_eml_paths(root: Path) -> set[str]:
    """Normalised paths of the ``.eml`` files the email-clients provider parses (Windows Mail / Live Mail).

    Only the first :data:`MAX_MESSAGES_PER_ROOT` messages of a client root (and the files its bounded
    walk reaches) are read there, so the generic ``email`` provider skips exactly these and still parses
    the rest — no message is lost when a root hits its cap."""
    consumed: set[str] = set()
    for user_home in iter_windows_user_homes(root):
        roots = (
            (user_home.joinpath(*LIVECOMM_PARTS), windows_mail_eml_paths),
            (user_home / "AppData" / "Local" / "Microsoft" / "Windows Live Mail", live_mail_eml_paths),
        )
        for client_root, enumerate_paths in roots:
            try:
                if not client_root.is_dir():
                    continue
                consumed.update(_path_key(path) for path in enumerate_paths(client_root)[:MAX_MESSAGES_PER_ROOT])
            except OSError:
                continue
    return consumed


# --- small parsers ------------------------------------------------------------------------------


def parse_prefs_js(text: str) -> dict[str, object]:
    """Account-related ``user_pref`` values of ``prefs.js`` (secret-named prefs are dropped)."""
    prefs: dict[str, object] = {}
    for line in text.splitlines():
        match = PREF_RE.match(line)
        if match is None:
            continue
        name = match.group(1)
        if not name.startswith(PREF_PREFIXES) or any(marker in name.lower() for marker in _SECRET_MARKERS):
            continue
        raw = match.group(2)
        value: object
        if raw.startswith('"'):
            try:
                value = json.loads(raw)
            except ValueError:
                value = raw.strip('"')
        elif raw in ("true", "false"):
            value = raw == "true"
        else:
            try:
                value = int(raw)
            except ValueError:
                value = raw
        prefs[name] = value
    return prefs


def thunderbird_accounts(prefs: Mapping[str, object]) -> list[dict[str, object]]:
    """Accounts (server + identities + SMTP) from parsed prefs; servers without an account entry are kept too."""

    def group(prefix: str) -> dict[str, dict[str, object]]:
        grouped: dict[str, dict[str, object]] = {}
        for name, value in prefs.items():
            if name.startswith(prefix):
                key, _, attribute = name[len(prefix):].partition(".")
                if key and attribute:
                    grouped.setdefault(key, {})[attribute] = value
        return grouped

    identities = group("mail.identity.")
    servers = group("mail.server.")
    smtp = group("mail.smtpserver.")
    accounts = group("mail.account.")
    rows: list[dict[str, object]] = []
    used_servers: set[str] = set()
    for account_key, account in sorted(accounts.items()):
        server_key = str(account.get("server") or "")
        used_servers.add(server_key)
        identity_keys = [item.strip() for item in str(account.get("identities") or "").split(",") if item.strip()]
        rows.append(_account_row(account_key, server_key, servers.get(server_key, {}), identity_keys, identities, smtp))
    for server_key, server in sorted(servers.items()):
        if server_key not in used_servers:
            rows.append(_account_row("", server_key, server, [], identities, smtp))
    return rows


def _account_row(account_key: str, server_key: str, server: Mapping[str, object], identity_keys: list[str],
                 identities: Mapping[str, Mapping[str, object]], smtp: Mapping[str, Mapping[str, object]]) -> dict[str, object]:
    found = [identities.get(key, {}) for key in identity_keys]
    emails = [str(item.get("useremail") or "") for item in found if item.get("useremail")]
    names = [str(item.get("fullName") or "") for item in found if item.get("fullName")]
    smtp_keys = [str(item.get("smtpServer") or "") for item in found if item.get("smtpServer")]
    smtp_hosts = [str(smtp.get(key, {}).get("hostname") or "") for key in smtp_keys if smtp.get(key, {}).get("hostname")]
    hostname = str(server.get("hostname") or "")
    username = str(server.get("userName") or "")
    directory = str(server.get("directory-rel") or server.get("directory") or "")
    return {
        "account_key": account_key,
        "server_key": server_key,
        "server_type": str(server.get("type") or ""),
        "server_hostname": hostname,
        "server_port": server.get("port"),
        "server_username": username,
        "server_directory": directory,
        "server_name": str(server.get("name") or ""),
        "identity_keys": identity_keys,
        "identity_emails": emails,
        "identity_names": names,
        "smtp_hosts": smtp_hosts,
        "account": emails[0] if emails else (f"{username}@{hostname}" if username and hostname and "@" not in username else username or hostname),
    }


def iter_mbox_messages(path: Path, *, read_limit: int, message_limit: int = MAX_MESSAGE_BYTES,
                       digest: hashlib._Hash | None = None) -> Iterator[MboxMessage]:
    """Messages of an mbox, with offsets at the start of their envelope lines."""
    offset = size = 0
    start = -1
    buffer = bytearray()
    previous_blank = line_start = True
    tail = b""
    with path.open("rb") as handle:
        boundaries = MboxBoundaries(handle, read_limit=read_limit)
        for line, following in lines_with_next(handle):
            # A Thunderbird envelope may directly follow the body, where a bare "From ..." can also be prose.
            separator = line_start and boundaries.separator(line, offset, following, require_dated_header=not previous_blank)
            if separator and start >= 0:
                size = boundaries.message_size(offset, size, tail, line)
                del buffer[size:]
                yield MboxMessage(bytes(buffer), start, size, boundaries.enclosed)
                start = -1
            if offset >= read_limit:
                # The next unread line still belongs to the current message unless it starts another one.
                if start >= 0:
                    size += len(line)
                break
            remaining = read_limit - offset
            available = line if len(line) <= remaining else line[:remaining]
            if digest is not None:
                digest.update(available)
            if separator:
                if len(line) > remaining:
                    break
                start, buffer, size, boundaries.enclosed = offset, bytearray(), 0, 0
            elif start >= 0:
                size += len(line)
                if size <= message_limit:
                    buffer.extend(available)
                elif len(buffer) < message_limit:
                    buffer.extend(available[: message_limit - len(buffer)])
            previous_blank = line_start and line in (b"\n", b"\r\n")
            tail = line if len(line) > 1 else tail[-1:] + line
            line_start = line.endswith(b"\n")
            offset += len(line)
        else:
            size = boundaries.message_size(offset, size, tail, b"")
            del buffer[size:]
    if start >= 0:
        yield MboxMessage(bytes(buffer), start, size, boundaries.enclosed)


def mozilla_status(message: email.message.Message) -> int | None:
    raw = str(message.get("X-Mozilla-Status") or "").strip()
    try:
        return int(raw, 16) if raw else None
    except ValueError:
        return None


def prtime_iso(value: object) -> str:
    """PRTime (µs since 1970, Mozilla) → ISO UTC; seconds/ms tolerated by magnitude."""
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return ""
    if number <= 0:
        return ""
    if number > 1e14:
        number /= PRTIME_DIVISOR
    elif number > 1e11:
        number /= 1000
    if not 315_532_800 <= number <= 4_102_444_800:
        return ""
    return dt.datetime.fromtimestamp(number, dt.timezone.utc).isoformat().replace("+00:00", "Z")


def calendar_time(value: object, zone: object, *, all_day: bool) -> dict[str, str]:
    """``time`` and ``zone`` label of a calendar column (µs since 1970) as Thunderbird reads it (calStorageHelpers ``newDateTime``).

    A time without a zone, or in the zone ``floating``, is a wall clock. ``zone`` ``None``: the table has no zone column.
    """
    if not isinstance(value, int) or not value:
        return {"time": ""}
    try:
        moment = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=value)
        if zone in ("", "floating"):
            wall = moment.replace(tzinfo=None)
            return {"time": wall.date().isoformat()} if all_day else {"time": wall.isoformat(), "zone": UNDECLARED_WALL_CLOCK_TIMEZONE}
        if all_day:
            return {"time": moment.astimezone(ZoneInfo(str(zone or "UTC"))).date().isoformat()}
    except OverflowError:
        return {"time": ""}
    except (OSError, ValueError, KeyError):
        pass
    return {"time": moment.isoformat().replace("+00:00", "Z")}


def normalize_message_id(value: object) -> str:
    return str(value or "").strip().strip("<>").strip().lower()


def address_candidates(blob: bytes, limit: int = MAX_ADDRESS_CANDIDATES) -> list[str]:
    """ASCII and UTF-16LE e-mail address strings in a bounded byte range."""
    found: dict[str, None] = {}
    for match in EMAIL_RE.finditer(blob):
        found.setdefault(match.group(0).decode("ascii", "ignore").lower(), None)
        if len(found) >= limit:
            return list(found)
    for shift in (0, 1):
        try:
            text = blob[shift: len(blob) - ((len(blob) - shift) % 2)].decode("utf-16-le", errors="replace")
        except ValueError:  # pragma: no cover - errors=ignore never raises
            continue
        for match in EMAIL_RE.finditer(text.encode("ascii", "replace")):
            found.setdefault(match.group(0).decode("ascii", "ignore").lower(), None)
            if len(found) >= limit:
                return list(found)
    return list(found)
