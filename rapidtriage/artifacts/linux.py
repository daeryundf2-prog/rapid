from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import shlex
from collections.abc import Generator, Iterable
from pathlib import Path

from ..core.link_safe_walk import RootLinkGuard
from ..core.models import ArtifactRecord
from ._shared import hashed_source_or_refusal, scan_limit_record
from ._walk import sorted_evidence_files
from .linux_login import collect_login_accounting

PARSER_VERSION = "linux-system-v2"
SKIP_USERS = {"daemon", "nobody", "sync", "shutdown", "halt", "mail", "news", "uucp", "operator", "games"}
MAX_TEXT_BYTES = 4 * 1024 * 1024
MAX_LOG_LINES = 5000
AUTH_LOG_RELATIVE_PATHS = (
    ("var", "log", "auth.log"),
    ("var", "log", "auth.log.1"),
    ("var", "log", "secure"),
    ("var", "log", "secure.1"),
)
AUDIT_LOG_RELATIVE_PATHS = (
    ("var", "log", "audit", "audit.log"),
    ("var", "log", "audit", "audit.log.1"),
)
DPKG_STATUS = ("var", "lib", "dpkg", "status")
DPKG_LOG_RELATIVE_PATHS = (
    ("var", "log", "dpkg.log"),
    ("var", "log", "dpkg.log.1"),
)
DOCKER_CONTAINER_ROOT = ("var", "lib", "docker", "containers")
SHELL_HISTORY_NAMES = (".bash_history", ".zsh_history", ".sh_history", ".ash_history")
SYSTEMD_DIRS = (
    ("etc", "systemd", "system"),
    ("usr", "lib", "systemd", "system"),
    ("lib", "systemd", "system"),
)
CRON_PATHS = (
    ("etc", "crontab"),
    ("etc", "cron.d"),
    ("var", "spool", "cron"),
)
AUTH_PATTERNS = (
    ("ssh-accepted", re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)")),
    ("ssh-failed", re.compile(r"Failed \S+ for (?:invalid user )?(?P<user>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+)")),
    ("sudo-command", re.compile(r"sudo(?:\[\d+\])?: +(?P<user>\S+) .*COMMAND=(?P<command>.+)$")),
    ("user-added", re.compile(r"(?:useradd|adduser).*(?:new user|name=)(?P<user>[A-Za-z0-9_.-]+)?")),
    ("cron-command", re.compile(r"CRON\[(?P<pid>\d+)\].*CMD \((?P<command>.+)\)")),
)
SUSPICIOUS_COMMAND_TOKENS = (
    "curl ",
    "wget ",
    "nc ",
    "ncat ",
    "bash -i",
    "/dev/tcp/",
    "chmod 777",
    "base64 -d",
    "python -c",
    "perl -e",
    "socat",
)
# WHY: evidence command lines are matched on whole words: "nc " is not the end of "rsync " or "sync ".
SUSPICIOUS_COMMAND_RE = re.compile(
    "|".join(
        ("" if token.startswith("/") else r"(?<![\w-])") + re.escape(token.strip()) + ("" if token.endswith("/") else r"(?![\w-])")
        for token in SUSPICIOUS_COMMAND_TOKENS
    )
)
BASH_HISTORY_TIME_RE = re.compile(r"#(\d{9,11})")
# WHY: zsh writes bytes 0x00 and 0x83-0xA2 to its history as 0x83 followed by the byte XOR 32, which garbles Korean UTF-8.
ZSH_META_RE = re.compile(rb"\x83(.)", re.DOTALL)


class LinuxSystemArtifactsProvider:
    name = "linux-system-artifacts"
    collector_kind = "linux-system"
    description = "Linux user, shell history, SSH, auth log, cron, and systemd triage artifacts"
    target_platform = "linux"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        yield from collect_login_accounting(root)
        if not looks_like_linux_evidence(root):
            return
        yield from collect_linux_users(root)
        for user_root in iter_linux_user_homes(root):
            yield from collect_shell_history(user_root)
            yield from collect_ssh_artifacts(user_root)
        yield from collect_auth_logs(root)
        yield from collect_auditd_logs(root)
        yield from collect_package_artifacts(root)
        yield from collect_container_artifacts(root)
        yield from collect_cron(root)
        yield from collect_systemd_units(root)


def looks_like_linux_evidence(root: Path) -> bool:
    return any(
        candidate.exists()
        for candidate in (
            root / "etc" / "passwd",
            root / "etc" / "shadow",
            root / "var" / "log",
            root / "home",
            root / "root",
        )
    )


def collect_linux_users(root: Path) -> Iterable[ArtifactRecord]:
    passwd_path = root / "etc" / "passwd"
    if not passwd_path.is_file():
        for user_root in iter_linux_user_homes(root):
            yield linux_user_record(user_root.name, str(user_root), "", "", source_path=user_root)
        return
    source_hashes, lines = yield from hashed_text_lines(passwd_path)
    for index, line in enumerate(lines):
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        user, _, uid, gid, gecos, home, shell = parts[:7]
        if user.lower() in SKIP_USERS and uid != "0":
            continue
        yield linux_user_record(
            user,
            home,
            uid,
            shell,
            source_path=passwd_path,
            source_hashes=source_hashes,
            source_index=index,
            gid=gid,
            gecos=gecos,
        )


def linux_user_record(
    user: str,
    home: str,
    uid: str,
    shell: str,
    *,
    source_path: Path,
    source_hashes: dict[str, str] | None = None,
    source_index: int | None = None,
    gid: str = "",
    gecos: str = "",
) -> ArtifactRecord:
    details: dict[str, object] = {
        "parser": "linux-user-inventory",
        "parser_version": PARSER_VERSION,
        "coverage_status": "parsed" if source_path.name == "passwd" else "inventory",
        "reportability": "triage",
        "source_path": str(source_path.resolve()),
        "user": user,
        "uid": uid,
        "gid": gid,
        "gecos": gecos,
        "home": home,
        "shell": shell,
        "risk_flags": linux_user_risk_flags(uid=uid, shell=shell),
    }
    if source_hashes:
        details["source_hashes"] = source_hashes
    if source_index is not None:
        details["source_index"] = source_index
    return ArtifactRecord(
        provider=LinuxSystemArtifactsProvider.name,
        artifact_type="linux-user-profile",
        path=str(source_path.resolve()),
        supported=True,
        details=details,
    )


def linux_user_risk_flags(*, uid: str, shell: str) -> list[str]:
    flags: list[str] = []
    if uid == "0":
        flags.append("uid-zero-account")
    if shell and not shell.endswith(("nologin", "false")):
        flags.append("interactive-shell")
    return flags


def iter_linux_user_homes(root: Path) -> Iterable[Path]:
    home_root = root / "home"
    if home_root.is_dir():
        for candidate in sorted(home_root.iterdir(), key=lambda item: item.name.lower()):
            if candidate.is_dir() and candidate.name.lower() not in SKIP_USERS:
                yield candidate
    root_home = root / "root"
    if root_home.is_dir():
        yield root_home


def collect_shell_history(user_root: Path) -> Iterable[ArtifactRecord]:
    for name in SHELL_HISTORY_NAMES:
        path = user_root / name
        if not path.is_file():
            continue
        source_hashes, lines = yield from hashed_text_lines(path, metafied=name == ".zsh_history")
        entry_time = ""
        for index, raw_line in enumerate(lines):
            # WHY: with HISTTIMEFORMAT set, bash writes each entry's Unix timestamp on its own "#<seconds>" line before it.
            stamp = BASH_HISTORY_TIME_RE.fullmatch(raw_line) if name == ".bash_history" else None
            if stamp:
                entry_time = isoformat_from_unix(stamp[1])
                continue
            command, timestamp = parse_shell_history_line(raw_line)
            timestamp, entry_time = timestamp or entry_time, ""
            if not command:
                continue
            flags = command_risk_flags(command)
            yield ArtifactRecord(
                provider=LinuxSystemArtifactsProvider.name,
                artifact_type="linux-shell-history",
                path=str(path.resolve()),
                supported=True,
                details={
                    "parser": "linux-shell-history",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "parsed",
                    "reportability": "triage",
                    "source_path": str(path.resolve()),
                    "source_hashes": source_hashes,
                    "source_index": index,
                    "user": user_root.name,
                    "shell_history": name,
                    "command": command,
                    "timestamp": timestamp,
                    "risk_flags": flags,
                    "risk_score": command_risk_score(flags),
                },
            )


def parse_shell_history_line(line: str) -> tuple[str, str]:
    prefix = re.match(r"^: ([0-9]+)(?::[0-9]+)?;", line)
    if prefix:
        return line[prefix.end():].strip(), isoformat_from_unix(prefix[1])
    return line.strip(), ""


def collect_ssh_artifacts(user_root: Path) -> Iterable[ArtifactRecord]:
    ssh_dir = user_root / ".ssh"
    if not ssh_dir.is_dir():
        return
    authorized = ssh_dir / "authorized_keys"
    if authorized.is_file():
        source_hashes, lines = yield from hashed_text_lines(authorized)
        for index, line in enumerate(lines):
            if not line or line.startswith("#"):
                continue
            parsed = parse_authorized_key(line)
            yield ArtifactRecord(
                provider=LinuxSystemArtifactsProvider.name,
                artifact_type="linux-ssh-authorized-key",
                path=str(authorized.resolve()),
                supported=True,
                details={
                    "parser": "linux-ssh-authorized-keys",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "parsed",
                    "reportability": "triage",
                    "source_path": str(authorized.resolve()),
                    "source_hashes": source_hashes,
                    "source_index": index,
                    "user": user_root.name,
                    **parsed,
                    "risk_flags": ssh_key_risk_flags(parsed),
                },
            )
    known_hosts = ssh_dir / "known_hosts"
    if known_hosts.is_file():
        source_hashes, lines = yield from hashed_text_lines(known_hosts)
        for index, line in enumerate(lines):
            if not line or line.startswith("#"):
                continue
            yield ArtifactRecord(
                provider=LinuxSystemArtifactsProvider.name,
                artifact_type="linux-ssh-known-host",
                path=str(known_hosts.resolve()),
                supported=True,
                details={
                    "parser": "linux-ssh-known-hosts",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "parsed",
                    "reportability": "triage",
                    "source_path": str(known_hosts.resolve()),
                    "source_hashes": source_hashes,
                    "source_index": index,
                    "user": user_root.name,
                    "host_pattern": line.split()[0] if line.split() else "",
                    "raw_preview": line[:240],
                },
            )


def parse_authorized_key(line: str) -> dict[str, object]:
    try:
        parts = shlex.split(line, comments=False, posix=True)
    except ValueError:
        # WHY: the authorized_keys format takes the key comment verbatim, so "kim's laptop" is valid and not an open quote.
        parts = line.split()
    key_index = next((index for index, part in enumerate(parts) if part.startswith(("ssh-", "ecdsa-", "sk-"))), -1)
    if key_index < 0:
        return {"key_type": "", "key_comment": "", "options": "", "raw_preview": line[:240]}
    options = " ".join(parts[:key_index])
    key_type = parts[key_index]
    key_body = parts[key_index + 1] if len(parts) > key_index + 1 else ""
    key_comment = " ".join(parts[key_index + 2 :])
    return {
        "key_type": key_type,
        "key_comment": key_comment,
        "options": options,
        "key_sha256": hashlib.sha256(key_body.encode("utf-8")).hexdigest() if key_body else "",
        "raw_preview": f"{options} {key_type} <key-redacted> {key_comment}".strip(),
    }


def ssh_key_risk_flags(parsed: dict[str, object]) -> list[str]:
    flags: list[str] = []
    options = str(parsed.get("options") or "").lower()
    if not options:
        flags.append("unrestricted-authorized-key")
    if "command=" in options:
        flags.append("forced-command-key")
    return flags


def collect_auth_logs(root: Path) -> Iterable[ArtifactRecord]:
    for relative_parts in AUTH_LOG_RELATIVE_PATHS:
        path = root.joinpath(*relative_parts)
        if not path.is_file():
            continue
        source_hashes, lines = yield from hashed_text_lines(path, max_lines=MAX_LOG_LINES)
        for index, line in enumerate(lines):
            parsed = parse_auth_log_line(line)
            if not parsed:
                continue
            flags = auth_log_risk_flags(parsed)
            yield ArtifactRecord(
                provider=LinuxSystemArtifactsProvider.name,
                artifact_type="linux-auth-log-event",
                path=str(path.resolve()),
                supported=True,
                details={
                    "parser": "linux-auth-log",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "parsed",
                    "reportability": "triage",
                    "source_path": str(path.resolve()),
                    "source_hashes": source_hashes,
                    "source_index": index,
                    **parsed,
                    "risk_flags": flags,
                    "risk_score": auth_log_risk_score(flags),
                },
            )


def collect_auditd_logs(root: Path) -> Iterable[ArtifactRecord]:
    for relative_parts in AUDIT_LOG_RELATIVE_PATHS:
        path = root.joinpath(*relative_parts)
        if not path.is_file():
            continue
        source_hashes, lines = yield from hashed_text_lines(path, max_lines=MAX_LOG_LINES)
        for index, line in enumerate(lines):
            parsed = parse_auditd_line(line)
            if not parsed:
                continue
            flags = auditd_risk_flags(parsed)
            yield ArtifactRecord(
                provider=LinuxSystemArtifactsProvider.name,
                artifact_type="linux-auditd-event",
                path=str(path.resolve()),
                supported=True,
                details={
                    "parser": "linux-auditd-log",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "parsed",
                    "reportability": "triage",
                    "source_path": str(path.resolve()),
                    "source_hashes": source_hashes,
                    "source_index": index,
                    **parsed,
                    "risk_flags": flags,
                    "risk_score": auditd_risk_score(flags),
                },
            )


def audit_string(value: str) -> str:
    """An audit record's text field: quoted as is, or decoded from hexadecimal."""
    # WHY: the audit log format writes a value holding a space, quote or non-ASCII byte unquoted, as uppercase hex bytes.
    if len(value) % 2 == 0 and re.fullmatch(r"[0-9A-F]{2,}", value):
        return bytes.fromhex(value).decode("utf-8", errors="replace").replace("\x00", " ").strip()
    return strip_quotes(value)


def parse_auditd_line(line: str) -> dict[str, object]:
    if "type=" not in line or "msg=audit(" not in line:
        return {}
    fields = dict(re.findall(r"([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"]*\"|\S+)", line))
    event_type = fields.get("type", "")
    timestamp = ""
    serial = ""
    # WHY: a second msg= payload can overwrite the source timestamp and serial in the field map.
    match = re.search(r"(?:^|\s)msg=audit\((?P<epoch>[0-9.]+):(?P<serial>\d+)\)", line)
    if match:
        timestamp = isoformat_from_unix(match.group("epoch"))
        serial = match.group("serial")
    normalized = {
        "event_type": event_type,
        "timestamp": timestamp,
        "audit_serial": serial,
        "uid": strip_quotes(fields.get("uid", "")),
        "auid": strip_quotes(fields.get("auid", "")),
        "ses": strip_quotes(fields.get("ses", "")),
        "comm": audit_string(fields.get("comm", "")),
        "exe": audit_string(fields.get("exe", "")),
        "cwd": audit_string(fields.get("cwd", "")),
        "name": audit_string(fields.get("name", "")),
        "key": audit_string(fields.get("key", "")),
        "success": strip_quotes(fields.get("success", "")),
        "raw_preview": line[:1000],
    }
    return normalized if event_type else {}


def auditd_risk_flags(parsed: dict[str, object]) -> list[str]:
    blob = " ".join(str(parsed.get(key) or "").lower() for key in ("comm", "exe", "cwd", "name", "key", "raw_preview"))
    flags: list[str] = []
    if SUSPICIOUS_COMMAND_RE.search(blob):
        flags.append("suspicious-command-token")
    if "/etc/sudoers" in blob or "/etc/shadow" in blob or "/root/.ssh" in blob:
        flags.append("sensitive-file-access")
    if parsed.get("auid") == "0" or parsed.get("uid") == "0":
        flags.append("root-context")
    return sorted(set(flags))


def auditd_risk_score(flags: list[str]) -> int:
    weights = {"suspicious-command-token": 30, "sensitive-file-access": 25, "root-context": 15}
    return min(sum(weights.get(flag, 5) for flag in flags), 100)


def collect_package_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    status_path = root.joinpath(*DPKG_STATUS)
    if status_path.is_file():
        source_hashes, lines = yield from hashed_text_lines(status_path, max_lines=MAX_LOG_LINES * 4)
        for index, package in enumerate(parse_dpkg_status(lines)):
            yield ArtifactRecord(
                provider=LinuxSystemArtifactsProvider.name,
                artifact_type="linux-package",
                path=str(status_path.resolve()),
                supported=True,
                details={
                    "parser": "linux-dpkg-status",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "parsed",
                    "reportability": "triage",
                    "source_path": str(status_path.resolve()),
                    "source_hashes": source_hashes,
                    "source_index": index,
                    **package,
                },
            )
    for relative_parts in DPKG_LOG_RELATIVE_PATHS:
        path = root.joinpath(*relative_parts)
        if not path.is_file():
            continue
        source_hashes, lines = yield from hashed_text_lines(path, max_lines=MAX_LOG_LINES)
        for row in parse_dpkg_log(lines):
            yield ArtifactRecord(
                provider=LinuxSystemArtifactsProvider.name,
                artifact_type="linux-package-event",
                path=str(path.resolve()),
                supported=True,
                details={
                    "parser": "linux-dpkg-log",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "parsed",
                    "reportability": "triage",
                    "source_path": str(path.resolve()),
                    "source_hashes": source_hashes,
                    **row,
                },
            )


def parse_dpkg_status(lines: list[str]) -> list[dict[str, object]]:
    packages: list[dict[str, object]] = []
    current: dict[str, str] = {}
    for line in lines:
        if not line.strip():
            if current.get("Package"):
                packages.append(dpkg_package_payload(current))
            current = {}
            continue
        if ":" not in line or line.startswith(" "):
            continue
        key, value = line.split(":", 1)
        current[key] = value.strip()
    if current.get("Package"):
        packages.append(dpkg_package_payload(current))
    return packages


def dpkg_package_payload(row: dict[str, str]) -> dict[str, object]:
    return {
        "package": row.get("Package", ""),
        "version": row.get("Version", ""),
        "architecture": row.get("Architecture", ""),
        "status": row.get("Status", ""),
        "maintainer": row.get("Maintainer", ""),
        "description": row.get("Description", ""),
    }


def parse_dpkg_log(lines: list[str]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for index, line in enumerate(lines):
        parts = line.split()
        if len(parts) < 4 or parts[2] not in {"install", "upgrade", "remove", "purge", "status"}:
            continue
        is_status = parts[2] == "status"
        if is_status and len(parts) < 5:
            continue
        rows.append(
            {
                "source_index": index,
                "timestamp": f"{parts[0]}T{parts[1]}",
                "action": parts[2],
                "package": parts[4 if is_status else 3].split(":", 1)[0],
                **({"status": parts[3]} if is_status else {}),
                "raw_preview": line[:1000],
            }
        )
    return rows


def collect_container_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    docker_root = root.joinpath(*DOCKER_CONTAINER_ROOT)
    if not docker_root.is_dir():
        return
    guard = RootLinkGuard(root)
    for config_path in sorted(docker_root.glob("*/config.v2.json"), key=lambda item: str(item).lower()):
        if not guard.allows(config_path):
            continue
        source = hashed_source_or_refusal(LinuxSystemArtifactsProvider.name, config_path, algorithms=("sha256",))
        if isinstance(source, ArtifactRecord):
            yield source
            continue
        source_hashes = source.hashes
        details = parse_docker_container_config(config_path, source.read())
        flags = container_risk_flags(details)
        yield ArtifactRecord(
            provider=LinuxSystemArtifactsProvider.name,
            artifact_type="linux-container-config",
            path=str(config_path.resolve()),
            supported=True,
            details={
                "parser": "linux-docker-container-config",
                "parser_version": PARSER_VERSION,
                "coverage_status": "parsed" if details else "inventory",
                "reportability": "triage",
                "source_path": str(config_path.resolve()),
                "source_hashes": source_hashes,
                **details,
                "risk_flags": flags,
                "risk_score": command_risk_score(flags),
            },
        )


def parse_docker_container_config(path: Path, data: bytes) -> dict[str, object]:
    try:
        payload = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        return {}
    if not isinstance(payload, dict):
        return {}
    config = payload.get("Config") if isinstance(payload.get("Config"), dict) else {}
    return {
        "container_id": str(payload.get("ID") or path.parent.name),
        "name": str(payload.get("Name") or "").lstrip("/"),
        "image": str(config.get("Image") or payload.get("Image") or ""),
        "command": " ".join(str(item) for item in config.get("Cmd", []) if item) if isinstance(config.get("Cmd"), list) else str(config.get("Cmd") or ""),
        "entrypoint": " ".join(str(item) for item in config.get("Entrypoint", []) if item) if isinstance(config.get("Entrypoint"), list) else str(config.get("Entrypoint") or ""),
        "created": str(payload.get("Created") or ""),
        "log_path": str(payload.get("LogPath") or ""),
    }


def container_risk_flags(details: dict[str, object]) -> list[str]:
    command = " ".join(str(details.get(key) or "") for key in ("image", "command", "entrypoint", "log_path"))
    flags = ["container-runtime-config", *command_risk_flags(command)]
    if ":latest" in str(details.get("image") or ""):
        flags.append("latest-image-tag")
    return sorted(set(flags))


def parse_auth_log_line(line: str) -> dict[str, object]:
    for event_type, pattern in AUTH_PATTERNS:
        match = pattern.search(line)
        if not match:
            continue
        data = {key: value for key, value in match.groupdict().items() if value}
        return {
            "event_type": event_type,
            # WHY: rsyslog's RFC 3339 stamp is one long token; the traditional "Mon DD HH:MM:SS" stamp is 15 characters.
            "timestamp_hint": line.split(maxsplit=1)[0] if line[:4].isdigit() else line[:15].strip(),
            "process_hint": process_hint(line),
            "message": line,
            **data,
        }
    return {}


def strip_quotes(value: object) -> str:
    return str(value or "").strip("\"")


def process_hint(line: str) -> str:
    match = re.search(r"\s([A-Za-z0-9_.\-/]+)(?:\[\d+\])?:\s", line)
    return match.group(1) if match else ""


def auth_log_risk_flags(parsed: dict[str, object]) -> list[str]:
    flags: list[str] = []
    event_type = str(parsed.get("event_type") or "")
    if event_type == "ssh-failed":
        flags.append("failed-login")
    if event_type == "ssh-accepted":
        flags.append("remote-login")
    if event_type == "sudo-command":
        flags.append("sudo-command")
        flags.extend(command_risk_flags(str(parsed.get("command") or "")))
    if event_type == "user-added":
        flags.append("account-created")
    if event_type == "cron-command":
        flags.append("cron-execution")
        flags.extend(command_risk_flags(str(parsed.get("command") or "")))
    return sorted(set(flags))


def auth_log_risk_score(flags: list[str]) -> int:
    weights = {
        "failed-login": 15,
        "remote-login": 20,
        "sudo-command": 20,
        "account-created": 25,
        "cron-execution": 10,
        "suspicious-command-token": 25,
    }
    return min(sum(weights.get(flag, 5) for flag in flags), 100)


def collect_cron(root: Path) -> Iterable[ArtifactRecord]:
    for relative_parts in CRON_PATHS:
        path = root.joinpath(*relative_parts)
        if path.is_file():
            yield from collect_cron_file(path, owner=path.name, has_user_field=cron_file_has_user_field(path))
        elif path.is_dir():
            for cron_file in sorted_evidence_files(path):
                yield from collect_cron_file(
                    cron_file,
                    owner=cron_file.name,
                    has_user_field=cron_file_has_user_field(cron_file),
                )


def collect_cron_file(path: Path, *, owner: str, has_user_field: bool) -> Iterable[ArtifactRecord]:
    source_hashes, lines = yield from hashed_text_lines(path)
    for index, line in enumerate(lines):
        parsed = parse_cron_line(line, has_user_field=has_user_field)
        if not parsed:
            continue
        command = str(parsed.get("command") or "")
        flags = ["scheduled-command", *command_risk_flags(command)]
        yield ArtifactRecord(
            provider=LinuxSystemArtifactsProvider.name,
            artifact_type="linux-cron-entry",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "linux-cron",
                "parser_version": PARSER_VERSION,
                "coverage_status": "parsed",
                "reportability": "triage",
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "source_index": index,
                "owner": owner,
                **parsed,
                "risk_flags": sorted(set(flags)),
                "risk_score": command_risk_score(flags),
            },
        )


def cron_file_has_user_field(path: Path) -> bool:
    parts = path.parts
    return path.name == "crontab" or ("etc" in parts and "cron.d" in parts)


def parse_cron_line(line: str, *, has_user_field: bool) -> dict[str, object]:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or "=" in stripped.split(maxsplit=1)[0]:
        return {}
    parts = stripped.split()
    # WHY: the crontab(5) format accepts one @reboot/@daily-style word in place of the five time fields.
    time_fields = 1 if parts[0].startswith("@") else 5
    command_parts = parts[time_fields:]
    if not command_parts:
        return {}
    user = ""
    if has_user_field and len(command_parts) >= 2:
        user = command_parts[0]
        command_parts = command_parts[1:]
    return {"schedule": " ".join(parts[:time_fields]), "user": user, "command": " ".join(command_parts)}


def collect_systemd_units(root: Path) -> Iterable[ArtifactRecord]:
    guard = RootLinkGuard(root)
    for relative_parts in SYSTEMD_DIRS:
        directory = root.joinpath(*relative_parts)
        if not directory.is_dir():
            continue
        for unit_path in sorted(directory.glob("*.service"), key=lambda item: str(item).lower()):
            if not guard.allows(unit_path):
                continue
            source_hashes, lines = yield from hashed_text_lines(unit_path)
            details = parse_systemd_unit(lines)
            if not details:
                continue
            command = " ".join(details.get("exec_start", []))
            flags = systemd_risk_flags(details, unit_path)
            yield ArtifactRecord(
                provider=LinuxSystemArtifactsProvider.name,
                artifact_type="linux-systemd-service",
                path=str(unit_path.resolve()),
                supported=True,
                details={
                    "parser": "linux-systemd-service",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "parsed",
                    "reportability": "triage",
                    "source_path": str(unit_path.resolve()),
                    "source_hashes": source_hashes,
                    "unit_name": unit_path.name,
                    **details,
                    "risk_flags": flags,
                    "risk_score": command_risk_score([*flags, *command_risk_flags(command)]),
                },
            )


def parse_systemd_unit(lines: list[str]) -> dict[str, object]:
    details: dict[str, object] = {"exec_start": [], "exec_start_pre": [], "user": "", "description": "", "wanted_by": []}
    current_section = ""
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            current_section = stripped.strip("[]")
            continue
        if "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        key = key.strip()
        value = value.strip()
        if current_section == "Unit" and key == "Description":
            details["description"] = value
        elif current_section == "Service" and key == "ExecStart":
            details.setdefault("exec_start", []).append(value)
        elif current_section == "Service" and key == "ExecStartPre":
            details.setdefault("exec_start_pre", []).append(value)
        elif current_section == "Service" and key == "User":
            details["user"] = value
        elif current_section == "Install" and key == "WantedBy":
            details.setdefault("wanted_by", []).append(value)
    return details if details.get("exec_start") or details.get("exec_start_pre") else {}


#: 누구나 쓸 수 있어 내용이 언제든 바뀌는 자리. 여기 있는 것을 돌리면, 자동 실행
#: 항목은 그대로 두고 알맹이만 갈아 끼울 수 있다.
USER_WRITABLE_EXEC_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/home/")


def systemd_risk_flags(details: dict[str, object], unit_path: Path) -> list[str]:
    flags: list[str] = []
    command = " ".join([*list(details.get("exec_start", [])), *list(details.get("exec_start_pre", []))])
    if str(details.get("user") or "") in {"", "root"}:
        flags.append("runs-as-root")
    if unit_path.parts[-3:-1] == ("etc", "systemd"):
        flags.append("local-systemd-unit")
    flags.extend(command_risk_flags(command))
    return sorted(set(flags))


def command_risk_flags(command: str) -> list[str]:
    """자동 실행 명령의 위험 표시. cron 과 systemd 가 같은 눈으로 본다.

    경로 검사는 systemd 에만 있었다. cron 이 ``/tmp/update.sh`` 를 돌려도 아무
    표시가 없어서, 같은 수법이 예약 작업으로 오면 화면에 안 드러났다.
    """
    lowered = command.lower()
    flags: list[str] = []
    if SUSPICIOUS_COMMAND_RE.search(lowered):
        flags.append("suspicious-command-token")
    if any(directory in command for directory in USER_WRITABLE_EXEC_DIRS):
        flags.append("user-writable-exec-path")
    return flags


def command_risk_score(flags: list[str]) -> int:
    weights = {
        "scheduled-command": 10,
        "runs-as-root": 15,
        "local-systemd-unit": 10,
        "user-writable-exec-path": 25,
        "suspicious-command-token": 30,
    }
    return min(sum(weights.get(flag, 5) for flag in flags), 100)


def hashed_text_lines(
    path: Path, *, max_lines: int = MAX_LOG_LINES, metafied: bool = False
) -> Generator[ArtifactRecord, None, tuple[dict[str, str], list[str]]]:
    """Lines of the first ``MAX_TEXT_BYTES`` and the sha256 of the whole file, from one read.

    Yields a refusal row instead when the file cannot be read or an indexed collection sees it change,
    and a ``scan-limit-reached`` row when lines past the byte or line limit are left out. ``metafied``
    undoes zsh's history encoding.
    """
    source = hashed_source_or_refusal(
        LinuxSystemArtifactsProvider.name, path, algorithms=("sha256",), retain=MAX_TEXT_BYTES
    )
    if isinstance(source, ArtifactRecord):
        yield source
        return {}, []
    data = source.read()
    if metafied:
        data = ZSH_META_RE.sub(lambda match: bytes([match[1][0] ^ 32]), data)
    # WHY: splitlines() also breaks at U+0085 and U+2028, which shifts every later evidence line's source row number.
    lines = [line.removesuffix("\r") for line in data.decode("utf-8", errors="replace").split("\n")]
    if not lines[-1]:
        lines.pop()
    if source.size > MAX_TEXT_BYTES or len(lines) > max_lines:
        yield scan_limit_record(
            LinuxSystemArtifactsProvider.name,
            path,
            source_hashes=source.hashes,
            source_size=source.size,
            scanned_byte_limit=MAX_TEXT_BYTES,
            scanned_line_count=min(len(lines), max_lines),
            line_limit=max_lines,
        )
    return source.hashes, lines[:max_lines]


def isoformat_from_unix(value: str) -> str:
    try:
        return dt.datetime.fromtimestamp(float(value), tz=dt.timezone.utc).isoformat()
    except (OSError, OverflowError, TypeError, ValueError):
        return ""
