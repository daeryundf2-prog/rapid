from __future__ import annotations

import bz2
import datetime as dt
import gzip
import hashlib
import io
import lzma
import re
import shlex
import zlib
from collections.abc import Callable, Generator, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from ..core.evidence_json import evidence_json
from ..core.evidence_volumes import unix_volume_roots
from ..core.models import ArtifactRecord
from ._coverage import (
    absent_source_record,
    collect_homes,
    failed_source_record,
    isolated_rows,
    truncated_source_record,
)
from ._shared import (
    JSON_READ_ERRORS,
    SNAPSHOT_MEMORY_LIMIT,
    TailBuffer,
    hashed_source_or_refusal,
    unpacked_prefix,
)
from ._walk import sorted_evidence_files
from .linux_accounts import shadow_accounts
from .linux_login import collect_login_accounting
from .linux_packages import apt_transactions, rpm_events
from .linux_units import Unit, home_units, in_root, system_units, timer_details
from .windows.system_extras.ssh import KEY_LINE_FIELD, b64_blob, parse_public_key_line

PARSER_VERSION = "linux-system-v7"
SKIP_USERS = {"daemon", "nobody", "sync", "shutdown", "halt", "mail", "news", "uucp", "operator", "games"}
MAX_TEXT_BYTES = 16 * 1024 * 1024
MAX_LOG_LINES = 100_000
# WHY: a compressed rotated log is unpacked to its end to keep its newest lines; this bounds a damaged or hostile evidence file.
MAX_UNPACKED_LOG_BYTES = 64 * MAX_TEXT_BYTES
COMPRESSED_SUFFIXES = (".gz", ".bz2", ".xz", ".zst", ".lz4", ".Z")
AUDIT_TIME = re.compile(r"audit\((\d{9,11})\.\d+:")
ISO_LINE_TIME = re.compile(r"\d{4}-\d\d-\d\d[T ]+\d\d:\d\d:\d\d\S*")
LOG_DIRECTORY = ("var", "log")
AUTH_LOG_NAMES = ("auth.log", "secure")
AUDIT_LOG_DIRECTORY = ("var", "log", "audit")
DPKG_STATUS = ("var", "lib", "dpkg", "status")
# WHY: evidence file names of logrotate(8): numbered or dated (dateext) copies, compressed with the program named by ``compresscmd``.
ROTATION = re.compile(r"(?:\.(?P<number>\d{1,4})|-(?P<date>\d{8}))?(?P<compression>\.(?:gz|bz2|xz|zst|lz4|Z))?")
DECOMPRESSORS = {".gz": gzip.open, ".bz2": bz2.open, ".xz": lzma.open}
DOCKER_CONTAINER_ROOT = ("var", "lib", "docker", "containers")
SHELL_HISTORY_NAMES = (".bash_history", ".zsh_history", ".sh_history", ".ash_history")
SYSTEMD_ROOTS = (("etc", "systemd"), ("usr", "lib", "systemd"), ("lib", "systemd"))
CRON_PATHS = (
    ("etc", "crontab"),
    ("etc", "cron.d"),
    ("var", "spool", "cron"),
)
# WHY: format of at(1) spools: Debian keeps jobs in /var/spool/cron/atjobs and their output in atspool; Red Hat uses
# /var/spool/at and /var/spool/at/spool. A job is a shell script, not a crontab.
AT_SPOOLS = (("var", "spool", "cron", "atjobs"), ("var", "spool", "at"))
AT_OUTPUT_SPOOLS = (("var", "spool", "cron", "atspool"), ("var", "spool", "at", "spool"))
# WHY: format of at's job names (at.c ``writefile``): queue letter, job number (5 hex digits), run time in minutes since
# 1970 (8 hex digits); atrun's header names the user.
AT_JOB_NAME = re.compile(r"(?P<queue>[a-zA-Z=])(?P<number>[0-9a-f]{5})(?P<minutes>[0-9a-f]{8})")
AT_OWNER = re.compile(r"# atrun uid=(?P<uid>\d+) gid=(?P<gid>\d+)")
AT_PREAMBLE = re.compile(r"#.*|umask [0-7]+|[A-Za-z_]\w*=.*; export [A-Za-z_]\w*")
AT_HEREDOC = re.compile(r"\$\{SHELL:-/bin/sh\} << '(?P<delimiter>[^']+)'")
# WHY: format of a syslog line: BSD time (RFC 3164: no year, no zone) or RFC 3339 time, host, program, message.
SYSLOG_LINE = re.compile(
    r"^(?P<stamp>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\S*)"
    r"\s+\S+\s+(?P<program>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
REPEATED_MESSAGE = re.compile(r"message repeated (?P<count>\d+) times: \[ ?(?P<message>.*)\]$")
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
# WHY: evidence attribution: a user name is typed by the remote side and can hold spaces or a whole fake log message, so each
# message is matched from its start, for its program, up to the last " from <address> port <number>".
SSHD_RESULT = re.compile(
    r"(?P<result>Accepted|Failed) \S+ for (?P<invalid>invalid user )?(?P<user>.*) from (?P<src_ip>\S+) port (?P<src_port>\d+)"
)
# WHY: format of sudo's log line (sudoers(5), "LOG FORMAT"; sudo logging.c new_logline): fields in this order. A refusal
# reason is sudo's own text and never starts with a field, so " ; TTY=" in the command cannot become the reason.
SUDO_HEAD = re.compile(r"(?:(?P<reason>(?![A-Z]+=).*?) ; )?TTY=(?P<tty>[^ ;]*) ; PWD=")
SUDO_AFTER_PWD = re.compile(r"USER=(?P<user>[^ ;]*)(?: ; GROUP=[^ ;]*)?(?: ; TSID=[^ ;]*)?(?: ; ENV=.*)?")
NEW_USER = re.compile(r"new user: name=(?P<user>[^,]+)")
CRON_COMMAND = re.compile(r"\((?P<user>[^)]*)\) CMD \((?P<command>.*)\)\s*$")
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


def suspicious_command_tokens(command: str) -> list[str]:
    """The listed tokens in a command; a program name must start a word ("nc " is not in "rsync -a")."""
    lowered = command.lower()
    return [token.strip() for token in SUSPICIOUS_COMMAND_TOKENS if re.search(rf"(?<![\w.-]){re.escape(token)}", lowered)]


@dataclass(eq=False)
class LinuxSystemArtifactsProvider:
    macos_system: bool = True
    name = "linux-system-artifacts"
    collector_kind = "linux-system"
    collection_version = "linux-system-v8"
    description = "Linux user, shell history, SSH, auth log, cron, and systemd triage artifacts"
    target_platform = "linux"

    def with_options(self, *, macos_system: bool = True) -> LinuxSystemArtifactsProvider:
        return LinuxSystemArtifactsProvider(macos_system=macos_system)

    @property
    def options_key(self) -> str:
        return "shared" if self.macos_system else "standalone"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        for volume in unix_volume_roots(root):
            yield from self.collect_volume(volume)

    def collect_volume(self, root: Path) -> Iterable[ArtifactRecord]:
        from .macos import macos_history_files

        yield from collect_login_accounting(root)
        if not looks_like_linux_evidence(root):
            return
        yield from isolated_rows(
            self.name, root / "etc" / "passwd", lambda: collect_linux_users(root), subject_ko="계정 목록(passwd)을"
        )
        # WHY: format rule (systemd.unit(5), user unit search path): a home's timer can start a unit of /usr/lib/systemd/user.
        user_services = user_scope_services(root)
        histories = macos_history_files(root) if self.macos_system else set()
        yield from collect_linux_homes(root, lambda home, user: collect_home_artifacts(root, home, user, user_services, histories))
        for collector in (
            collect_auth_logs,
            collect_auditd_logs,
            collect_package_artifacts,
            collect_package_transactions,
            collect_container_artifacts,
            collect_cron,
            collect_at_jobs,
            collect_systemd_units,
        ):
            yield from isolated_rows(
                self.name,
                root,
                lambda collector=collector: collector(root, macos_system=self.macos_system) if collector is collect_cron else collector(root),
                subject_ko=f"Linux 항목({collector.__name__})을",
                collector=collector.__name__,
            )


def looks_like_linux_evidence(root: Path) -> bool:
    return any(
        candidate.exists()
        for candidate in (
            root / "etc" / "passwd",
            root / "etc" / "shadow",
            root / "var" / "log",
            root / "home",
            root / "root",
            *(root.joinpath(*parts) for parts in (*SYSTEMD_ROOTS, *CRON_PATHS, *AT_SPOOLS, DPKG_STATUS, DOCKER_CONTAINER_ROOT)),
        )
    )


def source_record(
    parser: str,
    path: Path,
    source_hashes: dict[str, str],
    fields: dict[str, object],
    *,
    artifact_type: str,
    coverage: str = "parsed",
) -> ArtifactRecord:
    """One row of a hashed source file: the shared provenance keys, then the parser's ``fields``."""
    resolved = str(path.resolve())
    return ArtifactRecord(
        provider=LinuxSystemArtifactsProvider.name,
        artifact_type=artifact_type,
        path=resolved,
        supported=True,
        details={
            "parser": parser,
            "parser_version": PARSER_VERSION,
            "coverage_status": coverage,
            "reportability": "triage",
            "source_path": resolved,
            "source_hashes": source_hashes,
            **fields,
        },
    )


def line_locator(index: int) -> dict[str, object]:
    """``source_index`` counts from 0; the line number an editor shows is ``source_offset``."""
    return {"source_index": index, "source_offset": index + 1, "source_offset_unit": "line"}


def collect_linux_users(root: Path) -> Iterable[ArtifactRecord]:
    passwd_path = root / "etc" / "passwd"
    if not passwd_path.is_file():
        yield from collect_linux_homes(
            root, lambda home, user: [linux_user_record(user, str(home), "", "", source_path=home)]
        )
        return
    source_hashes, lines = yield from hashed_text_lines(passwd_path)
    shadow: dict[str, dict[str, object]] = {}
    shadow_path = root / "etc" / "shadow"
    if shadow_path.is_file():
        shadow_hashes, shadow_lines = yield from hashed_text_lines(shadow_path)
        shadow = shadow_accounts(shadow_lines, source={"shadow_source_path": str(shadow_path.resolve()), "shadow_source_hashes": shadow_hashes})
    for index, line in enumerate(lines):
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        if len(parts) < 7:
            continue
        user, password, uid, gid, gecos, home, shell = parts[:7]
        # WHY: a system account that can log on or holds uid 0 is evidence of tampering, not noise. An empty shell field
        # is /bin/sh (passwd(5)), a shell that logs on.
        if user.lower() in SKIP_USERS and uid != "0" and not is_login_shell(shell or "/bin/sh"):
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
            password=shadow.get(user, {}) if password == "x" else next(iter(shadow_accounts([f"{user}:{password}:::::::"]).values())),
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
    password: Mapping[str, object] | None = None,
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
        **(password or {}),
    }
    if details.get("password_status") == "empty":
        details["risk_flags"].append("login-without-password")
    if details.get("shadow_duplicate_lines"):
        details["risk_flags"].append("duplicate-shadow-entry")
    if source_hashes:
        details["source_hashes"] = source_hashes
    if source_index is not None:
        details.update(line_locator(source_index))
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
    # WHY: format rule (passwd(5)): an empty shell field means /bin/sh.
    if is_login_shell(shell) if shell else uid:
        flags.append("interactive-shell")
    return flags


def is_login_shell(shell: str) -> bool:
    return bool(shell) and shell.rsplit("/", 1)[-1] not in {"nologin", "false", "true", "sync", "shutdown", "halt"}


def collect_linux_homes(root: Path, collect_home: Callable[[Path, str], Iterable[ArtifactRecord]]) -> Iterable[ArtifactRecord]:
    """``collect_home(home, user)`` rows of ``/home/*``, ``/root`` and every other home that ``/etc/passwd`` names;
    an unreadable home gives one row and the next user follows."""
    home_root = root / "home"
    provider = LinuxSystemArtifactsProvider.name
    # WHY: evidence identity: a home that is an absolute link names a folder of the evidence, not of this machine.
    accounts: dict[Path, dict[str, bool]] = {}
    for user, home, login in passwd_homes(root):
        accounts.setdefault(home, {})[user] = login
    names: dict[Path, str] = {}

    def listed(entries: Iterable[Path]) -> list[Path]:
        homes = []
        for entry in entries:
            if (home := in_root(root, entry)) is not None and home not in names:
                names[home] = entry.name
                homes.append(home)
        return homes

    def collect(home: Path) -> Iterable[ArtifactRecord]:
        known = accounts.get(home, {names[home]: True})
        # WHY: evidence identity: Red Hat gives the home /root to root and to operator, whose shell is nologin; an account
        # that cannot log in leaves no doubt about whose home it is.
        users = sorted(user for user, login in known.items() if login) or sorted(known)
        if len(users) == 1:
            yield from collect_home(home, users[0])
            return
        for record in collect_home(home, ""):
            record.details["user_candidates"] = users
            yield record

    yield from collect_homes(
        provider,
        home_root,
        lambda: listed(sorted(home_root.iterdir(), key=lambda item: item.name.lower()) if home_root.is_dir() else ()),
        collect,
    )
    yield from collect_homes(provider, root, lambda: listed((root / "root", *accounts)), collect)


def passwd_entries(root: Path) -> list[list[str]]:
    """The fields of every ``/etc/passwd`` line; an unreadable passwd gives none here, the account inventory reports it."""
    passwd = in_root(root, root / "etc" / "passwd")
    try:
        text = passwd.read_bytes()[:MAX_TEXT_BYTES].decode("utf-8-sig", errors="replace") if passwd is not None else ""
    except OSError:
        return []
    return [parts for line in text.splitlines() if len(parts := line.split(":")) >= 7 and not line.startswith("#")]


def passwd_homes(root: Path) -> list[tuple[str, Path, bool]]:
    """``(user, home, whether the account can log in)`` of every ``/etc/passwd`` line whose home is a folder of the evidence.

    Links are followed inside the evidence."""
    homes = []
    for parts in passwd_entries(root):
        if parts[5].startswith("/"):
            home = in_root(root, root.joinpath(*Path(parts[5]).parts[1:]))
            if home is not None and home.is_dir():
                homes.append((parts[0], home, is_login_shell(parts[6]) if parts[6] else True))
    return homes


def collect_home_artifacts(
    root: Path, user_root: Path, user: str, user_services: Mapping[str, dict[str, object]], macos_files: set[Path]
) -> Iterable[ArtifactRecord]:
    provider = LinuxSystemArtifactsProvider.name
    yield from isolated_rows(provider, user_root, lambda: collect_shell_history(user_root, user, macos_files), subject_ko="셸 명령 기록을")
    yield from isolated_rows(provider, user_root / ".ssh", lambda: collect_ssh_artifacts(user_root, user), subject_ko="SSH 파일을")
    yield from isolated_rows(
        provider,
        user_root,
        lambda: unit_records("user", user, home_units(root, user_root), user_services),
        subject_ko="사용자 systemd 설정을",
    )


def collect_shell_history(user_root: Path, user: str, macos_files: set[Path]) -> Iterable[ArtifactRecord]:
    for name in SHELL_HISTORY_NAMES:
        path = user_root / name
        # WHY: evidence identity: both providers read every line through shell_history_rows, so one file has one reader.
        if not path.is_file() or (macos_files and path.resolve() in macos_files):
            continue
        source_hashes, rows = yield from shell_history_rows(path, name, user)
        for row in rows:
            yield source_record("linux-shell-history", path, source_hashes, row, artifact_type="linux-shell-history")


def shell_history_rows(
    path: Path, name: str, user: str, *, zsh: bool | None = None, provider: str = "linux-system-artifacts"
) -> Generator[ArtifactRecord, None, tuple[dict[str, str], list[dict[str, object]]]]:
    """Fields of each command in a history file; ``zsh`` when the name alone does not tell its format."""
    zsh = name == ".zsh_history" if zsh is None else zsh
    source_hashes, lines = yield from hashed_text_lines(path, metafied=zsh, provider=provider)
    rows = []
    for index, command, timestamp, entry_index in history_commands(lines, joined=zsh):
        flags = command_risk_flags(command)
        rows.append(
            {
                **line_locator(index),
                "user": user,
                "shell_history": name,
                "command": command,
                "timestamp": timestamp,
                "timestamp_line": entry_index + 1 if entry_index is not None else None,
                "risk_flags": flags,
                "risk_score": command_risk_score(flags),
            }
        )
    return source_hashes, rows


def history_commands(lines: list[str], *, joined: bool) -> Iterable[tuple[int, str, str, int | None]]:
    """``(line index, command, time, index of the bash time line)`` of a shell history.

    bash writes ``#<epoch>`` before a command when HISTTIMEFORMAT is set (readline histfile.c). A command of several
    lines keeps its lines, so a line after the first one gets no time of its own, only the place of the time line.
    zsh joins the lines of one command with a backslash (hist.c ``readhistline``): ``joined``."""
    stamp, stamp_index = "", None
    index = 0
    while index < len(lines):
        first, line = index, lines[index]
        index += 1
        while joined and line.endswith("\\") and index < len(lines):
            line = f"{line[:-1]}\n{lines[index]}"
            index += 1
        if match := HISTORY_TIME_LINE.match(line):
            stamp, stamp_index = isoformat_from_unix(match[1]), first
            continue
        # WHY: format: a zsh told to write into another file (HISTFILE) leaves its whole ": <epoch>:<seconds>;" there.
        extended = joined or ZSH_EXTENDED_LINE.match(line)
        command, timestamp = parse_shell_history_line(line) if extended else (line.strip(), "")
        if command:
            yield first, command, timestamp or stamp, stamp_index
        stamp = ""


HISTORY_TIME_LINE = re.compile(r"^#(\d{9,11})$")
ZSH_EXTENDED_LINE = re.compile(r": [0-9]{9,11}:[0-9]+;")


def parse_shell_history_line(line: str) -> tuple[str, str]:
    prefix = re.match(r"^: ([0-9]+)(?::[0-9]+)?;", line)
    if prefix:
        return line[prefix.end():].strip(), isoformat_from_unix(prefix[1])
    return line.strip(), ""


def collect_ssh_artifacts(user_root: Path, user: str) -> Iterable[ArtifactRecord]:
    ssh_dir = user_root / ".ssh"
    if not ssh_dir.is_dir():
        return
    for name in ("authorized_keys", "authorized_keys2"):
        authorized = ssh_dir / name
        if not authorized.is_file():
            continue
        source_hashes, lines = yield from hashed_text_lines(authorized)
        for index, line in enumerate(lines):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parsed = parse_authorized_key(line)
            yield source_record(
                "linux-ssh-authorized-keys",
                authorized,
                source_hashes,
                {
                    **line_locator(index),
                    "user": user,
                    **parsed,
                    "risk_flags": ssh_key_risk_flags(parsed),
                },
                artifact_type="linux-ssh-authorized-key",
            )
    for name in ("known_hosts", "known_hosts2", "known_hosts.old"):
        known_hosts = ssh_dir / name
        if not known_hosts.is_file():
            continue
        source_hashes, lines = yield from hashed_text_lines(known_hosts)
        for index, line in enumerate(lines):
            parts = line.split()
            if not parts or parts[0].startswith("#"):
                continue
            # WHY: sshd(8), SSH_KNOWN_HOSTS FILE FORMAT: "@cert-authority" or "@revoked" may stand before the host.
            marker = parts.pop(0) if parts[0].startswith("@") else ""
            key = parse_public_key_line(" ".join(parts[1:]))
            yield source_record(
                "linux-ssh-known-hosts",
                known_hosts,
                source_hashes,
                {
                    **line_locator(index),
                    "user": user,
                    "host_pattern": parts[0] if parts else "",
                    "marker": marker,
                    "key_type": key["key_type"],
                    "fingerprint_sha256": key["fingerprint_sha256"],
                    "raw_preview": line[:240],
                },
                artifact_type="linux-ssh-known-host",
            )


def parse_authorized_key(line: str) -> dict[str, object]:
    parsed = parse_public_key_line(line)
    key_type, options, comment = (str(parsed[name]) for name in ("key_type", "options", "key_comment"))
    if not key_type:
        return {"key_type": "", "key_comment": "", "options": "", "key_sha256": "", "fingerprint_sha256": "", "raw_preview": line[:240]}
    # WHY: the key type can also stand inside an option (command="…/ssh-ed25519-audit"); the key bytes are the field after the type.
    parts = KEY_LINE_FIELD.findall(line)
    blob = b64_blob(parts[parts.index(key_type) + 1])
    return {
        "key_type": key_type,
        "key_comment": comment,
        "options": options,
        "key_sha256": hashlib.sha256(blob).hexdigest() if blob else "",
        "fingerprint_sha256": parsed["fingerprint_sha256"],
        "raw_preview": f"{options} {key_type} <key-redacted> {comment}".strip(),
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
    for path in rotated_logs(root.joinpath(*LOG_DIRECTORY), AUTH_LOG_NAMES):
        log = yield from hashed_log_lines(path)
        years_left = years_before_last_line(log.lines)
        for index, line in enumerate(log.lines):
            parsed = parse_auth_log_line(line)
            if not parsed:
                continue
            if not parsed["timestamp"]:
                parsed.update(years_before_last_line=years_left[index], relative_year_basis="estimated-from-log-order")
            flags = auth_log_risk_flags(parsed)
            yield source_record(
                "linux-auth-log",
                path,
                log.hashes,
                {
                    **line_locator(log.first_index + index),
                    **parsed,
                    "risk_flags": flags,
                    "risk_score": auth_log_risk_score(flags),
                },
                artifact_type="linux-auth-log-event",
            )


def collect_auditd_logs(root: Path) -> Iterable[ArtifactRecord]:
    for path in rotated_logs(root.joinpath(*AUDIT_LOG_DIRECTORY), ("audit.log",)):
        log = yield from hashed_log_lines(path)
        for index, line in enumerate(log.lines):
            parsed = parse_auditd_line(line)
            if not parsed:
                continue
            flags = auditd_risk_flags(parsed)
            yield source_record(
                "linux-auditd-log",
                path,
                log.hashes,
                {
                    **line_locator(log.first_index + index),
                    **parsed,
                    "risk_flags": flags,
                    "risk_score": auditd_risk_score(flags),
                },
                artifact_type="linux-auditd-event",
            )


def parse_auditd_line(line: str) -> dict[str, object]:
    if "type=" not in line or "msg=audit(" not in line:
        return {}
    # WHY: format rule: enriched records append the interpreted values after a 0x1D byte (auditd.conf log_format).
    fields = dict(re.findall(r"([A-Za-z_][A-Za-z0-9_]*(?:\[\d+\])?)=(\"[^\"]*\"|[^\s']+)", line.partition("\x1d")[0]))
    event_type = fields.get("type", "")
    timestamp = ""
    serial = ""
    # WHY: a second msg= payload can overwrite the source timestamp and serial in the field map.
    match = re.search(r"(?:^|\s)msg=audit\((?P<epoch>[0-9.]+):(?P<serial>\d+)\)", line)
    if match:
        timestamp = isoformat_from_unix(match.group("epoch"))
        serial = match.group("serial")
    result = fields.get("res", "")
    normalized = {
        "event_type": event_type,
        "timestamp": timestamp,
        "audit_serial": serial,
        "uid": audit_id(fields.get("uid", "")),
        "auid": audit_id(fields.get("auid", "")),
        "ses": audit_id(fields.get("ses", "")),
        **{name: audit_text(fields.get(name, "")) for name in ("comm", "exe", "cwd", "name", "key", "acct", "addr")},
        "command_line": audit_command_line(event_type, fields),
        "success": fields.get("success") or {"success": "yes", "1": "yes", "failed": "no", "0": "no"}.get(result, result),
        "raw_preview": line[:1000],
    }
    return normalized if event_type else {}


AUDIT_ID_UNSET = "4294967295"


def audit_id(value: str) -> str:
    """``(uid_t)-1`` is "unset" (no login session), as ausearch --interpret writes it."""
    return "unset" if value == AUDIT_ID_UNSET else value


def audit_bytes(value: str) -> bytes:
    """An audit string: quoted, or hex when it holds a space, a quote or a byte outside ASCII (auparse ``au_unescape``)."""
    if value.startswith('"'):
        return value.strip('"').encode("utf-8", "surrogateescape")
    if value == "(null)":
        return b""
    return bytes.fromhex(value) if re.fullmatch(r"(?:[0-9A-Fa-f]{2})+", value) else value.encode("utf-8", "surrogateescape")


def audit_text(value: str) -> str:
    # WHY: format rule: several rule keys of one record are joined with 0x01 (AUDIT_KEY_SEPARATOR).
    return audit_bytes(value).decode("utf-8", "replace").rstrip("\0").replace("\x01", ", ")


def audit_command_line(event_type: str, fields: dict[str, str]) -> str:
    """Arguments of an EXECVE record, or the PROCTITLE text (the kernel keeps its first 128 bytes)."""
    if event_type == "PROCTITLE":
        return " ".join(part for part in audit_bytes(fields.get("proctitle", "")).decode("utf-8", "replace").split("\0") if part)
    if event_type != "EXECVE":
        return ""
    parts: dict[int, dict[int, bytes]] = {}
    for name, value in fields.items():
        if match := re.fullmatch(r"a(\d{1,9})(?:\[(\d{1,9})\])?", name):
            parts.setdefault(int(match[1]), {})[int(match[2] or 0)] = audit_bytes(value)
    return shlex.join(b"".join(piece for _, piece in sorted(parts[number].items())).decode("utf-8", "replace") for number in sorted(parts))


def auditd_risk_flags(parsed: dict[str, object]) -> list[str]:
    blob = " ".join(str(parsed.get(key) or "").lower() for key in ("comm", "exe", "cwd", "name", "key", "command_line", "raw_preview"))
    flags: list[str] = []
    if suspicious_command_tokens(blob):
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
        source_hashes, lines = yield from hashed_text_lines(status_path, max_lines=None)
        for index, package in enumerate(parse_dpkg_status(lines)):
            yield source_record(
                "linux-dpkg-status",
                status_path,
                source_hashes,
                {
                    "source_index": index,
                    **package,
                },
                artifact_type="linux-package",
            )
    for path in rotated_logs(root.joinpath(*LOG_DIRECTORY), ("dpkg.log",)):
        log = yield from hashed_log_lines(path)
        for row in parse_dpkg_log(log.lines):
            yield source_record(
                "linux-dpkg-log",
                path,
                log.hashes,
                {
                    **row,
                    **line_locator(log.first_index + int(row["source_index"])),
                },
                artifact_type="linux-package-event",
            )


def collect_package_transactions(root: Path) -> Iterable[ArtifactRecord]:
    for directory, names, parser, read in (
        (root.joinpath(*LOG_DIRECTORY, "apt"), ("history.log",), "linux-apt-history", apt_transactions),
        (root.joinpath(*LOG_DIRECTORY), ("dnf.rpm.log", "yum.log"), "linux-rpm-log", rpm_events),
    ):
        for path in rotated_logs(directory, names):
            log = yield from hashed_log_lines(path)
            years_left = years_before_last_line(log.lines)
            for index, row in read(log.lines):
                if not row["timestamp"]:
                    row.update(years_before_last_line=years_left[index], relative_year_basis="estimated-from-log-order")
                yield source_record(
                    parser, path, log.hashes, {**line_locator(log.first_index + index), **row}, artifact_type="linux-package-event"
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
        if ":" not in line or line[0] in " \t":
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
        # WHY: log format (dpkg(1), --log): "status <state> <package> <version>", else "<action> <package> <old> <new version>".
        versions = [part for part in parts[5 if is_status else 4 :] if part != "<none>"]
        rows.append(
            {
                **line_locator(index),
                "timestamp": f"{parts[0]}T{parts[1]}",
                "timestamp_timezone": "local-unknown",
                "action": parts[2],
                "package": parts[4 if is_status else 3].split(":", 1)[0],
                "version": versions[-1] if versions else "",
                **({"status": parts[3]} if is_status else {}),
                "raw_preview": line[:1000],
            }
        )
    return rows


def collect_container_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    docker_root = root.joinpath(*DOCKER_CONTAINER_ROOT)
    if not docker_root.is_dir():
        return
    for config_path in sorted(docker_root.glob("*/config.v2.json"), key=lambda item: str(item).lower()):
        source = hashed_source_or_refusal(LinuxSystemArtifactsProvider.name, config_path, algorithms=("sha256",))
        if isinstance(source, ArtifactRecord):
            yield source
            continue
        source_hashes = source.hashes
        details = parse_docker_container_config(config_path, source.read())
        if details is None:
            yield failed_source_record(
                LinuxSystemArtifactsProvider.name,
                config_path,
                f"Docker 컨테이너 설정 {config_path.parent.name}을(를) JSON으로 해석하지 못해 이미지와 실행 명령을 확인하지 못했습니다. "
                "원본 파일을 직접 확인하세요.",
                source_hashes=source_hashes,
            )
            details = {}
        flags = container_risk_flags(details)
        yield source_record(
            "linux-docker-container-config",
            config_path,
            source_hashes,
            {
                **details,
                "risk_flags": flags,
                "risk_score": command_risk_score(flags),
            },
            coverage="parsed" if details else "inventory",
            artifact_type="linux-container-config",
        )


def parse_docker_container_config(path: Path, data: bytes) -> dict[str, object] | None:
    """Container fields of a Docker config; None when it cannot be read as JSON."""
    try:
        payload = evidence_json(data.decode("utf-8"))
    except JSON_READ_ERRORS:
        return None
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


def years_before_last_line(lines: list[str]) -> list[int]:
    """For each line, how many year changes follow it in the file: a BSD syslog time has no year of its own."""
    left = [0] * len(lines)
    years, later = 0, ""
    for index in range(len(lines) - 1, -1, -1):
        if lines[index][:3] in MONTHS:
            stamp = lines[index][:15]
            if later.startswith("Dec 31 ") and stamp[:6] in {"Jan  1", "Jan 01"}:
                # WHY: evidence order: a short delay across midnight or the same December stamp on both sides
                # supports a late write. Sparse logs can otherwise span a full year between these dates.
                repeated = index > 0 and lines[index - 1][:15] == later
                near_midnight = "23:55:00" <= later[7:] <= "23:59:59" and "00:00:00" <= stamp[7:] < "00:05:00"
                if repeated or near_midnight:
                    left[index] = years - 1
                    continue
            # WHY: evidence order: lines of neighbouring months can change places without a new year.
            if later and MONTHS.index(stamp[:3]) - MONTHS.index(later[:3]) > 1:
                years += 1
            later = stamp
        left[index] = years
    return left


def parse_auth_log_line(line: str) -> dict[str, object]:
    header = SYSLOG_LINE.match(line)
    if header is None:
        return {}
    message, repeated = header["message"], 1
    if repeat := REPEATED_MESSAGE.match(message):
        message, repeated = repeat["message"], int(repeat["count"])
    event = auth_event(header["program"].lower(), message)
    if not event:
        return {}
    stamp = header["stamp"]
    return {
        "timestamp": utc_from_rfc3339(stamp) if stamp[0].isdigit() else "",
        "timestamp_hint": stamp,
        "process_hint": header["program"],
        "message": line,
        "repeat_count": repeated,
        **({"pid": header["pid"]} if header["pid"] else {}),
        **event,
    }


def auth_event(program: str, message: str) -> dict[str, object]:
    # WHY: log format: OpenSSH 9.8 split sshd: the session process logs as sshd-session.
    if program.startswith("sshd") and (match := SSHD_RESULT.match(message)):
        return {
            "event_type": "ssh-accepted" if match["result"] == "Accepted" else "ssh-failed",
            "user": match["user"],
            "invalid_user": bool(match["invalid"]),
            "src_ip": match["src_ip"],
            "src_port": match["src_port"],
        }
    if program == "sudo":
        return sudo_event(message)
    if program in {"useradd", "adduser"} and (match := NEW_USER.match(message)):
        return {"event_type": "user-added", "user": match["user"]}
    if program in {"cron", "crond"} and (match := CRON_COMMAND.match(message)):
        return {"event_type": "cron-command", "user": match["user"], "command": match["command"]}
    return {}


def _sudo_cwd(path: str) -> bool:
    """A folder as getcwd(3) names it: absolute, no empty, "." or ".." part, no slash at the end; sudo logs that."""
    if path in {"/", "unknown"}:
        return True
    return path.startswith("/") and not path.endswith("/") and not set(path[1:].split("/")) & {"", ".", ".."}


def sudo_field_splits(rest: str) -> list[tuple[str, str, str]]:
    """Every (PWD, USER, COMMAND) that the text after "PWD=" can be read as, in sudo's field order."""
    users = [match.start() for match in re.finditer(" ; USER=", rest)]
    commands = [match.start() for match in re.finditer(" ; COMMAND=", rest)]
    splits = []
    for at_user in users:
        for at_command in commands:
            if at_command > at_user and (after := SUDO_AFTER_PWD.fullmatch(rest, at_user + 3, at_command)):
                splits.append((rest[:at_user], after["user"], rest[at_command + len(" ; COMMAND="):]))
    # WHY: evidence attribution: a split whose PWD getcwd could not have given is no reading of the line; when none
    # is such a folder (a hand-made line) all of them stay.
    return [split for split in splits if _sudo_cwd(split[0])] or splits


def sudo_event(message: str) -> dict[str, object]:
    """sudoers(5), LOG FORMAT: ``user : [reason ;] TTY=… ; PWD=… ; USER=… ; COMMAND=…``; a reason means it was refused.

    The working folder and the command are named by the user and can hold " ; USER=" and " ; COMMAND=": the fields are
    taken in the order sudo writes them, a user name (USER=) holds no space and the folder is one getcwd gives. When the
    line can still be read in more than one way, a field the readings disagree on is left empty and its readings are
    listed (``run_as_candidates``, ``cwd_candidates``); the command keeps the longest reading, which holds the others."""
    user, separator, entry = message.strip().partition(" : ")
    if not separator:
        return {}
    head = SUDO_HEAD.match(entry)
    splits = sudo_field_splits(entry[head.end():]) if head else []
    extra: dict[str, object] = {}
    if splits:
        tty, refused = head["tty"], head["reason"] or ""
        cwds, run_as, commands = (list(dict.fromkeys(values)) for values in zip(*splits))
        cwd = cwds[0] if len(cwds) == 1 else ""
        command = max(commands, key=len)
        if len(splits) > 1:
            extra["sudo_fields_ambiguous"] = True
            if len(run_as) > 1:
                extra["run_as_candidates"] = run_as
            if len(cwds) > 1:
                extra["cwd_candidates"] = cwds
        run_as_value = run_as[0] if len(run_as) == 1 else ""
    else:
        match = re.search(r"(?:^| ; )COMMAND=(?P<command>.*)$", entry)
        if match is None:
            return {}
        fields = dict(part.split("=", 1) for part in entry[: match.start()].split(" ; ") if re.match(r"[A-Z]+=", part))
        command, refused = match["command"], "" if re.match(r"[A-Z]+=", entry) else entry.split(" ; ", 1)[0]
        tty, cwd, run_as_value = fields.get("TTY", ""), fields.get("PWD", ""), fields.get("USER", "")
    return {
        "event_type": "sudo-denied" if refused else "sudo-command",
        "user": user,
        "run_as": run_as_value,
        "cwd": cwd,
        "tty": tty,
        "command": command,
        "denied_reason": refused,
        **extra,
    }


def utc_from_rfc3339(stamp: str) -> str:
    try:
        value = dt.datetime.fromisoformat(re.sub(r"[Zz]$", "+00:00", stamp))
        return value.astimezone(dt.timezone.utc).isoformat() if value.tzinfo else ""
    except (ValueError, OverflowError):
        return ""


def auth_log_risk_flags(parsed: dict[str, object]) -> list[str]:
    flags: list[str] = []
    event_type = str(parsed.get("event_type") or "")
    if event_type == "ssh-failed":
        flags.append("failed-login")
    if event_type == "ssh-accepted":
        flags.append("remote-login")
    if event_type == "sudo-denied":
        flags.append("sudo-denied")
    if event_type == "sudo-command":
        flags.append("sudo-command")
        flags.extend(command_risk_flags(str(parsed.get("command") or "")))
    if parsed.get("sudo_fields_ambiguous"):
        flags.append("sudo-fields-ambiguous")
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
        "sudo-denied": 20,
        "sudo-fields-ambiguous": 10,
        "account-created": 25,
        "cron-execution": 10,
        "suspicious-command-token": 25,
    }
    return min(sum(weights.get(flag, 5) for flag in flags), 100)


def collect_cron(root: Path, *, macos_system: bool = True) -> Iterable[ArtifactRecord]:
    # WHY: format rule (at(1)): the at spools below /var/spool/cron hold job scripts and their output, not crontabs.
    at_spools = [root.joinpath(*parts) for parts in (*AT_SPOOLS, *AT_OUTPUT_SPOOLS)]
    # WHY: evidence identity: the /etc/crontab of a macOS volume is a macos-cron-entry of the macOS collector; read here
    # too, each job of it was two rows and met the autorun rule twice. Imported late: macos imports this module.
    from .macos import owns_system_cron

    for relative_parts in CRON_PATHS:
        path = root.joinpath(*relative_parts)
        files = [path] if path.is_file() else sorted_evidence_files(path) if path.is_dir() else []
        for cron_file in files:
            if any(cron_file.is_relative_to(spool) for spool in at_spools):
                continue
            if relative_parts == ("etc", "crontab") and macos_system and owns_system_cron(root):
                continue
            # WHY: format rule (crontab(5)): only the system tables under /etc name the user to run as.
            yield from collect_cron_file(cron_file, owner=cron_file.name, has_user_field=relative_parts[0] == "etc")


def collect_cron_file(path: Path, *, owner: str, has_user_field: bool) -> Iterable[ArtifactRecord]:
    source_hashes, lines = yield from hashed_text_lines(path)
    for index, parsed in cron_entries(lines, has_user_field=has_user_field):
        command = str(parsed.get("command") or "")
        flags = ["scheduled-command", *command_risk_flags(command)]
        yield source_record(
            "linux-cron",
            path,
            source_hashes,
            {
                **line_locator(index),
                "owner": owner,
                **parsed,
                "risk_flags": sorted(set(flags)),
                "risk_score": command_risk_score(flags),
            },
            artifact_type="linux-cron-entry",
        )


def collect_at_jobs(root: Path) -> Iterable[ArtifactRecord]:
    """Pending at(1) jobs: one ``linux-cron-entry`` row per command of the job, with its run time and user."""
    users: dict[str, set[str]] = {}
    for fields in passwd_entries(root):
        if fields[0] and fields[2].isdecimal():
            users.setdefault(fields[2].lstrip("0") or "0", set()).add(fields[0])
    for parts in AT_SPOOLS:
        spool = root.joinpath(*parts)
        if not spool.is_dir():
            continue
        for path in sorted(spool.iterdir(), key=lambda item: item.name):
            # WHY: format rule (at.c): ".SEQ" holds the last job number; a folder is the output spool of Red Hat.
            if path.name.startswith(".") or path.is_symlink() or not path.is_file():
                continue
            yield from collect_at_job(path, users)


def collect_at_job(path: Path, users: Mapping[str, set[str]]) -> Iterable[ArtifactRecord]:
    source_hashes, lines = yield from hashed_text_lines(path)
    owner = next((match for line in lines[:8] if (match := AT_OWNER.fullmatch(line.strip()))), None)
    uid, gid = (owner["uid"], owner["gid"]) if owner else ("", "")
    candidates = sorted(users.get(uid.lstrip("0") or "0", ())) if owner else []
    name = AT_JOB_NAME.fullmatch(path.name)
    run_at = isoformat_from_unix(str(int(name["minutes"], 16) * 60)) if name else ""
    # WHY: format of the script atd writes: a preamble (umask, exported environment) ends with
    # "cd <directory> || {" ... "}"; the user's commands follow it.
    start = 0
    for index, line in enumerate(lines):
        if re.fullmatch(r"cd .* \|\| \{", line.strip()):
            start = next((after + 1 for after in range(index + 1, len(lines)) if lines[after].strip() == "}"), 0)
            break
    # WHY: format of the script at 3.1.14 and later writes (at.c): the user's commands are a here-document of
    # "${SHELL:-/bin/sh} << '<delimiter>'" that ends at the delimiter line; those two lines are at's, not the user's.
    wrapper: set[int | None] = set()
    opening = next((index for index in range(start, len(lines)) if lines[index].strip()), None) if start else None
    if opening is not None and (heredoc := AT_HEREDOC.fullmatch(lines[opening].strip())):
        closing = next((after for after in range(opening + 1, len(lines)) if lines[after] == heredoc["delimiter"]), None)
        wrapper = {opening, closing}
    for index in range(start, len(lines)):
        command = lines[index].strip()
        if not command or index in wrapper or (start == 0 and AT_PREAMBLE.fullmatch(command)) or command.startswith("#"):
            continue
        flags = ["scheduled-command", *command_risk_flags(command)]
        yield source_record(
            "linux-at-job",
            path,
            source_hashes,
            {
                **line_locator(index),
                "scheduler": "at",
                "owner": path.name,
                "user": candidates[0] if len(candidates) == 1 else "",
                **({"user_candidates": candidates} if len(candidates) > 1 else {}),
                "uid": uid,
                "gid": gid,
                "at_queue": name["queue"] if name else "",
                "at_job_number": int(name["number"], 16) if name else None,
                "schedule": f"at {run_at}" if run_at else "at",
                "scheduled_at": run_at,
                "command": command,
                "risk_flags": sorted(set(flags)),
                "risk_score": command_risk_score(flags),
            },
            artifact_type="linux-cron-entry",
        )


def cron_entries(lines: Iterable[str], *, has_user_field: bool) -> Iterable[tuple[int, dict[str, object]]]:
    zone = None
    for index, line in enumerate(lines):
        if declaration := re.fullmatch(r"\s*([\"']?)CRON_TZ\1\s*=\s*(.*?)\s*", line):
            zone = declaration[2]
            if len(zone) >= 2 and zone[0] in ("'", '"') and zone[-1] == zone[0]:
                zone = zone[1:-1]
            continue
        if job := parse_cron_line(line, has_user_field=has_user_field):
            if zone is not None:
                job["cron_tz"] = zone
            yield index, job


def parse_cron_line(line: str, *, has_user_field: bool) -> dict[str, object]:
    """crontab(5): five time fields or one ``@`` nickname, the user in system tables, and the command as written."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or re.match(r"[\"']?[A-Za-z_][^\s=]*\s*=", stripped):
        return {}
    time_fields = 1 if stripped.startswith("@") else 5
    parts = stripped.split(None, time_fields)
    if len(parts) <= time_fields:
        return {}
    command, user = parts[time_fields], ""
    if has_user_field and len(words := command.split(None, 1)) == 2:
        user, command = words
    return {"schedule": " ".join(parts[:time_fields]), "user": user, "command": command}


def collect_systemd_units(root: Path) -> Iterable[ArtifactRecord]:
    for scope, units in system_units(root):
        yield from unit_records(scope, "", units)


def user_scope_services(root: Path) -> dict[str, dict[str, object]]:
    """The settings of the system-wide user services (``/etc/systemd/user``, ``/usr/lib/systemd/user``), by name.

    Their rows, and the refusal of a file or folder that cannot be read, come from :func:`collect_systemd_units`."""
    services: dict[str, dict[str, object]] = {}
    try:
        for _ in unit_records("user", "", dict(system_units(root))["user"], services=services):
            pass
    except OSError:
        return {}
    return services


def unit_records(
    scope: str,
    user: str,
    units: list[Unit],
    outer: Mapping[str, dict[str, object]] | None = None,
    *,
    services: dict[str, dict[str, object]] | None = None,
) -> Iterable[ArtifactRecord]:
    """Rows of service and timer units; a timer whose unit is not among ``units`` takes it from ``outer``."""
    services = {} if services is None else services
    outer = outer or {}
    for unit in sorted(units, key=lambda unit: (not unit.name.endswith(".service"), unit.name.lower(), str(unit.path).lower())):
        for link, target in unit.missing:
            yield absent_source_record(
                LinuxSystemArtifactsProvider.name,
                link,
                f"링크 대상이 증거에 없음: systemd 유닛 링크 {link.name}이(가) 가리키는 {target}을(를) 읽지 않았습니다. "
                "분석 컴퓨터의 같은 경로는 증거가 아니므로 쓰지 않았습니다. 원본 시스템에서 링크 대상을 확인하세요.",
                reason="link-target-missing",
                unit_name=unit.name,
                unit_scope=scope,
                link_target=target,
            )
        if unit.file is None and not unit.drop_ins:
            continue
        lines: list[str] = []
        hashes: dict[str, str] = {}
        drop_in_sha256: list[str] = []
        exec_start_files: list[str] = []
        for path in (unit.file, *unit.drop_ins):
            if path is not None:
                # WHY: format rule (systemd.unit(5)): drop-in files are read after the unit file, so their settings win.
                path_hashes, path_lines = yield from hashed_text_lines(path)
                hashes = hashes or path_hashes
                if path is not unit.file:
                    drop_in_sha256.append(path_hashes.get("sha256", ""))
                exec_start_files = setting_files(path_lines, str(path.resolve()), "ExecStart", exec_start_files)
                lines += [*path_lines, ""]
        shared = {
            "unit_name": unit.name,
            "unit_scope": scope,
            "unit_owner": user,
            "drop_in_files": [str(path.resolve()) for path in unit.drop_ins],
            # WHY: evidence provenance: a drop-in can replace what the unit file says; every file read is cited.
            "drop_in_sha256": drop_in_sha256,
            "unit_file_found": unit.file is not None,
            "overridden_by": str(unit.overridden_by.resolve()) if unit.overridden_by else "",
            **({"unit_link_path": str(unit.link.absolute()), "unit_link_target": unit.link_target} if unit.link else {}),
        }
        if unit.name.endswith(".timer"):
            details = timer_details(unit.name, unit_lines(lines))
            if details:
                service = services.get(str(details["activates"])) or outer.get(str(details["activates"]), {})
                fields = {**shared, **details, "exec_start": service.get("exec_start", []), "user": service.get("user", "")}
                yield source_record("linux-systemd-timer", unit.path, hashes, fields, artifact_type="linux-systemd-timer")
            continue
        details = parse_systemd_unit(lines)
        if not details:
            continue
        if not unit.overridden_by:
            services[unit.name] = details
        flags = systemd_risk_flags(details, unit.path, drop_ins=unit.drop_ins)
        if scope == "user":
            flags = [flag for flag in flags if flag != "runs-as-root"]
        command = " ".join(details.get("exec_start", []))
        fields = {
            **shared,
            **details,
            "exec_start_files": exec_start_files,
            "risk_flags": flags,
            "risk_score": command_risk_score([*flags, *command_risk_flags(command)]),
        }
        yield source_record("linux-systemd-service", unit.path, hashes, fields, artifact_type="linux-systemd-service")


def setting_files(lines: list[str], path: str, key: str, files: list[str]) -> list[str]:
    """The files that give the ``[Service]`` list ``key`` its value, after the lines of ``path``.

    systemd.service(5): an empty assignment empties the list, so only the files after the last one count."""
    section = ""
    for line in unit_lines(lines):
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]")
            continue
        name, separator, value = (part.strip() for part in line.partition("="))
        if section == "Service" and separator and name == key:
            files = list(dict.fromkeys([*files, path])) if value else []
    return files


def unit_lines(lines: list[str]) -> Iterable[str]:
    """systemd.syntax(7): a line ending in a backslash goes on in the next one, past ``#`` and ``;`` comment lines."""
    pending = ""
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(("#", ";")) or not (stripped or pending):
            continue
        if stripped.endswith("\\"):
            pending += stripped[:-1] + " "
            continue
        yield pending + stripped
        pending = ""
    if pending:
        yield pending.strip()


EXEC_KEYS = {"ExecStart": "exec_start", "ExecStartPre": "exec_start_pre", "ExecStartPost": "exec_start_post"}


def parse_systemd_unit(lines: list[str]) -> dict[str, object]:
    details: dict[str, object] = {"exec_start": [], "exec_start_pre": [], "exec_start_post": [], "user": "", "description": "", "wanted_by": []}
    current_section = ""
    for stripped in unit_lines(lines):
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
        elif current_section == "Service" and key in EXEC_KEYS:
            name = EXEC_KEYS[key]
            details[name] = [*details[name], value] if value else []
        elif current_section == "Service" and key == "User":
            details["user"] = value
        elif current_section == "Install" and key == "WantedBy":
            details["wanted_by"] = [*details["wanted_by"], value] if value else []
    return details if any(details[name] for name in EXEC_KEYS.values()) else {}


#: 누구나 쓸 수 있어 내용이 언제든 바뀌는 자리. 여기 있는 것을 돌리면, 자동 실행
#: 항목은 그대로 두고 알맹이만 갈아 끼울 수 있다.
USER_WRITABLE_EXEC_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", "/home/")


def systemd_risk_flags(details: dict[str, object], unit_path: Path, *, drop_ins: Iterable[Path] = ()) -> list[str]:
    flags: list[str] = []
    command = " ".join(line for name in EXEC_KEYS.values() for line in details.get(name) or [])
    # WHY: format rule (systemd.exec(5), User=): a numeric UID is accepted; UID 0 is root.
    if str(details.get("user") or "").strip() in {"", "root", "0"}:
        flags.append("runs-as-root")
    if any(("etc", "systemd") in zip(path.parts, path.parts[1:]) for path in (unit_path, *drop_ins)):
        flags.append("local-systemd-unit")
    flags.extend(command_risk_flags(command))
    return sorted(set(flags))


def command_risk_flags(command: str, writable_dirs: tuple[str, ...] = USER_WRITABLE_EXEC_DIRS) -> list[str]:
    """자동 실행 명령의 위험 표시. cron 과 systemd 가 같은 눈으로 본다.

    경로 검사는 systemd 에만 있었다. cron 이 ``/tmp/update.sh`` 를 돌려도 아무
    표시가 없어서, 같은 수법이 예약 작업으로 오면 화면에 안 드러났다.
    """
    flags: list[str] = []
    if suspicious_command_tokens(command):
        flags.append("suspicious-command-token")
    if any(directory in command for directory in writable_dirs):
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


def rotated_logs(directory: Path, names: tuple[str, ...]) -> list[Path]:
    """The live log of each name, then its rotated copies from the newest to the oldest."""
    if not directory.is_dir():
        return []
    found = []
    for path in directory.iterdir():
        for position, name in enumerate(names):
            match = ROTATION.fullmatch(path.name[len(name) :]) if path.name.startswith(name) else None
            if match and path.is_file():
                found.append((position, int(match["number"] or 0), -int(match["date"] or 99999999), path.name, path))
    return [entry[-1] for entry in sorted(found)]


def hashed_text_lines(
    path: Path, *, max_lines: int | None = MAX_LOG_LINES, metafied: bool = False, provider: str = "linux-system-artifacts"
) -> Generator[ArtifactRecord, None, tuple[dict[str, str], list[str]]]:
    """Lines of the first ``MAX_TEXT_BYTES`` and the sha256 of the whole file, from one read.

    Yields a refusal row instead when the file cannot be read or an indexed collection sees it change, and a
    ``collection-error`` row when the text is cut or cannot be unpacked. ``metafied``: undo zsh's ``metafy``."""
    source = hashed_source_or_refusal(provider, path, algorithms=("sha256",), retain=MAX_TEXT_BYTES)
    if isinstance(source, ArtifactRecord):
        yield source
        return {}, []
    data, cut = source.read(), source.size > MAX_TEXT_BYTES
    if path.suffix in COMPRESSED_SUFFIXES:
        opener = DECOMPRESSORS.get(path.suffix)
        if opener is None:
            yield failed_source_record(
                provider,
                path,
                f"{path.name}의 압축 형식({path.suffix})을 지원하지 않아 내용을 읽지 않았습니다. 압축을 푼 파일을 넣어 다시 분석하세요.",
                reason="unsupported-compression",
                source_hashes=source.hashes,
            )
            return source.hashes, []
        data, error = unpacked_prefix(opener(io.BytesIO(data)), MAX_TEXT_BYTES + 1)
        if error and not cut:
            yield failed_source_record(
                provider,
                path,
                f"{path.name}의 압축이 손상되어 앞부분만 읽었습니다({error}). 원본 매체에서 파일을 다시 확인하세요.",
                reason="damaged-compression",
                source_hashes=source.hashes,
            )
        cut = cut or len(data) > MAX_TEXT_BYTES
        data = data[:MAX_TEXT_BYTES]
    if metafied:
        data = re.sub(rb"\x83(.)", lambda match: bytes([match[1][0] ^ 0x20]), data, flags=re.DOTALL)
    lines = re.split(r"\r?\n", data.decode("utf-8", errors="replace"))
    if cut or not lines[-1]:
        lines.pop()
    omitted = max(0, len(lines) - max_lines) if max_lines is not None else 0
    if cut or omitted:
        yield truncated_source_record(
            provider,
            path,
            f"{path.name}의 앞 {len(lines) - omitted:,}줄만 읽었습니다. 그 뒤의 줄은 원본 파일에서 직접 확인하세요.",
            rows_read=len(lines) - omitted,
            rows_total=None if cut else len(lines),
            reason="read-limit-reached",
            read_byte_limit=MAX_TEXT_BYTES,
            source_hashes=source.hashes,
        )
    return source.hashes, lines[: len(lines) - omitted]


@dataclass
class LogText:
    """Lines of a log and the index in the file of the first of them (more than 0 when a limit left out older lines)."""

    hashes: dict[str, str]
    lines: list[str]
    first_index: int = 0


def hashed_log_lines(path: Path, *, provider: str = "linux-system-artifacts") -> Generator[ArtifactRecord, None, LogText]:
    """The newest lines of a log that is written from its start to its end, and the sha256 of the whole file.

    Like :func:`hashed_text_lines`, but a limit (``MAX_LOG_LINES`` lines, ``MAX_TEXT_BYTES`` bytes) keeps the end of the
    file: the last lines of a log (a login that ends a run of failures) are the ones an examiner needs. The row of the
    limit names the first line read and its time as the log wrote it."""
    opener = DECOMPRESSORS.get(path.suffix)
    if path.suffix in COMPRESSED_SUFFIXES and opener is None:
        hashes, lines = yield from hashed_text_lines(path, provider=provider)
        return LogText(hashes, lines)
    source = hashed_source_or_refusal(
        provider,
        path,
        algorithms=("sha256",),
        retain=None if opener else MAX_TEXT_BYTES,
        memory_limit=SNAPSHOT_MEMORY_LIMIT if opener else None,
        tail=opener is None,
    )
    if isinstance(source, ArtifactRecord):
        yield source
        return LogText({}, [])
    error, unpack_limited = "", False
    with source:
        if opener is None:
            data, dropped, cut = source.read(), source.dropped_newlines, source.size > MAX_TEXT_BYTES
        else:
            tail = TailBuffer(MAX_TEXT_BYTES)
            with source.open() as raw, opener(raw) as stream:
                try:
                    # WHY: read1() hands over what is unpacked before it raises, so a damaged end costs no evidence line before it.
                    while chunk := stream.read1(65536):
                        room = MAX_UNPACKED_LOG_BYTES - tail.size
                        tail.add(chunk[:room])
                        if len(chunk) > room or (tail.size == MAX_UNPACKED_LOG_BYTES and stream.read1(1)):
                            # WHY: evidence completeness: a healthy file over the unpack limit is not damaged; stopping
                            # here keeps the end of its unpacked start, not its newest lines, and is told as such.
                            unpack_limited = True
                            break
                except (OSError, EOFError, zlib.error, lzma.LZMAError) as exc:
                    error = f"{type(exc).__name__}: {exc}"
            data, dropped, cut = tail.value(), tail.dropped_newlines, tail.size > MAX_TEXT_BYTES
            if error:
                yield failed_source_record(
                    provider,
                    path,
                    f"{path.name}의 압축을 끝까지 풀지 못해 그 앞부분만 읽었습니다({error}). 원본 매체에서 파일을 다시 확인하세요.",
                    reason="damaged-compression",
                    source_hashes=source.hashes,
                )
    lines = re.split(r"\r?\n", data.decode("utf-8", errors="replace"))
    if cut and len(lines) > 1:
        # WHY: the byte limit starts the kept text inside a line; its rest is counted with the lines left out.
        lines.pop(0)
        dropped += 1
    if unpack_limited and len(lines) > 1:
        # WHY: the unpack limit ends the text inside a line, as the byte limit starts it inside one; that piece is no line.
        lines.pop()
    elif not lines[-1]:
        lines.pop()
    omitted = max(0, len(lines) - MAX_LOG_LINES)
    log = LogText(source.hashes, lines[omitted:], dropped + omitted)
    if log.first_index or unpack_limited:
        first_time = next((stamp for line in log.lines[:1000] if (stamp := line_time(line))), "")
        first = f"{log.first_index + 1:,}번째 줄{f', {first_time}' if first_time else ''}부터"
        if unpack_limited:
            # WHY: evidence completeness: the lines after the limit were not read, so the file's line count is unknown.
            yield truncated_source_record(
                provider,
                path,
                f"{path.name}은 손상되지 않았지만 풀린 크기가 {MAX_UNPACKED_LOG_BYTES:,}바이트를 넘어 그만큼만 풀었습니다. "
                f"그 가운데 끝부분 {len(log.lines):,}줄({first})만 읽었고, 그 앞의 {log.first_index:,}줄과 상한 뒤의 줄은 "
                f"읽지 않았습니다. 원본 파일에서 직접 확인하세요.",
                rows_read=len(log.lines),
                reason="unpacked-size-limit",
                kept_rows="end-of-unpacked-part",
                first_line_read=log.first_index + 1,
                first_line_read_time=first_time,
                read_byte_limit=MAX_TEXT_BYTES,
                unpacked_byte_limit=MAX_UNPACKED_LOG_BYTES,
                source_hashes=source.hashes,
            )
        elif error:
            yield truncated_source_record(
                provider,
                path,
                f"{path.name}의 풀 수 있었던 부분 가운데 마지막 {len(log.lines):,}줄({first})만 읽었습니다. "
                f"그 앞의 {log.first_index:,}줄은 원본 파일에서 직접 확인하세요.",
                rows_read=len(log.lines),
                reason="read-limit-reached",
                kept_rows="end-of-unpacked-part",
                first_line_read=log.first_index + 1,
                first_line_read_time=first_time,
                read_byte_limit=MAX_TEXT_BYTES,
                source_hashes=source.hashes,
            )
        else:
            yield truncated_source_record(
                provider,
                path,
                f"{path.name}의 마지막 {len(log.lines):,}줄({first})만 "
                f"읽었습니다. 그 앞의 {log.first_index:,}줄은 원본 파일에서 직접 확인하세요.",
                rows_read=len(log.lines),
                rows_total=log.first_index + len(log.lines),
                reason="read-limit-reached",
                kept_rows="newest",
                first_line_read=log.first_index + 1,
                first_line_read_time=first_time,
                read_byte_limit=MAX_TEXT_BYTES,
                source_hashes=source.hashes,
            )
    return log


def line_time(line: str) -> str:
    """The time a log line starts with (syslog, dpkg, apt, auditd), as the log wrote it."""
    if header := SYSLOG_LINE.match(line):
        return header["stamp"]
    if audit := AUDIT_TIME.search(line):
        return isoformat_from_unix(audit[1])
    return iso[0] if (iso := ISO_LINE_TIME.search(line)) else ""


def isoformat_from_unix(value: str) -> str:
    try:
        return dt.datetime.fromtimestamp(float(value), tz=dt.timezone.utc).isoformat()
    except (OSError, OverflowError, TypeError, ValueError):
        return ""
