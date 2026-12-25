"""Text log of the Google Drive client (``sync_log.log``) before Drive for desktop: Google Drive and Backup and Sync.

One log line becomes at most one row per changed file: a change the client saw in the sync folder (``detected``), a
transfer it finished (``completed``), a transfer without a recorded end (``started``), a share request, and the account
signing in or out. The line's own UTC offset gives the time, and ``log_local_time`` keeps it as written. A deletion seen in
the folder and a share request name the line that completed them, and that line names them (``linked_line``). A change that
came from the cloud has no ``actor``: the log does not say who made it.
"""

from __future__ import annotations

import ast
import datetime as dt
import re
from collections import Counter
from collections.abc import Generator, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from ...core import collection_index
from ...core.models import ArtifactRecord
from ...core.provider_progress import report_provider_progress
from .._shared import SNAPSHOT_MEMORY_LIMIT, changed_source_record, hashed_snapshot
from .clients import ClientInstance
from .constants import (
    EMAIL_RE,
    MAX_EVENT_ROWS_PER_SOURCE,
    MAX_LOG_TOTAL_BYTES,
    MIB,
    OPERATION_LABELS,
    PARSER,
)
from .values import epoch_to_iso

if TYPE_CHECKING:
    from .collector import CloudSyncCollector

SOURCE_FORMAT = "google-drive-sync-log"
PROGRESS_LINES = 200_000
MAX_LOG_TEXT = 600
STATE_DETECTED, STATE_STARTED, STATE_COMPLETED, STATE_REQUESTED = "detected", "started", "completed", "requested"
SHARE_LINK_LIMIT = dt.timedelta(minutes=10)
# WHY: format: a RawEvent writes the modified time in full, the later change lines round it to two decimals.
ROUNDED_TIME = dt.timedelta(milliseconds=10)

# WHY: line format of the client's log: "2015-03-23 16:42:17,026 -0400 INFO pid=2576 4004:LocalWatcher    module:114 text".
_LINE = re.compile(
    r"(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d),(\d{3}) ([+-])(\d\d)(\d\d) [A-Z]+ +pid=(\d+) +\d+:.*? +[\w.]+:\d+ (.*)", re.DOTALL
)
_LINE_START = re.compile(rb"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} [+-]\d{4} ")
_CHANGE = re.compile(r"\b(?:RawEvent\((\w+)|(?:FSChange|ImmutableChange)\(Direction\.(\w+), Action\.(\w+))")
_LITERAL = r"""u?'(?:[^'\\]|\\.)*'|u?"(?:[^"\\]|\\.)*\""""
_NEXT_FIELD = r"(?=, (?:route|rid|doc_id|ino|local_id|parent_ino|parent_local_id|mapped_path|is_folder|path|name|new_name)=|\)|$)"
_TEXT_FIELD = re.compile(rf"(?<![\w.])(path|name|new_name|old_path|new_path)=({_LITERAL}|.*?{_NEXT_FIELD})")
_PLAIN_FIELD = re.compile(r"(?<![\w.])(size|modified|mtime|time|is_folder|is_dir|shared)=([\w.]+)")
_INODE = re.compile(r"(?<![\w.])(?:ino=|local_id=LocalID\(inode=)(\d+)")
_DOC_ID = re.compile(r"(?<![\w.])(?:rid|doc_id)=(?:u?['\"])?([\w-]+)")
_ROUTE = re.compile(r"route=\[(.*?)\)\](?=, |\)|$)")
_ROUTE_NAME = re.compile(r"\bfilename=(.*?),modified=")
_MAPPED = re.compile(r"\bmapped=(.*?), is_complete=(True|False)")
_LOCAL_ENTRY = re.compile(r"Updating local entry (?:inode=|local_id=LocalID\(inode=)(\d+).*?\bchecksum=([0-9a-f]{32})\b")
_MAPPING = re.compile(r"Adding Mapping (?:inode=|local_id=LocalID\(inode=)(\d+).*?\bdoc_id=([\w-]+)")
_SHARE_REQUEST = "Share Google document: "
_SIGN_IN = "Initializing User instance with new credentials."
_SIGN_OUT_STARTED = "Signing Out"
_SIGN_OUT = "Sign out remove token success: True"
_STAGES = (
    ("Received event ", STATE_DETECTED),
    ("Received change ", STATE_DETECTED),
    ("Worker successfully completed [", STATE_COMPLETED),
    ("Worker starting on [", STATE_STARTED),
)
_MARKERS = tuple(
    marker.encode() for marker in (
        *(text for text, _stage in _STAGES), "Updating local entry ", "Adding Mapping ", _SHARE_REQUEST, _SIGN_IN, _SIGN_OUT_STARTED, _SIGN_OUT
    )
)
_LOCAL_OPERATIONS = {"CREATE": "local-create", "DELETE": "delete", "RENAME": "rename", "MOVE": "rename"}
_TRANSFERS = {"UPLOAD": "upload", "DOWNLOAD": "download"}
_ITEM_OPERATIONS = {"DELETE": "delete", "RENAME": "rename", "MOVE": "rename"}
_LABELS = {**OPERATION_LABELS, "local-create": "동기화 폴더에 파일 생김", "permission-change": "공유 설정 변경(공유·해제 구분 기록 없음)"}
_STAGE_LABELS = {
    ("delete", STATE_DETECTED, "UPLOAD"): "PC 동기화 폴더에서 삭제(드라이브에 반영한 기록 없음)",
    ("delete", STATE_COMPLETED, "UPLOAD"): "드라이브에 삭제 반영",
    ("delete", STATE_COMPLETED, "DOWNLOAD"): "드라이브의 삭제를 PC에 반영",
    ("share", STATE_REQUESTED, None): "공유 메뉴 사용(공유됐는지는 기록 없음)",
}
_LINKED_DELETE_LABEL = "PC 동기화 폴더에서 삭제하고 드라이브에 반영"
_LINKED_SHARE_LABEL = "공유 메뉴 사용(10분 안에 공유 완료)"
_LINKED_SHARE_NOTE = "공유 메뉴를 쓴 뒤 10분 안에 같은 이름의 파일 공유가 완료되어 두 줄을 이음"
_DIRECTION_LABELS = {"UPLOAD": "PC → 클라우드", "DOWNLOAD": "클라우드 → PC"}
_TIMESTAMP_KINDS = {STATE_DETECTED: "local-change", STATE_STARTED: "transfer-started"}


@dataclass(frozen=True)
class LogLine:
    """Where a log line is and what it says."""

    source: Path
    offset: int
    number: int
    pid: str
    moment: str
    local_time: str
    text: str

    @property
    def utc_offset(self) -> str:
        return self.local_time[-6:]

    @property
    def locator(self) -> str:
        return f"line={self.number} offset={self.offset:#x}"


@dataclass(frozen=True)
class DriveChange:
    """One file named by a log line."""

    stage: str
    direction: str
    action: str
    fields: dict[str, object]

    @property
    def operation(self) -> str:
        if self.stage == STATE_DETECTED:
            return _LOCAL_OPERATIONS.get(self.action, "")
        if self.action in ("CREATE", "MODIFY"):
            return _TRANSFERS.get(self.direction, "")
        if self.action == "CHANGE_ACL":
            return {True: "share", False: "unshare", None: "permission-change"}[self.fields["shared"]]
        return _ITEM_OPERATIONS.get(self.action, "")

    @property
    def key(self) -> tuple[object, ...]:
        fields = self.fields
        return self.direction, self.action, fields.get("inode") or fields.get("item_id") or fields.get("item_path")

    @property
    def local_file(self) -> tuple[object, object] | None:
        """The file by number and path, ``None`` for a line without a number: two files can have the same name, and a number
        is given to another file once the first one is gone."""
        inode = self.fields["inode"]
        return None if inode is None else (inode, self.fields["item_path"])


@dataclass(frozen=True, eq=False)
class WaitingRow:
    """A deletion seen in the folder or a share request, until a later line completes it."""

    line: LogLine
    inode: int | None
    path: str
    details: dict[str, object]


@dataclass
class AccountUse:
    """The lines where an account first signed in, last signed in and last signed out."""

    first: LogLine
    last: LogLine
    sign_out_requested: LogLine | None = None
    signed_out: LogLine | None = None


@dataclass
class DriveLogState:
    """Facts carried from line to line, and the line counts the inventory row reports."""

    account: str = ""
    leaving_account: str = ""
    signed_in: tuple[str, str] = ("", "")
    accounts: dict[str, AccountUse] = field(default_factory=dict)
    sync_roots: list[str] = field(default_factory=list)
    checksums: dict[int, str] = field(default_factory=dict)
    documents: dict[int, str] = field(default_factory=dict)
    local_facts: dict[tuple[object, object] | None, tuple[object, object]] = field(default_factory=dict)
    inodes: dict[str, int] = field(default_factory=dict)
    path_inodes: dict[str, int] = field(default_factory=dict)
    deletions: dict[tuple[object, object], WaitingRow] = field(default_factory=dict)
    share_requests: list[WaitingRow] = field(default_factory=list)
    pending: dict[tuple[object, ...], tuple[LogLine, DriveChange, str]] = field(default_factory=dict)
    lines: Counter[str] = field(default_factory=Counter)


def literal_text(token: str) -> str:
    r"""Text of a Python 2 ``repr`` (``u'\ud55c\uae00.txt'``) or of a value the client wrote without quotes."""
    if not re.fullmatch(_LITERAL, token, re.DOTALL):
        return token
    try:
        if token.startswith("u"):
            return ast.literal_eval(token).encode("utf-16-le", "surrogatepass").decode("utf-16-le", "replace")
        return ast.literal_eval(f"b{token}").decode("utf-8", "replace")
    except (SyntaxError, ValueError):
        return token.removeprefix("u")[1:-1]


def parse_log_line(raw: bytes, source: Path, offset: int, number: int) -> LogLine | None:
    match = _LINE.fullmatch(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
    if match is None:
        return None
    day, clock, millis, sign, hours, minutes, pid, text = match.groups()
    try:
        shift = dt.timedelta(hours=int(hours), minutes=int(minutes)) * (-1 if sign == "-" else 1)
        zone = dt.timezone(shift)
        moment = dt.datetime.fromisoformat(f"{day}T{clock}.{millis}000").replace(tzinfo=zone)
        stamp = moment.astimezone(dt.timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return None
    return LogLine(source, offset, number, pid, stamp, f"{day} {clock}.{millis} {sign}{hours}:{minutes}", text)


def parse_changes(text: str) -> list[DriveChange]:
    """The file changes of one line; a batch upload names several."""
    stage = next((stage for marker, stage in _STAGES if marker in text), "")
    matches = list(_CHANGE.finditer(text)) if stage else []
    changes = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        raw_action, direction, action = match.groups()
        fields = _change_fields(text[match.end() : end], renamed=(raw_action or action).startswith(("RENAME", "MOVE")))
        changes.append(DriveChange(stage, direction or "UPLOAD", raw_action or action, fields))
    return changes


def _change_fields(body: str, *, renamed: bool) -> dict[str, object]:
    route = _ROUTE.search(body)
    names = _ROUTE_NAME.findall(route.group(1)) if route else []
    if route:
        body = f"{body[: route.start()]}route={body[route.end() :]}"
    texts = {key: literal_text(value) for key, value in _TEXT_FIELD.findall(body)}
    plain = dict(_PLAIN_FIELD.findall(body))
    inode, document, mapped = _INODE.search(body), _DOC_ID.search(body), _MAPPED.search(body)
    path, basis = _item_path(texts, names, mapped.groups() if mapped else None)
    previous = ""
    if renamed:
        target = texts.get("new_path") or (_join(texts.get("path", ""), texts["new_name"]) if texts.get("new_name") else "")
        previous = _plain_path(texts.get("old_path", "")) or path
        path = _plain_path(target) or path
    size = plain.get("size", "").removesuffix("L")
    return {
        "item_path": path,
        "path_basis": basis if path else "",
        "previous_path": previous if previous != path else "",
        "inode": int(inode.group(1)) if inode else None,
        "item_id": document.group(1) if document else "",
        "size": int(size) if size.isdigit() else None,
        "file_modified_at": epoch_to_iso(plain.get("modified") or plain.get("mtime")),
        "local_event_at": epoch_to_iso(plain.get("time")),
        "is_folder": _flag(plain.get("is_folder") or plain.get("is_dir")),
        "shared": _flag(plain.get("shared")),
    }


def _item_path(texts: dict[str, str], route: list[str], mapped: tuple[str, str] | None) -> tuple[str, str]:
    name = texts.get("name", "")
    if texts.get("path"):
        return _plain_path(_join(texts["path"], name)), "local-path"
    if mapped and mapped[1] == "True":
        return _plain_path(mapped[0]), "local-path"
    tail = [*route[:-1], name] if route and name else route or ([name] if name else [])
    if mapped and tail:
        return _plain_path("\\".join([mapped[0], *tail])), "local-path"
    return "/".join(tail), "cloud-relative" if route else "file-name-only"


def _join(folder: str, name: str) -> str:
    return f"{folder.rstrip(chr(92))}\\{name}" if folder and name else folder or name


def _plain_path(path: str) -> str:
    return "\\\\" + path[8:] if path.upper().startswith("\\\\?\\UNC\\") else path.removeprefix("\\\\?\\")


def _flag(value: str | None) -> bool | None:
    return {"True": True, "False": False}.get(value or "")


def rotation_order(path: Path) -> tuple[int, str]:
    """Oldest log first: ``sync_log.log.2``, ``sync_log.log.1``, ``sync_log.log``."""
    number = re.search(r"\.(\d+)$", path.name)
    return -int(number.group(1)) if number else 0, path.name.lower()


def google_drive_log_rows(collector: CloudSyncCollector, instance: ClientInstance, known_accounts: list[str]) -> Iterator[ArtifactRecord]:
    """Rows of every ``sync_log`` file of one client profile, then accounts that only the logs name."""
    state = DriveLogState()
    remaining = MAX_LOG_TOTAL_BYTES
    for path in sorted((path for path, role in instance.files if role == "drive-log"), key=rotation_order):
        if remaining <= 0:
            instance.unparsed.append(f"로그 상한 {MAX_LOG_TOTAL_BYTES // MIB} MB 도달: {path.name}부터 미처리")
            break
        try:
            with hashed_snapshot(path, memory_limit=SNAPSHOT_MEMORY_LIMIT) as snapshot:
                collector.hash_cache[str(path)] = snapshot.hashes
                with snapshot.open() as stream:
                    yield from _file_rows(collector, instance, state, path, stream, remaining)
                remaining -= snapshot.size
        except collection_index.ChangedDuringCollectionError as exc:
            collector.changed_sources.append(changed_source_record(PARSER, path))
            instance.error(path, exc)
        except OSError as exc:
            instance.error(path, exc)
    for line, change, account in state.pending.values():
        yield from _change_row(collector, instance, state, line, change, account)
    for email, use in state.accounts.items():
        if email not in known_accounts:
            yield from _account_row(collector, instance, state, email, use)
    _report_lines(instance, state)


def _file_rows(
    collector: CloudSyncCollector, instance: ClientInstance, state: DriveLogState, path: Path, stream: Iterator[bytes], limit: int
) -> Iterator[ArtifactRecord]:
    offset = emitted = 0
    headed = False
    for number, raw in enumerate(stream, start=1):
        if offset >= limit:
            instance.unparsed.append(f"{path.name}: 로그 읽기 상한 {limit:,} bytes 도달, {number:,}번째 줄부터 미처리")
            return
        start, offset = offset, offset + len(raw)
        state.lines["read"] += 1
        if number % PROGRESS_LINES == 0:
            report_provider_progress(f"{path.name} 읽는 중 · {number:,}줄")
        if not _LINE_START.match(raw):
            state.lines["continuation" if headed else "unparsed"] += 1
            _note_sync_root(state, raw)
            continue
        headed = True
        if not any(marker in raw for marker in _MARKERS):
            continue
        line = parse_log_line(raw, path, start, number)
        rows = list(_line_rows(collector, instance, state, line)) if line else None
        if rows is None:
            state.lines["unparsed"] += 1
            continue
        yield from rows
        emitted += len(rows)
        if emitted >= MAX_EVENT_ROWS_PER_SOURCE:
            instance.unparsed.append(f"{path.name}: 로그 이벤트 상한 {MAX_EVENT_ROWS_PER_SOURCE:,}건에서 중단({number:,}번째 줄)")
            return


def _note_sync_root(state: DriveLogState, raw: bytes) -> None:
    if raw.startswith(b"Sync root: "):
        root = _plain_path(raw[11:].decode("utf-8", errors="replace").strip())
        if root and root not in state.sync_roots:
            state.sync_roots.append(root)


def _line_rows(
    collector: CloudSyncCollector, instance: ClientInstance, state: DriveLogState, line: LogLine
) -> Iterator[ArtifactRecord]:
    text = line.text
    if text.startswith(_SIGN_IN):
        yield from _sign_in_row(collector, instance, state, line)
    elif text == _SIGN_OUT_STARTED or text.startswith(_SIGN_OUT):
        stage = STATE_REQUESTED if text == _SIGN_OUT_STARTED else STATE_COMPLETED
        account = state.account or state.leaving_account
        yield from _event_row(collector, instance, line, "sign-out", stage, account, {})
        if use := state.accounts.get(account):
            if stage == STATE_REQUESTED:
                use.sign_out_requested = line
            else:
                use.signed_out = line
        state.account, state.leaving_account = "", account if stage == STATE_REQUESTED else ""
        state.signed_in = ("", "")
    elif text.startswith(_SHARE_REQUEST):
        path = _plain_path(text[len(_SHARE_REQUEST) :].strip())
        fields: dict[str, object] = {"item_path": path, "path_basis": "local-path"}
        row = yield from _event_row(collector, instance, line, "share", STATE_REQUESTED, state.account, fields)
        if row is not None:
            state.share_requests.append(WaitingRow(line, state.path_inodes.get(path.casefold()), path, row.details))
    elif entry := _LOCAL_ENTRY.match(text):
        state.checksums[int(entry.group(1))] = entry.group(2)
    elif mapping := _MAPPING.match(text):
        inode, document = int(mapping.group(1)), mapping.group(2)
        state.documents[inode], state.inodes[document] = document, inode
    elif any(marker in text for marker, _stage in _STAGES):
        changes = parse_changes(text)
        if not changes:
            state.lines["unparsed"] += 1
        for change in changes:
            yield from _track_change(collector, instance, state, line, change)


def _track_change(
    collector: CloudSyncCollector, instance: ClientInstance, state: DriveLogState, line: LogLine, change: DriveChange
) -> Iterator[ArtifactRecord]:
    local_file = change.local_file
    if local_file and change.fields["path_basis"] == "local-path":
        state.path_inodes[str(change.fields["item_path"]).casefold()] = int(str(change.fields["inode"]))
    if local_file and change.direction == "UPLOAD" and change.fields["file_modified_at"]:
        modified, known = change.fields["file_modified_at"], state.local_facts.get(local_file)
        if known and abs(_elapsed(str(known[1]), str(modified))) <= ROUNDED_TIME:
            modified = known[1]
        state.local_facts[local_file] = change.fields["size"], modified
    if change.stage == STATE_STARTED:
        state.pending[change.key] = (line, change, state.account)
        return
    if change.stage == STATE_COMPLETED:
        state.pending.pop(change.key, None)
    elif change.direction != "UPLOAD" or change.action == "MODIFY":
        # WHY: the finished transfer of the same item has its own line and row; counting keeps the source record complete.
        state.lines["superseded"] += 1
        return
    if not change.operation or not change.fields["item_path"]:
        state.lines["unparsed"] += 1
        return
    row = yield from _change_row(collector, instance, state, line, change, state.account)
    if row is None:
        return
    if change.action == "CHANGE_ACL":
        _link_share(state, line, change, row.details)
    elif change.operation == "delete" and change.direction == "UPLOAD" and local_file:
        if change.stage == STATE_DETECTED:
            state.deletions[local_file] = WaitingRow(line, None, str(change.fields["item_path"]), row.details)
        elif waiting := state.deletions.pop(local_file, None):
            _link(waiting, line, row.details, "detected_at", _LINKED_DELETE_LABEL)


def _link_share(state: DriveLogState, line: LogLine, change: DriveChange, completed: dict[str, object]) -> None:
    """Join a finished sharing to the share menu used for that file.

    The finished line has the file's name without its folder: file numbers tell two files of one name apart where the log
    has them, and requests for more than one such file are not joined."""
    name, inode = str(completed["file_name"]).casefold(), change.fields["inode"]
    matches = [
        waiting for waiting in state.share_requests
        if str(waiting.details["file_name"]).casefold() == name and (inode is None or waiting.inode in (None, inode))
    ]  # fmt: skip
    if not matches:
        return
    state.share_requests = [waiting for waiting in state.share_requests if waiting not in matches]
    # WHY: evidence: a menu left without sharing must not date a later sharing, and sharing that ended is no answer to it.
    if change.fields["shared"] is not True:
        return
    recent = [waiting for waiting in matches if dt.timedelta(0) <= _elapsed(waiting.line.moment, line.moment) <= SHARE_LINK_LIMIT]
    if len({waiting.path.casefold() for waiting in recent}) == 1:
        _link(recent[-1], line, completed, "requested_at", _LINKED_SHARE_LABEL)
        recent[-1].details["event_note"] = completed["event_note"] = _LINKED_SHARE_NOTE


def _link(waiting: WaitingRow, line: LogLine, completed: dict[str, object], start_field: str, label: str) -> None:
    # WHY: evidence order: the earlier row was already yielded; the collector holds a client's rows until its last source is read.
    waiting.details.update(completed_at=line.moment, linked_line=f"{line.source.name} {line.locator}", operation_label=label)
    completed.update({start_field: waiting.line.moment, "linked_line": f"{waiting.line.source.name} {waiting.line.locator}"})


def _elapsed(start: str, end: str) -> dt.timedelta:
    return dt.datetime.fromisoformat(end) - dt.datetime.fromisoformat(start)


def _change_row(
    collector: CloudSyncCollector, instance: ClientInstance, state: DriveLogState, line: LogLine, change: DriveChange, account: str
) -> Generator[ArtifactRecord, None, ArtifactRecord | None]:
    fields = dict(change.fields)
    inode = fields.pop("inode") or state.inodes.get(str(fields["item_id"]))
    if isinstance(inode, int):
        fields["item_id"] = fields["item_id"] or state.documents.get(inode)
        fields["content_hash"] = state.checksums.get(inode)
        # WHY: an NTFS file reference holds the MFT record number in its low 48 bits and the sequence number above them.
        fields["mft_entry"], fields["mft_sequence"] = inode & 0xFFFFFFFFFFFF, inode >> 48
    local_file = change.local_file
    if change.operation == "delete" and not fields["file_modified_at"] and local_file in state.local_facts:
        size, fields["file_modified_at"] = state.local_facts[local_file]
        fields["size"] = size if fields["size"] is None else fields["size"]
        fields["event_note"] = "파일 수정 시각은 삭제를 적은 줄이 아니라 같은 파일을 적은 앞선 줄의 값"
    fields["direction_raw"] = change.direction
    fields["direction_label"] = _DIRECTION_LABELS.get(change.direction)
    fields["event_type_raw"] = change.action
    return (yield from _event_row(collector, instance, line, change.operation, change.stage, account, fields))


def _sign_in_row(
    collector: CloudSyncCollector, instance: ClientInstance, state: DriveLogState, line: LogLine
) -> Iterator[ArtifactRecord]:
    found = EMAIL_RE.search(line.text[len(_SIGN_IN) :])
    if found is None:
        return
    email = found.group(0)
    state.account, state.leaving_account = email, ""
    if state.signed_in == (line.pid, email):
        return
    state.signed_in = (line.pid, email)
    first = email not in state.accounts
    state.accounts.setdefault(email, AccountUse(line, line)).last = line
    yield from _event_row(collector, instance, line, "sign-in", STATE_COMPLETED, email, {
        "first_in_log": first,
        "event_note": "이 로그에서 이 계정이 처음 나온 때" if first else "이미 연결된 계정으로 클라이언트를 다시 시작했을 때도 기록됨",
    })


def _event_row(
    collector: CloudSyncCollector, instance: ClientInstance, line: LogLine, operation: str, state_name: str, account: str,
    fields: dict[str, object],
) -> Generator[ArtifactRecord, None, ArtifactRecord | None]:
    direction = fields.get("direction_raw")
    row = collector.record(
        instance,
        line.source,
        artifact_type="cloud-sync-event",
        recovery_method="log-text",
        source_format=SOURCE_FORMAT,
        locator=line.locator,
        offset=line.offset,
        actor=None if direction == "DOWNLOAD" else account,
        account=account,
        operation=operation,
        operation_label=_STAGE_LABELS.get((operation, state_name, direction), _LABELS[operation]),
        operation_basis="log-text",
        timestamp=line.moment,
        log_local_time=line.local_time,
        log_utc_offset=line.utc_offset,
        timestamp_kind=_TIMESTAMP_KINDS.get(state_name, "event" if operation == "permission-change" else f"cloud-{operation}"),
        sync_state=state_name,
        file_name=re.split(r"[\\/]", str(fields.get("item_path") or ""))[-1],
        log_strings=[line.text[:MAX_LOG_TEXT]],
        bulk_rule_eligible=operation == "upload" and state_name == STATE_COMPLETED and fields.get("is_folder") is not True,
        risk_flags=[f"cloud-sync-{operation}"],
        **fields,
    )
    if row is not None:
        instance.bump("events")
        yield row
    return row


def _account_row(
    collector: CloudSyncCollector, instance: ClientInstance, state: DriveLogState, email: str, use: AccountUse
) -> Iterator[ArtifactRecord]:
    lines = [line for line in (use.first, use.last, use.sign_out_requested, use.signed_out) if line]
    row = collector.account_row(
        instance,
        use.first.source,
        locator=use.first.locator,
        recovery_method="log-text",
        source_format=SOURCE_FORMAT,
        account=email,
        account_email=email,
        account_type="backup-and-sync",
        first_seen_at=use.first.moment,
        last_signed_in_at=use.last.moment,
        sign_out_requested_at=use.sign_out_requested.moment if use.sign_out_requested else None,
        signed_out_at=use.signed_out.moment if use.signed_out else None,
        log_utc_offset=", ".join(dict.fromkeys(line.utc_offset for line in lines)),
        sync_roots=state.sync_roots,
    )
    if row is not None:
        yield row


def _report_lines(instance: ClientInstance, state: DriveLogState) -> None:
    lines = state.lines
    if not lines["read"]:
        return
    for name in ("read", "continuation", "superseded", "unparsed"):
        instance.bump(f"drive_log_lines_{name}", lines[name])
    instance.notes.append(
        f"Google Drive 로그 {lines['read']:,}줄 읽음: 여러 줄 항목의 이어진 줄 {lines['continuation']:,}줄, "
        f"완료 기록이 따로 있어 행으로 만들지 않은 감지 {lines['superseded']:,}건"
    )
    if lines["unparsed"]:
        instance.unparsed.append(f"Google Drive 로그에서 형식을 알 수 없는 줄·이벤트 {lines['unparsed']:,}건은 해석하지 않음")
