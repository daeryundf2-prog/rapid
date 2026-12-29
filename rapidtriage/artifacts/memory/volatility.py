"""Volatility output rows: plugin, process fields and risk score."""

from __future__ import annotations

import codecs
import datetime as dt
import io
import ipaddress
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import BinaryIO

from ...core.evidence_json import evidence_json
from ...core.models import ArtifactRecord
from .._coverage import failed_source_record
from .._shared import JSON_READ_ERRORS, SNAPSHOT_MEMORY_LIMIT, hashed_source_or_refusal
from .constants import (
    LOCAL_NETWORKS,
    NETWORK_PLUGINS,
    PARSER_VERSION,
    PLUGIN_HINTS,
    PROVIDER_NAME,
    SUSPICIOUS_PROCESS_NAMES,
)
from .pivot_values import command_line_indicators

# WHY: format: Volatility 3 writes ISO 8601 with an offset. Volatility 2 writes "%Y-%m-%d %H:%M:%S %Z%z": "2024-03-01
# 09:15:00 UTC+0000", with --tz=Asia/Seoul "2024-03-01 18:15:00 KST+0900", a zone without a name "+04+0400", and
# without pytz only the name ("… KST"). The offset, when written, states the zone.
VOLATILITY_TIME_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(\.\d+)?\s*([A-Za-z]{1,6}|[+-]\d{2}(?=[+-]))?([+-]\d{2}:?\d{2})?$"
)
UTC_ZONE_NAMES = frozenset({"UTC", "GMT", "Z"})


def collect_volatility_output(path: Path, *, plugin: str) -> Iterable[ArtifactRecord]:
    source = hashed_source_or_refusal(PROVIDER_NAME, path, memory_limit=SNAPSHOT_MEMORY_LIMIT)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    problems: list[str] = []
    with source, source.open() as handle:
        rows = load_rows(path, handle, problems)
    file_hashes = source.hashes
    if problems:
        yield failed_source_record(
            PROVIDER_NAME,
            path,
            f"Volatility 출력 {path.name}에서 {len(problems):,}곳을 해석하지 못했습니다(첫 번째: {problems[0]}). "
            "그 부분의 내용은 확인하지 못했습니다. 원본 출력을 확인하고 다시 내보내세요.",
            source_hashes=source.hashes,
        )
    for index, row in enumerate(rows):
        normalized = normalize_row(row, plugin=plugin)
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type=artifact_type_for_plugin(plugin),
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "memory-volatility",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                "source_format": path.suffix.lower().lstrip("."),
                "source_plugin": plugin,
                "source_index": index,
                "source_hashes": file_hashes,
                **normalized,
                "raw": dict(row),
            },
        )


def infer_plugin(path: Path) -> str:
    lowered = path.name.lower()
    for hint in PLUGIN_HINTS:
        if hint in lowered:
            return hint
    return ""


def volatility_text_encoding(handle: BinaryIO) -> str:
    """The encoding of a Volatility export: UTF-16 with or without a byte order mark, else UTF-8 with or without one."""
    head = handle.read(4)
    handle.seek(0)
    # WHY: format: Windows PowerShell 5.1 writes UTF-16LE with a mark for "vol ... -r json > out.json" and UTF-8 with a
    # mark for Out-File -Encoding utf8. JSON starts with ASCII, so a NUL in the first two bytes is UTF-16 without a mark.
    if head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf-16"
    if len(head) >= 2 and 0 in head[:2]:
        return "utf-16-le" if head[1] == 0 else "utf-16-be"
    return "utf-8-sig"


def load_rows(path: Path, handle: BinaryIO, problems: list[str] | None = None) -> list[Mapping[str, object]]:
    """Rows of a Volatility JSON or JSON Lines export read from ``handle``; none unless it all decodes.

    What could not be read is added to ``problems``."""
    problems = [] if problems is None else problems
    encoding = volatility_text_encoding(handle)
    if path.suffix.lower() in {".jsonl", ".ndjson"}:
        rows = []
        try:
            for number, line in enumerate(io.TextIOWrapper(handle, encoding=encoding), 1):
                if not line.strip():
                    continue
                try:
                    value = evidence_json(line)
                except JSON_READ_ERRORS as exc:
                    problems.append(f"{number}번째 줄, {type(exc).__name__}")
                    continue
                if isinstance(value, Mapping):
                    rows.extend(flatten_tree_rows([value]))
        except UnicodeDecodeError as exc:
            problems.append(f"{encoding}로 읽을 수 없음, {exc.reason}")
            return []
        return rows
    try:
        payload = evidence_json(io.TextIOWrapper(handle, encoding=encoding, newline="").read())
    except JSON_READ_ERRORS as exc:
        problems.append(f"파일 전체, {type(exc).__name__}")
        return []
    if isinstance(payload, list):
        return flatten_tree_rows(payload)
    if isinstance(payload, Mapping):
        for key in ("rows", "data", "results", "items"):
            value = payload.get(key)
            if isinstance(value, list):
                return flatten_tree_rows(column_rows(payload.get("columns"), value, problems))
    return []


def column_rows(columns: object, rows: list[object], problems: list[str]) -> list[object]:
    """Rows of a ``{"columns": [...], "rows": [[...]]}`` export as mappings keyed by column name.

    WHY: format: Volatility 2 ``--output=json`` writes each row as a list of cell values in the order of ``columns``;
    without the names a row has no ``PID`` or ``Name`` to read."""
    if not isinstance(columns, list) or not all(isinstance(column, str) for column in columns):
        return rows
    mapped: list[object] = []
    for number, row in enumerate(rows, 1):
        if not isinstance(row, list):
            mapped.append(row)
        elif len(row) != len(columns):
            problems.append(f"{number}번째 행, 열 {len(columns)}개 중 {len(row)}개")
        else:
            mapped.append(dict(zip(columns, row)))
    return mapped


def flatten_tree_rows(rows: list[object]) -> list[Mapping[str, object]]:
    """Every mapping of ``rows`` with the ``__children`` nested under it, depth first, without that key.

    WHY: format: Volatility 3 JSON and JSONL renderers write only the top-level nodes; each child row of a tree plugin
    such as ``pstree`` is nested in its parent's ``__children``, recursively."""
    flat: list[Mapping[str, object]] = []
    stack = list(reversed(rows))
    while stack:
        item = stack.pop()
        if not isinstance(item, Mapping):
            continue
        children = item.get("__children")
        if "__children" in item:
            item = {key: value for key, value in item.items() if key != "__children"}
        flat.append(item)
        if isinstance(children, list):
            stack.extend(reversed(children))
    return flat


def artifact_type_for_plugin(plugin: str) -> str:
    if plugin in {"pslist", "pstree", "psscan"}:
        return "memory-process"
    if plugin == "cmdline":
        return "memory-cmdline"
    if plugin in NETWORK_PLUGINS:
        return "memory-network"
    if plugin == "malfind":
        return "memory-malfind"
    return "memory-artifact"


def normalize_row(row: Mapping[str, object], *, plugin: str) -> dict[str, object]:
    # WHY: format: Volatility 3 linux.pslist and mac.pslist name the process in COMM and the offset in "OFFSET (V)";
    # Volatility 2 psscan and netscan write the physical offset as Offset(P).
    process_name = first_text(row, "ImageFileName", "Image", "Process", "Name", "COMM", "Owner", "process_name")
    pid = first_text(row, "PID", "Pid", "ProcessId", "process_id")
    ppid = first_text(row, "PPID", "Ppid", "ParentProcessId", "parent_pid")
    command_line = first_text(row, "CommandLine", "Cmd", "Args", "command_line")
    local_address = with_port(
        first_text(row, "LocalAddr", "LocalAddress", "Local", "local_address"), first_text(row, "LocalPort")
    )
    foreign_address = with_port(
        first_text(row, "ForeignAddr", "ForeignAddress", "Remote", "remote_address"), first_text(row, "ForeignPort")
    )
    state = first_text(row, "State", "Proto", "Protocol", "state")
    offset = first_text(row, "Offset", "Offset(V)", "Offset(P)", "OFFSET (V)", "offset")
    # WHY: format: Volatility 3 pslist/psscan/pstree write CreateTime/ExitTime and netscan Created; Volatility 2
    # pslist writes Start/Exit, psscan "Time created"/"Time exited" and netscan Created.
    times: dict[str, object] = {}
    unparsed: list[str] = []
    for field, columns in (
        ("created_at", ("CreateTime", "Created", "Start", "Time created", "created_at")),
        ("exited_at", ("ExitTime", "Exit", "Time exited", "exited_at")),
    ):
        column, cell = first_cell(row, *columns)
        moment, zone_name = volatility_time(cell)
        times[field] = moment
        if zone_name:
            # WHY: a zone name alone ("KST", "CST", "IST") does not fix an offset; the clock stays a wall clock of
            # unknown zone, as the timeline shows it, instead of being dropped or read as UTC.
            times[f"{field}_timezone"] = "local-unknown"
            times[f"{field}_zone_name"] = zone_name
        elif cell and not moment and not is_placeholder_time(cell):
            unparsed.append(column)
    if unparsed:
        times["time_unparsed"] = unparsed
    flags = build_risk_flags(
        plugin=plugin,
        process_name=process_name,
        command_line=command_line,
        foreign_address=foreign_address,
        row=row,
    )
    return {
        "process_name": process_name,
        "pid": pid,
        "ppid": ppid,
        "process_key": process_key(pid=pid, process_name=process_name),
        "parent_process_key": process_key(pid=ppid, process_name="") if ppid else "",
        "command_line": command_line,
        "command_line_indicators": command_line_indicators(command_line),
        "local_address": local_address,
        "foreign_address": foreign_address,
        "state": state,
        "offset": offset,
        **times,
        "reconstruction_status": "volatility-row-normalized",
        "validation_status": "external-parser-row",
        "risk_flags": flags,
        "risk_score": score_risk(flags),
    }


def first_text(row: Mapping[str, object], *keys: str) -> str:
    return first_cell(row, *keys)[1]


def first_cell(row: Mapping[str, object], *keys: str) -> tuple[str, str]:
    """``(column, text)`` of the first of ``keys`` with a value in ``row``; ``("", "")`` when none has one."""
    lowered = {str(key).lower(): (key, value) for key, value in row.items()}
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return key, str(value)
        column, value = lowered.get(key.lower(), ("", None))
        if value not in (None, ""):
            return str(column), str(value)
    return "", ""


def volatility_time(value: str) -> tuple[str, str]:
    """``(time, zone name)`` of a Volatility time cell: ISO 8601 UTC with an empty name, or for a cell that names its
    zone without an offset the offset-free wall clock and that name; ``("", "")`` when it holds no readable time."""
    match = VOLATILITY_TIME_RE.match(value.strip())
    if not match:
        return "", ""
    day, clock, fraction, name, zone = match.groups()
    local = not zone and bool(name) and name.upper() not in UTC_ZONE_NAMES
    offset = "" if local else (zone or "+00:00")
    if len(offset) == 5:
        offset = f"{offset[:3]}:{offset[3:]}"
    try:
        moment = dt.datetime.fromisoformat(f"{day}T{clock}{(fraction or '')[:7]}{offset}")
    except ValueError:
        return "", ""
    # WHY: Volatility prints a timestamp of FILETIME 0 as 1601-01-01 and of Unix time 0 as 1970-01-01 for a process or socket
    # without that time; no memory image holds a real process from before 1980.
    if moment.year < 1980:
        return "", ""
    if local:
        return moment.isoformat(), name
    return moment.astimezone(dt.timezone.utc).isoformat(), ""


def is_placeholder_time(value: str) -> bool:
    """Whether a time cell is Volatility's "no time" text: FILETIME 0 or Unix time 0 (see volatility_time)."""
    return value.strip()[:4] in {"1601", "1970"}


def with_port(address: str, port: str) -> str:
    """``address:port`` when the export has a separate port column; IPv6 hosts go in brackets."""
    # WHY: format: Volatility 3 netscan writes LocalAddr/LocalPort and ForeignAddr/ForeignPort as separate columns.
    if not address:
        return address
    if not port:
        return bracketed_endpoint(address)
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def bracketed_endpoint(value: str) -> str:
    """``[host]:port`` for an IPv6 endpoint written as ``host:port`` without brackets; any other value unchanged."""
    # WHY: format: Volatility 2 netscan writes every endpoint as "{addr}:{port}" without brackets, so a TCPv6
    # listener's peer is ":::0" and an IPv6 loopback peer "::1:5357"; the text after the last colon is the port.
    if value.startswith("[") or value.count(":") < 2:
        return value
    host, _, port = value.rpartition(":")
    if not (port.isdigit() or port == "*"):
        return value
    try:
        ipaddress.IPv6Address(host)
    except ValueError:
        return value
    return f"[{host}]:{port}"


def build_risk_flags(
    *,
    plugin: str,
    process_name: str,
    command_line: str,
    foreign_address: str,
    row: Mapping[str, object],
) -> list[str]:
    flags: list[str] = []
    lowered_process = process_name.lower()
    lowered_command = command_line.lower()
    if lowered_process in SUSPICIOUS_PROCESS_NAMES:
        flags.append("suspicious-process-name")
    if any(token in lowered_command for token in ("-enc", "downloadstring", "frombase64string", "bypass")):
        flags.append("suspicious-command-line")
    if plugin == "malfind":
        flags.append("malfind-row")
    if plugin in NETWORK_PLUGINS and foreign_address and not is_local_address(foreign_address):
        flags.append("external-network-connection")
    protection = first_text(row, "Protection", "Protect", "protection").lower()
    if "execute" in protection and "write" in protection:
        flags.append("writable-executable-memory")
    return flags


def is_local_address(value: str) -> bool:
    host = value.strip()
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        # WHY: in netscan evidence one colon is an IPv4 address or host name with a port; IPv6 has at least two.
        host = host.split(":", 1)[0]
    if host in {"localhost", "*"}:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    # WHY: a dual-stack socket records an IPv4 peer in the format ::ffff:a.b.c.d; it is local when the IPv4 address is.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    # WHY: an IPv6 link-local peer (fe80::/10) is evidence of the same segment, as the private IPv4 ranges are.
    return (
        address.is_unspecified
        or address.is_loopback
        or address.is_link_local
        or any(address in network for network in LOCAL_NETWORKS)
    )


def score_risk(flags: list[str]) -> int:
    weights = {
        "malfind-row": 35,
        "writable-executable-memory": 25,
        "suspicious-command-line": 25,
        "external-network-connection": 15,
        "suspicious-process-name": 10,
    }
    return min(sum(weights.get(flag, 5) for flag in flags), 100)


def process_key(*, pid: str, process_name: str) -> str:
    if not pid and not process_name:
        return ""
    return f"{pid}:{process_name.lower()}".strip(":")
