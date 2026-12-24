"""Volatility output rows: plugin, process fields and risk score."""

from __future__ import annotations

import io
import ipaddress
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import BinaryIO

from ...core.models import ArtifactRecord
from .._coverage import failed_source_record
from .._export_rows import export_text_encoding
from .._shared import SNAPSHOT_MEMORY_LIMIT, hashed_source_or_refusal
from .constants import (
    LOCAL_NETWORKS,
    PARSER_VERSION,
    PLUGIN_HINTS,
    PROVIDER_NAME,
    SUSPICIOUS_PROCESS_NAMES,
)
from .pivot_values import command_line_indicators


def collect_volatility_output(path: Path, *, plugin: str) -> Iterable[ArtifactRecord]:
    source = hashed_source_or_refusal(PROVIDER_NAME, path, memory_limit=SNAPSHOT_MEMORY_LIMIT)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    errors: list[str] = []
    with source, source.open() as handle:
        rows = load_rows(path, handle, errors=errors)
    file_hashes = source.hashes
    if errors:
        yield failed_source_record(
            PROVIDER_NAME,
            path,
            f"Volatility 결과({path.name})를 끝까지 읽지 못했습니다({'; '.join(errors)}). 결과를 다시 내보내 분석하세요.",
            reason="export-unreadable",
            source_plugin=plugin,
            source_hashes=file_hashes,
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


def load_rows(path: Path, handle: BinaryIO, *, errors: list[str] | None = None) -> list[Mapping[str, object]]:
    """Rows of a Volatility JSON or JSON Lines export read from ``handle``; what kept some from being read goes to ``errors``."""
    errors = [] if errors is None else errors
    encoding = export_text_encoding(handle)
    if not encoding:
        errors.append("text encoding is neither UTF-8, UTF-16 nor cp949")
        return []
    handle.seek(0)
    text = io.TextIOWrapper(handle, encoding=encoding, newline="\n")
    if path.suffix.lower() in {".jsonl", ".ndjson"}:
        rows = []
        damaged = 0
        for line in text:
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except (ValueError, RecursionError):
                damaged += 1
                continue
            if isinstance(value, Mapping):
                rows.append(value)
        if damaged:
            errors.append(f"{damaged} lines are not valid JSON")
        return flatten_tree_rows(rows)
    try:
        payload = json.load(text)
    except (ValueError, RecursionError) as exc:
        errors.append(f"{type(exc).__name__}: {exc}")
        return []
    if isinstance(payload, Mapping):
        payload = next(
            (payload[key] for key in ("rows", "data", "results", "items") if isinstance(payload.get(key), list)), []
        )
    return flatten_tree_rows([item for item in payload if isinstance(item, Mapping)] if isinstance(payload, list) else [])


def flatten_tree_rows(rows: list[Mapping[str, object]]) -> list[Mapping[str, object]]:
    """Volatility 3 nests a tree plugin's rows (pstree) under ``__children``; every node is a row."""
    flat: list[Mapping[str, object]] = []
    pending = rows[::-1]
    while pending:
        row = pending.pop()
        children = row.get("__children")
        if isinstance(children, list):
            pending.extend(child for child in reversed(children) if isinstance(child, Mapping))
            row = {key: value for key, value in row.items() if key != "__children"}
        flat.append(row)
    return flat


def artifact_type_for_plugin(plugin: str) -> str:
    if plugin in {"pslist", "pstree", "psscan"}:
        return "memory-process"
    if plugin == "cmdline":
        return "memory-cmdline"
    if plugin == "netscan":
        return "memory-network"
    if plugin == "malfind":
        return "memory-malfind"
    return "memory-artifact"


def normalize_row(row: Mapping[str, object], *, plugin: str) -> dict[str, object]:
    process_name = first_text(row, "ImageFileName", "Image", "Process", "Name", "process_name")
    pid = first_text(row, "PID", "Pid", "ProcessId", "process_id")
    ppid = first_text(row, "PPID", "Ppid", "ParentProcessId", "parent_pid")
    command_line = first_text(row, "CommandLine", "Cmd", "Args", "command_line")
    local_address = first_text(row, "LocalAddr", "LocalAddress", "Local", "local_address")
    foreign_address = first_text(row, "ForeignAddr", "ForeignAddress", "Remote", "remote_address")
    state = first_text(row, "State", "Proto", "Protocol", "state")
    offset = first_text(row, "Offset", "Offset(V)", "offset")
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
        "reconstruction_status": "volatility-row-normalized",
        "validation_status": "external-parser-row",
        "risk_flags": flags,
        "risk_score": score_risk(flags),
    }


def first_text(row: Mapping[str, object], *keys: str) -> str:
    lowered = {str(key).lower(): value for key, value in row.items()}
    for key in keys:
        value = row.get(key)
        if value not in (None, ""):
            return str(value)
        value = lowered.get(key.lower())
        if value not in (None, ""):
            return str(value)
    return ""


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
    if plugin == "netscan" and foreign_address and not is_local_address(foreign_address):
        flags.append("external-network-connection")
    protection = first_text(row, "Protection", "Protect", "protection").lower()
    if "execute" in protection and "write" in protection:
        flags.append("writable-executable-memory")
    return flags


def is_local_address(value: str) -> bool:
    host = value.strip()
    if host.startswith("["):
        host = host[1:].partition("]")[0]
    elif host.count(":") == 1:
        host = host.partition(":")[0]
    host = host.partition("%")[0]
    if host in {"localhost", "*"}:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_unspecified or any(address in network for network in LOCAL_NETWORKS)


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
