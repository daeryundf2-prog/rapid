"""Tool signatures and how a row offers names and command lines to match them."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from ..base import RowView, as_list, base_name

INSTALL_TYPES = frozenset({"windows-installed-program", "registry-install-state", "uwp-package"})
SERVICE_TYPES = frozenset({"windows-service-config"})
TRACE_TYPES = frozenset(
    {
        "prefetch-file",
        "amcache-entry",
        "amcache-schema-row",
        "bam-entry",
        "bam-schema-entry",
        "userassist-schema-entry",
        "shimcache-schema-entry",
        "execution-pca",
        "execution-feature-usage",
        "recent-apps-entry",
        "superfetch-path-candidate",
    }
)
COMMAND_TYPES = frozenset({"powershell-history-command"})
FILE_TYPES = frozenset({"file"})
PROCESS_EVENT_IDS = frozenset({"4688", "1"})
SOURCE_LABELS = {
    "windows-installed-program": "설치 프로그램",
    "registry-install-state": "설치 상태(App Paths·MSI)",
    "uwp-package": "UWP 패키지",
    "windows-service-config": "서비스",
    "prefetch-file": "Prefetch",
    "amcache-entry": "Amcache",
    "amcache-schema-row": "Amcache",
    "bam-entry": "BAM",
    "bam-schema-entry": "BAM",
    "userassist-schema-entry": "UserAssist",
    "shimcache-schema-entry": "ShimCache",
    "execution-pca": "PCA",
    "execution-feature-usage": "FeatureUsage",
    "recent-apps-entry": "RecentApps",
    "superfetch-path-candidate": "SuperFetch 문자열 후보",
    "powershell-history-command": "PowerShell 히스토리",
    "eventlog-event": "이벤트 로그(프로세스 생성)",
    "file": "파일 이름",
}


@dataclass(frozen=True)
class Signature:
    id: str
    name: str
    category: str
    builtin: bool
    products: tuple[re.Pattern[str], ...]
    executables: frozenset[str]
    services: frozenset[str]
    commands: tuple[re.Pattern[str], ...]
    source: str


def load_signatures(raw: object) -> list[Signature]:
    signatures: list[Signature] = []
    for item in as_list(raw):
        if not isinstance(item, Mapping) or not item.get("id"):
            continue
        signatures.append(
            Signature(
                id=str(item["id"]),
                name=str(item.get("name") or item["id"]),
                category=str(item.get("category") or ""),
                builtin=bool(item.get("builtin")),
                products=tuple(re.compile(str(pattern), re.IGNORECASE) for pattern in as_list(item.get("products"))),
                executables=frozenset(str(name).casefold() for name in as_list(item.get("executables"))),
                services=frozenset(str(name).casefold() for name in as_list(item.get("services"))),
                commands=tuple(re.compile(str(pattern), re.IGNORECASE) for pattern in as_list(item.get("commands"))),
                source=str(item.get("source") or ""),
            )
        )
    return signatures


_SEGMENT_SPLIT = re.compile(r"&&|\|\||[&;|\r\n]")
_WRAPPER = re.compile(
    r"""^(?:call\s+|start\s+(?:"[^"]*"\s+)?(?:/\w+\s+)*|cmd(?:\.exe)?"?\s+(?:/[a-z]\s+)*/[ck]\s+"?|"""
    r"""(?:powershell|pwsh)(?:\.exe)?"?\s+(?:-\w+\s+)*?-(?:c|command)\s+["']?)""",
    re.IGNORECASE,
)


def command_segments(command: str) -> list[str]:
    """Each command of a command line, starting at its executable's file name (see module doc)."""
    segments: list[str] = []
    for part in _SEGMENT_SPLIT.split(command):
        text = part.strip().lstrip("&").strip()
        for _ in range(3):  # nested wrappers: cmd /c "powershell -c ..."
            stripped = _WRAPPER.sub("", text, count=1).strip()
            if stripped == text:
                break
            text = stripped
        if not text:
            continue
        if text[0] in "\"'":
            quote = text[0]
            end = text.find(quote, 1)
            token, rest = (text[1:end], text[end + 1 :]) if end > 0 else (text[1:], "")
        else:
            token, _space, rest = text.partition(" ")
            rest = " " + rest if _space else ""
        name = token.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]
        if name:
            segments.append(name + rest)
    return segments


def row_candidates(row: RowView) -> tuple[list[str], list[str], list[str], list[str]]:
    """``(product names, executable names, service names, command lines)`` a row offers for matching."""
    products: list[str] = []
    executables: list[str] = []
    services: list[str] = []
    commands: list[str] = []
    kind = row.type
    if kind in INSTALL_TYPES:
        products.extend(text for text in (row.text("display_name"), row.text("application_name"), row.text("package_name")) if text)
        executables.append(base_name(row.text("executable_path")))
        if kind == "registry-install-state" and row.text("state_source") == "app-paths":
            executables.append(row.text("application_name").casefold())
    elif kind in SERVICE_TYPES:
        services.append(row.text("service_name").casefold())
        products.append(row.text("display_name"))
        executables.append(base_name(row.text("image_path")))
    elif kind == "prefetch-file":
        executables.append(row.text("executable_hint", "header_executable_name", "filename_executable_hint").casefold())
    elif kind in TRACE_TYPES:
        executables.append(base_name(row.text("executable_path", "decoded_name", "display_path", "full_path", "application", "path_candidate")))
    elif kind in COMMAND_TYPES:
        commands.append(row.text("command", "command_line", "activity_value"))
    elif kind == "eventlog-event":
        if row.event_id() in PROCESS_EVENT_IDS:
            commands.append(row.ev_text("CommandLine", "ProcessCommandLine"))
            executables.append(base_name(row.ev_text("NewProcessName", "Image")))
    elif kind in FILE_TYPES:
        executables.append(base_name(row.text("name") or row.path()))
    return [text for text in products if text], [name for name in executables if name], [name for name in services if name], [
        text for text in commands if text
    ]


def match_signature(row: RowView, signatures: Iterable[Signature]) -> tuple[Signature, str, str] | None:
    """The first signature the row matches: ``(signature, matched field, matched value)``."""
    products, executables, services, commands = row_candidates(row)
    file_row = row.type in FILE_TYPES
    if file_row:
        # File listings are large: one set lookup first. A tool under Program Files or Windows
        # is still a tool on the system (only built-in signatures are skipped for file rows).
        if not any(name in signature.executables for signature in signatures for name in executables):
            return None
    segments = [(segment, text) for text in commands for segment in command_segments(text)]
    for signature in signatures:
        if file_row and signature.builtin:
            continue
        for name in executables:
            if name in signature.executables:
                return signature, "executable", name
        for name in services:
            if name in signature.services:
                return signature, "service", name
        for text in products:
            if any(pattern.search(text) for pattern in signature.products):
                return signature, "product", text
        for segment, text in segments:
            if any(pattern.match(segment) for pattern in signature.commands):
                return signature, "command", text
    return None
