"""PST, OST and ICS files: the reader that is used, the inventory row and the ICS rows."""

from __future__ import annotations

import re
import shutil
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path

from ...core.models import ArtifactRecord
from ...core.pst.errors import PstError, PstFormatError
from ...core.submission import compute_hashes
from .._coverage import failed_source_record, truncated_source_record
from .._shared import hashed_source_or_refusal
from .calendar import parse_ics_events
from .constants import (
    EXPORT_ITEM_LIMIT,
    ICS_EVENT_LIMIT,
    ICS_MAX_BYTES,
    ICS_PARSER_VERSION,
    NATIVE_PARSER_VERSION,
    PROVIDER_NAME,
    CommandRunner,
    ToolResolver,
)
from .external import external_tool_rows, external_tools_enabled
from .inventory import READER_BUILTIN, container_inventory, native_facts, native_reason
from .native import NativeMailbox
from .records import base_details, calendar_record
from .values import decode_text

ICS_CALENDAR_START = re.compile(r"(?im)^BEGIN:VCALENDAR\s*$")
ICS_EVENT_START = re.compile(r"(?im)^BEGIN:VEVENT\s*$")


def collect_outlook_container(
    path: Path,
    *,
    tool_resolver: ToolResolver | None = None,
    command_runner: CommandRunner | None = None,
    environ: Mapping[str, str] | None = None,
    source_hashes: Mapping[str, str] | None = None,
) -> Iterator[ArtifactRecord]:
    """The rows of a PST/OST file, then its ``email-container-inventory`` row.

    The built-in reader is the default; an external tool is used when it is turned on and installed, and the built-in
    reader takes over when that tool fails. ``source_hashes`` (from the caller's hashing of the same file) avoid reading
    the container again. ``command_runner`` is for tests.
    """
    hashes = dict(source_hashes) if source_hashes and source_hashes.get("sha256") else compute_hashes(path)
    failure = ""
    if external_tools_enabled(environ):
        exported = external_tool_rows(path, hashes, tool_resolver or shutil.which, command_runner, environ)
        if exported[-1].details["status"] == "normalized":
            yield from exported
            return
        failure = str(exported[-1].details["reason"])
    yield from _native_rows(path, str(hashes.get("sha256", "")), failure)


def _native_rows(path: Path, source_sha256: str, external_failure: str) -> Iterator[ArtifactRecord]:
    base = base_details(
        source_path=path.resolve(),
        source_sha256=source_sha256,
        source_format=path.suffix.lower().lstrip("."),
        recovery_method="native-pst-reader",
        parser_version=NATIVE_PARSER_VERSION,
    )
    mailbox = NativeMailbox(path, base)
    status, error = "normalized", ""
    try:
        yield from mailbox.rows()
    except PstError as exc:
        status = "blocked" if isinstance(exc, PstFormatError) else "failed"
        error = str(exc)
    reason = native_reason(mailbox, error)
    if external_failure:
        reason += f" 켜 둔 외부 도구는 쓰지 못했습니다: {external_failure}"
    if mailbox.counts["truncated"]:
        yield truncated_source_record(
            PROVIDER_NAME,
            path,
            f"{path.name}에서 상한인 항목 {EXPORT_ITEM_LIMIT:,}개까지만 읽었습니다. "
            "Outlook에서 기간이나 폴더를 나누어 PST로 내보낸 뒤 다시 분석하세요.",
            rows_read=mailbox.counts["items"],
        )
    yield container_inventory(
        path,
        source_sha256=source_sha256,
        status=status,
        reason=reason,
        reader=READER_BUILTIN,
        counts={**dict.fromkeys(("messages", "attachments", "events", "contacts", "errors"), 0), **mailbox.counts} if mailbox.store is not None else None,
        facts=native_facts(mailbox),
    )


def collect_ics_file(path: Path) -> Iterable[ArtifactRecord]:
    """VEVENT rows of an iCalendar file, and one row for whatever of it could not be read."""
    source = hashed_source_or_refusal(PROVIDER_NAME, path, retain=ICS_MAX_BYTES)
    if isinstance(source, ArtifactRecord):
        yield source
        return
    text, encoding = decode_text(source.read())
    events, errors = parse_ics_events(text)
    base = base_details(
        source_path=path.resolve(),
        source_sha256=source.hashes["sha256"],
        source_format="ics",
        recovery_method="parsed",
        parser_version=ICS_PARSER_VERSION,
    )
    for event in events:
        yield calendar_record(event, base={**base, "source_encoding": encoding})
    counts = {"rows_read": len(events), "source_encoding": encoding, "source_hashes": source.hashes}
    starts = len(ICS_EVENT_START.findall(text))
    if source.size > ICS_MAX_BYTES:
        yield truncated_source_record(
            PROVIDER_NAME,
            path,
            f"{path.name}은 크기가 상한({ICS_MAX_BYTES // 1024**2} MiB)을 넘어 앞부분의 일정 {len(events):,}개만 읽었습니다. "
            "일정 파일을 나누어 다시 분석하세요.",
            **counts,
        )
    elif len(events) >= ICS_EVENT_LIMIT and starts > len(events):
        yield truncated_source_record(
            PROVIDER_NAME,
            path,
            f"{path.name}의 일정 {starts:,}개 중 상한인 {len(events):,}개까지만 읽었습니다. 일정 파일을 나누어 다시 분석하세요.",
            rows_total=starts,
            **counts,
        )
    elif not events and ICS_CALENDAR_START.search(text) is None:
        yield failed_source_record(
            PROVIDER_NAME,
            path,
            f"{path.name}은 확장자가 일정 파일(.ics)이지만 iCalendar 내용이 아니어서 읽지 못했습니다. "
            "파일이 손상됐는지 원본에서 확인하세요.",
            **counts,
        )
    elif errors:
        yield failed_source_record(
            PROVIDER_NAME,
            path,
            f"{path.name}에서 일정 {len(events):,}개를 읽었고, 끝나지 않은 일정이나 형식이 깨진 줄 {errors:,}개는 읽지 못했습니다. "
            "빠진 일정은 원본 파일에서 확인하세요.",
            malformed_count=errors,
            **counts,
        )
