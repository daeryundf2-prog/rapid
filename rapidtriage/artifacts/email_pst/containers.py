"""PST, OST and ICS files: inventory, external tool run and its rows."""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path

from ...core.models import ArtifactRecord
from ...core.submission import compute_hashes
from .calendar import parse_ics_events
from .constants import (
    DEFAULT_TOOL_TIMEOUT,
    EXPORT_ITEM_LIMIT,
    ICS_MAX_BYTES,
    ICS_PARSER_VERSION,
    MAX_TOOL_TIMEOUT,
    PROVIDER_NAME,
    TOOL_REASON_MISSING,
    CommandRunner,
    ToolResolver,
)
from .pffexport import normalize_pffexport_tree
from .readpst import normalize_readpst_tree
from .records import base_details, calendar_record
from .values import read_text_bounded

# --- containers and ICS files ----------------------------------------------------------------


def external_tools_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """Running pffexport/readpst during a run is opt-in (project policy: no external programs by default).

    Set ``RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS=1`` (or ``on``/``true``/``yes``) to let the run export
    PST/OST containers with an installed tool; otherwise each container gets an inventory row.
    """
    env = os.environ if environ is None else environ
    return str(env.get("RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS", "")).strip().lower() in {"1", "on", "true", "yes"}


def tool_timeout(environ: Mapping[str, str] | None = None) -> int:
    """``RAPIDTRIAGE_EMAIL_TOOL_TIMEOUT`` seconds, clamped to 30 s .. 4 h."""
    env = os.environ if environ is None else environ
    try:
        return min(MAX_TOOL_TIMEOUT, max(30, int(str(env.get("RAPIDTRIAGE_EMAIL_TOOL_TIMEOUT", DEFAULT_TOOL_TIMEOUT)))))
    except ValueError:
        return DEFAULT_TOOL_TIMEOUT


def export_byte_cap(environ: Mapping[str, str] | None = None) -> int | None:
    """Operator override ``RAPIDTRIAGE_EMAIL_EXPORT_MAX_BYTES`` (else the wrapper's 2x-container / 8 GiB cap)."""
    env = os.environ if environ is None else environ
    try:
        value = int(str(env.get("RAPIDTRIAGE_EMAIL_EXPORT_MAX_BYTES", "") or 0))
    except ValueError:
        return None
    return value if value > 0 else None


def container_inventory(
    path: Path,
    *,
    source_sha256: str,
    status: str,
    reason: str,
    tool: str = "",
    tools_checked: Sequence[Mapping[str, object]] = (),
    counts: Mapping[str, object] | None = None,
) -> ArtifactRecord:
    counts = dict(counts or {})
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="email-container-inventory",
        path=str(path.resolve()),
        supported=True,
        details={
            **base_details(
                source_path=path.resolve(),
                source_sha256=source_sha256,
                source_format=path.suffix.lower().lstrip("."),
                recovery_method="inventory",
            ),
            "container_name": path.name,
            "size": size,
            "status": status,
            "status_label": {"normalized": "정규화 완료", "tool-missing": "도구 없음", "failed": "도구 실행 실패", "blocked": "헤더 불일치", "disabled": "외부 도구 꺼짐"}.get(status, status),
            "reason": reason,
            "tool": tool,
            "tools_checked": [dict(item) for item in tools_checked],
            # WHY: a container that no tool opened is evidence with an unknown number of items, not 0.
            "message_count": counts.get("messages"),
            "attachment_count": counts.get("attachments"),
            "calendar_event_count": counts.get("events"),
            "contact_count": counts.get("contacts"),
            "item_error_count": counts.get("errors"),
            "export_item_limit": EXPORT_ITEM_LIMIT,
            "export_truncated": bool(counts.get("truncated")),
            "export_limit_exceeded": str(counts.get("limit_exceeded") or ""),
        },
    )


def collect_outlook_container(
    path: Path,
    *,
    tool_resolver: ToolResolver | None = None,
    command_runner: CommandRunner | None = None,
    environ: Mapping[str, str] | None = None,
    source_hashes: Mapping[str, str] | None = None,
) -> list[ArtifactRecord]:
    """PST/OST: normalised rows when pffexport/readpst ran, plus one ``email-container-inventory`` row.

    ``source_hashes`` (from the caller's hashing of the same file) avoid reading the container again.
    ``command_runner`` is for tests; the default runs the tool under the export-size / output guard.
    """
    tool_resolver = tool_resolver or shutil.which
    from ..email_external import (
        EmailExternalParserError,
        email_external_tool_availability_matrix,
        run_email_external_parse,
    )

    hashes = dict(source_hashes) if source_hashes and source_hashes.get("sha256") else compute_hashes(path)
    source_sha256 = str(hashes.get("sha256", ""))
    suffix = path.suffix.lower().lstrip(".")
    matrix = email_external_tool_availability_matrix(suffix, preferred_tool=None, tool_resolver=tool_resolver)
    tools_checked = [{"tool": row["tool"], "available": row["available"]} for row in matrix]
    if not any(row["available"] for row in matrix):
        return [container_inventory(path, source_sha256=source_sha256, status="tool-missing", reason=TOOL_REASON_MISSING, tools_checked=tools_checked)]
    if not external_tools_enabled(environ):
        return [
            container_inventory(
                path,
                source_sha256=source_sha256,
                status="disabled",
                reason="외부 도구 실행 꺼짐(기본값) — RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS=1로 켜면 설치된 pffexport/readpst로 내보냅니다",
                tools_checked=tools_checked,
            )
        ]
    work = Path(tempfile.mkdtemp(prefix="rt-pst-"))
    try:
        try:
            payload = run_email_external_parse(
                source_path=path,
                output_dir=work / "out",
                timeout_seconds=tool_timeout(environ),
                tool_resolver=tool_resolver,
                command_runner=command_runner,
                source_hashes=hashes,
                max_export_bytes=export_byte_cap(environ),
            )
        except (EmailExternalParserError, OSError) as exc:
            return [container_inventory(path, source_sha256=source_sha256, status="failed", reason=f"도구 실행 실패 — {exc}"[:400], tools_checked=tools_checked)]
        selected = payload.get("selected_tool") if isinstance(payload.get("selected_tool"), Mapping) else {}
        tool = str(selected.get("tool") or "")  # type: ignore[union-attr]
        status = str(payload.get("status") or "")
        export_dir = work / "out" / "export"
        family = Path(tool).name.lower()
        base = base_details(
            source_path=path.resolve(),
            source_sha256=source_sha256,
            source_format=suffix,
            recovery_method=f"external-tool:{family or 'unknown'}",
        )
        execution = payload.get("execution") if isinstance(payload.get("execution"), Mapping) else {}
        limit = str(execution.get("limit_exceeded") or "")  # type: ignore[union-attr]
        if family == "readpst":
            records, counts = normalize_readpst_tree(export_dir, base=base)
        else:
            records, counts = normalize_pffexport_tree(export_dir, base=base)
        counts_out: dict[str, object] = {**counts, "limit_exceeded": limit}
        if status == "blocked":
            reason = f"헤더 불일치 — {payload.get('source', {}).get('header_profile', {}).get('reason', '')}"  # type: ignore[union-attr]
        elif status != "complete" and not records:
            stderr = str(execution.get("stderr_tail", ""))[-300:]  # type: ignore[union-attr]
            error = str(execution.get("error", ""))[:200]  # type: ignore[union-attr]
            reason = f"도구 실행 실패 — {tool} 종료 코드 {execution.get('returncode')} {error} {stderr}".strip()  # type: ignore[union-attr]
        else:
            reason = f"{tool} 출력 정규화 — 메시지 {counts['messages']}·첨부 {counts['attachments']}·약속 {counts['events']}·연락처 {counts['contacts']}"
            if limit:
                reason += f" — 도구 중단({limit}), 일부만 정규화"
        if counts.get("truncated"):
            reason += f" — 항목 상한 {EXPORT_ITEM_LIMIT:,}개에서 잘림"
        inventory_status = "normalized" if records or status == "complete" else ("blocked" if status == "blocked" else "failed")
        records.append(
            container_inventory(
                path,
                source_sha256=source_sha256,
                status=inventory_status,
                reason=reason,
                tool=tool,
                tools_checked=tools_checked,
                counts=counts_out if inventory_status == "normalized" else {"truncated": counts.get("truncated"), "limit_exceeded": limit},
            )
        )
        return records
    finally:
        shutil.rmtree(work, ignore_errors=True)


def collect_ics_file(path: Path) -> list[ArtifactRecord]:
    try:
        if path.stat().st_size > ICS_MAX_BYTES:
            return []
    except OSError:
        return []
    events, _errors = parse_ics_events(read_text_bounded(path, ICS_MAX_BYTES))
    if not events:
        return []
    base = base_details(
        source_path=path.resolve(),
        source_sha256=str(compute_hashes(path).get("sha256", "")),
        source_format="ics",
        recovery_method="parsed",
        parser_version=ICS_PARSER_VERSION,
    )
    return [calendar_record(event, base=base) for event in events]
