"""PST/OST files read by an installed pffexport or readpst, when the operator turned external tools on."""

from __future__ import annotations

import os
import shutil
import tempfile
from collections.abc import Mapping
from pathlib import Path, PureWindowsPath

from ...core.models import ArtifactRecord
from .constants import (
    DEFAULT_TOOL_TIMEOUT,
    EXPORT_ITEM_LIMIT,
    MAX_TOOL_TIMEOUT,
    MBOX_MAX_BYTES,
    CommandRunner,
    ToolResolver,
)
from .inventory import READER_EXTERNAL, container_inventory
from .pffexport import normalize_pffexport_tree
from .readpst import normalize_readpst_tree
from .records import base_details


def external_tools_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """Whether an installed pffexport/readpst reads PST/OST files instead of the built-in reader (default: no).

    ``RAPIDTRIAGE_EMAIL_EXTERNAL_TOOLS=1`` (or ``on``/``true``/``yes``) turns the external tools on.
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


def external_tool_rows(
    path: Path,
    hashes: dict[str, str],
    tool_resolver: ToolResolver,
    command_runner: CommandRunner | None,
    environ: Mapping[str, str] | None,
) -> list[ArtifactRecord]:
    """The rows of pffexport/readpst output and, last, the inventory row that says how the tool did."""
    from ..email_external import (
        EmailExternalParserError,
        email_external_tool_availability_matrix,
        run_email_external_parse,
    )

    source_sha256 = str(hashes.get("sha256", ""))
    suffix = path.suffix.lower().lstrip(".")
    matrix = email_external_tool_availability_matrix(suffix, preferred_tool=None, tool_resolver=tool_resolver)
    tools_checked = [{"tool": row["tool"], "available": row["available"]} for row in matrix]
    if not any(row["available"] for row in matrix):
        return [
            container_inventory(
                path, source_sha256=source_sha256, status="failed", reason="pffexport와 readpst가 PATH에 없음", tools_checked=tools_checked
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
            return [container_inventory(path, source_sha256=source_sha256, status="failed", reason=f"도구 실행 실패: {exc}"[:400], tools_checked=tools_checked)]
        selected = payload.get("selected_tool") if isinstance(payload.get("selected_tool"), Mapping) else {}
        tool = str(selected.get("tool") or "")  # type: ignore[union-attr]
        status = str(payload.get("status") or "")
        export_dir = work / "out" / "export"
        # WHY: readpst and pffexport write different export formats; a resolved Windows path (C:\Tools\READPST.exe) is still readpst.
        family = PureWindowsPath(tool).stem.lower()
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
            reason = f"헤더 불일치: {payload.get('source', {}).get('header_profile', {}).get('reason', '')}"  # type: ignore[union-attr]
        elif status == "complete" and not payload.get("exports"):
            status = "failed"
            reason = f"도구 실행 실패: {tool} 종료 코드 {execution.get('returncode')}이지만 내보낸 파일이 없음"  # type: ignore[union-attr]
        elif status != "complete" and not records:
            stderr = str(execution.get("stderr_tail", ""))[-300:]  # type: ignore[union-attr]
            error = str(execution.get("error", ""))[:200]  # type: ignore[union-attr]
            reason = f"도구 실행 실패: {tool} 종료 코드 {execution.get('returncode')} {error} {stderr}".strip()  # type: ignore[union-attr]
        else:
            reason = f"{tool} 출력 정규화: 메시지 {counts['messages']}·첨부 {counts['attachments']}·약속 {counts['events']}·연락처 {counts['contacts']}"
            if limit:
                reason += f". 도구 중단({limit}), 일부만 정규화"
        if counts.get("truncated"):
            reason += f". 항목 상한 {EXPORT_ITEM_LIMIT:,}개에서 잘림"
        if counts.get("oversize"):
            reason += f". {MBOX_MAX_BYTES // 1024**2} MiB를 넘는 메일 폴더 {counts['oversize']}개는 읽지 않음(그 폴더만 mbox로 내보내 다시 분석)"
        inventory_status = "normalized" if records or status == "complete" else ("blocked" if status == "blocked" else "failed")
        records.append(
            container_inventory(
                path,
                source_sha256=source_sha256,
                status=inventory_status,
                reason=reason,
                reader=READER_EXTERNAL,
                tool=tool,
                tools_checked=tools_checked,
                counts=counts_out
                if inventory_status == "normalized"
                else {"truncated": counts.get("truncated"), "oversize": counts.get("oversize", 0), "limit_exceeded": limit},
            )
        )
        return records
    finally:
        shutil.rmtree(work, ignore_errors=True)
