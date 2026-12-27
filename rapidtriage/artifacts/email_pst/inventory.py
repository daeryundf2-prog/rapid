"""The ``email-container-inventory`` row: which reader read a PST/OST file, what it found and what it lost."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from ...core.models import ArtifactRecord
from ...core.pst.errors import NOT_DAMAGE, PROBLEM_LABELS
from ...core.pst.store import STATE_ORPHAN
from .constants import EXPORT_ITEM_LIMIT, PROVIDER_NAME
from .native import NativeMailbox
from .records import base_details

READER_BUILTIN, READER_EXTERNAL = "builtin", "external-tool"
READER_LABELS = {READER_BUILTIN: "Rapid 내장 PST/OST 판독기", READER_EXTERNAL: "외부 도구(pffexport·readpst)"}


def container_inventory(
    path: Path,
    *,
    source_sha256: str,
    status: str,
    reason: str,
    reader: str = "",
    tool: str = "",
    tools_checked: Sequence[Mapping[str, object]] = (),
    counts: Mapping[str, object] | None = None,
    facts: Mapping[str, object] | None = None,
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
            "status_label": {"normalized": "읽음", "failed": "읽지 못함", "blocked": "PST/OST 형식 아님"}.get(status, status),
            "reason": reason,
            "reader": reader,
            "reader_label": READER_LABELS.get(reader, reader),
            "tool": tool,
            "tools_checked": [dict(item) for item in tools_checked],
            # WHY: a container that no reader opened is evidence with an unknown number of items, not 0.
            "message_count": counts.get("messages"),
            "attachment_count": counts.get("attachments"),
            "calendar_event_count": counts.get("events"),
            "contact_count": counts.get("contacts"),
            "item_error_count": counts.get("errors"),
            "export_item_limit": EXPORT_ITEM_LIMIT,
            "oversize_mbox_skipped_count": counts.get("oversize", 0),
            "export_truncated": bool(counts.get("truncated") or counts.get("oversize")),
            "export_limit_exceeded": str(counts.get("limit_exceeded") or ""),
            **(facts or {}),
        },
    )


def native_facts(mailbox: NativeMailbox) -> dict[str, object]:
    """What the built-in reader found and lost, for the inventory row."""
    counts, store = mailbox.counts, mailbox.store
    if store is None:
        return {}
    return {
        "format_version": store.format_name,
        "mailbox_name": store.display_name,
        "password_set": store.has_password,
        "folder_count": store.folder_count,
        "unlinked_folder_count": store.unlinked_folder_count,
        "other_item_count": counts["others"],
        "orphan_item_count": counts[STATE_ORPHAN],
        "associated_item_count": store.associated_item_count,
        "attachment_error_count": counts["attachment_errors"],
        "damage_counts": dict(sorted(store.problems.counts.items())),
        "damage_samples": list(store.problems.samples),
    }


def real_damage(damage_counts: Mapping[str, object]) -> dict[str, object]:
    return {kind: count for kind, count in damage_counts.items() if kind not in NOT_DAMAGE}


def damage_text(damage_counts: Mapping[str, object]) -> str:
    """``항목 2, 첨부 1``: the damaged parts of a mailbox in Korean."""
    return ", ".join(f"{PROBLEM_LABELS.get(kind, kind)} {count:,}" for kind, count in damage_counts.items())


def native_reason(mailbox: NativeMailbox, error: str) -> str:
    counts, store = mailbox.counts, mailbox.store
    if store is None:
        return (
            f"{mailbox.path.name}을(를) 열지 못했습니다({error}). 원본이 손상됐는지 확인하고, "
            "Outlook의 받은 편지함 복구 도구(scanpst.exe)로 사본을 고친 뒤 다시 분석하세요."
        )
    text = (
        f"내장 판독기로 읽음. {store.format_name}, 폴더 {store.folder_count:,}개, 메시지 {counts['messages']:,}개, "
        f"첨부 {counts['attachments']:,}개, 일정 {counts['events']:,}개, 연락처 {counts['contacts']:,}개, 기타 {counts['others']:,}개."
    )
    if error:
        text += f" 도중에 멈춤({error})."
    if store.has_password:
        text += " 메일함에 암호가 걸려 있으나 내용은 암호화되지 않아 읽음."
    if counts[STATE_ORPHAN]:
        text += f" 폴더 목록에 없는 항목(orphan) {counts[STATE_ORPHAN]:,}개 포함."
    if store.associated_item_count:
        text += f" Outlook 설정용 숨은 항목 {store.associated_item_count:,}개는 행으로 만들지 않음."
    if counts["truncated"]:
        text += f" 항목 상한 {EXPORT_ITEM_LIMIT:,}개에서 멈춤."
    if store.problems.counts:
        text += f" 손상 확인: {damage_text(dict(sorted(store.problems.counts.items())))}."
    return text
