"""StartupApproved states and logon banners."""

from __future__ import annotations

from collections.abc import Iterable

from .rows import DepthRow
from .sources import KeySource
from .values import as_bytes, filetime_text, text, value_ci

# ---------------------------------------------------------------------------
# Decoders: R5 L2 (startup items, logon banner, SSH clients, Office identities, wallpaper)
# ---------------------------------------------------------------------------

STARTUP_APPROVED_SOURCES = (
    ("Run", "run", "Run(자동 실행 값)"),
    ("Run32", "run32", "Run32(32비트 자동 실행 값)"),
    ("StartupFolder", "startup-folder", "시작프로그램 폴더 항목"),
)
STARTUP_ENABLED_BYTES = frozenset({0x02, 0x06})
STARTUP_DISABLED_BYTES = frozenset({0x03, 0x07})


def startup_approved_state(raw: object) -> tuple[bool | None, str, str]:
    """``(enabled, state byte hex, disabled-at ISO)`` of a 12-byte StartupApproved value."""
    data = as_bytes(raw)
    if not data:
        return None, "", ""
    state = data[0]
    enabled: bool | None = True if state in STARTUP_ENABLED_BYTES else (False if state in STARTUP_DISABLED_BYTES else None)
    disabled_at = ""
    if enabled is False and len(data) >= 12:
        ticks = int.from_bytes(data[4:12], "little")
        disabled_at = filetime_text(ticks) if ticks else ""
    return enabled, f"{state:02X}", disabled_at


def _run_commands(source: KeySource, relative: str) -> dict[str, str]:
    key = source.key(relative)
    if key is None:
        return {}
    return {name.casefold(): text(value) for name, value in key.values.items() if name}


def startup_approved_rows(source: KeySource) -> Iterable[DepthRow]:
    machine = source.hive_kind == "SOFTWARE"
    prefix = "" if machine else "Software\\"
    base = f"{prefix}Microsoft\\Windows\\CurrentVersion"
    run_values = {
        "run": _run_commands(source, f"{base}\\Run"),
        "run32": _run_commands(source, "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run") if machine else _run_commands(source, f"{base}\\Run"),
    }
    for leaf, kind, kind_label in STARTUP_APPROVED_SOURCES:
        key = source.key(f"{base}\\Explorer\\StartupApproved\\{leaf}")
        if key is None:
            continue
        for name, value in sorted(key.values.items(), key=lambda item: item[0].casefold()):
            if not name:
                continue
            enabled, state_hex, disabled_at = startup_approved_state(value)
            command = run_values.get(kind, {}).get(name.casefold(), "")
            state_label = "사용" if enabled else ("사용 안 함" if enabled is False else "알 수 없음")
            timestamp = disabled_at or key.last_written
            label = "startup_disabled" if disabled_at else ("last_written" if key.last_written else "")
            yield DepthRow(
                artifact_type="startup-item",
                label=f"시작 프로그램 승인 상태({kind_label})",
                view=key,
                fields={
                    "item_name": name,
                    "startup_source": f"startup-approved-{kind}",
                    "startup_source_label": f"StartupApproved\\{leaf}",
                    "scope": "machine" if machine else "user",
                    "scope_label": "시스템(모든 사용자)" if machine else "사용자",
                    "enabled": enabled,
                    "state_label": state_label,
                    "state_byte_hex": state_hex,
                    "disabled_at": disabled_at,
                    "command": command,
                    "target_path": command,
                    "run_value_found": bool(command) if kind != "startup-folder" else None,
                    "value_name": name,
                    "evidence_note": (
                        "StartupApproved는 작업 관리자 '시작 프로그램'의 사용 여부입니다. 비활성화 시각은 값 4–12바이트 FILETIME, "
                        "사용 중인 항목의 시각은 키 단위 마지막 기록입니다."
                    ),
                },
                timestamp=timestamp,
                timestamp_label=label,
                preview=f"{name} ({state_label}) {command}".strip(),
            )


def logon_banner_rows(source: KeySource) -> Iterable[DepthRow]:
    for relative, policy_label in (
        (r"Microsoft\Windows\CurrentVersion\Policies\System", "정책(Policies\\System)"),
        (r"Microsoft\Windows NT\CurrentVersion\Winlogon", "Winlogon"),
    ):
        key = source.key(relative)
        if key is None:
            continue
        caption = text(value_ci(key.values, "legalnoticecaption")).strip()
        body = text(value_ci(key.values, "legalnoticetext")).strip()
        if not caption and not body:
            continue
        yield DepthRow(
            artifact_type="registry-logon-banner",
            label=f"로그온 배너({policy_label})",
            view=key,
            fields={
                "banner_caption": caption,
                "banner_text": body[:4000],
                "banner_text_truncated": len(body) > 4000,
                "banner_source": "policies-system" if "Policies" in relative else "winlogon",
                "banner_source_label": policy_label,
                "evidence_note": "로그온 전 표시되는 법적 고지(보안 서약·모니터링 고지). 시각은 키 마지막 기록입니다.",
            },
            timestamp=key.last_written,
            timestamp_label="last_written" if key.last_written else "",
            preview=f"{caption} — {body[:160]}",
        )
