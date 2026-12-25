"""NTUSER.DAT rows: autostart entries, typed input and MRU lists."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from ....core.models import ArtifactRecord
from .hive import NativeRegistryHive, NativeRegistryKey
from .hive_rows import NativeHiveRowContext
from .indicators import suspicious_value_flags
from .software_hive import (
    installed_program_records,
    persistence_records,
    winlogon_records,
)
from .values import decode_registry_sz, registry_filetime_from_bytes, registry_text

WINDOWS_PERSISTENCE_VALUES = ("Load", "Run", "AppInit_DLLs")
USER_ACTIVITY_KO_LABELS = {
    "wordwheel-query": "탐색기 검색어(WordWheelQuery)",
    "search-assistant": "윈도우 XP 검색어(ACMru)",
    "recent-document": "최근 문서(RecentDocs)",
    "typed-path": "탐색기 주소 입력(TypedPaths)",
    "typed-url": "IE/Edge 주소 입력(TypedURLs)",
    "run-dialog-mru": "실행 창 기록(RunMRU)",
    "file-dialog-mru": "열기/저장 대화상자(OpenSavePidlMRU)",
    "file-dialog-folder-mru": "대화상자 최근 폴더(LastVisitedPidlMRU)",
}


NTUSER_EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Explorer"


def ntuser_hive_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    hive = context.hive
    yield from persistence_records(context, prefix="Software\\")
    winlogon = hive.open_key(r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon")
    if winlogon is not None:
        yield from winlogon_records(context, r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon", winlogon)
    windows_key = hive.open_key(r"Software\Microsoft\Windows NT\CurrentVersion\Windows")
    if windows_key is not None:
        values = hive.values_dict(windows_key)
        for name in WINDOWS_PERSISTENCE_VALUES:
            command = registry_text(values.get(name))
            if not command:
                continue
            yield context.row(
                "registry-persistence-entry",
                label="자동 실행(Windows\\Load/Run)",
                relative_key=r"Software\Microsoft\Windows NT\CurrentVersion\Windows",
                key=windows_key,
                fields={"persistence_category": f"Windows\\{name}", "value_name": name, "command": command},
                timestamp=windows_key.last_written_at,
                timestamp_label="last_written",
                raw_preview=f"{name} = {command}",
                risk_flags=suspicious_value_flags(command),
            )
    yield from mru_string_records(context, f"{NTUSER_EXPLORER}\\WordWheelQuery", "wordwheel-query", recurse=True)
    yield from search_assistant_records(context)
    yield from recent_docs_records(context)
    yield from numbered_string_records(context, f"{NTUSER_EXPLORER}\\TypedPaths", "typed-path", prefix="url")
    yield from numbered_string_records(context, r"Software\Microsoft\Internet Explorer\TypedURLs", "typed-url", prefix="url")
    yield from run_mru_records(context)
    yield from open_save_records(context)
    yield from last_visited_records(context)
    yield from xp_dialog_records(context)
    yield from installed_program_records(context, r"Software\Microsoft\Windows\CurrentVersion\Uninstall")


def activity_row(
    context: NativeHiveRowContext,
    *,
    category: str,
    relative_key: str,
    key: NativeRegistryKey,
    value_name: str,
    activity_value: str,
    mru_position: int | None,
    extra: Mapping[str, object] | None = None,
    timestamp: str = "",
    timestamp_label: str = "",
) -> ArtifactRecord:
    is_latest = mru_position == 0
    if not timestamp and is_latest:
        timestamp, timestamp_label = key.last_written_at, "last_written_mru_head"
    return context.row(
        "registry-user-activity",
        label=USER_ACTIVITY_KO_LABELS.get(category, category),
        relative_key=relative_key,
        key=key,
        fields={
            "user_activity_category": category,
            "activity_label": USER_ACTIVITY_KO_LABELS.get(category, category),
            "user_hive_scope": "ntuser",
            "value_name": value_name,
            "activity_value": activity_value,
            "mru_position": mru_position,
            "mru_position_note": "0 = 가장 최근(MRU 목록 첫 항목)",
            "timestamp_semantics": "키 최종 수정 시각은 MRU 최상위(0번) 항목에만 해당합니다."
            if timestamp_label == "last_written_mru_head"
            else "",
            **dict(extra or {}),
        },
        timestamp=timestamp,
        timestamp_label=timestamp_label,
        raw_preview=activity_value,
    )


def mru_positions(hive: NativeRegistryHive, key: NativeRegistryKey) -> dict[str, int]:
    value = hive.value(key, "MRUListEx")
    if value is not None:
        raw = hive.value_bytes(value)
        order = []
        for index in range(0, len(raw) - 3, 4):
            item = int.from_bytes(raw[index : index + 4], "little")
            if item == 0xFFFFFFFF:
                break
            order.append(item)
        return {str(item): position for position, item in enumerate(order)}
    value = hive.value(key, "MRUList")
    if value is not None:
        text = registry_text(hive.value_data(value))
        return {char: position for position, char in enumerate(text)}
    return {}


def mru_string_records(
    context: NativeHiveRowContext, relative: str, category: str, *, recurse: bool
) -> Iterable[ArtifactRecord]:
    hive = context.hive
    key = hive.open_key(relative)
    if key is None:
        return
    targets = [(relative, key)]
    if recurse:
        targets.extend((f"{relative}\\{child.name}", child) for child in hive.subkeys(key))
    for target_relative, target in targets:
        positions = mru_positions(hive, target)
        for value in hive.values(target):
            name = str(value.name)
            if not name.isdigit():
                continue
            text = decode_registry_sz(hive.value_bytes(value))
            yield activity_row(
                context,
                category=category,
                relative_key=target_relative,
                key=target,
                value_name=name,
                activity_value=text,
                mru_position=positions.get(name),
                extra={"search_scope": str(target.name) if target is not key else ""},
            )


def search_assistant_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    """``ACMru``: words typed in the search window of Windows XP, a subkey per search field; value ``000`` is the newest."""
    hive = context.hive
    relative = r"Software\Microsoft\Search Assistant\ACMru"
    key = hive.open_key(relative)
    for field in hive.subkeys(key) if key is not None else []:
        for value in hive.values(field):
            name = str(value.name)
            if name.isdigit():
                yield activity_row(
                    context,
                    category="search-assistant",
                    relative_key=f"{relative}\\{field.name}",
                    key=field,
                    value_name=name,
                    activity_value=registry_text(hive.value_data(value)),
                    mru_position=int(name),
                    extra={"search_scope": str(field.name)},
                )


def recent_docs_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    from ..shellbags import decode_shell_item_list

    hive = context.hive
    relative = f"{NTUSER_EXPLORER}\\RecentDocs"
    key = hive.open_key(relative)
    if key is None:
        return
    for target_relative, target in [(relative, key), *((f"{relative}\\{c.name}", c) for c in hive.subkeys(key))]:
        positions = mru_positions(hive, target)
        for value in hive.values(target):
            name = str(value.name)
            if not name.isdigit():
                continue
            raw = hive.value_bytes(value)
            text = decode_registry_sz(raw)
            consumed = (len(text.encode("utf-16-le")) + 2) if text else 0
            _path, items = decode_shell_item_list(raw[consumed:]) if consumed < len(raw) else ("", [])
            lnk_name = next((str(item.get("name") or "") for item in items if item.get("name")), "")
            yield activity_row(
                context,
                category="recent-document",
                relative_key=target_relative,
                key=target,
                value_name=name,
                activity_value=text,
                mru_position=positions.get(name),
                extra={
                    "extension_scope": str(target.name) if target is not key else "",
                    "lnk_name": lnk_name,
                },
            )


def numbered_string_records(
    context: NativeHiveRowContext, relative: str, category: str, *, prefix: str
) -> Iterable[ArtifactRecord]:
    hive = context.hive
    key = hive.open_key(relative)
    if key is None:
        return
    times_key = hive.open_key(relative + "Time") if category == "typed-url" else None
    times = hive.values_dict(times_key) if times_key is not None else {}
    for value in hive.values(key):
        name = str(value.name)
        if not name.lower().startswith(prefix) or not name[len(prefix) :].isdigit():
            continue
        position = int(name[len(prefix) :]) - 1
        typed_time = registry_filetime_from_bytes(times.get(name)) if name in times else ""
        yield activity_row(
            context,
            category=category,
            relative_key=relative,
            key=key,
            value_name=name,
            activity_value=registry_text(hive.value_data(value)),
            mru_position=position,
            timestamp=typed_time,
            timestamp_label="typed_url_time" if typed_time else "",
        )


def run_mru_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    hive = context.hive
    relative = f"{NTUSER_EXPLORER}\\RunMRU"
    key = hive.open_key(relative)
    if key is None:
        return
    positions = mru_positions(hive, key)
    for value in hive.values(key):
        name = str(value.name)
        if name == "MRUList":
            continue
        command = registry_text(hive.value_data(value))
        yield activity_row(
            context,
            category="run-dialog-mru",
            relative_key=relative,
            key=key,
            value_name=name,
            activity_value=command.removesuffix("\\1"),
            mru_position=positions.get(name),
        )


def open_save_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    from ..shellbags import decode_shell_item_list

    hive = context.hive
    relative = f"{NTUSER_EXPLORER}\\ComDlg32\\OpenSavePidlMRU"
    key = hive.open_key(relative)
    if key is None:
        return
    for extension in hive.subkeys(key):
        positions = mru_positions(hive, extension)
        for value in hive.values(extension):
            name = str(value.name)
            if not name.isdigit():
                continue
            path, _items = decode_shell_item_list(hive.value_bytes(value))
            yield activity_row(
                context,
                category="file-dialog-mru",
                relative_key=f"{relative}\\{extension.name}",
                key=extension,
                value_name=name,
                activity_value=path,
                mru_position=positions.get(name),
                extra={"extension_scope": str(extension.name)},
            )


def last_visited_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    from ..shellbags import decode_shell_item_list

    hive = context.hive
    relative = f"{NTUSER_EXPLORER}\\ComDlg32\\LastVisitedPidlMRU"
    key = hive.open_key(relative)
    if key is None:
        return
    positions = mru_positions(hive, key)
    for value in hive.values(key):
        name = str(value.name)
        if not name.isdigit():
            continue
        raw = hive.value_bytes(value)
        program = decode_registry_sz(raw)
        consumed = len(program.encode("utf-16-le")) + 2
        folder, _items = decode_shell_item_list(raw[consumed:])
        yield activity_row(
            context,
            category="file-dialog-folder-mru",
            relative_key=relative,
            key=key,
            value_name=name,
            activity_value=folder,
            mru_position=positions.get(name),
            extra={"program": program},
        )


def xp_dialog_records(context: NativeHiveRowContext) -> Iterable[ArtifactRecord]:
    """``OpenSaveMRU`` and ``LastVisitedMRU`` of Windows XP: paths as text, one letter per value, ordered by ``MRUList``."""
    hive = context.hive
    relative = f"{NTUSER_EXPLORER}\\ComDlg32\\OpenSaveMRU"
    key = hive.open_key(relative)
    targets = [(relative, key), *((f"{relative}\\{child.name}", child) for child in hive.subkeys(key))] if key is not None else []
    for target_relative, target in targets:
        positions = mru_positions(hive, target)
        for value in hive.values(target):
            name = str(value.name)
            if len(name) != 1:
                continue
            yield activity_row(
                context,
                category="file-dialog-mru",
                relative_key=target_relative,
                key=target,
                value_name=name,
                activity_value=registry_text(hive.value_data(value)),
                mru_position=positions.get(name),
                extra={"extension_scope": str(target.name) if target is not key else ""},
            )
    relative = f"{NTUSER_EXPLORER}\\ComDlg32\\LastVisitedMRU"
    key = hive.open_key(relative)
    if key is None:
        return
    positions = mru_positions(hive, key)
    for value in hive.values(key):
        name = str(value.name)
        if len(name) != 1:
            continue
        raw = hive.value_bytes(value)
        program = decode_registry_sz(raw)
        yield activity_row(
            context,
            category="file-dialog-folder-mru",
            relative_key=relative,
            key=key,
            value_name=name,
            activity_value=decode_registry_sz(raw[len(program.encode("utf-16-le")) + 2 :]),
            mru_position=positions.get(name),
            extra={"program": program},
        )
