"""Startup folder items."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path

from ....core.models import ArtifactRecord
from ..._shared import read_prefix
from ..common import iter_windows_user_homes
from .values import (
    APPDATA_ROAMING,
    MAX_DIR_FILES,
    MAX_KEY_FILE_BYTES,
    base_details,
    file_mtime,
    file_size,
    make_record,
)

USER_STARTUP = (*APPDATA_ROAMING, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
MACHINE_STARTUP = ("ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "StartUp")
STARTUP_SKIP_NAMES = frozenset({"desktop.ini"})
SCRIPT_SUFFIXES = frozenset({".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".ps1", ".hta"})
EXECUTABLE_SUFFIXES = frozenset({".exe", ".com", ".scr", ".pif", ".dll", ".cpl", ".msi"})
# Lower-cased path markers of locations a standard user can write (startup-item rule input).
USER_WRITABLE_MARKERS = (
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\appdata\\local\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\windows\\temp\\",
    "\\programdata\\",
    "\\$recycle.bin\\",
    "\\desktop\\",
)
USER_WRITABLE_EXCLUDES = (
    "\\appdata\\local\\microsoft\\",
    "\\appdata\\local\\programs\\",
    "\\appdata\\local\\google\\",
    "\\appdata\\local\\packages\\",
    "\\programdata\\microsoft\\windows\\start menu\\",
)


def is_user_writable(path_text: str) -> bool:
    lowered = "\\" + path_text.replace("/", "\\").strip().strip('"').lower()
    if not lowered.strip("\\"):
        return False
    if any(marker in lowered for marker in USER_WRITABLE_EXCLUDES):
        return False
    return any(marker in lowered for marker in USER_WRITABLE_MARKERS)


# ---------------------------------------------------------------------------
# Startup folders
# ---------------------------------------------------------------------------


def startup_folders(root: Path) -> Iterator[tuple[Path, str, str]]:
    for home in iter_windows_user_homes(root):
        yield home.joinpath(*USER_STARTUP), "user", home.name
    yield root.joinpath(*MACHINE_STARTUP), "machine", ""


def collect_startup_folder_items(root: Path, provider: str) -> Iterable[ArtifactRecord]:
    from ..recent_files import parse_lnk_metadata_from_bytes

    for folder, scope, user in startup_folders(root):
        if not folder.is_dir():
            continue
        for path in sorted(folder.iterdir(), key=lambda item: item.name.lower())[:MAX_DIR_FILES]:
            if not path.is_file() or path.name.lower() in STARTUP_SKIP_NAMES:
                continue
            suffix = path.suffix.lower()
            details = base_details(path, source_format="startup-folder")
            fields: dict[str, object] = {
                "item_name": path.name,
                "startup_source": "startup-folder-file",
                "startup_source_label": "시작프로그램 폴더",
                "scope": scope,
                "scope_label": "사용자" if scope == "user" else "시스템(모든 사용자)",
                "user": user,
                "enabled": None,
                "state_label": "레지스트리 StartupApproved\\StartupFolder에서 확인",
                "file_size": file_size(path),
                "source_file_mtime": file_mtime(path),
            }
            timestamp = ""
            timestamp_kind = ""
            if suffix == ".lnk":
                try:
                    lnk = parse_lnk_metadata_from_bytes(read_prefix(path, MAX_KEY_FILE_BYTES))
                except (ValueError, IndexError, UnicodeError) as exc:
                    lnk = {"lnk_parse_status": f"error: {type(exc).__name__}"}
                target = str(lnk.get("target_path") or "")
                arguments = str(lnk.get("command_line_arguments") or "")
                fields.update(
                    {
                        "item_kind": "shortcut",
                        "item_kind_label": "바로 가기(LNK)",
                        "lnk_parse_status": lnk.get("lnk_parse_status", ""),
                        "target_path": target,
                        "command_line_arguments": arguments[:1000],
                        "command": f"{target} {arguments}".strip(),
                        "working_directory": str(lnk.get("working_dir") or ""),
                        "target_created_at": lnk.get("target_created_at", ""),
                        "target_modified_at": lnk.get("target_modified_at", ""),
                        "target_accessed_at": lnk.get("target_accessed_at", ""),
                        "volume_serial_number": lnk.get("volume_serial_number", ""),
                        "tracker_machine_id": lnk.get("tracker_machine_id", ""),
                    }
                )
                for key, kind in (("target_modified_at", "target-modified"), ("target_created_at", "target-created")):
                    if lnk.get(key):
                        timestamp, timestamp_kind = str(lnk[key]), kind
                        break
            else:
                kind, kind_label = (
                    ("script", "스크립트") if suffix in SCRIPT_SUFFIXES else ("executable", "실행 파일") if suffix in EXECUTABLE_SUFFIXES else ("other", "기타 파일")
                )
                fields.update({"item_kind": kind, "item_kind_label": kind_label, "target_path": str(path.resolve()), "command": path.name})
            target_text = str(fields.get("target_path") or "")
            writable = is_user_writable(target_text)
            flags = ["startup-target-user-writable"] if writable else []
            if fields.get("item_kind") == "script":
                flags.append("startup-script")
            fields["target_user_writable"] = writable
            details.update(fields)
            details.update(
                {
                    "label": "시작프로그램 폴더 항목",
                    "timestamp": timestamp,
                    "timestamp_kind": timestamp_kind,
                    "risk_flags": flags,
                    "evidence_note": "시작프로그램 폴더의 항목은 로그온할 때 실행됩니다. 시각은 LNK에 기록된 대상 파일 시각이며 폴더에 추가된 시각이 아닙니다.",
                    "raw_preview": f"{path.name} → {fields.get('command') or ''}"[:500],
                }
            )
            yield make_record(provider, "startup-item", path, details)
