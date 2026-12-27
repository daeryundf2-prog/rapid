"""Shortcut discovery, location labels and per-file metadata dispatch."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path

from ..._shared import file_hashes
from ..filesystem import CONTENT_KIND_LABELS_KO, sniff_content_kind
from .constants import RECENT_ROOT, SHORTCUT_PATTERN
from .jumplist import jump_list_metadata
from .lnk import parse_lnk_metadata


def iter_profile_shortcuts(user_root: Path, recent_root: Path) -> Iterable[Path]:
    """Profile links except those directly in Recent, already emitted by the Recent walk."""
    recent_parts = tuple(part.lower() for part in recent_root.parts)
    for candidate in sorted(user_root.rglob(SHORTCUT_PATTERN), key=lambda item: str(item).lower()):
        if len(candidate.parts) == len(recent_parts) + 1 and tuple(part.lower() for part in candidate.parent.parts) == recent_parts:
            continue
        if candidate.is_file():
            yield candidate


SHORTCUT_LOCATION_MARKERS = (
    ("\\microsoft\\windows\\sendto\\", "sendto"),
    ("\\microsoft\\windows\\start menu\\", "start-menu"),
    ("\\internet explorer\\quick launch\\user pinned\\taskbar\\", "taskbar-pinned"),
    ("\\internet explorer\\quick launch\\", "quick-launch"),
    ("\\microsoft\\windows\\winx\\", "winx-menu"),
    ("\\desktop\\", "desktop"),
    ("\\documents\\", "documents"),
    ("\\downloads\\", "downloads"),
    ("\\favorites\\", "favorites"),
    ("\\links\\", "links"),
)


def shortcut_location(path: Path, user_root: Path) -> str:
    local = path.relative_to(user_root)
    if tuple(part.casefold() for part in local.parent.parts) in (
        ("appdata", "roaming", "microsoft", "office", "recent"),
        ("application data", "microsoft", "office", "recent"),
    ):
        return "office-recent"
    relative = "\\" + str(local).replace("/", "\\").lower()
    if relative.startswith("\\" + "\\".join(RECENT_ROOT).lower() + "\\"):
        return "other-profile"  # WHY: a nested evidence archive is not a second system shortcut directory
    for marker, label in SHORTCUT_LOCATION_MARKERS:
        if marker in relative:
            return label
    return "other-profile"


def lnk_row_timestamp(details: Mapping[str, object]) -> dict[str, object]:
    for key, kind in (
        ("target_accessed_at", "lnk-target-accessed"),
        ("target_modified_at", "lnk-target-modified"),
        ("target_created_at", "lnk-target-created"),
    ):
        if details.get(key):
            return {"timestamp": details[key], "timestamp_source": key, "timestamp_kind": kind}
    return {"timestamp": "", "timestamp_source": "missing_lnk_target_times", "timestamp_kind": ""}


def lnk_invalid_content_details(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as handle:
            prefix = handle.read(4096)
    except OSError:
        prefix = b""
    content = sniff_content_kind(prefix)
    kind = str(content["kind"])
    label = CONTENT_KIND_LABELS_KO.get(kind, kind)
    return {
        "lnk_parse_status": "invalid-content",
        "parser_error": True,
        "error_type": "lnk-invalid-content",
        "error": f"바로 가기 파일을 읽지 못했습니다: 내용이 Shell Link 구조가 아닙니다({label}).",
        "detected_content_kind": kind,
        "detected_content_label": label,
        "detected_content_basis": content["basis"],
        "content_entropy": content["entropy"],
        "content_zero_ratio": content["zero_ratio"],
        "header_hex": prefix[:16].hex(),
        "target_path": "",
        "embedded_paths": [],
        "risk_flags": ["lnk-invalid-content", "signature-extension-mismatch"],
        "reportability": "excluded-from-recent-file-evidence",
        "note": (
            f"확장자는 바로가기(.lnk)이지만 내용이 Shell Link 구조가 아닙니다({label}). "
            "최근 사용 파일 근거로 쓰지 않으며, 클러스터 재할당 잔존물인지 MFT/USN으로 확인하십시오."
        ),
    }


def recent_file_metadata(
    path: Path, artifact_type: str, appid_index: Mapping[str, str] | None = None
) -> dict[str, object]:
    base = {"source_hashes": file_hashes(path)}
    if artifact_type in {"recent-shortcut", "shell-shortcut"}:
        return {**base, **parse_lnk_metadata(path, artifact_type)}
    return {**base, **jump_list_metadata(path, artifact_type, appid_index)}
