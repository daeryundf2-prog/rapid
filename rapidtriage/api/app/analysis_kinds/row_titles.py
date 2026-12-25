"""Human titles of analysis kinds and result rows (review board)."""

from __future__ import annotations

import re
from collections.abc import Mapping

from ....core.ntfs_timestamps import ROW_SOURCE, SYSTEM_ROW_SOURCE
from .registry import KIND_RUNNERS

# --- row labels (review board) -------------------------------------------------------

MISMATCH_TITLES = {ROW_SOURCE: "타임스탬프 불일치", SYSTEM_ROW_SOURCE: "타임스탬프 불일치(운영체제·프로그램 폴더)"}
CONTACT_TITLES = {"phone": "같은 전화번호", "mail": "같은 메일 주소", "address": "같은 우편 주소"}
VSC_STATUS_LABELS = {"deleted": "삭제", "modified": "수정", "added": "추가"}


def _base_name(value: object) -> str:
    text = str(value or "").rstrip("\\/")
    return re.split(r"[\\/]", text)[-1] if text else ""


def analysis_kind_label(kind: str) -> str:
    """``카빙 결과`` etc.: the kind's label + "결과" (unknown kinds: ``분석 결과``)."""
    spec = KIND_RUNNERS.get(kind)
    return f"{spec.label} 결과" if spec is not None else "분석 결과"


def analysis_row_title(kind: str, row: Mapping[str, object], record_index: int) -> str:
    """A human title for one analysis result row (review board, never a raw id)."""
    details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
    path = str(row.get("path") or "")
    title = ""
    if kind == "carve":
        source = _base_name(details.get("source_path") or path)
        signature = str(details.get("signature_kind") or details.get("extension") or "후보")
        title = f"{signature} 후보 @ {details.get('offset_hex') or details.get('offset')} · {source}" if source else ""
    elif kind == "vsc-discover":
        title = str(details.get("label") or details.get("snapshot_root") or "")
    elif kind == "vsc-compare":
        status = VSC_STATUS_LABELS.get(str(details.get("status") or ""), str(details.get("status") or ""))
        title = f"{status} · {details.get('path') or _base_name(path)}" if status else str(details.get("path") or "")
    elif kind == "vsc-extract":
        title = str(details.get("path") or _base_name(details.get("destination")) or "")
    elif kind == "ntfs-meta":
        if details.get("source") in MISMATCH_TITLES:
            name = str(details.get("path") or details.get("name") or "") or f"MFT 엔트리 #{details.get('entry_number')}"
            title = f"{MISMATCH_TITLES[str(details['source'])]} · {name} ({details.get('reason') or ''})".replace(" ()", "")
        elif details.get("source") == "logfile-transaction":
            target = details.get("file_name") or (
                f"MFT 엔트리 #{details['target_mft_entry']}" if details.get("target_mft_entry") is not None else ""
            )
            title = f"$LogFile LSN {details.get('lsn')} · {details.get('redo_op_label') or details.get('record_type') or ''}"
            title = f"{title} · {target}" if target else title
        elif details.get("source") == "volume-information":
            title = f"NTFS 볼륨 정보 · VSN {details.get('volume_serial_display') or '-'} · {details.get('volume_label') or '레이블 없음'}"
        elif details.get("source") == "usn":
            name = str(details.get("path") or details.get("file_name") or "") or f"MFT 엔트리 #{details.get('entry_number')}"
            reason = str(details.get("reason") or "")
            title = f"USN {reason} · {name}" if reason else f"USN · {name}"
        else:
            name = str(details.get("path") or details.get("name") or "")
            state = "" if details.get("in_use", True) else " (삭제됨)"
            title = (name or f"MFT 엔트리 #{details.get('entry_number')} (이름 없음)") + state
    elif kind == "ocr-batch":
        title = _base_name(details.get("source_path") or path)
        text = " ".join(str(details.get("text") or "").split())
        if title and text:
            title = f"{title} · {text[:60]}"
    elif kind == "memory-import":
        name = _base_name(path) or str(details.get("name") or details.get("process_name") or "")
        title = f"{details.get('memory_artifact_type') or '메모리'} · {name}" if name else str(details.get("memory_artifact_type") or "")
    elif kind == "cross-case":
        indicator_kind = str(details.get("kind") or "지표")
        title = f"{CONTACT_TITLES.get(indicator_kind, indicator_kind)} · {details.get('indicator') or ''}".rstrip(" ·")
    elif kind == "url-carve":
        title = f"{details.get('host') or 'URL'} @ {details.get('offset_hex') or ''} · {_base_name(details.get('source_path') or path)}"
    return title.strip() or f"{analysis_kind_label(kind)} #{record_index}"
