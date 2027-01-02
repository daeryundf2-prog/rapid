"""Whether an evidence image in a case file is the one that was processed and hashed."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import PureWindowsPath

from ..case_db.intake import EVIDENCE_HASH_LENGTHS
from ..report_evidence import integrity_rows

Parts = Mapping[str, tuple[int, str]]
"""Size and SHA-256 of each file of an image, by its name."""

_SHOWN_RESULTS = frozenset({"matched", "computed", "mismatched"})


def recorded_parts(summary: Mapping[str, object]) -> dict[str, Mapping[str, object]]:
    """What a run recorded of each file of its image (``size``, ``sha256``), by the name of the file."""
    return {PureWindowsPath(str(row["path"])).name.casefold(): row for row in integrity_rows(summary) if row.get("path")}


def _compare_parts(parts: Parts, recorded: Mapping[str, Mapping[str, object]]) -> tuple[dict[str, str], list[str]]:
    """Differences from the run, and files whose digest the run did not record."""
    missing = dict(recorded)
    # A received single image can be located and hashed again under a different name.
    if len(parts) == len(recorded) == 1:
        _, digest = next(iter(parts.values()))
        row = next(iter(recorded.values()))
        if digest and str(row.get("sha256") or "").lower() == digest:
            return {}, []
    changed, unread = {}, []
    for name, (size, digest) in parts.items():
        then = missing.pop(name.casefold(), {})
        if then.get("sha256"):
            if str(then["sha256"]).lower() != digest:
                changed[name] = "처리할 때와 SHA-256이 다름"
        elif str(then.get("size")).isdecimal() and str(then["size"]) != str(size):
            changed[name] = "처리할 때와 크기가 다름"
        else:
            unread.append(name)
    for key, row in missing.items():
        name = PureWindowsPath(str(row.get("path") or key)).name
        changed[name] = "처리 기록에는 있으나 사건 파일에 없음"
    return changed, unread


def image_notes(parts: Parts, recorded: Mapping[str, Mapping[str, object]]) -> list[str]:
    changed, unread = _compare_parts(parts, recorded)
    notes = [f"{name}: {reason}" for name, reason in changed.items()]
    if unread:
        more = f" 외 {len(unread) - 1}개" if len(unread) > 1 else ""
        notes.append(f"{unread[0]}{more}: 처리 기록에 SHA-256이 없어 처리한 파일과 같은지 확인하지 못함")
    return notes


def _hashed_file(item: Mapping[str, object], audit: object, parts: Parts, whole: str) -> tuple[str, str]:
    """SHA-256 of the file bytes when the evidence was hashed, and of the same bytes in the case file; empty where not known."""
    if item.get("source_type") != "e01":
        own = PureWindowsPath(str(item.get("original_path") or "")).name.casefold()
        here = next((digest for name, (_size, digest) in parts.items() if name.casefold() == own), "")
        return str(item.get("hash_sha256") or "").lower(), here
    # WHY: EWF: the digests of an E01 are those of the disk in it; the one of its files, one after the other, is in the audit alone.
    for event in reversed(audit if isinstance(audit, list) else []):
        if not isinstance(event, Mapping) or event.get("target_id") != item.get("citation_id") or event.get("action") not in ("evidence.hash", "evidence.received"):
            continue
        try:
            params = json.loads(str(event.get("params_json") or "{}"))
        except (ValueError, RecursionError):
            continue
        files = params.get("container_digests") if isinstance(params, Mapping) else None
        if isinstance(files, Mapping) and files.get("sha256"):
            return str(files["sha256"]).lower(), whole
    return "", whole


def container_sha256(item: Mapping[str, object], audit: object) -> str:
    """The digest of the files of an E01 when it was hashed, for the PC that the case goes to next."""
    return _hashed_file(item, audit, {}, "")[0] if item.get("source_type") == "e01" else ""


def stale_hash(item: Mapping[str, object], audit: object, parts: Parts, whole: str, recorded: Mapping[str, Mapping[str, object]]) -> str:
    """Why the hash result of the evidence says nothing of the image in the case file, or an empty text.

    ``whole`` is the SHA-256 of all files of the image, one after the other."""
    if item.get("hash_status") not in _SHOWN_RESULTS:
        return ""
    then, here = _hashed_file(item, audit, parts, whole)
    if not then or not here:
        return "해시한 파일의 SHA-256이 기록에 없어, 함께 온 이미지가 그 파일인지 확인하지 못했습니다"
    if then != here:
        return "함께 온 이미지가 해시한 뒤에 바뀌었습니다. 적힌 해시는 바뀌기 전 파일의 값입니다"
    if item.get("source_type") != "e01" and item["hash_status"] == "matched":
        expected = str(item.get("hash_expected") or "").lower()
        computed = str(item.get(f"hash_{EVIDENCE_HASH_LENGTHS.get(len(expected))}") or "").lower()
        if not computed:
            return "무엇과 견주어 일치했는지 기록에 없어 확인하지 못했습니다"
        if expected != computed:
            return "적힌 기대 해시와 계산한 해시가 서로 다릅니다"
    changed, _ = _compare_parts(parts, recorded)
    return f"함께 온 이미지의 파일이 처리할 때와 다릅니다: {', '.join(list(changed)[:5])}" if changed else ""
