"""Marks a message or call that another source of the same evidence already holds, so that it is not counted twice."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from ...core.filetime import parse_iso_utc
from ..mobile.collector.snapshot import _ExportSnapshot
from ..mobile.constants import MOBILE_EXPORT_SUFFIXES
from ..mobile.detect import detect_artifact_type
from ..mobile.helpers import normalize_keys
from ..mobile.normalize import normalize_mobile_row
from ..mobile.roots import (
    ANDROID_TREE,
    IOS_TREE,
    detect_mobile_acquisition_roots,
    root_for_path,
)
from ..mobile.times import ExportTimes
from .constants import MAX_EXPORT_BYTES

TYPES = ("mobile-message", "mobile-call", "mobile-account")
_RAW_ROOTS = {ANDROID_TREE, IOS_TREE, "ios-backup", "android-adb-backup"}


def row_key(artifact_type: str, details: Mapping[str, object]) -> bytes | None:
    """Second, text (or number and length for a call). None when a row holds too little to tell it from another."""
    if artifact_type == "mobile-account":
        named = [str(details.get(key) or "").lower() for key in ("account_type", "account_name", "android_user", "account_identifier")]
        return _digest([artifact_type, *named]) if details.get("account_type") and named[1] else None
    moment = parse_iso_utc(details.get("timestamp"))
    if moment is None or details.get("timestamp_timezone") == "local-unknown":
        return None
    parts = [artifact_type, str(int(moment.timestamp()))]
    if artifact_type == "mobile-message":
        text = " ".join(str(details.get("message_text") or "").split())
        if not text:
            people = _person(details.get("counterpart") or details.get("sender") or details.get("recipient"))
            if not people:
                return None
            text = "\x00" + people
        parts.append(text)
    else:
        number = _person(details.get("phone_number"))
        if not number:
            return None
        duration = re.match(r"\d+", str(details.get("duration_seconds") or "0"))
        parts += [number, duration[0] if duration else ""]
    return _digest(parts)


def _digest(parts: Iterable[str]) -> bytes:
    return hashlib.blake2b("\x1f".join(parts).encode("utf-8", "replace"), digest_size=16).digest()


def _person(value: object) -> str:
    text = str(value or "").strip().lower()
    digits = re.sub(r"\D", "", text)
    return text if "@" in text or len(digits) < 7 else digits[-8:]


class DuplicateIndex:
    def __init__(self) -> None:
        self.rows: dict[bytes, tuple[str, str, object]] = {}
        self.exports: dict[bytes, tuple[str, int]] = {}
        self.unmatched_export_rows = 0
        self.export_files: list[str] = []
        self.marked_exports = 0

    def mark(self, artifact_type: str, details: dict[str, object]) -> bool:
        """Adds the duplicate fields to ``details``; True when an earlier *source* already holds the row."""
        if artifact_type not in TYPES or (key := row_key(artifact_type, details)) is None:
            return False
        export = self.exports.get(key)
        if export is not None:
            self.marked_exports += 1
            details["also_in_export"] = {"source_path": export[0], "source_index": export[1]}
            details["duplicate_note_ko"] = "같은 기록이 내보내기 표에도 있습니다. 두 행을 한 건으로 세어야 합니다."
        here = (str(details["source_path"]), str(details["source_table"]), details["source_row_id"])
        first = self.rows.setdefault(key, here)
        if first[0] == here[0]:
            return False
        details["is_duplicate"] = True
        details["duplicate_of"] = {"source_path": first[0], "source_table": first[1], "source_row_id": first[2]}
        details["duplicate_note_ko"] = "같은 기록이 다른 원본에도 있습니다. 두 행을 한 건으로 세어야 합니다."
        return True

    def add_exports(self, root: Path, files: Iterable[Path]) -> None:
        """Keys of the message and call rows of the vendor export tables that lie beside the originals."""
        files = list(files)
        roots = [item for item in detect_mobile_acquisition_roots(root, files) if item.kind not in _RAW_ROOTS]
        for path in files if roots else ():
            owner = root_for_path(path, roots) if path.suffix.lower() in MOBILE_EXPORT_SUFFIXES else None
            if owner is None:
                continue
            try:
                if path.stat().st_size > MAX_EXPORT_BYTES:
                    continue
                snapshot = _ExportSnapshot(path)
            except OSError:
                continue  # the export collector reports the file
            hint, times, matched, index = owner.relative_hint(path), ExportTimes(path, snapshot.rows), False, -1
            for table in snapshot.tables:
                table_hint = hint / table.name if table.name else hint
                for exported in table.rows:
                    index += 1
                    row = normalize_keys(exported)
                    artifact_type = detect_artifact_type(row, table_hint)
                    if artifact_type not in TYPES:
                        continue
                    matched = True
                    key = row_key(artifact_type, normalize_mobile_row(artifact_type, row, table_hint, times))
                    if key is None:
                        self.unmatched_export_rows += 1
                    else:
                        self.exports.setdefault(key, (str(path), index))
            if matched:
                self.export_files.append(str(path))
