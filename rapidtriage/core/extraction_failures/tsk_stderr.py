"""Failure rows parsed from the tsk_recover stderr log."""

from __future__ import annotations

import re
from pathlib import Path

from .stage_files import WINDOWS_MAX_PATH, windows_path_length

# --------------------------------------------------------------------------
# tsk_recover stderr
# --------------------------------------------------------------------------

_STDERR_TOKEN_RE = re.compile(
    r"Error Creating File \((?P<create>.*?)\)(?=Error |\r?\n|$)"
    r"|Error writing file:? (?P<write>[^\r\n]*?)(?=Error Creating File \(|\r?\n|$)"
    r"|Error extracting file from image \((?P<extract>[^\r\n]*)\)"
)
_STDERR_META_RE = re.compile(r"Meta:\s*(\d+)")
_STDERR_ADDR_RE = re.compile(r"\((\d+)\s*-\s*type:\s*(\d+)\s+id:\s*(\d+)")


def _relative_to_root(logged: str, extract_root: Path | str | None) -> str | None:
    if not extract_root:
        return None
    root = str(extract_root).replace("/", "\\").rstrip("\\")
    candidate = logged.replace("/", "\\")
    if candidate.lower().startswith(root.lower() + "\\"):
        # WHY: tsk_recover joins the output folder and the evidence path with a second separator.
        return candidate[len(root) + 1 :].replace("\\", "/").lstrip("/")
    return None


def parse_tsk_recover_stderr(text: str, *, extract_root: Path | str | None = None) -> list[dict[str, object]]:
    """Parse ``tsk_recover`` stderr into ``{path, reason, inode?}`` rows.

    The win32 build prints ``Error Creating File (...)`` without a newline and
    truncates the path at its ``MAX_PATH`` buffer, so logged paths are
    prefixes; ``Error extracting file from image`` lines carry the inode and
    follow the ``Error writing file`` line they explain.
    """
    rows: list[dict[str, object]] = []
    for match in _STDERR_TOKEN_RE.finditer(text):
        if match.group("create") is not None:
            logged = match.group("create")
            rows.append(_failure_row(logged, "create-failed", extract_root))
        elif match.group("write") is not None:
            logged = match.group("write").strip()
            rows.append(_failure_row(logged, "write-failed", extract_root))
        else:
            detail = match.group("extract") or ""
            inode, attr_type, attr_id = _stderr_inode(detail)
            previous = rows[-1] if rows else None
            if previous is not None and previous["reason"] == "write-failed" and previous.get("inode") is None:
                previous["inode"] = inode
                previous["attr_type"] = attr_type
                previous["attr_id"] = attr_id
                previous["detail"] = detail
                previous["deleted"] = "Status: Deleted" in detail
                continue
            rows.append(
                {
                    "path": None,
                    "relative_path": None,
                    "reason": "extract-failed",
                    "inode": inode,
                    "attr_type": attr_type,
                    "attr_id": attr_id,
                    "detail": detail,
                    "deleted": "Status: Deleted" in detail,
                }
            )
    return rows


def _failure_row(logged: str, reason: str, extract_root: Path | str | None) -> dict[str, object]:
    length = windows_path_length(logged)
    return {
        "path": logged,
        "relative_path": _relative_to_root(logged, extract_root),
        "reason": reason,
        "inode": None,
        "path_length": length,
        "path_truncated_at_max_path": length >= WINDOWS_MAX_PATH - 2,
    }


def _stderr_inode(detail: str) -> tuple[int | None, int | None, int | None]:
    address = _STDERR_ADDR_RE.search(detail)
    if address:
        return int(address.group(1)), int(address.group(2)), int(address.group(3))
    meta = _STDERR_META_RE.search(detail)
    if meta:
        return int(meta.group(1)), None, None
    return None, None, None
