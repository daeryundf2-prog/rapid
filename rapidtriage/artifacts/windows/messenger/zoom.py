"""Read the meeting chat text files that Zoom saves."""

from __future__ import annotations

import datetime as dt
import re

_ZOOM_FOLDER_START = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[ _](\d{2})\.(\d{2})\.(\d{2}))?")
# Newer "From A to B:" header first; a colon inside the sender part means the older "From A : body" line.
_ZOOM_NEW = re.compile(r"^(\d{1,2}:\d{2}:\d{2})\s+From\s+([^:]+?)\s+[Tt]o\s+([^:]+?)\s*:\s*(.*)$")
_ZOOM_OLD = re.compile(r"^(\d{1,2}:\d{2}:\d{2})\s+From\s+(.+?)\s*:\s?(.*)$")


def _zoom_folder_start(name: str) -> tuple[dt.date | None, int | None]:
    """Meeting date and start time (seconds of the day) from a ``YYYY-MM-DD HH.MM.SS Topic`` folder name."""
    match = _ZOOM_FOLDER_START.match(name)
    if not match:
        return None, None
    try:
        day = dt.date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        return None, None
    if match.group(4) is None:
        return day, None
    return day, int(match.group(4)) * 3600 + int(match.group(5)) * 60 + int(match.group(6))


def parse_zoom_chat_log(text: str, *, max_messages: int = 20_000) -> list[dict[str, object]]:
    """Zoom saved meeting chat: ``HH:MM:SS From A to B:`` + tab-indented body lines, or the older ``HH:MM:SS From A : body``.

    ``text`` is the file decoded with ``errors="surrogateescape"``, so every ``offset`` is the byte offset of the line in the file.
    """
    messages: list[dict[str, object]] = []
    offset = 0
    current: dict[str, object] | None = None
    for line_number, line in enumerate(text.splitlines(keepends=True), start=1):
        raw = line.encode("utf-8", "surrogateescape")
        stripped = raw.decode("utf-8-sig" if line_number == 1 else "utf-8", errors="replace").rstrip("\r\n")
        # WHY: indentation marks the body in the saved chat format, even when it quotes a complete timestamp and sender.
        match = _ZOOM_NEW.match(stripped)
        if match:
            current = {"time": match.group(1).zfill(8), "sender": match.group(2).strip(), "recipient": match.group(3).strip(),
                       "text": match.group(4).strip(), "line": line_number, "offset": offset}
            messages.append(current)
        else:
            old = _ZOOM_OLD.match(stripped)
            if old:
                current = {"time": old.group(1).zfill(8), "sender": old.group(2).strip(), "recipient": "",
                           "text": old.group(3).strip(), "line": line_number, "offset": offset}
                messages.append(current)
            elif current is not None and stripped[:1] in ("\t", " ") and stripped.strip():
                current["text"] = (str(current["text"]) + "\n" + stripped.strip()).strip()
        offset += len(raw)
        if len(messages) >= max_messages:
            break
    return [message for message in messages if str(message["text"]).strip()]
