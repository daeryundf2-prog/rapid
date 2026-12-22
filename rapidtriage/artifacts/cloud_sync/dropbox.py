"""Dropbox host.db and event decoding."""

from __future__ import annotations

import base64
import binascii
import re

from .values import decode_text


def dropbox_host_root(data: bytes) -> str | None:
    lines = [line.strip() for line in decode_text(data).splitlines() if line.strip()]
    for line in lines[1:3]:
        try:
            decoded = base64.b64decode(line, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if re.match(r"^(?:[A-Za-z]:\\|\\\\|/)", decoded):
            return decoded
    return None


def dropbox_operation(event: str, direction: str) -> str | None:
    text = f"{event} {direction}".lower()
    if "delete" in text or "remove" in text:
        return "delete"
    if "rename" in text or "move" in text:
        return "rename"
    if "share" in text:
        return "share"
    if "upload" in text:
        return "upload"
    if "download" in text:
        return "download"
    if event.lower() in ("add", "edit", "create", "modify") and direction:
        return "upload" if "up" in direction.lower() or direction.lower() in ("local", "out") else "download"
    return None
