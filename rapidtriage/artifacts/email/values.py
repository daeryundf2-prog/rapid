"""Header, text and digest readers shared by the mail records."""

from __future__ import annotations

import re
from collections.abc import Mapping
from email.message import EmailMessage

from .._markup import strip_html_tags
from .constants import MAX_CONTAINER_CANDIDATES


def bounded_strings(blob: bytes) -> list[str]:
    ascii_strings = [item.decode("latin-1", errors="ignore") for item in re.findall(rb"[\x20-\x7e]{6,240}", blob)]
    utf16_strings = [
        item.decode("utf-16le", errors="ignore")
        for item in re.findall(rb"(?:[\x20-\x7e]\x00){6,240}", blob)
    ]
    seen: set[str] = set()
    result: list[str] = []
    for item in [*ascii_strings, *utf16_strings]:
        text = " ".join(item.split())
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


def strip_html(value: str) -> str:
    return strip_html_tags(value)


def header_value(message: EmailMessage, name: str) -> str:
    value = message.get(name)
    return str(value or "")


def decode_bytes(value: bytes) -> str:
    for encoding in ("utf-8", "utf-16le", "latin-1"):
        try:
            return value.decode(encoding, errors="ignore").strip()
        except UnicodeDecodeError:
            continue
    return ""


def email_risk_flags(subject: str, body: str, attachments: list[dict[str, object]]) -> list[str]:
    lowered = f"{subject} {body}".lower()
    flags: list[str] = []
    if any(token in lowered for token in ("password", "otp", "invoice", "wire", "payment", "credential")):
        flags.append("sensitive-email-content")
    if attachments:
        flags.append("email-attachments")
    return flags


def container_limitations(source_format: str, found_counts: Mapping[str, int]) -> list[str]:
    """What the row of a PST, OST or MSG file that could not be decoded leaves unread."""
    cuts = [
        f"Only {MAX_CONTAINER_CANDIDATES:,} of the {count:,} {kind} candidates found are listed."
        for kind, count in found_counts.items()
        if count > MAX_CONTAINER_CANDIDATES
    ]
    return [
        f"The messages of this {source_format.upper()} file could not be read; the row holds only strings found in its first bytes.",
        "Repair a copy of the file, or open it in Outlook and export the mail, before relying on its content.",
        *cuts,
    ]
