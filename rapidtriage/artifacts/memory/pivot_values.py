"""Decoding, redaction and strength checks of the strings recovered from memory."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from collections.abc import Mapping, Sequence

from ..url_redaction import redact_url
from .constants import (
    BITLOCKER_RECOVERY_KEY_TEXT_RE,
    EMAIL_TEXT_RE,
    ENVIRONMENT_ANSI_RE,
    ENVIRONMENT_ASSIGNMENT_RE,
    MEMORY_DUMP_PIVOT_LIMIT,
    MEMORY_DUMP_TERM_LIMIT,
    MEMORY_URL_CONTEXT_CHARS,
    OID_PREFIXES,
    PRINTF_CONVERSION_RE,
    VERSION_CONTEXT_RE,
)


def command_line_indicators(command_line: str) -> list[str]:
    lowered = command_line.lower()
    indicators: list[str] = []
    indicator_terms = {
        "encoded-command": ("-enc", "-encodedcommand", "frombase64string"),
        "policy-bypass": ("bypass", "executionpolicy"),
        "download": ("downloadstring", "invoke-webrequest", "curl ", "wget "),
        "credential-access": ("mimikatz", "sekurlsa", "lsass", "procdump", "nanodump"),
        "shadow-copy-tamper": ("vssadmin delete shadows", "wmic shadowcopy delete"),
        "persistence": ("schtasks", "runonce", "startup"),
    }
    for name, terms in indicator_terms.items():
        if any(term in lowered for term in terms):
            indicators.append(name)
    return indicators


def add_memory_pivot(
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
    *,
    pivot_type: str,
    value: str,
    offset: int,
    evidence_strength: str,
    sensitive: bool,
    context_preview: str = "",
    classification: Mapping[str, object] | None = None,
) -> None:
    if pivots_full(pivots, pivot_type, value):
        return
    normalized_value = value.strip("\x00\r\n\t ")
    if not normalized_value:
        return
    key = (pivot_type, normalized_value.lower(), offset)
    if key in seen:
        return
    seen.add(key)
    pivot: dict[str, object] = {
        "type": pivot_type,
        "offset": offset,
        "evidence_strength": evidence_strength,
    }
    if pivot_type == "bitlocker-recovery-key":
        validation = validate_bitlocker_recovery_key(normalized_value)
        pivot["validation"] = validation
        if validation["status"] != "valid":
            pivot["evidence_strength"] = "candidate"
    if sensitive:
        pivot["value_redacted"] = redact_secret(normalized_value)
        pivot["value_sha256"] = compute_text_sha256(normalized_value)
    else:
        redacted_url = redact_url(normalized_value) if pivot_type == "url" else normalized_value
        if redacted_url != normalized_value:
            pivot.update({"value_sha256": compute_text_sha256(normalized_value), "url_tokens_redacted": True})
        pivot["value"] = decode_process_candidate_value(pivot_type, redacted_url)
    if context_preview:
        pivot["context_preview"] = context_preview
    if classification:
        pivot["classification"] = dict(classification)
    pivots.append(pivot)


def validate_bitlocker_recovery_key(value: str) -> dict[str, object]:
    groups = value.split("-")
    group_rows = []
    valid = len(groups) == 8
    for index, group in enumerate(groups, start=1):
        group_valid = bool(re.fullmatch(r"\d{6}", group))
        number = int(group) if group_valid else -1
        in_range = 0 <= number <= 720885
        divisible_by_11 = group_valid and number % 11 == 0
        row = {
            "index": index,
            "group_sha256": compute_text_sha256(group) if group_valid else "",
            "format_valid": group_valid,
            "in_range": in_range,
            "divisible_by_11": divisible_by_11,
            "status": "valid" if group_valid and in_range and divisible_by_11 else "invalid",
        }
        group_rows.append(row)
        if row["status"] != "valid":
            valid = False
    return {
        "status": "valid" if valid else "invalid",
        "format": "8x6-digit-groups",
        "valid_group_count": len([row for row in group_rows if row["status"] == "valid"]),
        "group_count": len(groups),
        "checks": group_rows,
        "rule": "Each 6-digit BitLocker recovery-password group must be in 000000-720885 and divisible by 11.",
    }


def decode_process_candidate_value(pivot_type: str, value: str) -> object:
    if pivot_type != "process-candidate":
        return value
    try:
        decoded = json.loads(value)
    except json.JSONDecodeError:
        return {"process_name": "", "command_line_preview": value}
    return decoded if isinstance(decoded, Mapping) else value


def printable_preview(value: str) -> str:
    cleaned = "".join(character if character.isprintable() else " " for character in value)
    redacted = BITLOCKER_RECOVERY_KEY_TEXT_RE.sub(lambda match: redact_secret(match.group(0)), cleaned)
    redacted = EMAIL_TEXT_RE.sub(lambda match: redact_secret(match.group(0)), redact_url(redacted))
    return " ".join(redacted.split())[:320]


def trim_indicator(value: bytes) -> bytes:
    for separator in (b"\x00", b'"', b"'", b"<", b">", b" "):
        if separator in value:
            value = value.split(separator, 1)[0]
    return value.rstrip(b".,);]")


def redact_secret(value: str) -> str:
    if len(value) <= 13:
        return "***"
    return f"{value[:6]}-***-{value[-6:]}"


def compute_text_sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogatepass")).hexdigest()


def is_printf_template(value: str) -> bool:
    """``http://%s/jk?c=%u`` style format strings are code constants, not visited URLs."""
    for match in PRINTF_CONVERSION_RE.finditer(value):
        following = value[match.start() + 1 : match.start() + 3]
        if not re.fullmatch(r"[0-9A-Fa-f]{2}", following):
            return True
    return False


def is_environment_block_value(text: str, index: int) -> bool:
    """True when ``index`` falls inside a ``NAME=value`` environment-block entry such as ``ComSpec=...``."""
    window = text[max(0, index - 300) : index]
    return bool(ENVIRONMENT_ASSIGNMENT_RE.search(window))


def first_non_environment_index(term: str, text: str, start: int, end: int) -> int:
    """First case-insensitive ``term`` index in ``text[start:end]`` outside an environment-block entry.

    The search runs on ``text`` itself (not ``text.lower()``, whose length can differ for some
    characters), so the returned index is valid for ``text`` and its byte offset.
    """
    for match in re.finditer(re.escape(term), text, re.IGNORECASE):
        if match.start() >= end:
            break
        if match.start() >= start and not is_environment_block_value(text, match.start()):
            return match.start()
    return -1


def decode_ansi_memory_text(raw: bytes) -> str:
    """ANSI memory strings: UTF-8, then the Korean ANSI code page (cp949), never latin-1 mojibake."""
    pieces: list[str] = []
    for segment in raw.split(b"\x00"):
        if not segment:
            pieces.append(" ")
            continue
        if len(segment) > 1 and (segment[0] < 0x20 or segment[0] >= 0x7F) and segment[1:].isascii():
            # A header byte before an ASCII string (``\x8cComSpec=``) must not pair with the
            # first letter into a cp949 double-byte character ("똂omSpec=").
            pieces.append(segment[1:].decode("ascii"))
            pieces.append(" ")
            continue
        for encoding in ("utf-8", "cp949"):
            try:
                pieces.append(segment.decode(encoding))
                break
            except UnicodeDecodeError:
                continue
        else:
            pieces.append(segment.decode("cp949", errors="replace").replace("\ufffd", " "))
        pieces.append(" ")
    return "".join(pieces)


def add_environment_pivot(
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
    name: str,
    value: str,
    offset: int,
    encoding: str,
) -> None:
    cleaned = value.strip()
    if not cleaned or not cleaned.isprintable():
        return
    key = ("environment-variable", f"{name.upper()}={cleaned}".lower(), -1)
    if key in seen:
        return
    seen.add(key)
    add_memory_pivot(
        pivots,
        seen,
        pivot_type="environment-variable",
        value=f"{name.upper()}={cleaned}",
        offset=offset,
        evidence_strength="context",
        sensitive=False,
    )
    if pivots and pivots[-1].get("type") == "environment-variable":
        pivots[-1]["encoding"] = encoding


def collect_environment_pivots(
    data: bytes,
    data_offset: int,
    pivots: list[dict[str, object]],
    seen: set[tuple[str, str, int]],
    owned: tuple[int, int],
) -> None:
    for match in ENVIRONMENT_ANSI_RE.finditer(data):
        if not owned[0] <= data_offset + match.start() < owned[1]:
            continue
        raw = match.group(2)
        for encoding in ("utf-8", "cp949"):
            try:
                value = raw.decode(encoding)
                break
            except UnicodeDecodeError:
                continue
        else:
            continue
        add_environment_pivot(pivots, seen, match.group(1).decode("ascii"), value, data_offset + match.start(), encoding)


def environment_variables_from_pivots(pivots: Sequence[Mapping[str, object]]) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    for pivot in pivots:
        if pivot.get("type") != "environment-variable":
            continue
        name, _sep, value = str(pivot.get("value") or "").partition("=")
        bucket = values.setdefault(name, [])
        if value not in bucket:
            bucket.append(value)
    return values


# Device-instance text (``PCI\\VEN_8086&DEV_0680``, ``vid&00020b05_pid&8502``,
# ``HID\\VID_046D&PID_C52B``): a dotted quad next to it is a driver/firmware
# version or ID fragment, not an address.
DEVICE_ID_CONTEXT_RE = re.compile(r"(?:\b|_|&)(?:vid|pid|ven|dev|subsys|rev)[_&][0-9a-f]{2,}", re.IGNORECASE)
DEVICE_ID_NEAR_CHARS = 16


def ipv4_indicator_strength(value: str, before: str, after: str, *, context: str = "", following: str = "") -> str:
    """'' to drop (OIDs, version strings, device-id neighbours), 'weak' for
    low-confidence quads, 'triage' for plausible addresses. ``context`` is the
    text before the match, ``following`` the text after it; a device-id token
    within ``DEVICE_ID_NEAR_CHARS`` characters (NULs ignored) drops the match."""
    if before and (before.isdigit() or before in ".vV"):
        return ""
    preceding_text = context.replace("\x00", "")[-DEVICE_ID_NEAR_CHARS:]
    following_text = following.replace("\x00", "")[:DEVICE_ID_NEAR_CHARS]
    near = f"{preceding_text} {following_text}"
    if DEVICE_ID_CONTEXT_RE.search(near):
        return ""
    if after[:1].isdigit() or (after[:1] == "." and after[1:2].isdigit()):
        return ""
    if not valid_ipv4(value) or any(value.startswith(prefix) for prefix in OID_PREFIXES):
        return ""
    if context and VERSION_CONTEXT_RE.search(context.replace("\x00", "")):
        return ""
    address = ipaddress.ip_address(value)
    if (
        address.is_unspecified
        or address.is_loopback
        or address.is_multicast
        or address.is_reserved
        or address.is_link_local
        or value.startswith("0.")
        or value == "255.255.255.255"
    ):
        return ""
    octets = [int(part) for part in value.split(".")]
    if octets[0] < 10 and 0 in octets[1:]:
        # major.minor.build.rev such as "2.25.0.24" / "2.0.0.0": a product/file version string.
        return ""
    return "triage"


def valid_ipv4(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.version == 4


def byte_context_preview(data: bytes, start: int, end: int) -> str:
    context_start = max(0, start - MEMORY_URL_CONTEXT_CHARS)
    context_end = min(len(data), end + MEMORY_URL_CONTEXT_CHARS)
    return printable_preview(decode_ansi_memory_text(data[context_start:context_end]))


def text_context_preview(text: str, start: int, end: int) -> str:
    context_start = max(0, start - MEMORY_URL_CONTEXT_CHARS)
    context_end = min(len(text), end + MEMORY_URL_CONTEXT_CHARS)
    return printable_preview(text[context_start:context_end])


def pivots_full(pivots: Sequence[Mapping[str, object]], pivot_type: str, value: str = "") -> bool:
    """Whether no more pivots of this type (for ``suspicious-string``: of this term) are kept."""
    if pivot_type == "suspicious-string":
        return sum(1 for pivot in pivots if pivot["type"] == pivot_type and pivot["value"] == value) >= MEMORY_DUMP_TERM_LIMIT
    return sum(1 for pivot in pivots if pivot["type"] == pivot_type) >= MEMORY_DUMP_PIVOT_LIMIT
