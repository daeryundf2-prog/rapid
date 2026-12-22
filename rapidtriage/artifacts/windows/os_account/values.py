"""Decode values of .reg exports and registry binaries: text, numbers, timestamps, SIDs."""

from __future__ import annotations

import datetime as dt
import math
import re

from ..._shared import parse_hex_bytes
from ..registry import filetime_to_iso_ticks
from ..registry_depth import decode_export_bytes

CIM_DATETIME = re.compile(r"[0-9]{14}\.[0-9*]{6}(?:([+-])([0-9]{3}|\*{3}))?")


def rid_decimal(rid_hex: str) -> int:
    if not rid_hex:
        return 0
    try:
        return int(rid_hex, 16)
    except ValueError:
        return 0


def registry_value_type_label(value: str) -> str:
    lowered = value.strip().lower()
    if lowered.startswith("hex(b):"):
        return "REG_QWORD"
    if lowered.startswith("hex(2):"):
        return "REG_EXPAND_SZ"
    if lowered.startswith("hex(7):"):
        return "REG_MULTI_SZ"
    if lowered.startswith("hex:"):
        return "REG_BINARY"
    if lowered.startswith("dword:"):
        return "REG_DWORD"
    if value.startswith('"') and value.endswith('"'):
        return "REG_SZ"
    return "unknown"


def byte_entropy(raw: bytes) -> float:
    if not raw:
        return 0.0
    entropy = 0.0
    for byte in set(raw):
        probability = raw.count(byte) / len(raw)
        entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def canonical_sid(value: str) -> str:
    if not re.fullmatch(r"S-1-[0-9]{1,15}(?:-[0-9]{1,10}){1,15}", value, re.IGNORECASE):
        return ""
    authority, *parts = map(int, value[4:].split("-"))
    return value.upper() if authority < 2**48 and all(part < 2**32 for part in parts) else ""


def split_sid_list(value: str) -> list[str]:
    tokens = re.split(r"[,;|\s]+", value)
    return sorted({sid for token in tokens if (sid := canonical_sid(token.removeprefix("*")))})


def split_name_list(value: str) -> list[str]:
    return sorted({item.strip() for item in re.split(r"[,;|]", value) if item.strip()})


def user_account_control_flags(value: int) -> list[str]:
    flags = {
        0x0002: "ACCOUNTDISABLE",
        0x0010: "LOCKOUT",
        0x0020: "PASSWD_NOTREQD",
        0x0200: "NORMAL_ACCOUNT",
        0x10000: "DONT_EXPIRE_PASSWORD",
        0x40000: "SMARTCARD_REQUIRED",
        0x80000: "TRUSTED_FOR_DELEGATION",
        0x100000: "NOT_DELEGATED",
        0x400000: "DONT_REQ_PREAUTH",
        0x800000: "PASSWORD_EXPIRED",
    }
    return [label for bit, label in flags.items() if value & bit]


def sam_account_flags(value: int) -> list[str]:
    """Names, as in userAccountControl, of the USER_ACCOUNT codes in the SAM F value ([MS-SAMR] 2.2.1.12)."""
    flags = {
        0x0001: "ACCOUNTDISABLE",
        0x0002: "HOMEDIR_REQUIRED",
        0x0004: "PASSWD_NOTREQD",
        0x0008: "TEMP_DUPLICATE_ACCOUNT",
        0x0010: "NORMAL_ACCOUNT",
        0x0020: "MNS_LOGON_ACCOUNT",
        0x0040: "INTERDOMAIN_TRUST_ACCOUNT",
        0x0080: "WORKSTATION_TRUST_ACCOUNT",
        0x0100: "SERVER_TRUST_ACCOUNT",
        0x0200: "DONT_EXPIRE_PASSWORD",
        0x0400: "LOCKOUT",
        0x0800: "ENCRYPTED_TEXT_PWD_ALLOWED",
        0x1000: "SMARTCARD_REQUIRED",
        0x2000: "TRUSTED_FOR_DELEGATION",
        0x4000: "NOT_DELEGATED",
        0x8000: "USE_DES_KEY_ONLY",
    }
    return [label for bit, label in flags.items() if value & bit]


def parse_reg_binary(value: str) -> bytes:
    text = value.strip()
    if ":" in text:
        text = text.split(":", 1)[1]
    return parse_hex_bytes(text)


def undecoded_value_reason(value: str) -> str:
    """Why a value literal of a ``.reg`` export has no decoded form, ``""`` when it has one."""
    if value.lower().startswith("hex"):
        octets = value.partition(":")[2].strip()
        if octets.endswith("\\"):
            return "hex-octets-cut-off"
        if octets.replace(",", "").strip() and not parse_hex_bytes(octets):
            return "damaged-hex-octets"
        return ""
    text = value.strip('"')
    return "cim-datetime-without-valid-utc-offset" if CIM_DATETIME.fullmatch(text) and not parse_timestamp_value(text) else ""


def extract_utf16le_strings(raw: bytes, *, min_chars: int, limit: int) -> list[str]:
    strings: list[str] = []
    current = bytearray()
    for index in range(0, len(raw) - 1, 2):
        code_unit = raw[index : index + 2]
        value = int.from_bytes(code_unit, "little", signed=False)
        if 32 <= value <= 0xD7FF or 0xE000 <= value <= 0xFFFD:
            current.extend(code_unit)
            continue
        if len(current) >= min_chars * 2:
            decoded = current.decode("utf-16le", errors="ignore").strip("\x00\r\n\t ")
            if decoded and decoded not in strings:
                strings.append(decoded)
                if len(strings) >= limit:
                    return strings
        current.clear()
    if len(current) >= min_chars * 2:
        decoded = current.decode("utf-16le", errors="ignore").strip("\x00\r\n\t ")
        if decoded and decoded not in strings:
            strings.append(decoded)
    return strings[:limit]


def decode_reg_export(raw: bytes) -> str:
    return decode_export_bytes(raw)


def parse_timestamp_value(value: str) -> str:
    text = value.strip().strip('"')
    if not text:
        return ""
    if re.match(r"^\d{4}-\d\d-\d\d[T ]", text):
        return text.replace("Z", "+00:00")
    wmi_match = re.match(r"^(\d{14})\.", text)
    if wmi_match:
        try:
            parsed = dt.datetime.strptime(wmi_match.group(1), "%Y%m%d%H%M%S")
            # WHY: CIM_DATETIME ends in the minutes that local time is ahead of UTC; without them (or with "***") the
            # moment is unknown.
            zone = CIM_DATETIME.fullmatch(text)
            if zone is None or zone[2] in (None, "***"):
                return ""
            parsed -= dt.timedelta(minutes=int(zone[1] + zone[2]))
        except (ValueError, OverflowError):
            return ""
        return parsed.replace(tzinfo=dt.timezone.utc).isoformat()
    if text.lower().startswith("hex(b):"):
        raw = parse_hex_bytes(text[7:])
        if len(raw) >= 8:
            return filetime_to_iso_ticks(int.from_bytes(raw[:8], "little", signed=False))
    if text.lower().startswith(("hex:", "hex(3):")):
        # WHY: ShutdownTime is a REG_BINARY holding one 8-byte FILETIME ([MS-DTYP] 2.3.3); other lengths are other data.
        raw = parse_reg_binary(text)
        return filetime_to_iso_ticks(int.from_bytes(raw, "little")) if len(raw) == 8 else ""
    number = parse_int(text)
    if number is None:
        return ""
    if number > 10_000_000_000_000_000:
        return filetime_to_iso_ticks(number)
    if number > 1_000_000_000:
        try:
            return dt.datetime.fromtimestamp(number, tz=dt.timezone.utc).isoformat()
        except (OSError, OverflowError, ValueError):
            return ""
    return ""


def parse_int(value: str) -> int | None:
    text = value.strip().strip('"')
    if text.lower().startswith("dword:"):
        text = text.split(":", 1)[1]
        base = 16
    elif text.lower().startswith("0x"):
        base = 16
    else:
        base = 10
    try:
        return int(text, base)
    except ValueError:
        return None


def decode_reg_expand_sz(value: str, encoding: str = "utf-16le") -> str:
    raw = parse_hex_bytes(value)
    return raw.decode(encoding, errors="ignore").rstrip("\x00") if raw else value


def decode_sid(raw: bytes) -> str:
    if len(raw) < 8:
        return ""
    count = raw[1]
    if len(raw) < 8 + 4 * count:
        return ""
    authority = int.from_bytes(raw[2:8], "big")
    parts = [str(int.from_bytes(raw[8 + 4 * index : 12 + 4 * index], "little")) for index in range(count)]
    return "-".join(["S", str(raw[0]), str(authority), *parts])


def decode_sid_list(raw: bytes, count: int) -> list[str]:
    sids: list[str] = []
    cursor = 0
    for _ in range(count):
        if cursor + 8 > len(raw):
            break
        size = 8 + 4 * raw[cursor + 1]
        sid = decode_sid(raw[cursor : cursor + size])
        if not sid:
            break
        sids.append(sid)
        cursor += size
    return sids
