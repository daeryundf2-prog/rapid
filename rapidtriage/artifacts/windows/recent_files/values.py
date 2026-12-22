"""Byte readers and text, GUID, FILETIME and path decoding for Shell Link and DestList fields."""

from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import uuid
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone

from ....core.filetime import filetime_to_iso_7
from .constants import LNK_CLSID

# Path scans stop at any control character (e.g. the 0x1A count prefix of the next StringData
# string), so two adjacent strings never fuse into one "D:\\exe\\\x1aD:\\..." target.
WINDOWS_PATH_RE = re.compile(
    rb"(?:[A-Za-z]:\\[^\x00-\x1f\x7f\"<>|]{2,}|\\\\[A-Za-z0-9_. -]+\\[^\x00-\x1f\x7f\"<>|]{2,})"
)
UTF16_WINDOWS_PATH_RE = re.compile(
    rb"(?:(?:[A-Za-z]\x00:\x00\\\x00)|(?:\\\x00\\\x00[A-Za-z0-9_. -]+(?:\x00[A-Za-z0-9_. -]+)*\x00\\\x00))(?:[^\x00-\x1f\x7f]\x00){2,}"
)


# RFC 9562 §6.10: a UUIDv1 node generated without a network card has the multicast bit (the
# least significant bit of the first octet) set, so it does not identify any adapter. A
# unicast node is still only an address candidate until it is matched to a seized device.
UUID_NODE_MAC_CANDIDATE = "unicast-mac-candidate"
UUID_NODE_RANDOM = "multicast-random-node-not-mac"
UUID_NODE_NOT_V1 = "not-uuid-v1"


def uuid_v1_node(raw: bytes) -> tuple[str, str]:
    """Raw UUIDv1 node (``aa:bb:..``) and its kind; ``("", not-uuid-v1)`` for other versions."""
    if len(raw) != 16:
        return "", ""
    value = uuid.UUID(bytes_le=raw)
    if value.version != 1:
        return "", UUID_NODE_NOT_V1
    node = value.node.to_bytes(6, "big")
    kind = UUID_NODE_RANDOM if node[0] & 0x01 else UUID_NODE_MAC_CANDIDATE
    return ":".join(f"{byte:02x}" for byte in node), kind


def uuid_v1_mac(raw: bytes) -> str:
    """UUIDv1 node as a MAC address candidate; ``""`` for non-v1 or multicast (random) nodes."""
    node, kind = uuid_v1_node(raw)
    return node if kind == UUID_NODE_MAC_CANDIDATE else ""


def uuid_v1_time(raw: bytes) -> str:
    """UUID v1 timestamp (100 ns since 1582-10-15) -> ISO-8601 UTC."""
    if len(raw) != 16:
        return ""
    value = uuid.UUID(bytes_le=raw)
    if value.version != 1:
        return ""
    # 1582-10-15 -> 1601-01-01 is 18 years + leap days = 5748192000000000 ticks.
    filetime = value.time - 5_748_192_000_000_000
    return windows_filetime_to_iso(filetime) if filetime > 0 else ""


def mapping_field(row: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``row[key]`` when it holds a mapping, else an empty dict."""
    value = row.get(key)
    return value if isinstance(value, Mapping) else {}


def recent_stable_sha256(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def decode_destlist_hostname(raw: bytes) -> tuple[str, str]:
    """NetBIOS name (16 bytes ANSI). Korean systems write cp949 (e.g. 진료실1)."""
    value = raw.split(b"\x00", 1)[0]
    if not value:
        return "", "empty"
    try:
        return value.decode("ascii"), "ascii"
    except UnicodeDecodeError:
        pass
    for encoding in LNK_ANSI_CODEPAGES:
        try:
            return value.decode(encoding), encoding
        except (UnicodeDecodeError, LookupError):
            continue
    return value.decode("cp1252", errors="replace"), "cp1252-replace"


def find_lnk_offsets(data: bytes) -> Iterable[int]:
    offset = 0
    while True:
        offset = data.find(b"\x4c\x00\x00\x00" + LNK_CLSID, offset)
        if offset < 0:
            return
        yield offset
        offset += 1


def extract_windows_paths(data: bytes) -> list[str]:
    paths = {decode_lnk_ansi(match.group(0)).rstrip("\\") for match in WINDOWS_PATH_RE.finditer(data)}
    for match in UTF16_WINDOWS_PATH_RE.finditer(data):
        text = decode_text(match.group(0), "utf-16le").rstrip("\x00\\")
        if len(text) >= 4:
            paths.add(text)
    return sorted(item for item in paths if item)


def read_c_string(data: bytes, offset: int, encoding: str) -> str:
    if offset <= 0 or offset >= len(data):
        return ""
    step = 2 if encoding == "utf-16le" else 1
    end = offset
    terminator = b"\x00\x00" if step == 2 else b"\x00"
    while end + step <= len(data):
        if data[end : end + step] == terminator:
            break
        end += step
    if encoding == "lnk-ansi":
        return decode_lnk_ansi(data[offset:end])
    return decode_text(data[offset:end], encoding)


def decode_lnk_ansi(data: bytes) -> str:
    # MS-SHLLINK ANSI strings use the *writer's* system codepage. The evidence
    # codepage is tried first (Korean cp949 for this tool's casework), then the
    # analysis host's ANSI codepage, then cp1252, so results do not depend on
    # the analyst workstation locale.
    raw = data.strip(b"\x00")
    try:
        return raw.decode("ascii").strip("\x00\r\n\t ")
    except UnicodeDecodeError:
        pass
    for encoding in (*LNK_ANSI_CODEPAGES, "mbcs" if os.name == "nt" else "cp1252"):
        try:
            return raw.decode(encoding).strip("\x00\r\n\t ")
        except (UnicodeDecodeError, LookupError):
            continue
    return decode_text(raw, "cp1252")


LNK_ANSI_CODEPAGES = ("cp949",)


def decode_text(data: bytes, encoding: str) -> str:
    return data.decode(encoding, errors="ignore").strip("\x00\r\n\t ")


def first_non_empty(*values: object) -> str:
    for value in values:
        text = str(value or "")
        if text:
            return text
    return ""


def flag_names(value: int, names: dict[int, str]) -> list[str]:
    return [name for flag, name in names.items() if value & flag]


def format_guid_le(data: bytes) -> str:
    if len(data) != 16:
        return ""
    first, second, third = struct.unpack_from("<IHH", data, 0)
    tail = data[8:]
    return f"{first:08x}-{second:04x}-{third:04x}-{tail[0]:02x}{tail[1]:02x}-{tail[2:].hex()}"


def filetime_100ns_fields(name: str, value: int) -> dict[str, object]:
    """``{name}_100ns`` (7-digit UTC text, ``""`` when unset) and ``{name}_filetime``
    (the raw ticks) of a FILETIME field whose ISO text stops at microseconds."""
    return {f"{name}_100ns": filetime_to_iso_7(value) or "", f"{name}_filetime": value}


def windows_filetime_to_iso(value: int) -> str:
    """FILETIME -> ISO-8601 UTC with integer arithmetic (no float, pre-1970 safe)."""
    if value <= 0:
        return ""
    try:
        return (FILETIME_EPOCH + timedelta(microseconds=value // 10)).isoformat()
    except OverflowError:
        return ""


FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def plausible_filetime_to_iso(value: int) -> str:
    timestamp = windows_filetime_to_iso(value)
    if not timestamp:
        return ""
    try:
        parsed = datetime.fromisoformat(timestamp)
    except ValueError:
        return ""
    if datetime(1990, 1, 1, tzinfo=timezone.utc) <= parsed <= datetime(2035, 1, 1, tzinfo=timezone.utc):
        return timestamp
    return ""


def read_u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0] if offset + 2 <= len(data) else 0


def read_u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0] if offset + 4 <= len(data) else 0


def read_u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0] if offset + 8 <= len(data) else 0


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
