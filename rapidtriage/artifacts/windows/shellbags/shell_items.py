"""Decode shell item lists (PIDLs) into names, paths and embedded times."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Sequence

SHELL_ITEM_BEEF0004 = b"\x04\x00\xef\xbe"
SHELL_ITEM_KNOWN_GUIDS = {
    "20d04fe0-3aea-1069-a2d8-08002b30309d": "My Computer",
    "59031a47-3f72-44a7-89c5-5595fe6b30ee": "Users",
    "031e4825-7b94-4dc3-b131-e946b44c8dd5": "Libraries",
    "f02c1a0d-be21-4350-88b0-7367fc96ef3c": "Network",
    "208d2c60-3aea-1069-a2d7-08002b30309d": "My Network Places",
    "679f85cb-0220-4080-b29b-5540cc05aab6": "Quick Access",
    "21ec2020-3aea-1069-a2dd-08002b30309d": "Control Panel",
    "26ee0668-a00a-44d7-9371-beb064c98683": "Control Panel",
    "2227a280-3aea-1069-a2de-08002b30309d": "Printers",
    "645ff040-5081-101b-9f08-00aa002f954e": "Recycle Bin",
    "450d8fba-ad25-11d0-98a8-0800361b1103": "My Documents",
    "b4bfcc3a-db2c-424c-b029-7fe99a87c641": "Desktop",
    "fdd39ad0-238f-46af-adb4-6c85480369c7": "Documents",
    "d3162b92-9365-467a-956b-92703aca08af": "Documents",
    "33e28130-4e1e-4676-835a-98395c3bc3bb": "Pictures",
    "24ad3ad4-a569-4530-98e1-ab02f9417aa8": "Pictures",
    "4bd8d571-6d19-48d3-be97-422220080e43": "Music",
    "3dfdf296-dbec-4fb4-81d1-6a3438bcf4de": "Music",
    "18989b1d-99b5-455b-841c-ab7c74e4ddfc": "Videos",
    "f86fa3ab-70d2-4fc7-9c99-fcbf05467f3a": "Videos",
    "374de290-123f-4565-9164-39c4925e467b": "Downloads",
    "088e3905-0323-4b02-9826-5d99428e115f": "Downloads",
    "0762d272-c50a-4bb0-a382-697dcd729b80": "Users",
    "1ac14e77-02e7-4e5d-b744-2eb1ae5198b7": "System32",
    "f38bf404-1d43-42f2-9305-67de0b28fc23": "Windows",
    "905e63b6-c1bf-494e-b29c-65b732d3d21a": "Program Files",
    "7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e": "Program Files (x86)",
    "6d809377-6af0-444b-8957-a3773f02200e": "Program Files",
    "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97": "ProgramData",
    "a39193cc-55b8-4244-aa44-e9bc5db04762": "ProgramData",
    "b6ebfb86-6907-413c-9af7-4fc2abf07cc5": "Public",
    "9339a431-9b4a-432e-a46b-95d20c17ea11": "Common AppData",
    "5e6c858f-0e22-4760-9afe-ea3317b67173": "User Profile",
    "a8cdff1c-4878-43be-b5fd-f8091c1c60d0": "Documents",
    "e88865ea-0e1c-4e20-9aa6-edcd0212c87c": "Gallery",
    "f874310e-b6b7-47dc-bc84-b9e6b38f5903": "Home",
    "018d5c66-4533-4307-9b53-224de2ed1fe6": "OneDrive",
    "a0953c92-50dc-43bf-be83-3742fed03c9c": "Videos",
    "7b0db17d-9cd2-4a93-9733-46cc89022e7c": "Documents Library",
    "2112ab0a-c86a-4ffe-a368-0de96e47012e": "Music Library",
    "a990ae9f-a03b-4e80-94bc-9912d7504104": "Pictures Library",
    "491e922f-5643-4af4-a7eb-4e7a138d8174": "Videos Library",
    "3080f90d-d7ad-11d9-bd98-0000947b0257": "Desktop",
    "35786d3c-b075-49b9-88dd-029876e11c01": "Portable Devices",
    "9113a02d-00a3-46b9-bc5f-9c04daddd5d7": "Device Center",
    "871c5380-42a0-1069-a2ea-08002b30309d": "Internet Explorer",
    "e17d4fc0-5564-11d1-83f2-00a0c90dc849": "Search Results",
    "9343812e-1c37-4a49-a12e-4b2d810d956b": "Search Home",
    "04731b67-d933-450a-90e6-4acd2e9408fe": "Search Folder",
    "1cf1260c-4dd0-4ebb-811f-33c572699fde": "Music",
    "3add1653-eb32-4cb0-bbd7-dfa0abb5acca": "Pictures",
    "a0c69a99-21c8-4671-8703-7934162fcf1d": "Music",
    "b3690e58-e961-423b-b687-386ebfd83239": "Pictures",
    "f3364ba0-65b9-11ce-a9ba-00aa004ae837": "Shell File System Folder",
}


def shell_item_guid_name(raw: bytes) -> tuple[str, str]:
    import uuid

    if len(raw) < 16:
        return "", ""
    try:
        guid = str(uuid.UUID(bytes_le=bytes(raw[:16]))).lower()
    except ValueError:
        return "", ""
    return guid, SHELL_ITEM_KNOWN_GUIDS.get(guid, "")


def shell_item_ansi(raw: bytes) -> str:
    end = raw.find(b"\x00")
    if end >= 0:
        raw = raw[:end]
    if not raw:
        return ""
    try:
        return raw.decode("cp949")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def shell_item_utf16(raw: bytes) -> str:
    cursor = 0
    while cursor + 1 < len(raw):
        if raw[cursor] == 0 and raw[cursor + 1] == 0:
            break
        cursor += 2
    return raw[:cursor].decode("utf-16-le", errors="replace")


def shell_item_uri(item: bytes) -> tuple[str, str]:
    """URI of a 0x61 item, or the FTP host of its data block when the URI is not stored, and which of them it is."""
    if len(item) < 6:
        return "", "unresolved"
    read = shell_item_utf16 if item[3] & 0x80 else shell_item_ansi
    data_end = 6 + int.from_bytes(item[4:6], "little")
    extension = item.find(b"\x14\x00\xef\xbe", data_end)
    uri = read(item[data_end : max(data_end, extension - 4)] if extension >= 0 else item[data_end:])
    if uri:
        return uri, "uri-string"
    # WHY: libfwsi "URI shell item": 36 bytes of times and unknown fields precede the sized host, user and password.
    data = item[6:data_end]
    host_end = 40 + int.from_bytes(data[36:40], "little")
    host = read(data[40:host_end]) if data_end <= len(item) and host_end <= len(data) else ""
    return (host, "uri-host") if host else ("", "unresolved")


def shell_item_dos_datetime(date_value: int, time_value: int) -> str:
    """FAT date/time from a shell item; Explorer stores these in UTC."""
    if not date_value:
        return ""
    try:
        moment = dt.datetime(
            1980 + (date_value >> 9),
            (date_value >> 5) & 0x0F,
            date_value & 0x1F,
            time_value >> 11,
            (time_value >> 5) & 0x3F,
            (time_value & 0x1F) * 2,
            tzinfo=dt.timezone.utc,
        )
    except ValueError:
        return ""
    return moment.isoformat()


def shell_item_longest_utf16(raw: bytes, *, min_chars: int = 2) -> str:
    best = ""
    for alignment in (0, 1):
        run: list[str] = []
        for index in range(alignment, len(raw) - 1, 2):
            code = raw[index] | (raw[index + 1] << 8)
            if 0x20 <= code < 0xD800 or 0xE000 <= code < 0xFFFE:
                run.append(chr(code))
                continue
            if len(run) >= min_chars and len(run) > len(best):
                best = "".join(run)
            run = []
        if len(run) >= min_chars and len(run) > len(best):
            best = "".join(run)
    return best.strip()


def split_shell_item_list(blob: bytes, *, limit: int = 4096) -> list[bytes]:
    items: list[bytes] = []
    cursor = 0
    while cursor + 2 <= len(blob) and len(items) < limit:
        size = int.from_bytes(blob[cursor : cursor + 2], "little")
        if size == 0:
            break
        if size < 3 or cursor + size > len(blob):
            items.append(blob[cursor:])
            break
        items.append(blob[cursor : cursor + size])
        cursor += size
    return items


def decode_beef0004_block(item: bytes) -> dict[str, object]:
    index = item.find(SHELL_ITEM_BEEF0004)
    if index < 4:
        return {}
    # WHY: format: each extension block declares its size; the bytes behind it belong to the next one.
    block = item[index - 4 : index - 4 + int.from_bytes(item[index - 4 : index - 2], "little")]
    if len(block) < 0x14:
        return {}
    version = int.from_bytes(block[2:4], "little")
    result: dict[str, object] = {
        "extension_version": version,
        "created_at": shell_item_dos_datetime(
            int.from_bytes(block[8:10], "little"), int.from_bytes(block[10:12], "little")
        ),
        "accessed_at": shell_item_dos_datetime(
            int.from_bytes(block[12:14], "little"), int.from_bytes(block[14:16], "little")
        ),
    }
    if version >= 7 and len(block) >= 0x1C:
        reference = int.from_bytes(block[0x14:0x1C], "little")
        # WHY: only NTFS numbers its records from sequence 1; FAT/exFAT folders and virtual folders store 0 there.
        if reference >> 48:
            result["mft_entry"] = reference & 0xFFFFFFFFFFFF
            result["mft_sequence"] = reference >> 48
    if version >= 9:
        name_offset = 0x2E
    elif version >= 8:
        name_offset = 0x2A
    elif version >= 7:
        name_offset = 0x26
    elif version >= 3:
        name_offset = 0x14
    else:
        name_offset = 0
    if name_offset and name_offset < len(block):
        long_name = shell_item_utf16(block[name_offset:])
        if long_name:
            result["long_name"] = long_name
    return result


def decode_shell_item_entry(item: bytes) -> dict[str, object]:
    """Decode one SHITEMID into kind/name/times; never raises.

    ``item_truncated``: the bytes end before the size the item declares; ``name_truncated``: its name may go on there."""
    if len(item) < 3:
        return {"item_kind": "truncated", "name": "", "item_type": 0, "decode_method": "truncated"}
    result = _decode_shell_item(item)
    if int.from_bytes(item[:2], "little") > len(item):
        result["item_truncated"] = True
        result["name_truncated"] = not _name_ends_in(item, str(result["name"]), str(result["decode_method"]))
    return result


def _name_ends_in(item: bytes, name: str, method: str) -> bool:
    if method in _FIXED_NAME_METHODS:
        return True
    return any(
        name.encode(encoding, "replace") + end in item for encoding, end in (("utf-16-le", b"\0\0"), ("cp949", b"\0"), ("cp1252", b"\0"))
    )


def _decode_shell_item(item: bytes) -> dict[str, object]:
    item_type = item[2]
    result: dict[str, object] = {"item_type": item_type, "item_type_hex": f"0x{item_type:02x}", "size": len(item)}
    signature = item[6:10] if len(item) >= 10 else b""
    if item_type == 0x1F and signature == b"\xd5\xdf\xa3\x23":
        name, method, embedded = shell_item_users_property_view_name(item)
        result.update(item_kind="users-property-view", decode_method=method if name else "unresolved")
        result["name"] = name or "<사용자 속성 보기>"
        if embedded:
            result["embedded_path"] = embedded
        return result
    if item_type == 0x01 and len(item) >= 12 and item[4:8] == b"\x84\x21\xde\x39":
        category = int.from_bytes(item[8:12], "little")
        result.update(
            item_kind="control-panel-category",
            category_id=category,
            name=CONTROL_PANEL_CATEGORIES.get(category, f"<제어판 범주 {category}>"),
            decode_method="control-panel-category",
        )
        return result
    if item_type == 0x1F and len(item) > 20:
        drive = re.search(rb"\x2f([A-Za-z]):\\", item)
        guid, known = shell_item_guid_name(item[4:20])
        if drive and not known:
            # Root item wrapping a drive (removable/portable volume): name the volume.
            letter = drive.group(1).decode("ascii").upper()
            result.update(item_kind="volume", name=f"{letter}:\\", decode_method="root-embedded-drive", guid=guid)
            return result
    if item_type == 0x1F:
        guid, known = shell_item_guid_name(item[4:20])
        result.update(item_kind="root", guid=guid, sort_index=item[3] if len(item) > 3 else 0)
        result["name"] = known or (f"{{{guid}}}" if guid else "<root>")
        result["decode_method"] = "known-folder-guid" if known else "guid"
        return result
    if 0x20 <= item_type <= 0x2F:
        text = shell_item_ansi(item[3:]) if len(item) > 3 else ""
        # WHY: format: a volume item without a name has a sort number and a GUID here, and the GUID of Desktop starts with ":".
        if item[3:4].isalpha() and text[1:2] == ":":
            result.update(item_kind="volume", name=text.rstrip("\\") + "\\", decode_method="drive-letter")
            return result
        guid, known = shell_item_guid_name(item[4:20]) if len(item) >= 20 else ("", "")
        result.update(item_kind="volume", guid=guid, decode_method="volume-guid" if guid else "unresolved")
        result["name"] = known or (f"{{{guid}}}" if guid else "<volume>")
        return result
    if 0x30 <= item_type <= 0x3F or item_type == 0xB1:
        return decode_shell_file_entry(item, result)
    if 0x40 <= item_type <= 0x4F or item_type == 0xC3:
        # WHY: libfwsi "Network location shell item": offset 3 is unknown, the flags are at 4, the location at 5.
        flags = item[4] if len(item) > 4 else 0
        name = shell_item_ansi(item[5:]) if len(item) > 5 else ""
        result.update(item_kind="network", name=name or "<네트워크>", network_flags=flags, decode_method="network-ansi")
        if name.startswith("\\\\"):
            result["network_path"] = name
        return result
    if item_type == 0x71:
        guid, known = shell_item_guid_name(item[14:30]) if len(item) >= 30 else ("", "")
        if not guid:
            guid, known = shell_item_guid_name(item[4:20])
        result.update(item_kind="control-panel", guid=guid, decode_method="control-panel-guid")
        result["name"] = known or (f"{{{guid}}}" if guid else "<제어판>")
        return result
    if item_type == 0x61:
        name, method = shell_item_uri(item)
        result.update(item_kind="uri", name=name or "<URI>", decode_method=method)
        return result
    if item_type == 0x74 or signature == b"CFSF" or item[4:8] == b"CFSF":
        result.update(item_kind="delegate")
        block = decode_beef0004_block(item)
        if block:
            result.update(block)
        inner_name = ""
        if signature == b"CFSF" and len(item) >= 24:
            # WHY: libfwsi "Delegate folder": from offset 10 on it is a file entry with size, FAT time and attributes.
            inner = decode_shell_file_entry(item[10:], {"item_type": item[12]})
            result.update({key: inner[key] for key in ("file_size", "file_attributes", "modified_at", "short_name")})
            inner_name = str(inner["short_name"])
        name = str(block.get("long_name") or "") if block else ""
        method = "delegate-beef0004"
        if not name:
            name = inner_name or (shell_item_ansi(item[0x18:]) if len(item) > 0x18 else "")
            method = "delegate-unicode" if inner_name and item[12] & 0x04 else "delegate-ansi"
        result["name"] = name or "<위임 항목>"
        result["decode_method"] = method
        return result
    block = decode_beef0004_block(item)
    if block.get("long_name"):
        result.update(block)
        result.update(item_kind="other", name=str(block["long_name"]), decode_method="beef0004")
        return result
    name = shell_item_property_store_name(item)
    if not name:
        fallback = shell_item_longest_utf16(item[3:], min_chars=3)
        name = fallback if is_plausible_shell_text(fallback) else ""
    result.update(
        item_kind="other",
        name=name or f"<셸 항목 0x{item_type:02x}>",
        decode_method="utf16-scan" if name else "unsupported-type",
    )
    return result


def decode_shell_file_entry(item: bytes, result: dict[str, object]) -> dict[str, object]:
    item_type = int(result.get("item_type") or 0)
    is_directory = bool(item_type & 0x01)
    unicode_name = bool(item_type & 0x04)
    file_size = int.from_bytes(item[4:8], "little") if len(item) >= 8 else 0
    modified = (
        shell_item_dos_datetime(int.from_bytes(item[8:10], "little"), int.from_bytes(item[10:12], "little"))
        if len(item) >= 12
        else ""
    )
    attributes = int.from_bytes(item[12:14], "little") if len(item) >= 14 else 0
    short_name = shell_item_utf16(item[14:]) if unicode_name else shell_item_ansi(item[14:])
    block = decode_beef0004_block(item)
    long_name = str(block.get("long_name") or "")
    result.update(
        item_kind="directory" if is_directory or attributes & 0x10 else "file",
        short_name=short_name,
        long_name=long_name,
        name=long_name or short_name or f"<파일 항목 0x{item_type:02x}>",
        file_size=file_size,
        file_attributes=attributes,
        modified_at=modified,
        decode_method="beef0004-long-name" if long_name else ("short-name" if short_name else "unresolved"),
    )
    for key in ("created_at", "accessed_at", "mft_entry", "mft_sequence", "extension_version"):
        if key in block:
            result[key] = block[key]
    return result


_FIXED_NAME_METHODS = frozenset(
    {"control-panel-category", "control-panel-guid", "drive-letter", "guid", "known-folder-guid", "root-embedded-drive", "volume-guid"}
)
SHELL_PROPERTY_FMTID_ITEM = "b725f130-47ef-101a-a5f1-02608c9eebac"
SHELL_PROPERTY_FMTID_NAMED = "d5cdd505-2e9c-101b-9397-08002b2cf9ae"
SHELL_PROPERTY_JUNK_STRINGS = {"autolist", "item", "items"}
CONTROL_PANEL_CATEGORIES = {
    0: "모든 제어판 항목",
    1: "모양 및 개인 설정",
    2: "하드웨어 및 소리",
    3: "네트워크 및 인터넷",
    4: "소리, 음성 및 오디오 장치",
    5: "시스템 및 보안",
    6: "시계, 언어 및 국가별 옵션",
    7: "접근성",
    8: "프로그램",
    9: "사용자 계정",
    10: "보안 센터",
    11: "모바일 PC",
}


def shell_item_property_strings(item: bytes) -> list[tuple[str, int, str]]:
    """(fmtid, property id, text) for every VT_LPWSTR in embedded 1SPS stores."""
    found: list[tuple[str, int, str]] = []
    cursor = item.find(b"1SPS")
    while cursor >= 4:
        storage_size = int.from_bytes(item[cursor - 4 : cursor], "little")
        end = min(len(item), cursor - 4 + storage_size) if storage_size else len(item)
        fmtid, _known = shell_item_guid_name(item[cursor + 4 : cursor + 20])
        entry = cursor + 20
        while fmtid != SHELL_PROPERTY_FMTID_NAMED and entry + 13 <= end:
            value_size = int.from_bytes(item[entry : entry + 4], "little")
            if value_size < 13 or entry + value_size > end:
                break
            property_id = int.from_bytes(item[entry + 4 : entry + 8], "little")
            payload = entry + 9
            value_type = int.from_bytes(item[payload : payload + 2], "little")
            if value_type == 0x1F and payload + 8 <= entry + value_size:
                text = shell_item_utf16(item[payload + 8 : entry + value_size]).strip()
                if text:
                    found.append((fmtid, property_id, text))
            entry += value_size
        cursor = item.find(b"1SPS", cursor + 4)
    return found


def shell_item_property_store_name(item: bytes) -> str:
    """System.ItemNameDisplay ({B725F130-...},10) from embedded property stores, if any."""
    for fmtid, property_id, text in shell_item_property_strings(item):
        if fmtid == SHELL_PROPERTY_FMTID_ITEM and property_id == 10:
            return text
    return ""


def is_plausible_shell_text(text: str) -> bool:
    if not text or text.casefold() in SHELL_PROPERTY_JUNK_STRINGS:
        return False
    lowered = text.casefold()
    if lowered.startswith(("prop", "autolist")):
        return False
    good = sum(
        1
        for char in text
        if 0x20 <= ord(char) < 0x7F or 0xAC00 <= ord(char) <= 0xD7A3 or 0x3131 <= ord(char) <= 0x318E
    )
    return good / len(text) >= 0.9


def shell_item_embedded_path(item: bytes) -> str:
    """Path of an IDList embedded in a users-property-view item (e.g. a UNC share)."""
    cursor = item.find(b"\x14\x00\x1f", 8)
    while cursor >= 0:
        chain = split_shell_item_list(item[cursor:])
        if chain and all(len(part) >= 3 for part in chain):
            names = [str(decode_shell_item_entry(part).get("name") or "") for part in chain]
            path = join_shell_path(names)
            if path:
                return path
        cursor = item.find(b"\x14\x00\x1f", cursor + 1)
    return ""


def shell_item_users_property_view_name(item: bytes) -> tuple[str, str, str]:
    display = shell_item_property_store_name(item)
    if display:
        return display, "property-store-item-name", shell_item_embedded_path(item)
    candidates = []
    for alignment in (0, 1):
        run: list[str] = []
        for index in range(alignment, len(item) - 1, 2):
            code = item[index] | (item[index + 1] << 8)
            if 0x20 <= code < 0xD800 or 0xE000 <= code < 0xFFFE:
                run.append(chr(code))
                continue
            if len(run) >= 3:
                candidates.append("".join(run).strip())
            run = []
    candidates = [text for text in candidates if is_plausible_shell_text(text)]
    embedded = shell_item_embedded_path(item)
    if candidates:
        return max(candidates, key=len), "utf16-display-string", embedded
    return embedded, "embedded-idlist", embedded


def decode_shell_item_list(blob: bytes) -> tuple[str, list[dict[str, object]]]:
    """Decode an IDList (PIDL) into a joined path plus per-item decodes."""
    items = [decode_shell_item_entry(item) for item in split_shell_item_list(blob)]
    return join_shell_path([str(item.get("name") or "") for item in items]), items


def join_shell_path(names: Sequence[str]) -> str:
    path = ""
    for name in names:
        if not name:
            continue
        if name.startswith("\\\\") or not path:
            path = name
        elif path.endswith("\\"):
            path += name
        else:
            path += "\\" + name
    return path
