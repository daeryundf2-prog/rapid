"""Records of a macOS ``.fseventsd`` log (libyal dtformats, "MacOS File System Events Disk Log Stream format")."""

from __future__ import annotations

import gzip
import io
import struct
from collections import Counter

from ._shared import unpacked_prefix

PAGE_HEADER = struct.Struct("<4s4xI")
# WHY: record format after the path: event identifier and flags; version 2 (macOS 10.13) adds the node identifier and
# version 3 (macOS 14) a 4-byte value whose meaning is not published (mac_apt plugins/fsevents.py reads "<QIqi").
RECORD_TAILS = {b"1SLD": struct.Struct("<QI"), b"2SLD": struct.Struct("<QIQ"), b"3SLD": struct.Struct("<QIQi")}
MAX_RECORD_SAMPLES = 200
FLAG_NAMES = {
    0x00000001: "Created",
    0x00000002: "Removed",
    0x00000004: "InodeMetadataModified",
    0x00000008: "Renamed",
    0x00000010: "Modified",
    0x00000020: "Exchange",
    0x00000040: "FinderInfoModified",
    0x00000080: "DirectoryCreated",
    0x00000100: "PermissionChanged",
    0x00000200: "ExtendedAttributeModified",
    0x00000400: "ExtendedAttributeRemoved",
    0x00000800: "DocumentIdCreated",
    0x00001000: "DocumentRevision",
    0x00002000: "UnmountPending",
    0x00004000: "ItemCloned",
    0x00010000: "CloneNotification",
    0x00020000: "PathTruncated",
    0x00040000: "RemoteDirectoryEvent",
    0x00080000: "LastHardLinkRemoved",
    0x00100000: "IsHardLink",
    0x00400000: "IsSymbolicLink",
    0x00800000: "IsFile",
    0x01000000: "IsDirectory",
    0x02000000: "Mount",
    0x04000000: "Unmount",
    0x20000000: "EndOfTransaction",
}


def flag_names(flags: int) -> list[str]:
    unknown = flags & ~sum(FLAG_NAMES)
    return [name for bit, name in FLAG_NAMES.items() if flags & bit] + ([f"unknown:0x{unknown:08x}"] if unknown else [])


def decode_fsevents(data: bytes, *, limit: int) -> tuple[dict[str, object], list[str]] | None:
    """Summary fields of a gzip-compressed log and its first paths; None when ``data`` is not one.

    A record says that a path changed in a way (its flags) after the record with the next lower event identifier;
    it holds no time. A log that does not unpack to pages has no records and no paths: text in compressed bytes is
    chance, not evidence."""
    if data[:2] != b"\x1f\x8b":
        return None
    blob, error = unpacked_prefix(gzip.GzipFile(fileobj=io.BytesIO(data)), limit + 1)
    status = "damaged-compression" if error else "size-limit" if len(blob) > limit else "parsed"
    blob = blob[:limit]
    if blob[:4] not in RECORD_TAILS and blob[1:4] != b"SLD":
        status = "damaged-compression" if error else "unrecognized-content"
        blob = b""
    counts: Counter[str] = Counter()
    samples: list[dict[str, object]] = []
    paths: dict[str, None] = {}
    first = last = None
    page = count = 0
    versions: set[str] = set()
    while page < len(blob):
        if page + PAGE_HEADER.size > len(blob):
            status = "truncated-page" if status == "parsed" else status
            break
        signature, size = PAGE_HEADER.unpack_from(blob, page)
        tail = RECORD_TAILS.get(signature)
        if tail is None or size < PAGE_HEADER.size:
            status = "unsupported-page" if tail is None and signature[1:] == b"SLD" else "damaged-page"
            break
        versions.add(signature[:1].decode("ascii"))
        if page + size > len(blob) and status == "parsed":
            # WHY: a short page can end exactly between records, so its missing bytes are noted here and not only at a cut record.
            status = "truncated-page"
        position, page_end = page + PAGE_HEADER.size, min(page + size, len(blob))
        while position < page_end:
            end = blob.find(b"\0", position, page_end)
            if end < 0 or end + 1 + tail.size > page_end:
                status = "truncated-page" if status == "parsed" else status
                break
            event_id, flags, *node = tail.unpack_from(blob, end + 1)
            names = flag_names(flags)
            count += 1
            counts.update(names)
            first = event_id if first is None else min(first, event_id)
            last = event_id if last is None else max(last, event_id)
            if len(samples) < MAX_RECORD_SAMPLES:
                path = blob[position:end].decode("utf-8", "replace")
                paths["/" + path] = None
                samples.append(
                    {
                        "path": path,
                        "event_id": event_id,
                        "flags": f"0x{flags:08x}",
                        "flag_names": names,
                        "node_id": node[0] if node else None,
                        **({"v3_unknown_value": node[1]} if len(node) > 1 else {}),
                        "unpacked_offset": position,
                    }
                )
            position = end + 1 + tail.size
        page += size
    fields = {
        "fsevents_status": status,
        "fsevents_version": ",".join(sorted(versions)),
        "fsevents_record_count": count,
        "fsevents_first_event_id": first,
        "fsevents_last_event_id": last,
        "fsevents_flag_counts": dict(counts.most_common()),
        "fsevents_records": samples,
        "fsevents_records_listed": len(samples),
    }
    return fields, list(paths)
