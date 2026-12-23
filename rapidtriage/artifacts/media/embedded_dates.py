"""XMP and IPTC dates of a JPEG, and the IPTC dates of a Photoshop resource."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterator, Sequence

from .psd import parse_psd_xmp

XMP_APP1_HEADER = b"http://ns.adobe.com/xap/1.0/\x00"
PHOTOSHOP_APP13_HEADER = b"Photoshop 3.0\x00"
IPTC_RESOURCE_ID = 0x0404
# WHY: record numbers of the format, IPTC-IIM 4.2, record 2: Date/Time Created (55, 60) and Digital Creation Date/Time (62, 63).
IPTC_DATE_DATASETS = {"iptc_date_created": (55, 60), "iptc_digital_creation_date": (62, 63)}


def jpeg_date_fields(xmp: bytes | None, photoshop: Sequence[bytes]) -> dict[str, object]:
    """Date fields of the first XMP packet and of the APP13 Photoshop data (its segments joined)."""
    fields: dict[str, object] = {}
    if xmp:
        packet = parse_psd_xmp(xmp.decode("utf-8", errors="replace"))
        for source, target in (
            ("creator_tool", "xmp_creator_tool"),
            ("create_date", "xmp_create_date"),
            ("modify_date", "xmp_modify_date"),
        ):
            if packet[source]:
                fields[target] = packet[source]
    for resource_id, data in photoshop_resources(b"".join(photoshop)):
        if resource_id == IPTC_RESOURCE_ID:
            fields.update(iptc_date_fields(data))
            break
    return fields


def photoshop_resources(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Image resource blocks: ``8BIM``, id, padded Pascal name, size, padded data."""
    position = 0
    while data[position : position + 4] == b"8BIM" and position + 12 <= len(data):
        name = 1 + data[position + 6]
        at = position + 6 + name + name % 2
        size = int.from_bytes(data[at : at + 4], "big")
        if at + 4 + size > len(data):
            return
        yield int.from_bytes(data[position + 4 : position + 6], "big"), data[at + 4 : at + 4 + size]
        position = at + 4 + size + size % 2


def iptc_date_fields(data: bytes) -> dict[str, object]:
    """Dates of an IPTC-IIM stream (``1C``, record, dataset, length); a value that is no date is kept as text."""
    values: dict[int, str] = {}
    position = 0
    while position + 5 <= len(data) and data[position] == 0x1C:
        length = int.from_bytes(data[position + 3 : position + 5], "big")
        if length & 0x8000 or position + 5 + length > len(data):
            break
        if data[position + 1] == 2:
            values.setdefault(data[position + 2], data[position + 5 : position + 5 + length].decode("ascii", errors="replace"))
        position += 5 + length
    fields: dict[str, object] = {}
    for name, (date_set, time_set) in IPTC_DATE_DATASETS.items():
        text = values.get(date_set, "").strip("\x00 ")
        if text.strip("0"):
            fields[name] = _iptc_moment(text, values.get(time_set, "").strip("\x00 "))
    return fields


def _iptc_moment(date: str, time: str) -> str:
    """``CCYYMMDD`` and ``HHMMSS±HHMM`` as ISO 8601; the date alone without a valid time."""
    try:
        day = dt.date(int(date[:4]), int(date[4:6]), int(date[6:8]))
    except ValueError:
        return date
    match = re.fullmatch(r"(\d\d)(\d\d)(\d\d)(?:([+-]\d\d)(\d\d))?", time, re.ASCII)
    if match is None:
        return day.isoformat()
    clock = ":".join(match.group(1, 2, 3)) + (f"{match[4]}:{match[5]}" if match[4] else "")
    try:
        return f"{day.isoformat()}T{dt.time.fromisoformat(clock).isoformat()}"
    except ValueError:
        return day.isoformat()
