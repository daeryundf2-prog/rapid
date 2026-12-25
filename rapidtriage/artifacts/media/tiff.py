"""Bounded TIFF/EXIF tag reader."""

from __future__ import annotations

import struct

from .constants import EXIF_MAX_IFD_ENTRIES, EXIF_MAX_VALUE_BYTES, TIFF_TYPE_SIZES


def exif_decode_text(raw: bytes) -> str:
    raw = raw.split(b"\x00", 1)[0]
    for encoding in ("utf-8", "cp949"):
        try:
            return raw.decode(encoding).strip()
        except UnicodeDecodeError:
            continue
    return raw.decode("latin-1").strip()


class TiffReader:
    """Bounds-checked TIFF/EXIF IFD reader over ``buf[start:end]``."""

    def __init__(self, buf: bytes, start: int, end: int) -> None:
        self.buf = buf
        self.start = start
        self.length = max(0, min(end, len(buf)) - start)
        self.notes: list[str] = []
        order = bytes(buf[start : start + 2])
        self.endian = "<" if order == b"II" else (">" if order == b"MM" else "")

    def raw(self, offset: int, size: int) -> bytes | None:
        if offset < 0 or size < 0 or offset + size > self.length:
            return None
        return bytes(self.buf[self.start + offset : self.start + offset + size])

    def u16(self, offset: int) -> int | None:
        data = self.raw(offset, 2)
        return struct.unpack(self.endian + "H", data)[0] if data is not None else None

    def u32(self, offset: int) -> int | None:
        data = self.raw(offset, 4)
        return struct.unpack(self.endian + "I", data)[0] if data is not None else None

    def valid_header(self) -> bool:
        return bool(self.endian) and self.u16(2) == 42

    def read_ifd(self, offset: int, label: str) -> dict[int, tuple[int, int, int]]:
        entries: dict[int, tuple[int, int, int]] = {}
        count = self.u16(offset) if offset >= 8 else None
        if count is None:
            self.notes.append(f"{label}-offset-out-of-range")
            return entries
        available = max(0, (self.length - offset - 2) // 12)
        if count > available:
            self.notes.append(f"{label}-entries-truncated")
            count = available
        if count > EXIF_MAX_IFD_ENTRIES:
            self.notes.append(f"{label}-entry-count-capped")
            count = EXIF_MAX_IFD_ENTRIES
        for index in range(count):
            entry = offset + 2 + 12 * index
            data = self.raw(entry, 8)
            if data is None:
                break
            tag, value_type, value_count = struct.unpack(self.endian + "HHI", data)
            entries.setdefault(tag, (value_type, value_count, entry + 8))
        return entries

    def value(self, entry: tuple[int, int, int] | None) -> object | None:
        if entry is None:
            return None
        value_type, count, field = entry
        unit = TIFF_TYPE_SIZES.get(value_type)
        if not unit or count <= 0:
            return None
        total = unit * count
        if total > EXIF_MAX_VALUE_BYTES:
            self.notes.append("value-too-large")
            return None
        offset = field if total <= 4 else self.u32(field)
        data = self.raw(offset, total) if offset is not None else None
        if data is None:
            self.notes.append("value-offset-out-of-range")
            return None
        endian = self.endian
        if value_type == 2:
            return exif_decode_text(data)
        if value_type in (1, 7):
            return data if value_type == 7 else list(data)
        if value_type == 3:
            return list(struct.unpack(f"{endian}{count}H", data))
        if value_type in (4, 13):  # WHY: format: libtiff writes the pointers to the Exif and GPS directories as type 13 (IFD).
            return list(struct.unpack(f"{endian}{count}I", data))
        if value_type == 6:
            return list(struct.unpack(f"{endian}{count}b", data))
        if value_type == 8:
            return list(struct.unpack(f"{endian}{count}h", data))
        if value_type == 9:
            return list(struct.unpack(f"{endian}{count}i", data))
        if value_type in (5, 10):
            fmt = "I" if value_type == 5 else "i"
            values = struct.unpack(f"{endian}{count * 2}{fmt}", data)
            return [(values[index], values[index + 1]) for index in range(0, len(values), 2)]
        if value_type == 11:
            return list(struct.unpack(f"{endian}{count}f", data))
        if value_type == 12:
            return list(struct.unpack(f"{endian}{count}d", data))
        return None


def exif_scalar(value: object) -> object:
    if isinstance(value, list) and len(value) == 1:
        return value[0]
    return value


EXIF_IFD0_TAGS = {0x0100: "image_width", 0x0101: "image_length", 0x010F: "make", 0x0110: "model", 0x0131: "software", 0x0132: "datetime", 0x0112: "orientation"}
EXIF_SUB_IFD_TAGS = {
    0x9003: "datetime_original",
    0x9004: "datetime_digitized",
    0x9010: "offset_time",
    0x9011: "offset_time_original",
    0x9012: "offset_time_digitized",
    0x9291: "subsec_time_original",
    0x9292: "subsec_time_digitized",
    0xA433: "lens_make",
    0xA434: "lens_model",
    0xA002: "pixel_x_dimension",
    0xA003: "pixel_y_dimension",
}
EXIF_GPS_TAGS = {
    1: "latitude_ref",
    2: "latitude",
    3: "longitude_ref",
    4: "longitude",
    5: "altitude_ref",
    6: "altitude",
    7: "timestamp",
    16: "img_direction_ref",
    17: "img_direction",
    18: "map_datum",
    29: "datestamp",
}


def parse_tiff_exif(buf: bytes, start: int, end: int) -> dict[str, object]:
    reader = TiffReader(buf, start, end)
    if not reader.valid_header():
        return {"status": "invalid-tiff-header", "notes": ["tiff-header-invalid"]}
    ifd0_offset = reader.u32(4) or 0
    ifd0 = reader.read_ifd(ifd0_offset, "ifd0")
    fields: dict[str, object] = {}
    for tag, name in EXIF_IFD0_TAGS.items():
        value = reader.value(ifd0.get(tag))
        if value is not None:
            fields[name] = exif_scalar(value)
    visited = {ifd0_offset}
    exif_pointer = exif_scalar(reader.value(ifd0.get(0x8769)))
    sub_ifd: dict[int, tuple[int, int, int]] = {}
    if isinstance(exif_pointer, int) and exif_pointer not in visited:
        visited.add(exif_pointer)
        sub_ifd = reader.read_ifd(exif_pointer, "exif-ifd")
    for tag, name in EXIF_SUB_IFD_TAGS.items():
        entry = sub_ifd.get(tag) or (ifd0.get(tag) if tag in (0x9003, 0x9004) else None)
        if entry is not None and tag not in sub_ifd:
            reader.notes.append(f"{name}-found-in-ifd0")
        value = reader.value(entry)
        if value is not None:
            fields[name] = exif_scalar(value)
    gps_pointer = exif_scalar(reader.value(ifd0.get(0x8825)))
    gps: dict[str, object] = {}
    has_gps_ifd = False
    if isinstance(gps_pointer, int) and gps_pointer not in visited:
        visited.add(gps_pointer)
        gps_ifd = reader.read_ifd(gps_pointer, "gps-ifd")
        has_gps_ifd = bool(gps_ifd)
        for tag, name in EXIF_GPS_TAGS.items():
            value = reader.value(gps_ifd.get(tag))
            if value is not None:
                gps[name] = value
    return {
        "status": "parsed",
        "byte_order": "little-endian" if reader.endian == "<" else "big-endian",
        "ifd0_entry_count": len(ifd0),
        "exif_ifd_present": bool(sub_ifd),
        "gps_ifd_present": has_gps_ifd,
        "fields": fields,
        "gps": gps,
        "notes": sorted(set(reader.notes)),
    }
