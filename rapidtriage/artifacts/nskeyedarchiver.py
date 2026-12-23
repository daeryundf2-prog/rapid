"""Objects of an ``NSKeyedArchiver`` property list (``$archiver``, ``$top``, ``$objects``), as plain Python values.

Source: Apple swift-corelibs-foundation, ``NSKeyedUnarchiver.swift`` and the ``encode(with:)`` of each class."""

from __future__ import annotations

import datetime as dt
import plistlib
import uuid
from collections.abc import Mapping

COCOA_EPOCH = dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc)
MAX_DEPTH = 64


class ArchiveError(ValueError):
    """The property list is no keyed archive, or a reference leads nowhere."""


def decode_archive(document: object) -> dict[str, object]:
    """``$top`` of the archive with every reference replaced; ``None`` stands for ``$null`` and for a cycle."""
    if not isinstance(document, Mapping) or document.get("$archiver") != "NSKeyedArchiver":
        raise ArchiveError("no NSKeyedArchiver property list")
    objects, top = document.get("$objects"), document.get("$top")
    if not isinstance(objects, list) or not isinstance(top, Mapping):
        raise ArchiveError("$objects or $top is missing")
    reader = _Reader(objects)
    return {str(name): reader.value(value, 0) for name, value in top.items()}


def _reference(value: object) -> int | None:
    if isinstance(value, plistlib.UID):
        return value.data
    # WHY: format rule: an XML archive writes a reference as a dictionary with this one key.
    if isinstance(value, Mapping) and set(value) == {"CF$UID"} and isinstance(value["CF$UID"], int):
        return value["CF$UID"]
    return None


class _Reader:
    def __init__(self, objects: list[object]) -> None:
        self.objects = objects
        self.known: dict[int, object] = {}
        self.open: set[int] = set()

    def value(self, value: object, depth: int) -> object:
        if depth > MAX_DEPTH:
            raise ArchiveError("nested too deep")
        number = _reference(value)
        if number is None:
            if isinstance(value, list):
                return [self.value(item, depth + 1) for item in value]
            return self.instance(value, depth) if isinstance(value, Mapping) else value
        if number in self.known:
            return self.known[number]
        if number in self.open:
            return None
        if not 0 <= number < len(self.objects):
            raise ArchiveError(f"reference {number} leads nowhere")
        self.open.add(number)
        stored = self.objects[number]
        result = None if number == 0 or stored == "$null" else self.value(stored, depth + 1)
        self.open.discard(number)
        self.known[number] = result
        return result

    def class_name(self, fields: Mapping[str, object]) -> str:
        number = _reference(fields.get("$class"))
        described = self.objects[number] if number is not None and 0 <= number < len(self.objects) else None
        return str(described.get("$classname") or "") if isinstance(described, Mapping) else ""

    def instance(self, fields: Mapping[str, object], depth: int) -> object:
        def read(name: str) -> object:
            return self.value(fields.get(name), depth + 1)

        if "NS.keys" in fields and "NS.objects" in fields:
            keys, values = read("NS.keys"), read("NS.objects")
            if not isinstance(keys, list) or not isinstance(values, list) or len(keys) != len(values):
                raise ArchiveError("NSDictionary keys and objects differ")
            return {str(key): item for key, item in zip(keys, values, strict=True)}
        if "NS.objects" in fields:
            return read("NS.objects")
        if "NS.string" in fields:
            return read("NS.string")
        if "NS.data" in fields:
            return read("NS.data")
        if "NS.time" in fields:
            return cocoa_time(read("NS.time"))
        if "NS.uuidbytes" in fields:
            data = read("NS.uuidbytes")
            return str(uuid.UUID(bytes=data)).upper() if isinstance(data, bytes) and len(data) == 16 else None
        if "NS.relative" in fields:
            base, relative = read("NS.base"), str(read("NS.relative") or "")
            return f"{base.rstrip('/')}/{relative.lstrip('/')}" if isinstance(base, str) and base and "://" not in relative else relative
        name = self.class_name(fields)
        if name == "NSHashTable":
            # WHY: archive format: its own coder writes the options as $0 and the members after them, unused places as $null.
            members = [self.value(item, depth + 1) for key, item in fields.items() if key.startswith("$") and key[1:].isdigit() and key != "$0"]
            return [item for item in members if item is not None]
        result = {str(key): self.value(item, depth + 1) for key, item in fields.items() if key != "$class"}
        return {**result, "$class": name} if name else result


def cocoa_time(value: object) -> str:
    """Seconds since 2001-01-01 UTC as ISO text; empty when it is no date."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return ""
    try:
        return (COCOA_EPOCH + dt.timedelta(seconds=float(value))).isoformat()
    except (OverflowError, ValueError):
        return ""
