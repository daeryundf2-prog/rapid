"""BinXML decoder of EVTX chunks: templates, substitutions and typed values."""

from __future__ import annotations

import datetime as dt
import html
import struct
from collections.abc import Container, Iterable, Sequence
from typing import NamedTuple

from .binxml_values import binxml_value_type_name, format_guid_le, sid_to_string
from .constants import (
    EVTX_RECORD_HEADER_SIZE,
    is_lone_surrogate,
    lone_surrogate_reference_text,
)
from .values import _evtx_hex_upper, filetime_to_iso_100ns

# ---------------------------------------------------------------------------
# Chunk-scoped native EVTX walker and BinXML decoder (parser-quality r1 / W1)
#
# Records are walked chunk by chunk (one 64 KiB chunk in memory at a time,
# no list of all records). Inside a chunk the BinXML of each record is
# decoded into a small element tree: template definitions (token 0x0C) are
# compiled once per chunk and cached by chunk offset, substitution arrays
# (normal 0x0D / optional 0x0E) are applied with typed value decoding, and
# nested BinXml values (type 0x21) are decoded recursively. System fields and
# the EventData/UserData name->value map are then read from the tree only --
# no string-scan heuristics feed identity fields.
# ---------------------------------------------------------------------------

EVTX_NATIVE_DECODER_VERSION = "evtx-chunk-binxml-decoder-v2"
EVTX_DECODED_BINXML_STATUS = "decoded"
EVTX_DECODED_FIELD_FIDELITY = "binxml-template-decoded"
EVTX_BINXML_MAX_DEPTH = 12
EVTX_BINXML_MAX_TOKENS = 200_000
EVTX_TEMPLATE_MAX_SUBSTITUTIONS = 4096
EVTX_ENTITY_REFERENCES = {"amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'"}
EVTX_FIXED_VALUE_SIZES = {
    0x03: 1,
    0x04: 1,
    0x05: 2,
    0x06: 2,
    0x07: 4,
    0x08: 4,
    0x09: 8,
    0x0A: 8,
    0x0B: 4,
    0x0C: 8,
    0x0D: 4,
    0x0F: 16,
    0x11: 8,
    0x12: 16,
    0x14: 4,
    0x15: 8,
}
EVTX_INT_VALUE_FORMATS = {
    0x03: "<b",
    0x04: "<B",
    0x05: "<h",
    0x06: "<H",
    0x07: "<i",
    0x08: "<I",
    0x09: "<q",
    0x0A: "<Q",
}
EVTX_SYSTEM_ATTRIBUTE_FIELDS = {
    ("Provider", "Name"): "ProviderName",
    ("Provider", "Guid"): "ProviderGuid",
    ("Provider", "EventSourceName"): "ProviderEventSourceName",
    ("EventID", "Qualifiers"): "EventIDQualifiers",
    ("TimeCreated", "SystemTime"): "TimeCreated",
    ("Correlation", "ActivityID"): "CorrelationActivityID",
    ("Correlation", "RelatedActivityID"): "CorrelationRelatedActivityID",
    ("Execution", "ProcessID"): "ProcessID",
    ("Execution", "ThreadID"): "ThreadID",
    ("Execution", "ProcessorID"): "ProcessorID",
    ("Execution", "SessionID"): "SessionID",
    ("Execution", "KernelTime"): "KernelTime",
    ("Execution", "UserTime"): "UserTime",
    ("Execution", "ProcessorTime"): "ProcessorTime",
    ("Security", "UserID"): "UserID",
}
EVTX_SYSTEM_TEXT_FIELDS = {
    "EventID": "EventID",
    "Version": "Version",
    "Level": "Level",
    "Task": "Task",
    "Opcode": "Opcode",
    "Keywords": "Keywords",
    "EventRecordID": "EventRecordID",
    "Channel": "Channel",
    "Computer": "Computer",
    # Non-standard element spelling seen in synthetic/converted logs.
    "ProviderName": "ProviderName",
}


class EvtxDecodeError(ValueError):
    """BinXML structure could not be decoded (record falls back to the token scan)."""


class EvtxValue(NamedTuple):
    text: str
    raw: object
    value_type: int


class EvtxElement:
    """``omitted``: its optional substitution is NULL, so it is not rendered but keeps its place in the event data."""

    __slots__ = ("attrs", "children", "name", "omitted")

    def __init__(self, name: str) -> None:
        self.name = name
        self.omitted = False
        self.attrs: list[tuple[str, EvtxValue]] = []
        self.children: list[EvtxElement | EvtxValue] = []

    def attr(self, name: str) -> EvtxValue | None:
        for key, value in self.attrs:
            if key == name:
                return value
        return None

    def child(self, name: str) -> EvtxElement | None:
        for item in self.children:
            if isinstance(item, EvtxElement) and item.name == name and not item.omitted:
                return item
        return None

    def elements(self) -> list[EvtxElement]:
        return [item for item in self.children if isinstance(item, EvtxElement)]

    def text_value(self) -> EvtxValue:
        values = [item for item in self.children if isinstance(item, EvtxValue)]
        if len(values) == 1:
            return values[0]
        return EvtxValue("".join(item.text for item in values), None, 0x01 if values else 0x00)


class _EvtxTemplateElement:
    __slots__ = ("attrs", "children", "name")

    def __init__(self, name: str) -> None:
        self.name = name
        self.attrs: list[tuple[str, list[object]]] = []
        self.children: list[object] = []


class _EvtxSubstitution(NamedTuple):
    index: int
    value_type: int
    optional: bool


class _EvtxInstantiated(NamedTuple):
    items: tuple[object, ...]
    template_offset: int
    substitution_count: int


def _evtx_guid_text(value: bytes) -> str:
    return "{" + format_guid_le(value).upper() + "}"


def _evtx_systemtime_text(value: bytes) -> str:
    if len(value) < 16:
        return ""
    year, month, _weekday, day, hour, minute, second, millisecond = struct.unpack_from("<8H", value)
    try:
        dt.datetime(year, month, day, hour, minute, second)
    except ValueError:
        return value.hex()
    return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}.{millisecond:03d}Z"


def _evtx_ansi_text(value: bytes) -> str:
    value = value.rstrip(b"\x00")
    for encoding in ("cp949", "utf-8"):
        try:
            return value.decode(encoding)
        except UnicodeDecodeError:
            continue
    return value.decode("latin-1")


def _evtx_utf16_text(value: bytes) -> str:
    if len(value) % 2:
        value = value[:-1]
    return value.decode("utf-16le", errors="replace").rstrip("\x00")


def _evtx_real_text(value: float) -> str:
    text = repr(float(value))
    return text.removesuffix(".0")


class EvtxChunkDecoder:
    """Decode BinXML records of one 64 KiB chunk (all offsets chunk-relative)."""

    __slots__ = (
        "_lone_surrogates",
        "_names",
        "_template_lone_surrogates",
        "_templates",
        "_tokens",
        "chunk",
        "template_parse_count",
    )

    def __init__(self, chunk: bytes) -> None:
        self.chunk = chunk
        self._names: dict[int, tuple[str, int]] = {}
        self._templates: dict[int, tuple[list[object], int]] = {}
        self.template_parse_count = 0
        self._tokens = 0
        # Lone-surrogate character references in the current record (and per cached template body).
        self._lone_surrogates = 0
        self._template_lone_surrogates: dict[int, int] = {}

    # -- primitives -------------------------------------------------------
    def _u16(self, offset: int) -> int:
        if offset < 0 or offset + 2 > len(self.chunk):
            raise EvtxDecodeError(f"u16 out of bounds @{offset}")
        return self.chunk[offset] | (self.chunk[offset + 1] << 8)

    def _u32(self, offset: int) -> int:
        if offset < 0 or offset + 4 > len(self.chunk):
            raise EvtxDecodeError(f"u32 out of bounds @{offset}")
        return int.from_bytes(self.chunk[offset : offset + 4], "little")

    def _name(self, offset: int) -> tuple[str, int]:
        cached = self._names.get(offset)
        if cached is not None:
            return cached
        count = self._u16(offset + 6)
        start = offset + 8
        end = start + count * 2
        if end + 2 > len(self.chunk):
            raise EvtxDecodeError(f"name out of bounds @{offset}")
        result = (self.chunk[start:end].decode("utf-16le", errors="replace"), 8 + count * 2 + 2)
        self._names[offset] = result
        return result

    def value(self, offset: int, size: int, value_type: int, depth: int = 0) -> EvtxValue:
        end = offset + size
        if size < 0 or end > len(self.chunk):
            raise EvtxDecodeError(f"value out of bounds @{offset}+{size}")
        data = self.chunk[offset:end]
        if value_type == 0x00:
            return EvtxValue("", None, 0x00)
        if value_type == 0x01:
            text = _evtx_utf16_text(data)
            return EvtxValue(text, text, 0x01)
        if value_type == 0x02:
            text = _evtx_ansi_text(data)
            return EvtxValue(text, text, 0x02)
        if value_type in EVTX_INT_VALUE_FORMATS:
            width = EVTX_FIXED_VALUE_SIZES[value_type]
            if len(data) < width:
                raise EvtxDecodeError(f"short integer value @{offset}")
            number = struct.unpack_from(EVTX_INT_VALUE_FORMATS[value_type], data)[0]
            return EvtxValue(str(number), number, value_type)
        if value_type == 0x0B and len(data) >= 4:
            number = struct.unpack_from("<f", data)[0]
            return EvtxValue(_evtx_real_text(number), number, value_type)
        if value_type == 0x0C and len(data) >= 8:
            number = struct.unpack_from("<d", data)[0]
            return EvtxValue(_evtx_real_text(number), number, value_type)
        if value_type == 0x0D and data:
            flag = int.from_bytes(data[:4], "little") != 0
            return EvtxValue("true" if flag else "false", flag, value_type)
        if value_type == 0x0E:
            return EvtxValue(_evtx_hex_upper(data), data.hex(), value_type)
        if value_type == 0x0F and len(data) >= 16:
            text = _evtx_guid_text(data[:16])
            return EvtxValue(text, text, value_type)
        if value_type == 0x10:
            number = int.from_bytes(data[:8], "little") if data else 0
            return EvtxValue(f"0x{number:x}", number, value_type)
        if value_type == 0x11 and len(data) >= 8:
            filetime = int.from_bytes(data[:8], "little")
            return EvtxValue(filetime_to_iso_100ns(filetime), filetime, value_type)
        if value_type == 0x12 and len(data) >= 16:
            text = _evtx_systemtime_text(data[:16])
            return EvtxValue(text, text, value_type)
        if value_type == 0x13:
            text = sid_to_string(data)
            return EvtxValue(text, text, value_type)
        if value_type == 0x14 and len(data) >= 4:
            number = int.from_bytes(data[:4], "little")
            return EvtxValue(f"0x{number:x}", number, value_type)
        if value_type == 0x15 and len(data) >= 8:
            number = int.from_bytes(data[:8], "little")
            return EvtxValue(f"0x{number:x}", number, value_type)
        if value_type == 0x21:
            if depth >= EVTX_BINXML_MAX_DEPTH:
                raise EvtxDecodeError("nested BinXml too deep")
            try:
                nodes = self._parse(offset, end, depth=depth + 1, stop_after_instance=True)[0]
                items = self._instantiate(nodes, (), depth + 1)
            except EvtxDecodeError:
                return EvtxValue(_evtx_hex_upper(data), None, value_type)
            # Text of a nested fragment is only computed when it lands in an attribute.
            return EvtxValue("", tuple(items), value_type)
        if value_type & 0x80:
            return self._array_value(data, value_type & 0x7F)
        return EvtxValue(_evtx_hex_upper(data), data.hex(), value_type)

    def _array_value(self, data: bytes, item_type: int) -> EvtxValue:
        if item_type == 0x01:
            parts = _evtx_utf16_text(data).split("\x00") if data else []
            if parts and parts[-1] == "":
                parts.pop()
            items = parts
        elif item_type == 0x02:
            items = [_evtx_ansi_text(part) for part in data.rstrip(b"\x00").split(b"\x00")] if data else []
        else:
            width = EVTX_FIXED_VALUE_SIZES.get(item_type, 0)
            if item_type == 0x10:
                width = 8 if len(data) % 8 == 0 else 4
            if item_type == 0x13:
                items = []
                cursor = 0
                while cursor + 8 <= len(data):
                    length = 8 + data[cursor + 1] * 4
                    items.append(sid_to_string(data[cursor : cursor + length]))
                    cursor += length
                return EvtxValue(", ".join(items), items, 0x80 | item_type)
            if not width:
                return EvtxValue(_evtx_hex_upper(data), data.hex(), 0x80 | item_type)
            items = []
            for cursor in range(0, len(data) - width + 1, width):
                chunk_value = self._scalar_from_bytes(data[cursor : cursor + width], item_type)
                items.append(chunk_value)
        return EvtxValue(", ".join(items), items, 0x80 | item_type)

    @staticmethod
    def _scalar_from_bytes(data: bytes, item_type: int) -> str:
        if item_type in EVTX_INT_VALUE_FORMATS:
            return str(struct.unpack_from(EVTX_INT_VALUE_FORMATS[item_type], data)[0])
        if item_type == 0x0B:
            return _evtx_real_text(struct.unpack_from("<f", data)[0])
        if item_type == 0x0C:
            return _evtx_real_text(struct.unpack_from("<d", data)[0])
        if item_type == 0x0D:
            return "true" if int.from_bytes(data, "little") else "false"
        if item_type == 0x0F:
            return _evtx_guid_text(data)
        if item_type == 0x11:
            return filetime_to_iso_100ns(int.from_bytes(data, "little"))
        if item_type == 0x12:
            return _evtx_systemtime_text(data)
        if item_type in {0x10, 0x14, 0x15}:
            return f"0x{int.from_bytes(data, 'little'):x}"
        return _evtx_hex_upper(data)

    # -- token parser -----------------------------------------------------
    def _parse(
        self, pos: int, end: int, *, depth: int, stop_after_instance: bool, in_template: bool = False
    ) -> tuple[list[object], int]:
        chunk = self.chunk
        end = min(end, len(chunk))
        root = _EvtxTemplateElement("")
        stack = [root]
        attr_parts: list[object] | None = None
        while pos < end:
            self._tokens += 1
            if self._tokens > EVTX_BINXML_MAX_TOKENS:
                raise EvtxDecodeError("token budget exhausted")
            token = chunk[pos]
            kind = token & 0x0F
            if kind == 0x00:
                pos += 1
                break
            if kind == 0x0F:
                pos += 4
                continue
            if kind == 0x01:
                # WHY: MS-EVEN6 2.2.12 format: the dependency id is optional outside a template definition.
                # When it is there it says "no dependency"; else these bytes are the low half of the length.
                after = pos + (11 if in_template or self._u16(pos + 1) == 0xFFFF else 9)
                name_offset = self._u32(after - 4)
                name, name_length = self._name(name_offset)
                if name_offset == after:
                    # Inline NameStringNode precedes the attribute-list size.
                    after += name_length
                if token & 0x40:
                    after += 4
                element = _EvtxTemplateElement(name)
                stack[-1].children.append(element)
                stack.append(element)
                attr_parts = None
                pos = after
                continue
            if kind == 0x06:
                name_offset = self._u32(pos + 1)
                after = pos + 5
                name, name_length = self._name(name_offset)
                if name_offset == after:
                    after += name_length
                attr_parts = []
                stack[-1].attrs.append((name, attr_parts))
                pos = after
                continue
            if kind == 0x02:
                attr_parts = None
                pos += 1
                continue
            if kind in (0x03, 0x04):
                attr_parts = None
                if len(stack) > 1:
                    stack.pop()
                pos += 1
                continue
            target = attr_parts if attr_parts is not None else stack[-1].children
            if kind == 0x05:
                value_type = chunk[pos + 1] if pos + 1 < end else 0
                if value_type == 0x01:
                    count = self._u16(pos + 2)
                    start = pos + 4
                    target.append(self.value(start, count * 2, 0x01, depth))
                    pos = start + count * 2
                elif value_type in EVTX_FIXED_VALUE_SIZES:
                    size = EVTX_FIXED_VALUE_SIZES[value_type]
                    target.append(self.value(pos + 2, size, value_type, depth))
                    pos += 2 + size
                elif value_type == 0x13:
                    size = 8 + (chunk[pos + 3] * 4 if pos + 3 < end else 0)
                    target.append(self.value(pos + 2, size, value_type, depth))
                    pos += 2 + size
                else:
                    count = self._u16(pos + 2)
                    target.append(self.value(pos + 4, count, value_type, depth))
                    pos += 4 + count
                continue
            if kind == 0x07:
                count = self._u16(pos + 1)
                target.append(self.value(pos + 3, count * 2, 0x01, depth))
                pos += 3 + count * 2
                continue
            if kind == 0x08:
                code_point = self._u16(pos + 1)
                if is_lone_surrogate(code_point):
                    # Not a character (UTF-8 cannot encode it): kept as its reference text.
                    target.append(EvtxValue(lone_surrogate_reference_text(code_point), code_point, 0x01))
                    self._lone_surrogates += 1
                else:
                    target.append(EvtxValue(chr(code_point), code_point, 0x01))
                pos += 3
                continue
            if kind == 0x09:
                name_offset = self._u32(pos + 1)
                after = pos + 5
                name, name_length = self._name(name_offset)
                if name_offset == after:
                    after += name_length
                target.append(EvtxValue(EVTX_ENTITY_REFERENCES.get(name, f"&{name};"), name, 0x01))
                pos = after
                continue
            if kind == 0x0A:
                name_offset = self._u32(pos + 1)
                after = pos + 5
                _name, name_length = self._name(name_offset)
                if name_offset == after:
                    after += name_length
                pos = after
                continue
            if kind == 0x0B:
                count = self._u16(pos + 1)
                pos += 3 + count * 2
                continue
            if kind == 0x0C:
                instance, pos = self._template_instance(pos, depth)
                target.append(instance)
                if stop_after_instance and len(stack) == 1:
                    break
                continue
            if kind in (0x0D, 0x0E):
                if pos + 4 > end:
                    raise EvtxDecodeError(f"truncated substitution @{pos}")
                target.append(_EvtxSubstitution(self._u16(pos + 1), chunk[pos + 3], kind == 0x0E))
                pos += 4
                continue
            raise EvtxDecodeError(f"unexpected token 0x{token:02x} @{pos}")
        return root.children, pos

    def _template(self, template_offset: int, depth: int) -> tuple[list[object], int]:
        cached = self._templates.get(template_offset)
        if cached is not None:
            # The cached body's lone-surrogate references are part of this instance too.
            self._lone_surrogates += self._template_lone_surrogates.get(template_offset, 0)
            return cached
        data_length = self._u32(template_offset + 20)
        body = template_offset + 24
        if data_length <= 0 or body + data_length > len(self.chunk):
            raise EvtxDecodeError(f"template out of bounds @{template_offset}")
        before = self._lone_surrogates
        nodes, _ = self._parse(body, body + data_length, depth=depth, stop_after_instance=False, in_template=True)
        result = (nodes, data_length)
        self._templates[template_offset] = result
        if self._lone_surrogates != before:
            self._template_lone_surrogates[template_offset] = self._lone_surrogates - before
        self.template_parse_count += 1
        return result

    def _template_instance(self, pos: int, depth: int) -> tuple[_EvtxInstantiated, int]:
        template_offset = self._u32(pos + 6)
        cursor = pos + 10
        nodes, data_length = self._template(template_offset, depth)
        if template_offset == cursor:
            # Resident definition: the template is stored inline right here.
            cursor = template_offset + 24 + data_length
        count = self._u32(cursor)
        if count > EVTX_TEMPLATE_MAX_SUBSTITUTIONS:
            raise EvtxDecodeError(f"substitution count {count} @{cursor}")
        cursor += 4
        descriptors = []
        for _ in range(count):
            descriptors.append((self._u16(cursor), self.chunk[cursor + 2]))
            cursor += 4
        values: list[EvtxValue] = []
        for size, value_type in descriptors:
            values.append(self.value(cursor, size, value_type, depth))
            cursor += size
        items = self._instantiate(nodes, values, depth)
        return _EvtxInstantiated(tuple(items), template_offset, count), cursor

    # -- instantiation ----------------------------------------------------
    def _resolve(self, part: object, values: Sequence[EvtxValue]) -> list[object]:
        if isinstance(part, _EvtxSubstitution):
            if part.index >= len(values):
                return []
            value = values[part.index]
            if value.value_type == 0x00:
                return []
            if value.value_type == 0x21 and isinstance(value.raw, tuple):
                return list(value.raw)
            return [value]
        if isinstance(part, _EvtxInstantiated):
            return list(part.items)
        return [part]

    def _instantiate(
        self, nodes: Sequence[object], values: Sequence[EvtxValue], depth: int, *, inner: bool = False
    ) -> list[object]:
        output: list[object] = []
        for node in nodes:
            if isinstance(node, _EvtxTemplateElement):
                element = EvtxElement(node.name)
                for name, parts in node.attrs:
                    resolved = []
                    for part in parts:
                        for item in self._resolve(part, values):
                            if isinstance(item, EvtxValue):
                                resolved.append(item)
                            elif isinstance(item, EvtxElement):
                                resolved.append(EvtxValue(" ".join(_evtx_flatten_text(item.children)), None, 0x01))
                    if not resolved:
                        # Optional/NULL substitution: the attribute is not rendered.
                        continue
                    element.attrs.append(
                        (name, resolved[0] if len(resolved) == 1 else EvtxValue("".join(item.text for item in resolved), None, 0x01))
                    )
                # WHY: format of MS-EVEN6 2.2.12.1 and 3.1.4.7.2, as wevtapi renders it: a NULL optional substitution
                # leaves out the element around it. The dependency id alone does not, and the root of the record always stays.
                element.omitted = (inner or depth > 0) and any(
                    isinstance(part, _EvtxSubstitution)
                    and part.optional
                    and part.index < len(values)
                    and values[part.index].value_type == 0x00
                    for part in node.children
                )
                if not element.omitted:
                    element.children = self._instantiate(node.children, values, depth, inner=True)
                output.append(element)
            else:
                output.extend(self._resolve(node, values))
        return output

    # -- records ----------------------------------------------------------
    def decode_record(self, record_offset: int, record_size: int) -> dict[str, object]:
        self._tokens = 0
        self._lone_surrogates = 0
        body_start = record_offset + EVTX_RECORD_HEADER_SIZE
        body_end = record_offset + record_size - 4
        nodes, _ = self._parse(body_start, body_end, depth=0, stop_after_instance=True)
        template_offsets = [node.template_offset for node in nodes if isinstance(node, _EvtxInstantiated)]
        substitution_count = sum(node.substitution_count for node in nodes if isinstance(node, _EvtxInstantiated))
        roots = [item for item in self._instantiate(nodes, (), 0) if isinstance(item, EvtxElement)]
        if not roots:
            raise EvtxDecodeError("record has no root element")
        decoded = extract_evtx_event_fields(roots[0])
        decoded["template_offsets"] = template_offsets
        decoded["substitution_count"] = substitution_count
        decoded["root"] = roots[0]
        if self._lone_surrogates:
            decoded["lone_surrogate_references"] = self._lone_surrogates
        return decoded


def _evtx_flatten_text(items: Iterable[object]) -> list[str]:
    texts: list[str] = []
    for item in items:
        if isinstance(item, EvtxValue):
            if item.text:
                texts.append(item.text)
        elif isinstance(item, EvtxElement):
            texts.extend(_evtx_flatten_text(item.children))
    return texts


def _evtx_leaf_fields(element: EvtxElement, output: list[tuple[str, str, EvtxValue, bool]]) -> None:
    """``(name, path, value, omitted)`` of the attributes and the text of ``element`` and the elements below it."""
    for attribute, value in element.attrs:
        if attribute != "xmlns" and not attribute.startswith("xmlns:"):
            output.append((f"{element.name}.{attribute}", f"{element.name}/@{attribute}", value, element.omitted))
    children = element.elements()
    if not children:
        output.append((element.name, element.name, element.text_value(), element.omitted))
    for child in children:
        _evtx_leaf_fields(child, output)


def _evtx_unique_key(fields: Container[str], key: str) -> str:
    if key not in fields:
        return key
    index = 2
    while f"{key}_{index}" in fields:
        index += 1
    return f"{key}_{index}"


def extract_evtx_event_fields(event: EvtxElement) -> dict[str, object]:
    """System fields + ordered EventData/UserData map from a decoded record tree."""
    system_fields: dict[str, str] = {}
    system_raw: dict[str, object] = {}
    system = event.child("System")
    if system is not None:
        for element in system.elements():
            if element.omitted:
                continue
            text_key = EVTX_SYSTEM_TEXT_FIELDS.get(element.name)
            if text_key:
                value = element.text_value()
                if value.text or text_key not in system_fields:
                    system_fields[text_key] = value.text
                    system_raw[text_key] = value.raw
            for attribute, value in element.attrs:
                key = EVTX_SYSTEM_ATTRIBUTE_FIELDS.get((element.name, attribute))
                if key:
                    system_fields[key] = value.text
                    system_raw[key] = value.raw
    event_data: dict[str, str] = {}
    names: set[str] = set()
    sequence: list[dict[str, object]] = []
    source = ""
    section_names = ("EventData", "UserData", "ProcessingErrorData", "DebugData", "BinaryEventData")
    for section_name in section_names:
        section = event.child(section_name)
        if section is None:
            continue
        source = source or section_name
        pairs: list[tuple[str, EvtxValue, str, bool]] = []
        if section_name == "EventData":
            unnamed = 0
            for child in section.elements():
                if child.name == "Data":
                    name_value = child.attr("Name")
                    if name_value is not None and name_value.text:
                        key = name_value.text
                    else:
                        unnamed += 1
                        key = f"data_{unnamed}"
                    pairs.append((key, child.text_value(), f"Event/EventData/Data[{key}]", child.omitted))
                else:
                    leaves: list[tuple[str, str, EvtxValue, bool]] = []
                    _evtx_leaf_fields(child, leaves)
                    pairs.extend((name, value, f"Event/EventData/{path}", omitted) for name, path, value, omitted in leaves)
        else:
            leaves = []
            for child in section.elements():
                _evtx_leaf_fields(child, leaves)
            if not section.elements():
                leaves.append((section_name, section_name, section.text_value(), False))
            pairs.extend((name, value, f"Event/{section_name}/{path}", omitted) for name, path, value, omitted in leaves)
        for key, value, path, omitted in pairs:
            unique = _evtx_unique_key(names, key)
            names.add(unique)
            if not omitted:
                event_data[unique] = value.text
            sequence.append(
                {
                    "index": len(sequence),
                    "name": unique,
                    "value": value.text,
                    "path": path,
                    "section": section_name,
                    "value_type": binxml_value_type_name(value.value_type),
                    "confidence": "binxml-template-decoded",
                    **({"omitted": True} if omitted else {}),
                }
            )
    return {
        "system_fields": system_fields,
        "system_raw": system_raw,
        "event_data": event_data,
        "event_data_sequence": sequence,
        "event_data_source": source,
        "root_name": event.name,
    }


def render_evtx_element_xml(element: EvtxElement, limit: int = 4000) -> str:
    parts: list[str] = []
    size = 0

    def emit(text: str) -> bool:
        nonlocal size
        parts.append(text)
        size += len(text)
        return size < limit

    def walk(node: EvtxElement) -> bool:
        attrs = "".join(f' {name}="{html.escape(value.text, quote=True)}"' for name, value in node.attrs)
        if not node.children:
            return emit(f"<{node.name}{attrs}/>")
        if not emit(f"<{node.name}{attrs}>"):
            return False
        for child in node.children:
            if isinstance(child, EvtxElement):
                if not child.omitted and not walk(child):
                    return False
            elif not emit(html.escape(child.text, quote=False)):
                return False
        return emit(f"</{node.name}>")

    walk(element)
    return "".join(parts)[:limit]
