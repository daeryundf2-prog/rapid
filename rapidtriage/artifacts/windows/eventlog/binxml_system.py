"""System section of a record recovered through its chunk template definition."""

from __future__ import annotations

from collections.abc import Mapping

from ..._shared import decode_utf16le_string, read_u16, read_u32
from .binxml_tokens import read_binxml_template_values, read_inline_binxml_value_detail
from .constants import EVTX_RECORD_HEADER_SIZE, MAX_NATIVE_EVTX_BINXML_TOKENS
from .indicators import native_evtx_promoted_fields


def read_evtx_chunk_string(chunk_data: bytes, name_offset: int) -> tuple[str, int]:
    """Read a BinXML NameStringNode from chunk coordinates.

    Layout: dword next_offset, word hash, word char_count, UTF-16 name, word
    terminator. Returns (name, total_node_length) so inline instances can be
    skipped with the same math python-evtx uses.
    """
    if name_offset < 0 or name_offset + 8 > len(chunk_data):
        return "", 0
    char_count = read_u16(chunk_data, name_offset + 6)
    start = name_offset + 8
    end = start + char_count * 2
    terminator_end = end + 2
    if terminator_end > len(chunk_data):
        return "", 0
    return decode_utf16le_string(chunk_data[start:end]), 8 + char_count * 2 + 2


def read_evtx_chunk_name_or_inline(chunk_data: bytes, name_offset: int) -> tuple[str, int]:
    """Resolve a template name either from the chunk heap or inline.

    python-evtx treats a forward-pointing offset as an inline NameStringNode
    that follows the token; backward offsets index the chunk string heap.
    Callers compute inline-vs-heap by comparing name_offset with their own
    token offset.
    """
    return read_evtx_chunk_string(chunk_data, name_offset)


def walk_evtx_template_definition(
    chunk_data: bytes, tree_offset: int, tree_length: int
) -> tuple[dict[int, str], dict[str, str], list[str]]:
    """Map substitution indexes to BinXML element/attribute paths.

    Walks the template definition tree that follows a TemplateNode header.
    Names are resolved through the chunk string heap; substitution tokens
    (0x0D normal / 0x0E conditional) record the element or attribute path
    they replace. Literal value tokens are collected separately because
    templates can bake constant text (for example ``<Computer>``) into the
    definition itself.
    """
    mapping: dict[int, str] = {}
    static_values: dict[str, str] = {}
    warnings: list[str] = []
    stack: list[str] = []
    pending_attribute = ""
    offset = tree_offset
    end = min(len(chunk_data), tree_offset + max(tree_length, 0))
    guard = 0
    while offset < end and guard < MAX_NATIVE_EVTX_BINXML_TOKENS:
        guard += 1
        token = chunk_data[offset]
        kind = token & 0x3F
        if kind == 0x00:
            break
        if kind == 0x0F:
            offset += 4
            continue
        if kind == 0x01:
            flags = token >> 4
            name_offset = read_u32(chunk_data, offset + 7)
            name, name_node_length = read_evtx_chunk_name_or_inline(chunk_data, name_offset)
            if not name:
                warnings.append(f"definition-open-start-element-unnamed:{offset}")
                break
            stack.append(name)
            inline_name = name_offset > offset
            offset += 11 + (4 if flags & 0x04 else 0) + (name_node_length if inline_name else 0)
            continue
        if kind == 0x06:
            name_offset = read_u32(chunk_data, offset + 1)
            name, name_node_length = read_evtx_chunk_name_or_inline(chunk_data, name_offset)
            if not name:
                warnings.append(f"definition-attribute-unnamed:{offset}")
                break
            pending_attribute = name
            inline_name = name_offset > offset
            offset += 5 + (name_node_length if inline_name else 0)
            continue
        if kind == 0x05:
            detail = read_inline_binxml_value_detail(chunk_data, offset)
            text = str(detail.get("text") or "")
            if text and stack and not isinstance(detail.get("nested_binxml"), Mapping):
                base = "/".join(stack)
                path = f"{base}/@{pending_attribute}" if pending_attribute else base
                static_values.setdefault(path, text)
            pending_attribute = ""
            offset = int(detail.get("next_offset") or offset + 2)
            continue
        if kind in (0x0D, 0x0E):
            if offset + 4 > end:
                break
            index = read_u16(chunk_data, offset + 1)
            if stack:
                base = "/".join(stack)
                mapping[index] = f"{base}/@{pending_attribute}" if pending_attribute else base
            pending_attribute = ""
            offset += 4
            continue
        if kind in (0x02, 0x03, 0x04):
            pending_attribute = ""
            if stack and kind in (0x03, 0x04):
                stack.pop()
            offset += 1
            continue
        warnings.append(f"definition-unsupported-token:0x{token:02x}@{offset}")
        break
    if guard >= MAX_NATIVE_EVTX_BINXML_TOKENS:
        warnings.append("definition-token-budget-exhausted")
    return mapping, static_values, warnings


def decode_evtx_system_section(
    chunk_data: bytes,
    record_chunk_offset: int,
    *,
    template_cache: dict[tuple[int, int], tuple[dict[int, str], dict[str, str], list[str]]] | None = None,
) -> dict[str, object]:
    """Decode the System section of a native EVTX record via its template.

    Resolves named System/EventData fields through the record's template
    definition and chunk string heap so rows carry provider, event id,
    record id, computer, and channel semantics without relying on
    string-scan heuristics.
    """
    result: dict[str, object] = {
        "profile_version": "evtx-system-decode-v1",
        "status": "not-attempted",
        "system_fields": {},
        "value_fields": [],
        "substitution_count": 0,
        "warnings": [],
    }
    payload_offset = record_chunk_offset + EVTX_RECORD_HEADER_SIZE
    if payload_offset >= len(chunk_data) or chunk_data[payload_offset] != 0x0F:
        result["status"] = "missing-fragment-header"
        return result
    if payload_offset + 14 > len(chunk_data) or (chunk_data[payload_offset + 4] & 0x3F) != 0x0C:
        result["status"] = "no-template-instance"
        return result
    template_offset = read_u32(chunk_data, payload_offset + 10)
    if template_offset <= 0 or template_offset + 24 > len(chunk_data):
        result["status"] = "template-offset-out-of-bounds"
        return result
    data_length = read_u32(chunk_data, template_offset + 20)
    if data_length <= 0 or template_offset + 24 + data_length > len(chunk_data):
        result["status"] = "template-length-out-of-bounds"
        return result
    cache_key = (template_offset, data_length)
    cached = template_cache.get(cache_key) if template_cache is not None else None
    if cached is None:
        cached = walk_evtx_template_definition(chunk_data, template_offset + 24, data_length)
        if template_cache is not None:
            template_cache[cache_key] = cached
    mapping, static_values, warnings = cached
    # Records carry two TemplateInstance layouts: the first record using a
    # template embeds the definition inline (u32 0 marker, then a 24-byte
    # template-entry header + definition); later records reference the chunk
    # template table and store the substitution value count directly.
    values_cursor = payload_offset + 14
    values_offset = values_cursor
    if values_cursor + 24 <= len(chunk_data) and read_u32(chunk_data, values_cursor) == 0:
        inline_length = read_u32(chunk_data, values_cursor + 20)
        if 0 < inline_length <= len(chunk_data) - (values_cursor + 24):
            values_offset = values_cursor + 24 + inline_length
    values, _, value_warnings = read_binxml_template_values(chunk_data, values_offset)
    result["warnings"] = [*warnings, *value_warnings]
    value_fields: list[dict[str, object]] = []
    for row in values:
        if not isinstance(row, Mapping):
            continue
        index = int(row.get("substitution_id") or 0)
        path = mapping.get(index)
        if not path:
            continue
        value_fields.append(
            {
                "element": path.split("/")[-1],
                "element_path": path,
                "text": str(row.get("text") or ""),
                "value": row.get("value"),
                "value_type": row.get("value_type"),
                "substitution_id": index,
                "confidence": "binxml-template-substitution-named",
            }
        )
    for path, text in static_values.items():
        if not path.startswith("Event/System/"):
            continue
        value_fields.append(
            {
                "element": path.split("/")[-1],
                "element_path": path,
                "text": text,
                "value": text,
                "value_type": "StringType",
                "confidence": "binxml-template-static-text",
            }
        )
    result["value_fields"] = value_fields[:200]
    result["static_field_count"] = len(static_values)
    result["substitution_count"] = sum(
        1 for row in value_fields if row.get("confidence") == "binxml-template-substitution-named"
    )
    promoted = native_evtx_promoted_fields({"value_fields": value_fields})
    system_fields = promoted.get("system_fields")
    result["system_fields"] = system_fields if isinstance(system_fields, Mapping) else {}
    event_data = promoted.get("event_data_fields")
    result["event_data_fields"] = event_data if isinstance(event_data, Mapping) else {}
    result["status"] = "decoded" if system_fields else "decoded-without-system-fields"
    return result
