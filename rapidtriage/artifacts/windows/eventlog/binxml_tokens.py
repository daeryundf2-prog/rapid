"""BinXML token scan used when a record cannot be decoded with its chunk."""

from __future__ import annotations

import hashlib
import html
import struct
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from ..._shared import counter_items, decode_utf16le_string, read_u16, read_u32
from .binxml_decoder import EVTX_ENTITY_REFERENCES, _evtx_utf16_text
from .binxml_values import (
    binxml_value_field_map,
    binxml_value_type_counts,
    binxml_value_type_name,
    format_guid_le,
    read_binxml_counted_utf16,
    read_binxml_name,
    sid_to_string,
    systime_to_iso,
)
from .constants import (
    LONE_SURROGATE_CAUTION_LABEL,
    MAX_NATIVE_EVTX_BINXML_TOKENS,
    MAX_NATIVE_EVTX_NESTED_BINXML_BYTES,
    NATIVE_EVTX_BINXML_STATUS,
    is_lone_surrogate,
    lone_surrogate_reference_text,
)
from .values import filetime_to_iso

# WHY: MS-EVEN6 2.2.12 format: AttributeCharData = 0*(ValueText / Substitution / CharRef / EntityRef); 0x07 is CDATA.
_CHARACTER_DATA_TOKENS = frozenset({0x05, 0x07, 0x08, 0x09, 0x0D, 0x0E})
_NO_ATTRIBUTE_VALUE = "missing-value-text-token"


@dataclass(slots=True)
class _BinxmlScan:
    """What one pass over a BinXML token stream collected; ``stack`` holds the (name, path) of open elements.

    ``open_value`` is the value field that further character data belongs to: an attribute, or the text of an element."""

    stack: list[tuple[str, str]] = field(default_factory=list)
    open_value: dict[str, object] | None = None
    elements: list[Mapping[str, object]] = field(default_factory=list)
    value_fields: list[Mapping[str, object]] = field(default_factory=list)
    template_values: list[Mapping[str, object]] = field(default_factory=list)
    template_ids: list[str] = field(default_factory=list)
    tokens: Counter[str] = field(default_factory=Counter)
    rendered: list[str] = field(default_factory=list)
    version: dict[str, object] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def status(self) -> str:
        if not self.elements and not self.value_fields:
            return NATIVE_EVTX_BINXML_STATUS
        return "partial-tokenized" if self.warnings else "basic-rendered"

    def add_character_data(self, value: dict[str, object]) -> None:
        """Add the value field of one character data token to the open value, or start the text of the open element."""
        if self.open_value is not None:
            _append_value_part(self.open_value, value)
            return
        self.value_fields.append(value)
        if self.stack:
            self.open_value = value

    def in_attribute(self) -> bool:
        return self.open_value is not None and "attribute" in self.open_value

    def close_value(self) -> None:
        if self.in_attribute():
            self.rendered.append('"')
        self.open_value = None

    def substitution_count(self) -> int:
        return sum(1 for item in self.value_fields if item.get("confidence") == "binxml-template-substitution")


def _append_value_part(value: dict[str, object], part: Mapping[str, object]) -> None:
    first = value["value_type"] == _NO_ATTRIBUTE_VALUE
    value["text"] = f"{value['text']}{part.get('text') or ''}"
    value["value_type"] = part.get("value_type") if first else "StringType"
    for key in ("substitution_id", "expected_value_type", "optional", "nested_binxml"):
        if key in part:
            value[key] = part[key]
    if part.get("confidence") == "binxml-template-substitution":
        value["confidence"] = part["confidence"]


def parse_native_evtx_binxml(payload: bytes) -> dict[str, object]:
    if len(payload) < 4 or payload[0] != 0x0F:
        return {"status": NATIVE_EVTX_BINXML_STATUS, "reason": "missing-fragment-header"}

    scan = _scan_binxml_tokens(payload)
    substitution_count = scan.substitution_count()
    return {
        "status": "template-substituted-partial" if substitution_count else scan.status(),
        "version": scan.version,
        "token_counts": counter_items(scan.tokens),
        "elements": scan.elements[:100],
        "value_fields": scan.value_fields[:100],
        "value_field_map": binxml_value_field_map(scan.value_fields),
        "decoded_value_type_counts": binxml_value_type_counts(scan.value_fields),
        "template_values": scan.template_values[:100],
        "template_ids": sorted(set(scan.template_ids)),
        "template_value_count": len(scan.template_values),
        "template_substitution_count": substitution_count,
        "rendered_preview": "".join(scan.rendered)[:4000],
        "token_count": sum(scan.tokens.values()),
        "unsupported_token_count": sum(1 for item in scan.warnings if item.startswith("unsupported")),
        "warnings": scan.warnings[:25],
    }


def _scan_binxml_tokens(
    payload: bytes,
    *,
    template_body: bool = False,
    substitutions: Sequence[Mapping[str, object]] = (),
) -> _BinxmlScan:
    """Walk the tokens of a fragment, or of a template definition whose substitution tokens take ``substitutions``."""
    scan = _BinxmlScan()
    offset = 0
    while offset < len(payload) and sum(scan.tokens.values()) < MAX_NATIVE_EVTX_BINXML_TOKENS:
        token = payload[offset]
        token_kind = token & 0xBF
        more = bool(token & 0x40)
        scan.tokens[binxml_token_name(token)] += 1
        element, path = scan.stack[-1] if scan.stack else ("", "")
        if token_kind not in _CHARACTER_DATA_TOKENS:
            scan.close_value()

        if token == 0x00:
            break
        if token_kind == 0x0F:
            if offset + 4 > len(payload):
                scan.warnings.append("truncated-fragment-header")
                break
            scan.version = {
                "major_version": payload[offset + 1],
                "minor_version": payload[offset + 2],
                "flags": payload[offset + 3],
            }
            offset += 4
        elif token_kind == 0x01:
            has_dependency_id = _start_element_has_dependency_id(payload, offset)
            length_offset = offset + (3 if has_dependency_id else 1)
            name, after_name = read_binxml_name(payload, length_offset + 4)
            if not name:
                scan.warnings.append(f"truncated-start-element:{offset}")
                break
            if more:
                # WHY: format of MS-EVEN6 2.2.12: AttributeList starts with its DWORD byte length.
                after_name += 4
                if after_name > len(payload):
                    scan.warnings.append(f"truncated-attribute-list:{offset}")
                    break
            element_path = f"{path}/{name}" if scan.stack else name
            scan.stack.append((name, element_path))
            scan.elements.append(
                {
                    "name": name,
                    "path": element_path,
                    "offset": offset,
                    "dependency_id": read_u16(payload, offset + 1) if has_dependency_id else None,
                    "byte_length": read_u32(payload, length_offset),
                    "has_attribute_list": more,
                }
            )
            scan.rendered.append(f"<{name}")
            offset = after_name
        elif token_kind == 0x06:
            name, after_name = read_binxml_name(payload, offset + 1)
            if not name:
                scan.warnings.append(f"truncated-attribute:{offset}")
                break
            scan.open_value = {
                "element": element,
                "element_path": f"{path}/@{name}" if path else f"@{name}",
                "attribute": name,
                "text": "",
                "value_type": _NO_ATTRIBUTE_VALUE,
                "offset": offset,
                "confidence": "binxml-attribute",
                "more": more,
            }
            scan.value_fields.append(scan.open_value)
            scan.rendered.append(f' {name}="')
            offset = after_name
        elif token_kind == 0x02:
            scan.rendered.append(">")
            offset += 1
        elif token_kind == 0x03:
            scan.rendered.append("/>")
            if scan.stack:
                scan.stack.pop()
            offset += 1
        elif token_kind == 0x04:
            if scan.stack:
                scan.stack.pop()
            scan.rendered.append(f"</{element}>")
            offset += 1
        elif token_kind == 0x05:
            detail = read_inline_binxml_value_detail(payload, offset)
            text = str(detail.get("text") or "")
            value_field = {
                "element": element,
                "element_path": path,
                "text": text,
                "value_type": str(detail.get("value_type") or ""),
                "offset": offset,
                "confidence": "binxml-value-text",
                "more": more,
            }
            _attach_nested_binxml(value_field, detail)
            scan.add_character_data(value_field)
            scan.rendered.append(html.escape(text))
            offset = int(detail.get("next_offset") or offset + 1)
        elif token_kind in {0x07, 0x08, 0x09, 0x0A, 0x0B}:
            parsed = parse_binxml_misc_token(payload, offset, current_path=path)
            scan.warnings.extend(parsed["warnings"])
            for value_field in parsed["value_fields"]:
                if token_kind in _CHARACTER_DATA_TOKENS:
                    scan.add_character_data(value_field)
                else:
                    scan.value_fields.append(value_field)
            scan.rendered.append(str(parsed.get("rendered") or ""))
            offset = int(parsed.get("next_offset") or offset + 1)
        elif token_kind == 0x0C and not template_body:
            template = parse_binxml_template_instance(payload, offset)
            _merge_template_instance(scan, template)
            offset = int(template.get("next_offset") or offset + 1)
        elif token_kind in {0x0D, 0x0E} and template_body:
            if offset + 4 > len(payload):
                scan.warnings.append(f"truncated-substitution:{offset}")
                break
            _apply_substitution(scan, payload, offset, substitutions, optional=token_kind == 0x0E)
            offset += 4
        else:
            scan.warnings.append(f"unsupported-{'template-' if template_body else ''}token:0x{token:02x}@{offset}")
            offset += 1
    scan.close_value()
    return scan


def _start_element_has_dependency_id(payload: bytes, offset: int) -> bool:
    """False for the MS-EVEN6 4.7 layout (outside a template): length, then a name matching its stored hash."""
    if offset + 7 > len(payload) or offset + 5 + read_u32(payload, offset + 1) > len(payload):
        return True
    name, after_name = read_binxml_name(payload, offset + 5)
    if not name:
        return True
    name_hash = 0
    for (unit,) in struct.iter_unpack("<H", payload[offset + 9 : after_name - 2]):
        name_hash = (name_hash * 65599 + unit) & 0xFFFF
    return name_hash != read_u16(payload, offset + 5)


def _attach_nested_binxml(value_field: dict[str, object], source: Mapping[str, object]) -> None:
    nested = source.get("nested_binxml")
    if isinstance(nested, Mapping):
        value_field["nested_binxml"] = dict(nested)


def _merge_template_instance(scan: _BinxmlScan, template: Mapping[str, object]) -> None:
    template_id = str(template.get("template_id") or "")
    if template_id:
        scan.template_ids.append(template_id)
    scan.elements.extend(template["elements"])
    scan.value_fields.extend(template["value_fields"])
    scan.template_values.extend(template.get("template_values", []))
    scan.rendered.append(str(template["rendered_preview"]))
    scan.warnings.extend(template["warnings"])
    for item in template["token_counts"]:
        scan.tokens[str(item.get("value") or "unknown")] += int(item.get("count") or 0)


def _apply_substitution(
    scan: _BinxmlScan,
    payload: bytes,
    offset: int,
    substitutions: Sequence[Mapping[str, object]],
    *,
    optional: bool,
) -> None:
    substitution_id = read_u16(payload, offset + 1)
    expected_type = binxml_value_type_name(payload[offset + 3])
    value = substitutions[substitution_id] if substitution_id < len(substitutions) else {}
    text = str(value.get("text") or "")
    element, path = scan.stack[-1] if scan.stack else ("", "")
    if not text and optional and (scan.in_attribute() or not path.startswith("Event/EventData/")):
        return
    value_field = {
        "element": element,
        "element_path": path,
        "text": text,
        "value_type": str(value.get("value_type") or expected_type),
        "offset": offset,
        "confidence": "binxml-template-substitution",
        "substitution_id": substitution_id,
        "expected_value_type": expected_type,
        "optional": optional,
    }
    _attach_nested_binxml(value_field, value)
    scan.add_character_data(value_field)
    scan.rendered.append(html.escape(text))


def parse_binxml_template_instance(blob: bytes, offset: int) -> dict[str, object]:
    cursor = offset + 1
    if cursor >= len(blob) or blob[cursor] != 0x00:
        # WHY: the on-disk EVTX format has 0x01 here and chunk offsets behind it: nothing after it is a token.
        return _template_instance_failure("template-header-invalid", offset, len(blob), f"template-marker-missing:{offset}")
    if cursor + 21 > len(blob):
        return _template_instance_failure("template-header-truncated", offset, len(blob), f"template-header-truncated:{offset}")

    warnings: list[str] = []
    template_id = format_guid_le(blob[cursor + 1 : cursor + 17])
    template_length = read_u32(blob, cursor + 17)
    body_start = cursor + 21
    body_end = min(len(blob), body_start + template_length)
    if body_end <= body_start:
        warnings.append("template-definition-empty")
    if body_start + template_length > len(blob):
        warnings.append("template-definition-truncated")

    values, values_next_offset, value_warnings = read_binxml_template_values(blob, body_end)
    warnings.extend(value_warnings)
    body = _scan_binxml_tokens(blob[body_start:body_end], template_body=True, substitutions=values)
    warnings.extend(body.warnings[:25])
    value_fields = [
        {
            "element": "TemplateInstance",
            "element_path": "TemplateInstance",
            "text": template_id,
            "value_type": "TemplateInstance",
            "offset": offset,
            "confidence": "binxml-template-header",
            "template_marker": "0x00",
            "template_id": template_id,
            "template_definition_length": template_length,
        },
        *values,
        *body.value_fields,
    ]
    return {
        "status": "template-substituted-partial" if values else "template-tokenized",
        "offset": offset,
        "next_offset": values_next_offset,
        "template_id": template_id,
        "template_definition_length": template_length,
        "template_value_count": len(values),
        "template_values": values[:100],
        "elements": body.elements[:100],
        "value_fields": value_fields[:150],
        "rendered_preview": "".join(body.rendered)[:4000],
        "token_counts": counter_items(body.tokens),
        "warnings": warnings[:25],
    }


def _template_instance_failure(status: str, offset: int, next_offset: int, warning: str) -> dict[str, object]:
    return {
        "status": status,
        "offset": offset,
        "next_offset": next_offset,
        "warnings": [warning],
        "elements": [],
        "value_fields": [],
        "rendered_preview": "",
        "token_counts": [],
    }


def parse_binxml_misc_token(blob: bytes, offset: int, *, current_path: str) -> dict[str, object]:
    token = blob[offset]
    token_kind = token & 0xBF
    token_name = binxml_token_name(token)
    warnings: list[str] = []
    field_path = current_path or "BinXmlFragment"
    value_field: dict[str, object] = {
        "element": field_path.rsplit("/", 1)[-1],
        "element_path": field_path,
        "offset": offset,
        "more": bool(token & 0x40),
    }
    rendered = ""
    next_offset = offset + 1

    if token_kind == 0x07:
        text, next_offset = read_binxml_counted_utf16(blob, offset + 1)
        if next_offset <= offset + 1:
            warnings.append(f"truncated-cdata:{offset}")
        value_field.update(
            {
                "text": text,
                "value_type": "CDataSection",
                "confidence": "binxml-cdata-section",
            }
        )
        rendered = f"<![CDATA[{text}]]>"
    elif token_kind == 0x08:
        if offset + 3 > len(blob):
            warnings.append(f"truncated-character-reference:{offset}")
            text = ""
            next_offset = len(blob)
        else:
            code_point = read_u16(blob, offset + 1)
            if is_lone_surrogate(code_point):
                text = lone_surrogate_reference_text(code_point)
                warnings.append(f"{LONE_SURROGATE_CAUTION_LABEL}:{offset}")
            else:
                text = chr(code_point)
            next_offset = offset + 3
        value_field.update(
            {
                "text": text,
                "value_type": "CharacterReference",
                "confidence": "binxml-character-reference",
            }
        )
        rendered = html.escape(text)
    elif token_kind == 0x09:
        name, next_offset = read_binxml_name(blob, offset + 1)
        if not name:
            warnings.append(f"truncated-entity-reference:{offset}")
        text = EVTX_ENTITY_REFERENCES.get(name, f"&{name};") if name else ""
        value_field.update(
            {
                "text": text,
                "value_type": "EntityReference",
                "confidence": "binxml-entity-reference",
            }
        )
        rendered = f"&{html.escape(name)};" if name else ""
    elif token_kind == 0x0A:
        text, next_offset = read_binxml_name(blob, offset + 1)
        if not text:
            warnings.append(f"truncated-pi-target:{offset}")
        value_field.update(
            {
                "text": text,
                "value_type": "ProcessingInstructionTarget",
                "confidence": "binxml-processing-instruction-target",
            }
        )
        rendered = f"<?{html.escape(text)}" if text else ""
    elif token_kind == 0x0B:
        text, next_offset = read_binxml_counted_utf16(blob, offset + 1)
        if next_offset <= offset + 1:
            warnings.append(f"truncated-pi-data:{offset}")
        value_field.update(
            {
                "text": text,
                "value_type": "ProcessingInstructionData",
                "confidence": "binxml-processing-instruction-data",
            }
        )
        rendered = f" {html.escape(text)}?>" if text else "?>"
    else:
        warnings.append(f"unsupported-misc-token:0x{token:02x}@{offset}")
        value_field.update(
            {
                "text": "",
                "value_type": token_name,
                "confidence": "binxml-unsupported-misc-token",
            }
        )

    value_field["token_name"] = token_name
    return {
        "next_offset": next_offset,
        "rendered": rendered,
        "value_fields": [value_field],
        "warnings": warnings,
    }


_TRUNCATED_STRING_TYPES = {0x01: "truncated-string", 0x02: "truncated-ansi-string"}
_INLINE_FIXED_VALUE_SIZES = {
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


def read_inline_binxml_value_detail(blob: bytes, offset: int) -> dict[str, object]:
    if offset + 2 > len(blob):
        return {"text": "", "next_offset": offset + 1, "value_type": "truncated"}
    token = blob[offset]
    token_kind = token & 0xBF
    if token_kind != 0x05:
        return {"text": "", "next_offset": offset, "value_type": "missing-value-text-token"}
    value_type = blob[offset + 1]
    value_type_name = binxml_value_type_name(value_type)

    if value_type == 0x00:
        return {"text": "", "next_offset": offset + 2, "value_type": value_type_name}
    if value_type in {0x01, 0x02, 0x0E, 0x21}:
        truncated_type = _TRUNCATED_STRING_TYPES.get(value_type, f"truncated-{value_type_name.lower()}")
        if offset + 4 > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": truncated_type}
        start = offset + 4
        end = start + read_u16(blob, offset + 2) * (2 if value_type == 0x01 else 1)
        if end > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": truncated_type}
        if value_type == 0x01:
            return {"text": _evtx_utf16_text(blob[start:end]), "next_offset": end, "value_type": value_type_name}
        text, value = decode_binxml_template_value(blob[start:end], value_type)
        detail: dict[str, object] = {"text": text, "next_offset": end, "value_type": value_type_name}
        if value_type == 0x21 and isinstance(value, Mapping):
            detail["nested_binxml"] = dict(value)
        return detail
    if value_type == 0x13:
        start = offset + 2
        if start + 8 > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-sid"}
        end = start + 8 + blob[start + 1] * 4
        if end > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-sid"}
        text, _ = decode_binxml_template_value(blob[start:end], value_type)
        return {"text": text, "next_offset": end, "value_type": value_type_name}

    byte_count = _INLINE_FIXED_VALUE_SIZES.get(value_type)
    if byte_count is None:
        return {"text": "", "next_offset": offset + 2, "value_type": f"unsupported-type-0x{value_type:02x}"}
    start = offset + 2
    end = start + byte_count
    if end > len(blob):
        return {"text": "", "next_offset": len(blob), "value_type": f"truncated-{value_type_name.lower()}"}
    text, _ = decode_binxml_template_value(blob[start:end], value_type)
    return {"text": text, "next_offset": end, "value_type": value_type_name}


def read_binxml_template_values(blob: bytes, offset: int) -> tuple[list[dict[str, object]], int, list[str]]:
    warnings: list[str] = []
    values: list[dict[str, object]] = []
    if offset + 4 > len(blob):
        return values, offset, ["template-instance-data-missing"]
    value_count = read_u32(blob, offset)
    if value_count > 1024:
        return values, offset + 4, [f"template-value-count-too-large:{value_count}"]
    spec_offset = offset + 4
    value_offset = spec_offset + value_count * 4
    if value_offset > len(blob):
        return values, len(blob), ["template-value-spec-truncated"]

    specs: list[dict[str, int]] = []
    for index in range(value_count):
        entry_offset = spec_offset + index * 4
        length = read_u16(blob, entry_offset)
        value_type = blob[entry_offset + 2]
        reserved = blob[entry_offset + 3]
        if reserved != 0:
            warnings.append(f"template-value-spec-reserved-nonzero:{index}")
        specs.append({"length": length, "value_type": value_type})

    cursor = value_offset
    for index, spec in enumerate(specs):
        length = spec["length"]
        value_type = spec["value_type"]
        value_blob = blob[cursor : cursor + length]
        if cursor + length > len(blob):
            warnings.append(f"template-value-truncated:{index}")
            value_blob = blob[cursor:]
            cursor = len(blob)
        else:
            cursor += length
        text, normalized_value = decode_binxml_template_value(value_blob, value_type)
        value_row = {
            "element": "TemplateValue",
            "element_path": f"TemplateInstance/Value[{index}]",
            "text": text,
            "value": normalized_value,
            "value_type": binxml_value_type_name(value_type),
            "value_type_id": value_type,
            "value_length": length,
            "offset": cursor - len(value_blob),
            "confidence": "binxml-template-value",
            "substitution_id": index,
        }
        if value_type == 0x21 and isinstance(normalized_value, Mapping):
            value_row["nested_binxml"] = dict(normalized_value)
        values.append(value_row)
    return values, cursor, warnings


def decode_binxml_template_value(value_blob: bytes, value_type: int) -> tuple[str, object]:
    if value_type == 0x00:
        return "", None
    if value_type == 0x01:
        text = decode_utf16le_string(value_blob).rstrip("\x00")
        return text, text
    if value_type == 0x02:
        text = value_blob.rstrip(b"\x00").decode("latin-1", errors="replace")
        return text, text
    if value_type in {0x03, 0x04} and len(value_blob) >= 1:
        signed = value_type == 0x03
        value = int.from_bytes(value_blob[:1], "little", signed=signed)
        return str(value), value
    if value_type in {0x05, 0x06} and len(value_blob) >= 2:
        signed = value_type == 0x05
        value = int.from_bytes(value_blob[:2], "little", signed=signed)
        return str(value), value
    if value_type in {0x07, 0x08, 0x14} and len(value_blob) >= 4:
        signed = value_type == 0x07
        value = int.from_bytes(value_blob[:4], "little", signed=signed)
        text = f"0x{value:08x}" if value_type == 0x14 else str(value)
        return text, value
    if value_type in {0x09, 0x0A, 0x15} and len(value_blob) >= 8:
        signed = value_type == 0x09
        value = int.from_bytes(value_blob[:8], "little", signed=signed)
        text = f"0x{value:016x}" if value_type == 0x15 else str(value)
        return text, value
    if value_type == 0x10 and len(value_blob) in {4, 8}:
        value = int.from_bytes(value_blob, "little")
        return f"0x{value:x}", value
    if value_type == 0x0D and value_blob:
        value = value_blob[0] != 0
        return str(value).lower(), value
    if value_type == 0x0B and len(value_blob) >= 4:
        value = struct.unpack("<f", value_blob[:4])[0]
        return f"{value:.6g}", value
    if value_type == 0x0C and len(value_blob) >= 8:
        value = struct.unpack("<d", value_blob[:8])[0]
        return f"{value:.12g}", value
    if value_type == 0x0F and len(value_blob) >= 16:
        text = format_guid_le(value_blob[:16])
        return text, text
    if value_type == 0x11 and len(value_blob) >= 8:
        text = filetime_to_iso(int.from_bytes(value_blob[:8], "little", signed=False))
        return text, text
    if value_type == 0x12 and len(value_blob) >= 16:
        text = systime_to_iso(value_blob[:16])
        return text, text
    if value_type == 0x13:
        text = sid_to_string(value_blob)
        return text, text
    if value_type == 0x0E:
        text = value_blob.hex()
        return text, text
    if value_type == 0x21:
        nested = parse_nested_binxml_value(value_blob)
        text = str(nested.get("rendered_preview") or nested.get("value_text_preview") or value_blob.hex())
        return text[:1000], nested
    text = value_blob.hex()
    return text, text


def parse_nested_binxml_value(value_blob: bytes) -> dict[str, object]:
    if len(value_blob) > MAX_NATIVE_EVTX_NESTED_BINXML_BYTES:
        return {
            "profile_version": "evtx-nested-binxml-value-v1",
            "status": "nested-binxml-too-large",
            "byte_count": len(value_blob),
            "sha256": hashlib.sha256(value_blob).hexdigest(),
            "rendered_preview": "",
            "value_text_preview": "",
            "warnings": ["nested-binxml-size-cap-exceeded"],
        }
    is_fragment = value_blob.startswith(b"\x0f")
    # WHY: a fragment header is four bytes; a shorter EVTX value has no tokens to report.
    scan = _BinxmlScan() if is_fragment and len(value_blob) < 4 else _scan_binxml_tokens(value_blob, template_body=not is_fragment)
    value_fields = scan.value_fields[:100] if is_fragment else scan.value_fields
    substituted = is_fragment and scan.substitution_count() > 0
    return {
        "profile_version": "evtx-nested-binxml-value-v1",
        "status": "template-substituted-partial" if substituted else scan.status(),
        "byte_count": len(value_blob),
        "sha256": hashlib.sha256(value_blob).hexdigest(),
        "rendered_preview": "".join(scan.rendered)[:1000],
        "value_text_preview": " ".join(
            str(item.get("text") or "") for item in value_fields if str(item.get("text") or "").strip()
        )[:1000],
        "value_field_count": len(value_fields),
        "value_field_map": binxml_value_field_map(scan.value_fields),
        "decoded_value_type_counts": binxml_value_type_counts(scan.value_fields),
        "token_counts": counter_items(scan.tokens),
        "template_ids": sorted(set(scan.template_ids)),
        "warnings": scan.warnings[:10],
    }


_BINXML_TOKEN_NAMES = {
    0x00: "EOFToken",
    0x01: "OpenStartElementToken",
    0x41: "OpenStartElementTokenMore",
    0x02: "CloseStartElementToken",
    0x03: "CloseEmptyElementToken",
    0x04: "EndElementToken",
    0x05: "ValueTextToken",
    0x45: "ValueTextTokenMore",
    0x06: "AttributeToken",
    0x46: "AttributeTokenMore",
    0x07: "CDataSectionToken",
    0x08: "CharRefToken",
    0x09: "EntityRefToken",
    0x0A: "PITargetToken",
    0x0B: "PIDataToken",
    0x0C: "TemplateInstanceToken",
    0x0D: "NormalSubstitutionToken",
    0x0E: "OptionalSubstitutionToken",
    0x0F: "FragmentHeaderToken",
}


def binxml_token_name(token: int) -> str:
    return _BINXML_TOKEN_NAMES.get(token, f"UnknownToken0x{token:02x}")
