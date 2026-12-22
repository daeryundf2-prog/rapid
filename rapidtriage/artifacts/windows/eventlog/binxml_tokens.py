"""BinXML token scan used when a record cannot be decoded with its chunk."""

from __future__ import annotations

import hashlib
import html
import struct
from collections import Counter
from collections.abc import Mapping, Sequence

from ..._shared import counter_items, decode_utf16le_string, read_u16, read_u32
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


def parse_native_evtx_binxml(payload: bytes) -> dict[str, object]:
    if len(payload) < 4 or payload[0] != 0x0F:
        return {"status": NATIVE_EVTX_BINXML_STATUS, "reason": "missing-fragment-header"}

    offset = 0
    stack: list[dict[str, object]] = []
    elements: list[dict[str, object]] = []
    value_fields: list[dict[str, object]] = []
    template_values: list[dict[str, object]] = []
    template_ids: list[str] = []
    tokens: Counter[str] = Counter()
    rendered: list[str] = []
    version: dict[str, object] = {}
    warnings: list[str] = []

    while offset < len(payload) and sum(tokens.values()) < MAX_NATIVE_EVTX_BINXML_TOKENS:
        token = payload[offset]
        token_kind = token & 0xBF
        more = bool(token & 0x40)
        tokens[binxml_token_name(token)] += 1

        if token == 0x00:
            offset += 1
            break
        if token_kind == 0x0F:
            if offset + 4 > len(payload):
                warnings.append("truncated-fragment-header")
                break
            version = {
                "major_version": payload[offset + 1],
                "minor_version": payload[offset + 2],
                "flags": payload[offset + 3],
            }
            offset += 4
            continue
        if token_kind == 0x01:
            next_offset = offset + 1
            dependency_id = read_u16(payload, next_offset)
            byte_length = read_u32(payload, next_offset + 2)
            name, after_name = read_binxml_name(payload, next_offset + 6)
            if not name:
                warnings.append(f"truncated-start-element:{offset}")
                break
            path = "/".join([str(item.get("name") or "") for item in stack] + [name])
            stack.append({"name": name, "path": path, "open": False})
            elements.append(
                {
                    "name": name,
                    "path": path,
                    "offset": offset,
                    "dependency_id": dependency_id,
                    "byte_length": byte_length,
                    "has_attribute_list": more,
                }
            )
            rendered.append(f"<{name}")
            offset = after_name
            continue
        if token_kind == 0x06:
            name, after_name = read_binxml_name(payload, offset + 1)
            if not name:
                warnings.append(f"truncated-attribute:{offset}")
                break
            detail = read_inline_binxml_value_detail(payload, after_name)
            text = str(detail.get("text") or "")
            after_value = int(detail.get("next_offset") or after_name)
            value_type = str(detail.get("value_type") or "")
            current_path = str(stack[-1].get("path") or "") if stack else ""
            field = {
                "element": str(stack[-1].get("name") or "") if stack else "",
                "element_path": f"{current_path}/@{name}" if current_path else f"@{name}",
                "attribute": name,
                "text": text,
                "value_type": value_type,
                "offset": offset,
                "confidence": "binxml-attribute",
                "more": more,
            }
            if isinstance(detail.get("nested_binxml"), Mapping):
                field["nested_binxml"] = dict(detail["nested_binxml"])
            value_fields.append(field)
            rendered.append(f' {name}="{html.escape(text)}"')
            offset = after_value
            continue
        if token_kind == 0x02:
            if stack:
                stack[-1]["open"] = True
            rendered.append(">")
            offset += 1
            continue
        if token_kind == 0x03:
            rendered.append("/>")
            if stack:
                stack.pop()
            offset += 1
            continue
        if token_kind == 0x04:
            name = str(stack.pop().get("name") or "") if stack else ""
            rendered.append(f"</{name}>")
            offset += 1
            continue
        if token_kind == 0x05:
            detail = read_inline_binxml_value_detail(payload, offset)
            text = str(detail.get("text") or "")
            after_value = int(detail.get("next_offset") or offset + 1)
            value_type = str(detail.get("value_type") or "")
            current = stack[-1] if stack else {}
            current_path = str(current.get("path") or "")
            field = {
                "element": str(current.get("name") or ""),
                "element_path": current_path,
                "text": text,
                "value_type": value_type,
                "offset": offset,
                "confidence": "binxml-value-text",
                "more": more,
            }
            if isinstance(detail.get("nested_binxml"), Mapping):
                field["nested_binxml"] = dict(detail["nested_binxml"])
            value_fields.append(field)
            rendered.append(html.escape(text))
            offset = after_value
            continue
        if token_kind in {0x07, 0x08, 0x09, 0x0A, 0x0B}:
            current = stack[-1] if stack else {}
            parsed = parse_binxml_misc_token(payload, offset, current_path=str(current.get("path") or ""))
            warnings.extend(parsed["warnings"])
            value_fields.extend(parsed["value_fields"])
            rendered.append(str(parsed.get("rendered") or ""))
            offset = int(parsed.get("next_offset") or offset + 1)
            continue
        if token_kind == 0x0C:
            template = parse_binxml_template_instance(payload, offset)
            template_id = str(template.get("template_id") or "")
            if template_id:
                template_ids.append(template_id)
            elements.extend(item for item in template.get("elements", []) if isinstance(item, Mapping))
            value_fields.extend(item for item in template.get("value_fields", []) if isinstance(item, Mapping))
            template_values.extend(item for item in template.get("template_values", []) if isinstance(item, Mapping))
            rendered.append(str(template.get("rendered_preview") or ""))
            warnings.extend(str(item) for item in template.get("warnings", []) if str(item))
            template_counts = template.get("token_counts", [])
            if isinstance(template_counts, list):
                for item in template_counts:
                    if isinstance(item, Mapping):
                        tokens[str(item.get("value") or "unknown")] += int(item.get("count") or 0)
            offset = int(template.get("next_offset") or offset + 1)
            continue

        warnings.append(f"unsupported-token:0x{token:02x}@{offset}")
        offset += 1

    has_template_substitution = any(
        isinstance(item, Mapping) and item.get("confidence") == "binxml-template-substitution"
        for item in value_fields
    )
    status = "template-substituted-partial" if has_template_substitution else (
        "basic-rendered" if elements or value_fields else NATIVE_EVTX_BINXML_STATUS
    )
    if warnings and not has_template_substitution:
        status = "partial-tokenized" if elements or value_fields else NATIVE_EVTX_BINXML_STATUS
    return {
        "status": status,
        "version": version,
        "token_counts": counter_items(tokens),
        "elements": elements[:100],
        "value_fields": value_fields[:100],
        "value_field_map": binxml_value_field_map(value_fields),
        "decoded_value_type_counts": binxml_value_type_counts(value_fields),
        "template_values": template_values[:100],
        "template_ids": sorted(set(template_ids)),
        "template_value_count": len(template_values),
        "template_substitution_count": sum(
            1
            for item in value_fields
            if isinstance(item, Mapping) and item.get("confidence") == "binxml-template-substitution"
        ),
        "rendered_preview": "".join(rendered)[:4000],
        "token_count": sum(tokens.values()),
        "unsupported_token_count": sum(1 for item in warnings if str(item).startswith("unsupported")),
        "warnings": warnings[:25],
    }


def parse_binxml_template_instance(blob: bytes, offset: int) -> dict[str, object]:
    warnings: list[str] = []
    cursor = offset + 1
    if cursor >= len(blob) or blob[cursor] != 0xB0:
        return {
            "status": "template-header-invalid",
            "offset": offset,
            "next_offset": offset + 1,
            "warnings": [f"template-marker-missing:{offset}"],
            "elements": [],
            "value_fields": [],
            "rendered_preview": "",
            "token_counts": [],
        }
    if cursor + 21 > len(blob):
        return {
            "status": "template-header-truncated",
            "offset": offset,
            "next_offset": len(blob),
            "warnings": [f"template-header-truncated:{offset}"],
            "elements": [],
            "value_fields": [],
            "rendered_preview": "",
            "token_counts": [],
        }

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
    fragment = parse_binxml_fragment_tokens(blob[body_start:body_end], substitutions=values)
    warnings.extend(str(item) for item in fragment.get("warnings", []) if str(item))
    value_fields = [
        {
            "element": "TemplateInstance",
            "element_path": "TemplateInstance",
            "text": template_id,
            "value_type": "TemplateInstance",
            "offset": offset,
            "confidence": "binxml-template-header",
            "template_marker": "0xb0",
            "template_id": template_id,
            "template_definition_length": template_length,
        }
    ]
    value_fields.extend(values)
    value_fields.extend(item for item in fragment.get("value_fields", []) if isinstance(item, Mapping))
    return {
        "status": "template-substituted-partial" if values else "template-tokenized",
        "offset": offset,
        "next_offset": values_next_offset,
        "template_id": template_id,
        "template_definition_length": template_length,
        "template_value_count": len(values),
        "template_values": values[:100],
        "elements": list(fragment.get("elements", []))[:100],
        "value_fields": value_fields[:150],
        "rendered_preview": str(fragment.get("rendered_preview") or "")[:4000],
        "token_counts": list(fragment.get("token_counts", [])),
        "warnings": warnings[:25],
    }


def parse_binxml_fragment_tokens(
    payload: bytes,
    *,
    substitutions: Sequence[Mapping[str, object]] | None = None,
) -> dict[str, object]:
    offset = 0
    stack: list[dict[str, object]] = []
    elements: list[dict[str, object]] = []
    value_fields: list[dict[str, object]] = []
    tokens: Counter[str] = Counter()
    rendered: list[str] = []
    version: dict[str, object] = {}
    warnings: list[str] = []
    substitution_values = list(substitutions or [])

    while offset < len(payload) and sum(tokens.values()) < MAX_NATIVE_EVTX_BINXML_TOKENS:
        token = payload[offset]
        token_kind = token & 0xBF
        more = bool(token & 0x40)
        tokens[binxml_token_name(token)] += 1
        if token == 0x00:
            offset += 1
            break
        if token_kind == 0x0F:
            if offset + 4 > len(payload):
                warnings.append("truncated-fragment-header")
                break
            version = {
                "major_version": payload[offset + 1],
                "minor_version": payload[offset + 2],
                "flags": payload[offset + 3],
            }
            offset += 4
            continue
        if token_kind == 0x01:
            next_offset = offset + 1
            dependency_id = read_u16(payload, next_offset)
            byte_length = read_u32(payload, next_offset + 2)
            name, after_name = read_binxml_name(payload, next_offset + 6)
            if not name:
                warnings.append(f"truncated-start-element:{offset}")
                break
            path = "/".join([str(item.get("name") or "") for item in stack] + [name])
            stack.append({"name": name, "path": path, "open": False})
            elements.append(
                {
                    "name": name,
                    "path": path,
                    "offset": offset,
                    "dependency_id": dependency_id,
                    "byte_length": byte_length,
                    "has_attribute_list": more,
                }
            )
            rendered.append(f"<{name}")
            offset = after_name
            continue
        if token_kind == 0x06:
            name, after_name = read_binxml_name(payload, offset + 1)
            if not name:
                warnings.append(f"truncated-attribute:{offset}")
                break
            detail = read_inline_binxml_value_detail(payload, after_name)
            text = str(detail.get("text") or "")
            after_value = int(detail.get("next_offset") or after_name)
            value_type = str(detail.get("value_type") or "")
            current_path = str(stack[-1].get("path") or "") if stack else ""
            field = {
                "element": str(stack[-1].get("name") or "") if stack else "",
                "element_path": f"{current_path}/@{name}" if current_path else f"@{name}",
                "attribute": name,
                "text": text,
                "value_type": value_type,
                "offset": offset,
                "confidence": "binxml-attribute",
                "more": more,
            }
            if isinstance(detail.get("nested_binxml"), Mapping):
                field["nested_binxml"] = dict(detail["nested_binxml"])
            value_fields.append(field)
            rendered.append(f' {name}="{html.escape(text)}"')
            offset = after_value
            continue
        if token_kind == 0x02:
            if stack:
                stack[-1]["open"] = True
            rendered.append(">")
            offset += 1
            continue
        if token_kind == 0x03:
            rendered.append("/>")
            if stack:
                stack.pop()
            offset += 1
            continue
        if token_kind == 0x04:
            name = str(stack.pop().get("name") or "") if stack else ""
            rendered.append(f"</{name}>")
            offset += 1
            continue
        if token_kind == 0x05:
            detail = read_inline_binxml_value_detail(payload, offset)
            text = str(detail.get("text") or "")
            after_value = int(detail.get("next_offset") or offset + 1)
            value_type = str(detail.get("value_type") or "")
            current = stack[-1] if stack else {}
            current_path = str(current.get("path") or "")
            field = {
                "element": str(current.get("name") or ""),
                "element_path": current_path,
                "text": text,
                "value_type": value_type,
                "offset": offset,
                "confidence": "binxml-value-text",
                "more": more,
            }
            if isinstance(detail.get("nested_binxml"), Mapping):
                field["nested_binxml"] = dict(detail["nested_binxml"])
            value_fields.append(field)
            rendered.append(html.escape(text))
            offset = after_value
            continue
        if token_kind in {0x07, 0x08, 0x09, 0x0A, 0x0B}:
            current = stack[-1] if stack else {}
            parsed = parse_binxml_misc_token(payload, offset, current_path=str(current.get("path") or ""))
            warnings.extend(parsed["warnings"])
            value_fields.extend(parsed["value_fields"])
            rendered.append(str(parsed.get("rendered") or ""))
            offset = int(parsed.get("next_offset") or offset + 1)
            continue
        if token_kind in {0x0D, 0x0E}:
            if offset + 4 > len(payload):
                warnings.append(f"truncated-substitution:{offset}")
                break
            substitution_id = read_u16(payload, offset + 1)
            expected_type = payload[offset + 3]
            current = stack[-1] if stack else {}
            current_path = str(current.get("path") or "")
            value = substitution_values[substitution_id] if substitution_id < len(substitution_values) else {}
            text = str(value.get("text") or "") if isinstance(value, Mapping) else ""
            value_type = str(value.get("value_type") or binxml_value_type_name(expected_type)) if isinstance(value, Mapping) else binxml_value_type_name(expected_type)
            optional = token_kind == 0x0E
            if not text and optional:
                offset += 4
                continue
            value_fields.append(
                {
                    "element": str(current.get("name") or ""),
                    "element_path": current_path,
                    "text": text,
                    "value_type": value_type,
                    "offset": offset,
                    "confidence": "binxml-template-substitution",
                    "substitution_id": substitution_id,
                    "expected_value_type": binxml_value_type_name(expected_type),
                    "optional": optional,
                }
            )
            if isinstance(value, Mapping) and isinstance(value.get("nested_binxml"), Mapping):
                value_fields[-1]["nested_binxml"] = dict(value["nested_binxml"])
            rendered.append(html.escape(text))
            offset += 4
            continue
        warnings.append(f"unsupported-template-token:0x{token:02x}@{offset}")
        offset += 1

    status = "basic-rendered" if elements or value_fields else NATIVE_EVTX_BINXML_STATUS
    if warnings:
        status = "partial-tokenized" if elements or value_fields else NATIVE_EVTX_BINXML_STATUS
    return {
        "status": status,
        "version": version,
        "token_counts": counter_items(tokens),
        "elements": elements,
        "value_fields": value_fields,
        "value_field_map": binxml_value_field_map(value_fields),
        "decoded_value_type_counts": binxml_value_type_counts(value_fields),
        "rendered_preview": "".join(rendered)[:4000],
        "token_count": sum(tokens.values()),
        "unsupported_token_count": sum(1 for item in warnings if str(item).startswith("unsupported")),
        "warnings": warnings[:25],
    }


def parse_binxml_misc_token(blob: bytes, offset: int, *, current_path: str) -> dict[str, object]:
    token = blob[offset]
    token_kind = token & 0xBF
    token_name = binxml_token_name(token)
    warnings: list[str] = []
    field_path = current_path or "BinXmlFragment"
    field: dict[str, object] = {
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
        field.update(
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
        field.update(
            {
                "text": text,
                "value_type": "CharacterReference",
                "confidence": "binxml-character-reference",
            }
        )
        rendered = html.escape(text)
    elif token_kind == 0x09:
        text, next_offset = read_binxml_name(blob, offset + 1)
        if not text:
            warnings.append(f"truncated-entity-reference:{offset}")
        field.update(
            {
                "text": text,
                "value_type": "EntityReference",
                "confidence": "binxml-entity-reference",
            }
        )
        rendered = f"&{html.escape(text)};" if text else ""
    elif token_kind == 0x0A:
        text, next_offset = read_binxml_name(blob, offset + 1)
        if not text:
            warnings.append(f"truncated-pi-target:{offset}")
        field.update(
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
        field.update(
            {
                "text": text,
                "value_type": "ProcessingInstructionData",
                "confidence": "binxml-processing-instruction-data",
            }
        )
        rendered = f" {html.escape(text)}?>" if text else "?>"
    else:
        warnings.append(f"unsupported-misc-token:0x{token:02x}@{offset}")
        field.update(
            {
                "text": "",
                "value_type": token_name,
                "confidence": "binxml-unsupported-misc-token",
            }
        )

    field["token_name"] = token_name
    return {
        "next_offset": next_offset,
        "rendered": rendered,
        "value_fields": [field] if field.get("text") or field.get("confidence") else [],
        "warnings": warnings,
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
    if value_type == 0x01:
        if offset + 4 > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-string"}
        char_count = read_u16(blob, offset + 2)
        start = offset + 4
        end = start + char_count * 2
        if end > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-string"}
        text = decode_utf16le_string(blob[start:end])
        return {"text": text, "next_offset": end, "value_type": value_type_name}
    if value_type == 0x02:
        if offset + 4 > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-ansi-string"}
        byte_count = read_u16(blob, offset + 2)
        start = offset + 4
        end = start + byte_count
        if end > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-ansi-string"}
        text, _ = decode_binxml_template_value(blob[start:end], value_type)
        return {"text": text, "next_offset": end, "value_type": value_type_name}
    if value_type in {0x0E, 0x21}:
        if offset + 4 > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": f"truncated-{value_type_name.lower()}"}
        byte_count = read_u16(blob, offset + 2)
        start = offset + 4
        end = start + byte_count
        if end > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": f"truncated-{value_type_name.lower()}"}
        text, value = decode_binxml_template_value(blob[start:end], value_type)
        detail: dict[str, object] = {"text": text, "next_offset": end, "value_type": value_type_name}
        if value_type == 0x21 and isinstance(value, Mapping):
            detail["nested_binxml"] = dict(value)
        return detail
    if value_type == 0x13:
        start = offset + 2
        if start + 8 > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-sid"}
        sub_authority_count = blob[start + 1]
        byte_count = 8 + sub_authority_count * 4
        end = start + byte_count
        if end > len(blob):
            return {"text": "", "next_offset": len(blob), "value_type": "truncated-sid"}
        text, _ = decode_binxml_template_value(blob[start:end], value_type)
        return {"text": text, "next_offset": end, "value_type": value_type_name}

    fixed_lengths = {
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
    byte_count = fixed_lengths.get(value_type)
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
    parsed = parse_native_evtx_binxml(value_blob) if value_blob.startswith(b"\x0f") else parse_binxml_fragment_tokens(value_blob)
    value_fields = parsed.get("value_fields") if isinstance(parsed, Mapping) and isinstance(parsed.get("value_fields"), list) else []
    value_text_preview = " ".join(
        str(item.get("text") or "")
        for item in value_fields
        if isinstance(item, Mapping) and str(item.get("text") or "").strip()
    )[:1000]
    return {
        "profile_version": "evtx-nested-binxml-value-v1",
        "status": str(parsed.get("status") or NATIVE_EVTX_BINXML_STATUS) if isinstance(parsed, Mapping) else NATIVE_EVTX_BINXML_STATUS,
        "byte_count": len(value_blob),
        "sha256": hashlib.sha256(value_blob).hexdigest(),
        "rendered_preview": str(parsed.get("rendered_preview") or "")[:1000] if isinstance(parsed, Mapping) else "",
        "value_text_preview": value_text_preview,
        "value_field_count": len(value_fields),
        "value_field_map": dict(parsed.get("value_field_map")) if isinstance(parsed, Mapping) and isinstance(parsed.get("value_field_map"), Mapping) else {},
        "decoded_value_type_counts": list(parsed.get("decoded_value_type_counts", [])) if isinstance(parsed, Mapping) and isinstance(parsed.get("decoded_value_type_counts"), list) else [],
        "token_counts": list(parsed.get("token_counts", [])) if isinstance(parsed, Mapping) and isinstance(parsed.get("token_counts"), list) else [],
        "template_ids": list(parsed.get("template_ids", [])) if isinstance(parsed, Mapping) and isinstance(parsed.get("template_ids"), list) else [],
        "warnings": list(parsed.get("warnings", []))[:10] if isinstance(parsed, Mapping) and isinstance(parsed.get("warnings"), list) else [],
    }


def binxml_token_name(token: int) -> str:
    names = {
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
    return names.get(token, f"UnknownToken0x{token:02x}")
