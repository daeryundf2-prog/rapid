"""Photoshop document structure, thumbnail resource and XMP history."""

from __future__ import annotations

import base64
import hashlib
import re
import struct
from collections.abc import Iterator, Mapping

from .constants import THUMBNAIL_MAX_BYTES

# --- Photoshop (PSD/PSB) ------------------------------------------------------------------------
# Adobe "Photoshop File Formats Specification": 26-byte header, colour-mode data, image resource
# blocks ("8BIM" + id + Pascal name + size + data, padded to even). Resources read: 0x0424 XMP,
# 0x040C thumbnail (28-byte header + JFIF), 0x0422 EXIF data 1. Pixels are never decoded.
PSD_COLOR_MODES = {0: "Bitmap", 1: "Grayscale", 2: "Indexed", 3: "RGB", 4: "CMYK", 7: "Multichannel", 8: "Duotone", 9: "Lab"}
PSD_RESOURCE_SIGNATURES = (b"8BIM", b"MeSa", b"PHUT", b"AgHg", b"DCSR")
PSD_MAX_RESOURCES = 4096
PSD_MAX_XMP_BYTES = 4 * 1024 * 1024
PSD_MAX_HISTORY = 200
PSD_MAX_ANCESTORS = 50
# XMP text handed to the regex/find walk (a crafted multi-MiB packet must stay linear and bounded).
PSD_MAX_XMP_CHARS = 256 * 1024


def psd_structure(buf: bytes) -> dict[str, object]:
    """Header fields and bounded image-resource scan of a PSD/PSB (``8BPS``)."""
    size = len(buf)
    if size < 26:
        return {"status": "truncated-header", "image_end_offset": None, "exif_range": None, "psd": {"header_valid": False}}
    version, channels, height, width, depth, mode = struct.unpack(">H6xHIIHH", bytes(buf[4:26]))
    psd: dict[str, object] = {
        "header_valid": True,
        "version": version,
        "variant": "psb" if version == 2 else "psd",
        "channels": channels,
        "width": width,
        "height": height,
        "bit_depth": depth,
        "color_mode": PSD_COLOR_MODES.get(mode, f"unknown-{mode}"),
        "color_mode_code": mode,
        "resource_ids": [],
    }
    structure: dict[str, object] = {"status": "parsed", "image_end_offset": None, "exif_range": None, "psd": psd}
    offset = 26
    if offset + 4 > size:
        structure["status"] = "truncated-color-mode"
        return structure
    offset += 4 + int.from_bytes(buf[offset : offset + 4], "big")
    if offset + 4 > size:
        structure["status"] = "truncated-resources"
        return structure
    section_length = int.from_bytes(buf[offset : offset + 4], "big")
    position = offset + 4
    end = min(size, position + section_length)
    if position + section_length > size:
        structure["status"] = "truncated-resources"
    resource_ids: list[int] = []
    while position + 12 <= end and len(resource_ids) < PSD_MAX_RESOURCES:
        if bytes(buf[position : position + 4]) not in PSD_RESOURCE_SIGNATURES:
            structure["status"] = "resource-signature-mismatch"
            break
        resource_id = int.from_bytes(buf[position + 4 : position + 6], "big")
        name_length = buf[position + 6]
        name_total = 1 + name_length + ((1 + name_length) % 2)
        data_size_at = position + 6 + name_total
        if data_size_at + 4 > end:
            structure["status"] = "truncated-resources"
            break
        data_size = int.from_bytes(buf[data_size_at : data_size_at + 4], "big")
        data_start = data_size_at + 4
        data_end = data_start + data_size
        if data_end > end:
            structure["status"] = "truncated-resources"
            break
        resource_ids.append(resource_id)
        if resource_id == 0x0424 and data_size <= PSD_MAX_XMP_BYTES:
            psd["xmp"] = parse_psd_xmp(bytes(buf[data_start:data_end]).decode("utf-8", errors="replace"))
        elif resource_id == 0x040C and data_size > 28:
            psd["thumbnail"] = psd_thumbnail(bytes(buf[data_start : min(data_end, data_start + 28 + THUMBNAIL_MAX_BYTES + 1)]), data_size)
        elif resource_id == 0x0404:
            structure["iptc"] = bytes(buf[data_start:data_end])
        elif resource_id == 0x0422 and data_size > 8:
            structure["exif_range"] = (data_start, data_end)
        position = data_end + (data_size % 2)
    psd["resource_ids"] = [f"0x{item:04X}" for item in resource_ids[:200]]
    psd["resource_count"] = len(resource_ids)
    return structure


def psd_thumbnail(data: bytes, declared_size: int) -> dict[str, object]:
    """0x040C thumbnail: format 1 = JFIF (kJpegRGB); inline as a data URI when within the preview cap."""
    fmt, width, height = struct.unpack(">III", data[:12])
    jpeg = data[28:]
    preview: dict[str, object] = {
        "strategy": "psd-embedded-thumbnail",
        "format": "jpeg" if fmt == 1 else f"raw-{fmt}",
        "width": width,
        "height": height,
        "byte_size": declared_size - 28,
        "available": False,
    }
    if fmt != 1 or not jpeg.startswith(b"\xff\xd8"):
        preview["reason"] = "not-jfif-thumbnail"
    elif declared_size - 28 > THUMBNAIL_MAX_BYTES:
        preview["reason"] = "thumbnail-exceeds-inline-limit"
    else:
        preview.update(
            {
                "available": True,
                "sha256": hashlib.sha256(jpeg).hexdigest(),
                "data_uri": "data:image/jpeg;base64," + base64.b64encode(jpeg).decode("ascii"),
            }
        )
    return preview


def _xmp_value(text: str, name: str) -> str:
    match = re.search(rf'(?<![A-Za-z0-9_:]){re.escape(name)}\s*=\s*"([^"]{{0,1024}})"', text) or re.search(
        rf"<{re.escape(name)}>([^<]{{0,1024}})</{re.escape(name)}>", text
    )
    return html_unescape(match.group(1)).strip() if match else ""


def html_unescape(value: str) -> str:
    return value.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'").replace("&amp;", "&")


def _xmp_block(text: str, open_tag: str, close_tag: str) -> str | None:
    """Body of the first ``open_tag … close_tag`` block (``str.find`` walk, linear in ``text``)."""
    start = text.find(open_tag)
    if start < 0:
        return None
    start += len(open_tag)
    end = text.find(close_tag, start)
    return text[start:end] if end >= 0 else None


def _xmp_list_items(block: str) -> Iterator[str]:
    """``<rdf:li …/>`` / ``<rdf:li …>…</rdf:li>`` elements of a block, walked with ``str.find``."""
    position = 0
    while True:
        start = block.find("<rdf:li", position)
        if start < 0:
            return
        after = start + len("<rdf:li")
        if after < len(block) and block[after] not in " \t\r\n/>":
            position = after  # ``<rdf:lighter`` etc.
            continue
        tag_end = block.find(">", after)
        if tag_end < 0:
            return
        if block[tag_end - 1] == "/":
            yield block[start : tag_end + 1]
            position = tag_end + 1
            continue
        close = block.find("</rdf:li>", tag_end)
        if close < 0:
            return
        yield block[start : close + len("</rdf:li>")]
        position = close + len("</rdf:li>")


def parse_psd_xmp(text: str) -> dict[str, object]:
    """CreatorTool, create/modify dates, document ids, ``xmpMM:History`` events and ``DocumentAncestors`` (no XML parser).

    Only the first :data:`PSD_MAX_XMP_CHARS` characters are read, and blocks / list items are
    located with ``str.find`` so a crafted packet cannot make the walk quadratic."""
    truncated = len(text) > PSD_MAX_XMP_CHARS
    if truncated:
        text = text[:PSD_MAX_XMP_CHARS]
    xmp: dict[str, object] = {
        "creator_tool": _xmp_value(text, "xmp:CreatorTool"),
        "create_date": _xmp_value(text, "xmp:CreateDate"),
        "modify_date": _xmp_value(text, "xmp:ModifyDate"),
        "metadata_date": _xmp_value(text, "xmp:MetadataDate"),
        "document_id": _xmp_value(text, "xmpMM:DocumentID"),
        "original_document_id": _xmp_value(text, "xmpMM:OriginalDocumentID"),
        "instance_id": _xmp_value(text, "xmpMM:InstanceID"),
        "format": _xmp_value(text, "dc:format"),
        "xmp_truncated": truncated,
    }
    history: list[dict[str, str]] = []
    block = _xmp_block(text, "<xmpMM:History>", "</xmpMM:History>")
    if block:
        for chunk in _xmp_list_items(block):
            event = {
                key: _xmp_value(chunk, f"stEvt:{key}")
                for key in ("action", "when", "softwareAgent", "changed", "instanceID", "parameters")
            }
            history.append({key: value for key, value in event.items() if value})
            if len(history) >= PSD_MAX_HISTORY:
                break
    xmp["history"] = history
    xmp["history_count"] = len(history)
    ancestors: list[str] = []
    block = _xmp_block(text, "<photoshop:DocumentAncestors>", "</photoshop:DocumentAncestors>")
    if block:
        ancestors = [html_unescape(value).strip() for value in re.findall(r"<rdf:li>([^<]{1,512})</rdf:li>", block)]
    xmp["document_ancestor_count"] = len(ancestors)
    xmp["document_ancestors"] = ancestors[:PSD_MAX_ANCESTORS]
    return xmp


def psd_detail_fields(psd: Mapping[str, object]) -> dict[str, object]:
    """Row fields of a PSD: header size/mode, XMP edit trail, embedded thumbnail."""
    fields: dict[str, object] = {"psd_header_valid": bool(psd.get("header_valid"))}
    if not psd.get("header_valid"):
        return fields
    fields.update(
        {
            "width": psd.get("width"),
            "height": psd.get("height"),
            "dimension_source": "psd-header",
            "psd_variant": psd.get("variant"),
            "psd_channels": psd.get("channels"),
            "psd_bit_depth": psd.get("bit_depth"),
            "psd_color_mode": psd.get("color_mode"),
            "psd_resource_count": psd.get("resource_count"),
        }
    )
    xmp = psd.get("xmp")
    if isinstance(xmp, Mapping):
        history = [item for item in xmp.get("history") or [] if isinstance(item, Mapping)]
        agents = sorted({str(item.get("softwareAgent")) for item in history if item.get("softwareAgent")})
        fields.update(
            {
                "xmp_creator_tool": xmp.get("creator_tool", ""),
                "xmp_create_date": xmp.get("create_date", ""),
                "xmp_modify_date": xmp.get("modify_date", ""),
                "xmp_metadata_date": xmp.get("metadata_date", ""),
                "xmp_document_id": xmp.get("document_id", ""),
                "xmp_original_document_id": xmp.get("original_document_id", ""),
                "xmp_history": history,
                "xmp_history_count": len(history),
                "xmp_history_agents": agents,
                "xmp_history_summary": "; ".join(
                    f"{item.get('when', '')} {item.get('action', '')} {item.get('softwareAgent', '')}".strip() for item in history[:5]
                ),
                "xmp_document_ancestor_count": xmp.get("document_ancestor_count", 0),
                "xmp_document_ancestors": xmp.get("document_ancestors", []),
            }
        )
    thumbnail = psd.get("thumbnail")
    if isinstance(thumbnail, Mapping):
        fields["thumbnail_preview"] = dict(thumbnail)
        fields["psd_thumbnail_present"] = True
    return fields
