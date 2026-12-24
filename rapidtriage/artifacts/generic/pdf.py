"""Bounded PDF metadata reader: trailers, object streams and the info dictionary."""

from __future__ import annotations

import datetime as dt
import mmap
import re
import zlib
from pathlib import Path

from .._shared import find_bytes
from .ole import document_bytes
from .values import W3CDTF_ZONE_RE, unique_values

PDF_INFO_KEYS = {
    "Title": "title",
    "Author": "author",
    "Subject": "subject",
    "Keywords": "keywords",
    "Creator": "application",
    "Producer": "producer",
    "CreationDate": "created_at",
    "ModDate": "modified_at",
}
PDF_INFO_REF_RE = re.compile(rb"/Info\s+(\d+)\s+(\d+)\s+R")
PDF_ENCRYPT_RE = re.compile(rb"/Encrypt\s*(?:\d+\s+\d+\s+R|<<)")
PDF_DATE_RE = re.compile(
    r"^(?:D:)?(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?\s*(?:([Zz])|([+-])(\d{2})'?(\d{2})?'?)?"
)
PDF_OBJSTM_MAX_BYTES = 64 * 1024 * 1024
PDF_XREF_ROW_RE = re.compile(rb"\d{10} \d{5} [nf]")


def pdf_document_profile(path: Path, content: bytes | None = None) -> dict[str, object]:
    try:
        with document_bytes(path, content) as data:
            return pdf_profile_from_bytes(data)
    except (OSError, ValueError) as exc:
        return {
            "profile_version": "document-metadata-risk-profile-v2",
            "analysis_status": "pdf-parse-failed",
            "document_family": "pdf",
            "container_format": "pdf",
            "error": str(exc)[:200],
            "encryption": {"encrypted": False},
            "risk_flags": ["document-metadata-profile", "document-parse-failed"],
        }


def pdf_profile_from_bytes(data: bytes | mmap.mmap) -> dict[str, object]:
    header_index = data.find(b"%PDF-", 0, 1024)
    version = bytes(data[header_index + 5 : header_index + 8]).decode("ascii", errors="replace") if header_index >= 0 else ""
    trailers = pdf_trailer_dictionaries(data)
    encrypted = any(PDF_ENCRYPT_RE.search(trailer) for _source, trailer in trailers)
    info_ref = next(
        (match for _source, trailer in trailers for match in [PDF_INFO_REF_RE.search(trailer)] if match),
        None,
    )
    trailer_source = next((source for source, trailer in trailers if PDF_INFO_REF_RE.search(trailer)), "")
    raw_info: dict[str, str] = {}
    info_source = "not-found"
    if info_ref is not None:
        number, generation = int(info_ref.group(1)), int(info_ref.group(2))
        body, info_source = pdf_find_object(data, number, generation)
        info_source = f"{trailer_source}:{info_source}"
        if body is not None:
            raw_info = pdf_parse_info_dict(body, data, decode_strings=not encrypted)
    metadata: dict[str, object] = {}
    for pdf_key, target in PDF_INFO_KEYS.items():
        value = raw_info.get(pdf_key)
        if not value:
            continue
        if target in {"created_at", "modified_at"}:
            metadata[target] = pdf_date_to_iso(value) or value
            metadata[f"{target}_raw"] = value
        else:
            metadata[target] = value
    naive = [
        key
        for key in ("created_at", "modified_at")
        if isinstance(metadata.get(key), str) and metadata[key] and not W3CDTF_ZONE_RE.search(str(metadata[key]))
    ]
    if naive:
        metadata["timestamps_without_zone"] = naive
    encryption: dict[str, object] = {"encrypted": encrypted}
    if encrypted:
        encryption["encryption_reason"] = "pdf-trailer-encrypt-dictionary"
        encryption["info_strings_encrypted"] = info_ref is not None
    author_candidates = unique_values([str(metadata.get(key) or "") for key in ("author",)])
    timestamp_candidates = {key: metadata[key] for key in ("created_at", "modified_at") if metadata.get(key)}
    flags = ["document-metadata-profile"]
    if author_candidates:
        flags.append("document-author-metadata")
    if timestamp_candidates:
        flags.append("document-timestamp-metadata")
    if encrypted:
        flags.append("document-encrypted")
    updates = pdf_incremental_update_count(data)
    return {
        "profile_version": "document-metadata-risk-profile-v2",
        "analysis_status": "parsed" if raw_info or encrypted else "pdf-info-not-found",
        **({"incremental_update_count": updates} if updates is not None else {}),
        "document_family": "pdf",
        "container_format": "pdf",
        "pdf_version": version,
        "info_source": info_source,
        "properties": raw_info,
        "normalized_metadata": metadata,
        "encryption": encryption,
        "author_candidates": author_candidates,
        "timestamp_candidates": timestamp_candidates,
        "macro_profile": {"macro_present": False, "macro_paths": [], "macro_scan_status": "not-applicable"},
        "external_reference_candidates": [],
        "risk_flags": flags,
        "values_are_candidates": True,
        "validation_guidance": "PDF /Info 사전 값은 생성 프로그램이 기록한 값입니다. XMP 메타데이터와 교차 확인하세요.",
    }


def pdf_dictionary_at(data: bytes | mmap.mmap, start: int, limit: int = 1 << 20) -> bytes:
    """Balanced ``<< ... >>`` dictionary beginning at ``start`` (hex strings skipped)."""
    if data[start : start + 2] != b"<<":
        return b""
    depth = 0
    index = start
    stop = min(len(data), start + limit)
    while index < stop:
        pair = data[index : index + 2]
        if pair == b"<<":
            depth += 1
            index += 2
            continue
        if pair == b">>":
            depth -= 1
            index += 2
            if depth == 0:
                return bytes(data[start:index])
            continue
        lead = data[index : index + 1]
        if lead == b"<":
            close = data.find(b">", index + 1, stop)
            index = close + 1 if close >= 0 else stop
            continue
        if lead == b"(":
            nesting = 0
            while index < stop:
                char = data[index : index + 1]
                if char == b"\\":
                    index += 2
                    continue
                if char == b"(":
                    nesting += 1
                elif char == b")":
                    nesting -= 1
                    if nesting == 0:
                        break
                index += 1
            index += 1
            continue
        index += 1
    return b""


def pdf_trailer_at(data: bytes | mmap.mmap, offset: int) -> bytes:
    """Trailer dictionary of the cross-reference table or stream at ``offset``; empty when there is none."""
    if offset < 0 or offset >= len(data):
        return b""
    window = data[offset : offset + 32].lstrip()
    if window.startswith(b"xref"):
        keyword = find_bytes(data, b"trailer", offset)
        if keyword < 0:
            return b""
        start = find_bytes(data, b"<<", keyword)
        return pdf_dictionary_at(data, start) if start >= 0 else b""
    header = re.match(rb"\s*\d+\s+\d+\s+obj\s*", data[offset : offset + 64])
    return pdf_dictionary_at(data, offset + header.end()) if header else b""


def pdf_xref_chain(data: bytes | mmap.mmap) -> tuple[list[bytes], bool]:
    """Trailers from the last ``startxref`` back over ``/Prev``, newest first, and whether the chain reached its end."""
    trailers: list[bytes] = []
    seen_offsets: set[int] = set()
    startxref = data.rfind(b"startxref")
    match = re.match(rb"startxref\s+(\d+)", data[startxref : startxref + 40]) if startxref >= 0 else None
    offset = int(match.group(1)) if match else -1
    for _ in range(64):
        if offset < 0 or offset in seen_offsets:
            break
        seen_offsets.add(offset)
        trailer = pdf_trailer_at(data, offset)
        if not trailer:
            break
        trailers.append(trailer)
        previous = re.search(rb"/Prev\s+(\d+)", trailer)
        if previous is None:
            return trailers, True
        offset = int(previous.group(1))
    return trailers, False


def pdf_incremental_update_count(data: bytes | mmap.mmap) -> int | None:
    """Updates appended after the first save (ISO 32000-1 7.5.6): cross-reference sections beyond the original one,
    which a linearized file (Annex F) already splits in two. ``None`` when the chain is broken."""
    trailers, complete = pdf_xref_chain(data)
    if not complete:
        return None
    return max(len(trailers) - (2 if pdf_is_linearized(data) else 1), 0)


def pdf_is_linearized(data: bytes | mmap.mmap) -> bool:
    return b"/Linearized" in data[:2048]


def pdf_trailer_dictionaries(data: bytes | mmap.mmap) -> list[tuple[str, bytes]]:
    """Trailer dictionaries in authority order: the ``startxref`` chain (newest first, then
    ``/Prev``), then the linearized first-page trailer, then any other trailer / XRef stream dict."""
    ordered: list[tuple[str, bytes]] = [("startxref-chain", trailer) for trailer in pdf_xref_chain(data)[0]]
    linearized = pdf_is_linearized(data)
    others: list[tuple[int, str, bytes]] = []
    for match in re.finditer(rb"trailer\s*<<", data):
        trailer = pdf_dictionary_at(data, match.end() - 2)
        if trailer:
            others.append((match.start(), "trailer-keyword", trailer))
    for match in re.finditer(rb"/Type\s*/XRef\b", data):
        start = data.rfind(b"<<", max(0, match.start() - 4096), match.start())
        trailer = pdf_dictionary_at(data, start) if start >= 0 else b""
        if trailer:
            others.append((start, "xref-stream", trailer))
    # Linearized: the first-page trailer near the start is authoritative; otherwise newest (last) first.
    others.sort(key=lambda item: item[0], reverse=not linearized)
    ordered.extend((source, trailer) for _offset, source, trailer in others)
    return ordered


def pdf_find_object(data: bytes | mmap.mmap, number: int, generation: int) -> tuple[bytes | None, str]:
    pattern = re.compile(rb"(?<![0-9])%d\s+%d\s+obj\b" % (number, generation))
    last = None
    for match in pattern.finditer(data):
        last = match
    # WHY: an incremental PDF update is appended, so the definition furthest in the file is the current one, whether it lies there directly or in an object stream.
    for container in reversed([match.start() for match in re.finditer(rb"/Type\s*/ObjStm", data)]):
        if last is not None and container < last.start():
            break
        body = pdf_object_from_stream(data, container, number)
        if body is not None:
            return body, "object-stream"
    if last is not None:
        end = find_bytes(data, b"endobj", last.end())
        stop = end if end >= 0 else min(len(data), last.end() + 65536)
        return bytes(data[last.end() : stop]), "indirect-object"
    return None, "object-not-found"


def pdf_object_from_stream(data: bytes | mmap.mmap, type_offset: int, number: int) -> bytes | None:
    dict_start = data.rfind(b"obj", max(0, type_offset - 4096), type_offset)
    stream_index = find_bytes(data, b"stream", type_offset, type_offset + 4096)
    if dict_start < 0 or stream_index < 0:
        return None
    header = bytes(data[dict_start:stream_index])
    count_match = re.search(rb"/N\s+(\d+)", header)
    first_match = re.search(rb"/First\s+(\d+)", header)
    if not count_match or not first_match or b"/FlateDecode" not in header:
        return None
    start = stream_index + len(b"stream")
    if data[start : start + 2] == b"\r\n":
        start += 2
    elif data[start : start + 1] in (b"\n", b"\r"):
        start += 1
    end = find_bytes(data, b"endstream", start)
    if end < 0:
        return None
    try:
        decompressor = zlib.decompressobj()
        payload = decompressor.decompress(bytes(data[start:end]), PDF_OBJSTM_MAX_BYTES)
    except zlib.error:
        return None
    first = int(first_match.group(1))
    numbers = [int(value) for value in re.findall(rb"\d+", payload[:first])]
    pairs = list(zip(numbers[0::2], numbers[1::2]))[: int(count_match.group(1))]
    for index, (object_number, offset) in enumerate(pairs):
        if object_number != number:
            continue
        next_offset = pairs[index + 1][1] if index + 1 < len(pairs) else len(payload) - first
        return payload[first + offset : first + next_offset]
    return None


def pdf_parse_info_dict(body: bytes, data: bytes | mmap.mmap, *, decode_strings: bool) -> dict[str, str]:
    start = body.find(b"<<")
    if start < 0:
        return {}
    values: dict[str, str] = {}
    for key in PDF_INFO_KEYS:
        match = re.search(rb"/" + key.encode("ascii") + rb"(?![A-Za-z0-9])\s*", body[start:])
        if not match:
            continue
        position = start + match.end()
        value = pdf_read_value(body, position, data, decode_strings=decode_strings)
        if value:
            values[key] = value
    return values


def pdf_read_value(body: bytes, position: int, data: bytes | mmap.mmap, *, decode_strings: bool, depth: int = 0) -> str:
    if position >= len(body):
        return ""
    lead = body[position : position + 1]
    if lead == b"(":
        raw = pdf_literal_string(body, position)
        if PDF_XREF_ROW_RE.search(raw):
            # A literal that runs into an xref table is a truncated/corrupt object.
            return ""
        return pdf_decode_text(raw) if decode_strings else ""
    if lead == b"<" and body[position : position + 2] != b"<<":
        end = body.find(b">", position)
        hex_text = re.sub(rb"\s+", b"", body[position + 1 : end if end >= 0 else len(body)])
        if len(hex_text) % 2:
            hex_text += b"0"
        try:
            raw = bytes.fromhex(hex_text.decode("ascii"))
        except ValueError:
            return ""
        return pdf_decode_text(raw) if decode_strings else ""
    reference = re.match(rb"(\d+)\s+(\d+)\s+R", body[position : position + 32])
    if reference and depth == 0:
        target, _source = pdf_find_object(data, int(reference.group(1)), int(reference.group(2)))
        if target is None:
            return ""
        stripped = target.lstrip()
        return pdf_read_value(stripped, 0, data, decode_strings=decode_strings, depth=1)
    return ""


def pdf_literal_string(body: bytes, position: int) -> bytes:
    output = bytearray()
    depth = 0
    index = position
    while index < len(body):
        char = body[index]
        if char == 0x5C:  # backslash
            index += 1
            if index >= len(body):
                break
            escaped = body[index]
            mapping = {0x6E: 0x0A, 0x72: 0x0D, 0x74: 0x09, 0x62: 0x08, 0x66: 0x0C, 0x28: 0x28, 0x29: 0x29, 0x5C: 0x5C}
            if escaped in mapping:
                output.append(mapping[escaped])
            elif 0x30 <= escaped <= 0x37:
                digits = bytes([escaped])
                while len(digits) < 3 and index + 1 < len(body) and 0x30 <= body[index + 1] <= 0x37:
                    index += 1
                    digits += bytes([body[index]])
                output.append(int(digits, 8) & 0xFF)
            elif escaped in (0x0D, 0x0A):
                if escaped == 0x0D and index + 1 < len(body) and body[index + 1] == 0x0A:
                    index += 1
            else:
                output.append(escaped)
        elif char == 0x28:
            depth += 1
            if depth > 1:
                output.append(char)
        elif char == 0x29:
            depth -= 1
            if depth == 0:
                break
            output.append(char)
        else:
            output.append(char)
        index += 1
    return bytes(output)


def pdf_decode_text(raw: bytes) -> str:
    if raw.startswith(b"\xfe\xff"):
        text = raw[2:].decode("utf-16-be", errors="replace")
    elif raw.startswith(b"\xff\xfe"):
        text = raw[2:].decode("utf-16-le", errors="replace")
    elif raw.startswith(b"\xef\xbb\xbf"):
        text = raw[3:].decode("utf-8", errors="replace")
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            text = "".join(PDFDOC_ENCODING.get(byte, chr(byte)) for byte in raw)
    return " ".join(text.replace("\x00", "").split())[:1000]


# PDFDocEncoding differs from latin-1 only in 0x18-0x1F and 0x80-0xA0 (PDF 32000-1 Annex D).
PDFDOC_ENCODING = {
    0x18: "\u02d8", 0x19: "\u02c7", 0x1A: "\u02c6", 0x1B: "\u02d9", 0x1C: "\u02dd", 0x1D: "\u02db",
    0x1E: "\u02da", 0x1F: "\u02dc", 0x80: "\u2022", 0x81: "\u2020", 0x82: "\u2021", 0x83: "\u2026",
    0x84: "\u2014", 0x85: "\u2013", 0x86: "\u0192", 0x87: "\u2044", 0x88: "\u2039", 0x89: "\u203a",
    0x8A: "\u2212", 0x8B: "\u2030", 0x8C: "\u201e", 0x8D: "\u201c", 0x8E: "\u201d", 0x8F: "\u2018",
    0x90: "\u2019", 0x91: "\u201a", 0x92: "\u2122", 0x93: "\ufb01", 0x94: "\ufb02", 0x95: "\u0141",
    0x96: "\u0152", 0x97: "\u0160", 0x98: "\u0178", 0x99: "\u017d", 0x9A: "\u0131", 0x9B: "\u0142",
    0x9C: "\u0153", 0x9D: "\u0161", 0x9E: "\u017e", 0xA0: "\u20ac",
}


def pdf_date_to_iso(value: str) -> str:
    match = PDF_DATE_RE.match(value.strip())
    if not match:
        return ""
    year = int(match.group(1))
    month = int(match.group(2) or 1)
    day = int(match.group(3) or 1)
    hour = int(match.group(4) or 0)
    minute = int(match.group(5) or 0)
    second = int(match.group(6) or 0)
    tzinfo: dt.tzinfo | None = None
    offset_hours, offset_minutes = int(match.group(9) or 0), int(match.group(10) or 0)
    if match.group(7):
        tzinfo = dt.timezone.utc
    elif match.group(8) and offset_hours <= 23 and offset_minutes <= 59:
        # WHY: format: an offset past 23'59 is none; the timestamp stays the wall clock it is, without a zone.
        offset = dt.timedelta(hours=offset_hours, minutes=offset_minutes)
        tzinfo = dt.timezone(-offset if match.group(8) == "-" else offset)
    try:
        moment = dt.datetime(year, month, day, hour, minute, second, tzinfo=tzinfo)
    except ValueError:
        return ""
    return moment.isoformat()
