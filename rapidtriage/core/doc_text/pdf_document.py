"""PDF objects, streams and encryption."""

from __future__ import annotations

import base64
import hashlib
import re
import zlib
from typing import TYPE_CHECKING

from ..aes_cbc import aes_cbc_decrypt
from .inflate import MAX_DECOMPRESSED_STREAM_BYTES, TextTooLarge, _inflate
from .pdf_syntax import (
    _PDF_ENDSTREAM_RE,
    _PDF_REF_RE,
    _PDF_STREAM_SPLIT_RE,
    _pdf_dict_value,
    _pdf_int,
    _pdf_literal_end,
    _pdf_ref,
    _pdf_string_at,
    _pdf_string_bytes,
    _PdfObject,
    pdf_objects,
)

if TYPE_CHECKING:
    from .pdf_fonts import _PdfFont


# --- PDF Standard security handler (empty user password) ---------------------
#
# Parser-quality r2: a PDF protected only by an owner password (permissions)
# opens with the empty user password. Revisions 2-4 (RC4 40-128 bit, AESV2
# AES-128-CBC) are decrypted natively; revision 5/6 (AES-256, SHA-2 key
# derivation) and a non-empty user password stay ``encrypted``.

_PDF_PASSWORD_PADDING = bytes.fromhex(
    "28bf4e5e4e758a4164004e56fffa01082e2e00b6d0683e802f0ca9fe6453697a"
)


def _rc4(key: bytes, data: bytes) -> bytes:
    state = list(range(256))
    j = 0
    key_length = len(key)
    for i in range(256):
        j = (j + state[i] + key[i % key_length]) & 0xFF
        state[i], state[j] = state[j], state[i]
    out = bytearray(len(data))
    i = j = 0
    for position, byte in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + state[i]) & 0xFF
        state[i], state[j] = state[j], state[i]
        out[position] = byte ^ state[(state[i] + state[j]) & 0xFF]
    return bytes(out)


def _aes_cbc_decrypt(key: bytes, data: bytes) -> bytes:
    """AES-CBC with the IV in the first block and PKCS#5 padding (PDF AESV2/V3)."""
    if len(data) < 32 or len(data) % 16:
        data = data[: len(data) - len(data) % 16]
        if len(data) < 32:
            return b""
    out = bytearray(aes_cbc_decrypt(key, data[:16], data[16:]))
    pad = out[-1] if out else 0
    if 1 <= pad <= 16 and out[-pad:] == bytes([pad]) * pad:
        del out[-pad:]
    return bytes(out)


class _PdfSecurity:
    """Standard security handler for R2-R4 with the empty user password."""

    def __init__(self, key: bytes, *, aes: bool, revision: int) -> None:
        self.key = key
        self.aes = aes
        self.revision = revision

    def object_key(self, number: int, generation: int) -> bytes:
        seed = self.key + number.to_bytes(4, "little")[:3] + generation.to_bytes(4, "little")[:2]
        if self.aes:
            seed += b"sAlT"
        return hashlib.md5(seed).digest()[: min(len(self.key) + 5, 16)]

    def decrypt(self, number: int, generation: int, data: bytes) -> bytes:
        key = self.object_key(number, generation)
        return _aes_cbc_decrypt(key, data) if self.aes else _rc4(key, data)


def _pdf_file_id(data: bytes) -> bytes:
    for match in reversed(list(re.finditer(rb"/ID\s*\[\s*", data))):
        rest = data[match.end() : match.end() + 600]
        token = re.match(rb"<[0-9A-Fa-f\s]*>", rest)
        end = token.end() if token else _pdf_literal_end(rest, 0, len(rest)) if rest.startswith(b"(") else -1
        if end > 0:
            return _pdf_string_bytes(rest[:end])
    return b""


def open_pdf_security(data: bytes, encrypt_dictionary: bytes) -> tuple[_PdfSecurity | None, str]:
    """``(handler, "")`` when the empty user password opens the file, else ``(None, reason)``."""
    if b"/Standard" not in (_pdf_dict_value(encrypt_dictionary, b"Filter") or b""):
        return None, "표준 보안 처리기 아님(공개키/사용자 정의 암호)"
    version = _pdf_int(encrypt_dictionary, b"V")
    revision = _pdf_int(encrypt_dictionary, b"R")
    if revision >= 5 or version >= 5:
        return None, f"AES-256 암호화(R{revision}): 본문 복호화 미지원"
    owner = _pdf_string_at(encrypt_dictionary, b"O")
    user = _pdf_string_at(encrypt_dictionary, b"U")
    if owner is None or user is None:
        return None, "암호 사전(O/U) 해석 실패"
    permissions = _pdf_int(encrypt_dictionary, b"P") & 0xFFFFFFFF
    length = _pdf_int(encrypt_dictionary, b"Length", 40) if revision >= 3 else 40
    aes = False
    if version == 4:
        filters = _pdf_dict_value(encrypt_dictionary, b"CF") or b""
        aes = b"AESV2" in filters
        if b"AESV3" in filters:
            return None, "AES-256 암호화(AESV3): 본문 복호화 미지원"
        if b"/Identity" in (_pdf_dict_value(encrypt_dictionary, b"StmF") or b""):
            return _PdfSecurity(b"", aes=False, revision=revision), ""
        length = 128
    key_length = max(5, min(16, length // 8))
    file_id = _pdf_file_id(data)
    seed = _PDF_PASSWORD_PADDING + owner[:32] + permissions.to_bytes(4, "little") + file_id
    if revision >= 4 and b"false" in (_pdf_dict_value(encrypt_dictionary, b"EncryptMetadata") or b""):
        seed += b"\xff\xff\xff\xff"
    digest = hashlib.md5(seed).digest()
    if revision >= 3:
        for _ in range(50):
            digest = hashlib.md5(digest[:key_length]).digest()
    key = digest[:key_length]
    if revision == 2:
        valid = _rc4(key, _PDF_PASSWORD_PADDING) == user[:32]
    else:
        check = _rc4(key, hashlib.md5(_PDF_PASSWORD_PADDING + file_id).digest())
        for round_index in range(1, 20):
            check = _rc4(bytes(byte ^ round_index for byte in key), check)
        valid = check == user[:16]
    if not valid:
        return None, "사용자 암호가 설정된 PDF: 본문 복호화 불가"
    return _PdfSecurity(key, aes=aes, revision=revision), ""


_PDF_FLATE_NAMES = (b"FlateDecode", b"Fl")
_PDF_ASCII85_NAMES = (b"ASCII85Decode", b"A85")
_PDF_ASCII_HEX_NAMES = (b"ASCIIHexDecode", b"AHx")
_PDF_LZW_NAMES = (b"LZWDecode", b"LZW")
_PDF_ASCII85_RE = re.compile(rb"[!-uz\x00\t\n\x0c\r ]*")
_PDF_ASCII_HEX_RE = re.compile(rb"[0-9A-Fa-f\x00\t\n\x0c\r ]*")


def _pdf_ascii_bytes(name: bytes, data: bytes, limit: int) -> tuple[bytes | None, bool]:
    """``(bytes up to the end marker or the first damaged character, damaged)`` of an ASCII filter (7.4.2, 7.4.3)."""
    ascii85 = name in _PDF_ASCII85_NAMES
    if ascii85:
        data = data.lstrip().removeprefix(b"<~")
    encoded = (_PDF_ASCII85_RE if ascii85 else _PDF_ASCII_HEX_RE).match(data).group(0)  # type: ignore[union-attr]
    damaged = data[len(encoded) : len(encoded) + 1] not in (b"", b"~" if ascii85 else b">")
    if ascii85:
        if limit > 0 and len(encoded) * 4 // 5 + encoded.count(b"z") * 4 > limit:
            raise TextTooLarge("pdf stream expands beyond text extraction size limit")
        try:
            return base64.a85decode(encoded, ignorechars=b"\x00\t\n\x0c\r "), damaged
        except ValueError:
            return None, True
    digits = encoded.translate(None, b"\x00\t\n\x0c\r ")
    return bytes.fromhex((digits + b"0" * (len(digits) % 2)).decode("ascii")), damaged


_PDF_PAGE_RE = re.compile(rb"/Type\s*/Page(?![A-Za-z])")
_PDF_NOT_TEXT_RE = re.compile(rb"/Subtype\s*/Image|/Length1|/FontFile|/Type\s*/(?:XRef|ObjStm|Metadata)")


def _pdf_lzw_bytes(data: bytes, *, early_change: int, limit: int) -> tuple[bytes, bool]:
    """``(bytes up to the EOD code or the first impossible code, damaged)`` of LZW data (7.4.4.2)."""
    fixed: list[bytes] = [bytes([value]) for value in range(256)] + [b"", b""]
    table = fixed.copy()
    out = bytearray()
    previous = b""
    width = 9
    buffer = bits = 0
    for byte in data:
        buffer = buffer << 8 | byte
        bits += 8
        if bits < width:
            continue
        bits -= width
        code = buffer >> bits
        buffer &= (1 << bits) - 1
        if code == 256:
            table = fixed.copy()
            previous = b""
            width = 9
            continue
        if code == 257:
            return bytes(out), False
        if code < len(table):
            entry = table[code]
        elif code == len(table) and previous:
            entry = previous + previous[:1]
        else:
            return bytes(out), True
        out += entry
        if limit > 0 and len(out) > limit:
            raise TextTooLarge("pdf stream expands beyond text extraction size limit")
        if previous and len(table) < 4096:
            table.append(previous + entry[:1])
            if len(table) + early_change >= 1 << width and width < 12:
                width += 1
        previous = entry
    return bytes(out), False


def _pdf_unpredicted(data: bytes, parameters: bytes) -> tuple[bytes | None, bool]:
    """``(bytes before the predictor was applied, damaged)`` (7.4.4.4); None for parameters that cannot be used."""
    predictor = _pdf_int(parameters, b"Predictor", 1)
    if predictor == 1:
        return data, False
    colors, depth, columns = (_pdf_int(parameters, key, default) for key, default in ((b"Colors", 1), (b"BitsPerComponent", 8), (b"Columns", 1)))
    if colors < 1 or columns < 1 or depth not in (1, 2, 4, 8, 16) or not (predictor >= 10 or (predictor == 2 and depth == 8)):
        return None, True
    pixel = max(1, colors * depth // 8)
    row_bytes = (colors * depth * columns + 7) // 8
    out = bytearray()
    if predictor == 2:
        for start in range(0, len(data), row_bytes):
            row = bytearray(data[start : start + row_bytes])
            for index in range(pixel, len(row)):
                row[index] = row[index] + row[index - pixel] & 0xFF
            out += row
        return bytes(out), False
    above = bytes(min(row_bytes, len(data)))
    for start in range(0, len(data), row_bytes + 1):
        kind = data[start]
        row = bytearray(data[start + 1 : start + 1 + row_bytes])
        if kind > 4:
            return bytes(out), True
        for index in range(len(row)) if kind else ():
            left = row[index - pixel] if index >= pixel else 0
            up = above[index]
            if kind == 1:
                predicted = left
            elif kind == 2:
                predicted = up
            elif kind == 3:
                predicted = (left + up) // 2
            else:
                corner = above[index - pixel] if index >= pixel else 0
                to_left, to_up, to_corner = abs(up - corner), abs(left - corner), abs(left + up - 2 * corner)
                predicted = left if to_left <= to_up and to_left <= to_corner else up if to_up <= to_corner else corner
            row[index] = row[index] + predicted & 0xFF
        out += row
        above = row
    return bytes(out), False


class _PdfDocument:
    def __init__(self, data: bytes, *, max_stream_bytes: int = MAX_DECOMPRESSED_STREAM_BYTES) -> None:
        self.data = data
        self.max_stream_bytes = max_stream_bytes
        self.objects: dict[int, _PdfObject] = {}
        self._positions: dict[int, int] = {}
        self.superseded: list[_PdfObject] = []
        self.warnings: list[str] = []
        self.missing_pages: set[int] = set()
        self.security: _PdfSecurity | None = None
        self.security_reason = ""
        self.fonts: dict[int, _PdfFont] = {}
        for number, generation, body, offset in pdf_objects(data):
            parts = _PDF_STREAM_SPLIT_RE.split(body, maxsplit=1)
            if len(parts) == 2:
                dictionary, stream = parts[0], _PDF_ENDSTREAM_RE.sub(b"", parts[1])
                self._define(number, _PdfObject(dictionary, stream, number, generation), offset)
            else:
                self._define(number, _PdfObject(body, None, number, generation), offset)
        if self.encrypted():
            encrypt = _pdf_dict_value(self._trailer_region(), b"Encrypt") or b""
            obj = self.get(_pdf_ref(encrypt))
            dictionary = obj.dictionary if obj is not None else (encrypt if encrypt.startswith(b"<<") else b"")
            if dictionary:
                self.security, self.security_reason = open_pdf_security(data, dictionary)
            else:
                self.security_reason = "암호 사전을 찾지 못함"
        self._expand_object_streams()

    def _define(self, number: int, obj: _PdfObject, position: int) -> None:
        """Keep the definition that lies last in the file; earlier pages and content are ``superseded``.

        ISO 32000-1 7.5.6: an incremental update is appended, so one number can have several definitions,
        directly in the file or (``position`` of the container) in object streams."""
        current = self.objects.get(number)
        if current is None or position > self._positions[number]:
            self.objects[number] = obj
            self._positions[number] = position
            old = current
        else:
            old = obj
        latest = self.objects[number]
        if old is None or (old.dictionary, old.stream) == (latest.dictionary, latest.stream):
            return
        if _PDF_PAGE_RE.search(old.dictionary) or (old.stream is not None and not _PDF_NOT_TEXT_RE.search(old.dictionary)):
            self.superseded.append(old)

    def _trailer_region(self) -> bytes:
        match = list(re.finditer(rb"/Encrypt\s+(\d+\s+\d+\s+R|<<)", self.data))
        if not match:
            return b""
        start = match[-1].start()
        return self.data[start : start + 4096]

    def readable(self) -> bool:
        """Not encrypted, or opened with the empty user password."""
        return not self.encrypted() or self.security is not None

    def _expand_object_streams(self) -> None:
        for container, obj in list(self.objects.items()):
            if obj.stream is None or not re.search(rb"/Type\s*/ObjStm", obj.dictionary):
                continue
            content = self.stream_bytes(obj)
            if content is None:
                continue
            count = _pdf_int(obj.dictionary, b"N", -1)
            first = _pdf_int(obj.dictionary, b"First", -1)
            header = content[: max(0, first)].split()
            entries = [(header[i], header[i + 1]) for i in range(0, min(len(header) - 1, count * 2), 2)]
            pairs = [
                (int(number), int(offset))
                for number, offset in entries
                if number.isdigit() and offset.isdigit() and len(number) <= 10 and len(offset) <= 10
            ]
            if count < 0 or first < 0 or len(pairs) < count:
                self.warnings.append("객체 스트림 머리글 손상: 일부 객체를 읽지 못함")
            for position, (number, offset) in enumerate(pairs):
                end = pairs[position + 1][1] if position + 1 < len(pairs) else len(content) - first
                body = content[first + offset : first + end]
                self._define(number, _PdfObject(body, None), self._positions[container])

    def get(self, ref: int | None) -> _PdfObject | None:
        return self.objects.get(ref) if ref is not None else None

    def resolve_dict(self, value: bytes | None) -> bytes:
        ref = _pdf_ref(value)
        if ref is not None:
            obj = self.get(ref)
            return obj.dictionary if obj else b""
        return value or b""

    def stream_bytes(self, obj: _PdfObject) -> bytes | None:
        if obj.stream is None:
            return None
        filters = _pdf_dict_value(obj.dictionary, b"Filter") or b""
        names = re.findall(rb"/([A-Za-z0-9]+)", filters)
        if any(name not in (*_PDF_FLATE_NAMES, *_PDF_LZW_NAMES, *_PDF_ASCII85_NAMES, *_PDF_ASCII_HEX_NAMES) for name in names):
            return None  # WHY: the other PDF filters except RunLength carry image formats (DCT, JPX, CCITT, JBIG2).
        data = obj.stream
        if self.security is not None and self.security.key and obj.number and not re.search(rb"/Type\s*/XRef", obj.dictionary):
            length = _pdf_int(obj.dictionary, b"Length", -1)
            if 0 < length <= len(data):
                data = data[:length]
            data = self.security.decrypt(obj.number, obj.generation, data)
        for name, parameters in zip(names, self._filter_parameters(obj.dictionary, len(names)), strict=True):
            if name in _PDF_FLATE_NAMES:
                try:
                    data = _inflate(data, raw=False, limit=self.max_stream_bytes, label="pdf stream")
                except zlib.error:
                    try:
                        data = _inflate(data.lstrip(b"\r\n"), raw=False, limit=self.max_stream_bytes, label="pdf stream")
                    except zlib.error:
                        self.warnings.append("FlateDecode 실패")
                        return None
                decoded, damaged = data, False
            elif name in _PDF_LZW_NAMES:
                early_change = _pdf_int(parameters, b"EarlyChange", 1)
                decoded, damaged = _pdf_lzw_bytes(data, early_change=1 if early_change else 0, limit=self.max_stream_bytes)
            else:
                decoded, damaged = _pdf_ascii_bytes(name, data, self.max_stream_bytes)
            if decoded and name in (*_PDF_FLATE_NAMES, *_PDF_LZW_NAMES):
                decoded, bad_rows = _pdf_unpredicted(decoded, parameters)
                damaged = damaged or bad_rows
            if damaged:
                self.warnings.append(f"{name.decode('ascii')} 손상")
            if decoded is None or (damaged and not decoded):
                return None
            data = decoded
        return data

    def _filter_parameters(self, dictionary: bytes, count: int) -> list[bytes]:
        """DecodeParms (7.3.8.2 Table 5) of each filter: one dictionary, or an array beside the filter array."""
        value = _pdf_dict_value(dictionary, b"DecodeParms")
        obj = self.get(_pdf_ref(value))
        value = obj.dictionary.strip() if obj is not None else value or b""
        if not value.startswith(b"["):
            return [value] * count
        items = [self.resolve_dict(item) for item in re.findall(rb"<<.*?>>|\d+\s+\d+\s+R|null", value, re.DOTALL)]
        return (items + [b""] * count)[:count]

    def encrypted(self) -> bool:
        return bool(re.search(rb"/Encrypt\s+(\d+\s+\d+\s+R|<<)", self.data))

    def pages(self) -> list[_PdfObject]:
        ordered = self._listed_pages()
        seen = {id(page) for page in ordered}
        # WHY: Residual PDF pages follow the live tree so the recovery warning identifies them.
        return ordered + [obj for obj in self.objects.values() if id(obj) not in seen and _PDF_PAGE_RE.search(obj.dictionary)]

    def _page_tree_root(self) -> int | None:
        roots = re.findall(rb"/Root\s+(\d+)\s+\d+\s+R", self.data)
        catalog = self.get(int(roots[-1])) if roots else None
        return _pdf_ref(_pdf_dict_value(catalog.dictionary, b"Pages")) if catalog is not None else None

    def _kids(self, node: _PdfObject) -> list[int]:
        kids = self.resolve_dict(_pdf_dict_value(node.dictionary, b"Kids"))
        return [int(kid) for kid, _generation in _PDF_REF_RE.findall(kids)]

    def has_empty_page_tree(self) -> bool:
        """Whether the page tree (7.7.3) is there and lists no page, as in a file that only carries attachments."""
        root = self.get(self._page_tree_root())
        return root is not None and b"/Kids" in root.dictionary and not self._kids(root)

    def _listed_pages(self) -> list[_PdfObject]:
        """Pages in the current page tree (7.7.3), in Kids order.

        Missing children are reported without reordering surviving siblings."""
        pending = [self._page_tree_root()]
        listed: set[int | None] = set()
        kept: list[_PdfObject] = []
        while pending:
            number = pending.pop()
            if number in listed:
                continue
            listed.add(number)
            node = self.get(number)
            if node is None:
                note = f"PDF 페이지 트리 참조 {number} 유실: 해당 본문은 검색되지 않음"
                if number is not None:
                    self.missing_pages.add(number)
                    if note not in self.warnings and len(self.warnings) < 5:
                        self.warnings.append(note)
                continue
            if _PDF_PAGE_RE.search(node.dictionary):
                kept.append(node)
                continue
            pending.extend(reversed(self._kids(node)))
        return kept

    def removed_pages(self) -> list[_PdfObject]:
        kept = self._listed_pages()
        if self.missing_pages:
            return []
        current = {id(page) for page in kept}
        return [page for page in self.pages() if id(page) not in current] if kept else []

    def page_resources(self, page: _PdfObject) -> bytes:
        current: _PdfObject | None = page
        depth = 0
        while current is not None and depth < 32:
            value = _pdf_dict_value(current.dictionary, b"Resources")
            if value:
                return self.resolve_dict(value)
            current = self.get(_pdf_ref(_pdf_dict_value(current.dictionary, b"Parent")))
            depth += 1
        return b""
