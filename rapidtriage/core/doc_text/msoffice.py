"""Legacy Word, Excel and PowerPoint text."""

from __future__ import annotations

import re
import struct
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

from .decoding import DocumentText, code_page_codec, finalize
from .hwp import _with_losses
from .ole import OleError, open_ole

# --- Word .doc (OLE2) -------------------------------------------------------------


def _word_piece_text(word: bytes, table: bytes, fc_clx: int, lcb_clx: int) -> str | None:
    clx = table[fc_clx : fc_clx + lcb_clx]
    position = 0
    while position < len(clx) and clx[position] == 0x01:  # Prc entries
        if position + 3 > len(clx):
            return None
        cb = struct.unpack_from("<H", clx, position + 1)[0]
        position += 3 + cb
    if position >= len(clx) or clx[position] != 0x02:
        return None
    lcb = struct.unpack_from("<I", clx, position + 1)[0]
    plc = clx[position + 5 : position + 5 + lcb]
    count = (len(plc) - 4) // 12
    if count <= 0:
        return None
    cps = struct.unpack_from(f"<{count + 1}I", plc, 0)
    pieces: list[str] = []
    for index in range(count):
        pcd_offset = (count + 1) * 4 + index * 8
        fc_raw = struct.unpack_from("<I", plc, pcd_offset + 2)[0]
        length = max(0, cps[index + 1] - cps[index])
        if fc_raw & 0x40000000:
            start = (fc_raw & 0x3FFFFFFF) // 2
            pieces.append(word[start : start + length].decode("cp1252", errors="replace"))
        else:
            start = fc_raw
            pieces.append(word[start : start + length * 2].decode("utf-16le", errors="replace"))
    return "".join(pieces)


_FIELD_INSTRUCTION_RE = re.compile("\x13[^\x13\x14\x15]*\x14?")


def _clean_word_text(text: str) -> str:
    text = _FIELD_INSTRUCTION_RE.sub("", text).replace("\x15", "")
    text = text.replace("\x07", "\t").replace("\x0b", "\n").replace("\x0c", "\n").replace("\r", "\n")
    return text


def _utf16_runs(data: bytes, *, min_chars: int = 4) -> list[str]:
    runs: list[str] = []
    for match in re.finditer(rb"(?:[\x20-\x7e\t\r\n]\x00|[\x00-\xff][\xac-\xd7]){%d,}" % min_chars, data):
        runs.append(match.group(0).decode("utf-16le", errors="ignore"))
    return runs


def extract_doc_text(path: Path) -> DocumentText:
    try:
        ole = open_ole(path)
    except OleError as exc:
        return DocumentText("", status="unsupported", method="doc-ole", reason=f"OLE2 문서 아님: {exc}")
    if not ole.exists("WordDocument"):
        return DocumentText("", status="unsupported", method="doc-ole", reason="WordDocument 스트림 없음")
    word = ole.read("WordDocument")
    if len(word) < 0x1AA or struct.unpack_from("<H", word, 0)[0] != 0xA5EC:
        return DocumentText("", status="unsupported", method="doc-ole", reason="Word FIB 시그니처 불일치")
    flags = struct.unpack_from("<H", word, 0x0A)[0]
    if flags & 0x0100:
        return finalize("", method="doc-fib", encrypted=True, empty_reason="암호 설정 Word 문서(fEncrypted)")
    table_name = "1Table" if flags & 0x0200 else "0Table"
    fc_clx, lcb_clx = struct.unpack_from("<II", word, 0x01A2)
    warnings: list[str] = []
    text: str | None = None
    if ole.exists(table_name) and lcb_clx:
        try:
            text = _word_piece_text(word, ole.read(table_name), fc_clx, lcb_clx)
        except (struct.error, OleError) as exc:
            warnings.append(f"piece table: {type(exc).__name__}")
    method = "doc-piece-table"
    if text is None:
        text = "\n".join(_utf16_runs(word[0x200:]))
        method = "doc-text-runs"
        warnings.append("piece table 해석 실패: UTF-16 텍스트 처리 작업으로 대체")
    losses = ["본문 구조(piece table) 해석 실패로 문자열만 수집"] if method == "doc-text-runs" else []
    return _with_losses(finalize(_clean_word_text(text), method=method, warnings=warnings), losses)


# --- Excel .xls (BIFF8) -----------------------------------------------------------------


_BIFF_CODEPAGE, _BIFF_LABEL, _BIFF_RSTRING, _BIFF_STRING = 0x0042, 0x0204, 0x00D6, 0x0207


def _iter_biff_records(data: bytes) -> Iterator[tuple[int, bytes]]:
    offset = 0
    while offset + 4 <= len(data):
        record_type, length = struct.unpack_from("<HH", data, offset)
        yield record_type, data[offset + 4 : offset + 4 + length]
        offset += 4 + length


class _ContinuedReader:
    """Reads across a record and its CONTINUE records (BIFF8 string rules)."""

    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.chunk = 0
        self.pos = 0

    def _ensure(self) -> bool:
        while self.chunk < len(self.chunks) and self.pos >= len(self.chunks[self.chunk]):
            self.chunk += 1
            self.pos = 0
        return self.chunk < len(self.chunks)

    def read(self, size: int) -> bytes:
        out = bytearray()
        while size > 0 and self._ensure():
            current = self.chunks[self.chunk]
            take = min(size, len(current) - self.pos)
            out += current[self.pos : self.pos + take]
            self.pos += take
            size -= take
        return bytes(out)

    def read_chars(self, count: int, high_byte: bool) -> str:
        parts: list[str] = []
        while count > 0 and self.chunk < len(self.chunks):
            current = self.chunks[self.chunk]
            width = 2 if high_byte else 1
            available = (len(current) - self.pos) // width
            if available <= 0:
                # Character data continued in a CONTINUE record restarts with
                # a fresh option byte (fHighByte may change mid-string).
                self.chunk += 1
                self.pos = 0
                if self.chunk >= len(self.chunks) or not self.chunks[self.chunk]:
                    break
                high_byte = bool(self.chunks[self.chunk][0] & 0x01)
                self.pos = 1
                continue
            take = min(count, available)
            raw = current[self.pos : self.pos + take * width]
            parts.append(raw.decode("utf-16le" if high_byte else "latin-1", errors="replace"))
            self.pos += take * width
            count -= take
        return "".join(parts)

    def unicode_string(self) -> str:
        header = self.read(3)
        if len(header) < 3:
            return ""
        cch, option = struct.unpack("<HB", header)
        runs = struct.unpack("<H", self.read(2))[0] if option & 0x08 else 0
        ext = struct.unpack("<I", self.read(4))[0] if option & 0x04 else 0
        text = self.read_chars(cch, bool(option & 0x01))
        self.read(4 * runs + ext)
        return text


    def plain_string(self) -> str:
        """[MS-XLS] 2.5.294 XLUnicodeString."""
        header = self.read(3)
        if len(header) < 3:
            return ""
        cch, option = struct.unpack("<HB", header)
        return self.read_chars(cch, bool(option & 0x01))

    def byte_string(self, codec: str) -> str:
        """BIFF5 string: a 16-bit byte count and characters in the workbook's code page."""
        header = self.read(2)
        return self.read(int.from_bytes(header, "little")).decode(codec, errors="replace")


def extract_xls_text(path: Path) -> DocumentText:
    try:
        ole = open_ole(path)
    except OleError as exc:
        return DocumentText("", status="unsupported", method="xls-biff8", reason=f"OLE2 문서 아님: {exc}")
    stream_name = "Workbook" if ole.exists("Workbook") else ("Book" if ole.exists("Book") else "")
    if not stream_name:
        return DocumentText("", status="unsupported", method="xls-biff8", reason="Workbook 스트림 없음")
    data = ole.read(stream_name)
    records = list(_iter_biff_records(data))
    version = next((payload[:2] for record_type, payload in records if record_type == 0x0809), b"")
    # WHY: BIFF5 (Excel 5.0/95, stream "Book") and BIFF8 share these record types but not the string format.
    biff5 = version == b"\x00\x05" or (stream_name == "Book" and version != b"\x00\x06")
    codec = "cp1252"
    method = "xls-biff5" if biff5 else "xls-biff8"
    texts: list[str] = []
    sheet_names: list[str] = []
    warnings: list[str] = []
    index = 0
    while index < len(records):
        record_type, payload = records[index]
        if record_type == 0x002F:  # FILEPASS
            return finalize("\n".join(sheet_names), method=method, encrypted=True, empty_reason="암호 설정 Excel 문서(FILEPASS)")
        if record_type == _BIFF_CODEPAGE and len(payload) >= 2:
            codec = code_page_codec(struct.unpack_from("<H", payload)[0])
        elif record_type == 0x0085 and biff5:
            if len(payload) > 7:
                sheet_names.append(payload[7 : 7 + payload[6]].decode(codec, errors="replace"))
        elif record_type == 0x0085 and len(payload) > 8:  # BOUNDSHEET8
            cch, option = payload[6], payload[7]
            sheet_names.append(payload[8 : 8 + cch * (2 if option & 1 else 1)].decode("utf-16le" if option & 1 else "latin-1", errors="replace"))
        elif record_type == 0x00FC:  # SST (+ CONTINUE)
            chunks = [payload[8:]]
            total_unique = struct.unpack_from("<I", payload, 4)[0] if len(payload) >= 8 else 0
            while index + 1 < len(records) and records[index + 1][0] == 0x003C:
                index += 1
                chunks.append(records[index][1])
            reader = _ContinuedReader(chunks)
            for _ in range(total_unique):
                if not reader._ensure():
                    break
                try:
                    value = reader.unicode_string()
                except struct.error:
                    warnings.append("SST truncated")
                    break
                if value.strip():
                    texts.append(value)
        elif record_type in (_BIFF_LABEL, _BIFF_RSTRING, _BIFF_STRING):
            chunks = [payload if record_type == _BIFF_STRING else payload[6:]]
            while index + 1 < len(records) and records[index + 1][0] == 0x003C:
                index += 1
                chunks.append(records[index][1])
            reader = _ContinuedReader(chunks)
            value = reader.byte_string(codec) if biff5 else reader.plain_string()
            if value.strip():
                texts.append(value)
        index += 1
    body = "\n".join([*(f"[{name}]" for name in sheet_names), *texts])
    result = finalize(body, method=method, warnings=warnings, empty_reason="문자열 셀 없음(숫자만 있거나 빈 통합 문서)")
    if result.status == "ok" and not texts:
        # Only sheet names: the cells (numbers, or nothing) were not read as text. Saying "ok" with
        # a few characters would rank a numbers-only ledger with the hollow files; the sheet names
        # stay in the text so a search still finds them.
        return replace(result, status="no-text", reason="문자열 셀 없음(숫자만 있거나 빈 통합 문서)")
    return result


# --- PowerPoint .ppt -------------------------------------------------------------------


_PPT_CRYPT_SESSION = 0x2F14


def ppt_is_encrypted(document: bytes, current_user: bytes) -> bool:
    """Whether the ``PowerPoint Document`` stream is encrypted ([MS-PPT] 2.3.7).

    The CurrentUserAtom says so by its headerToken (2.3.2); PowerPoint 2002 leaves the token of a plain file, so
    the persist object that the current UserEditAtom names as encryption session (2.3.3 to 2.3.5) is looked up too."""
    if len(current_user) < 20:
        return False
    token, edit = struct.unpack_from("<II", current_user, 12)
    if token == 0xF3D1C4DF:
        return True
    try:
        _version, edit_type, edit_length = struct.unpack_from("<HHI", document, edit)
        if edit_type != 0x0FF5 or edit_length < 0x20:
            return False
        directory = struct.unpack_from("<I", document, edit + 20)[0]
        session = struct.unpack_from("<I", document, edit + 36)[0]
        _version, directory_type, length = struct.unpack_from("<HHI", document, directory)
        if directory_type != 0x1772:
            return False
        position, end = directory + 8, directory + 8 + length
        while position < end:
            entry = struct.unpack_from("<I", document, position)[0]
            first, count = entry & 0xFFFFF, entry >> 20
            if first <= session < first + count:
                offset = struct.unpack_from("<I", document, position + 4 + 4 * (session - first))[0]
                return struct.unpack_from("<H", document, offset + 2)[0] == _PPT_CRYPT_SESSION
            position += 4 + 4 * count
    except struct.error:
        return False
    return False


def extract_ppt_text(path: Path) -> DocumentText:
    try:
        ole = open_ole(path)
    except OleError as exc:
        return DocumentText("", status="unsupported", method="ppt-records", reason=f"OLE2 문서 아님: {exc}")
    if not ole.exists("PowerPoint Document"):
        return DocumentText("", status="unsupported", method="ppt-records", reason="PowerPoint Document 스트림 없음")
    data = ole.read("PowerPoint Document")
    current_user = ole.read("Current User") if ole.exists("Current User") else b""
    if ole.exists("EncryptedSummary") or ppt_is_encrypted(data, current_user):
        return finalize("", method="ppt-records", encrypted=True, empty_reason="암호 설정 PowerPoint 문서")
    texts: list[str] = []
    offset = 0
    while offset + 8 <= len(data):
        ver_inst, record_type, length = struct.unpack_from("<HHI", data, offset)
        if record_type == _PPT_CRYPT_SESSION:
            # WHY: the [MS-PPT] format encrypts all other records of a file with this container, so nothing read so far is text.
            return finalize("", method="ppt-records", encrypted=True, empty_reason="암호 설정 PowerPoint 문서")
        if (ver_inst & 0x0F) == 0x0F:  # container: descend
            offset += 8
            continue
        payload = data[offset + 8 : offset + 8 + length]
        if record_type == 0x0FA0:  # TextCharsAtom
            texts.append(payload.decode("utf-16le", errors="replace"))
        elif record_type == 0x0FA8:  # TextBytesAtom
            texts.append(payload.decode("latin-1", errors="replace"))
        offset += 8 + length
    return finalize("\n".join(texts), method="ppt-records")
