"""Single Outlook items saved as .msg or .oft files ([MS-OXMSG]), read as the items of a mailbox are."""

from __future__ import annotations

import io
import re
import struct
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from functools import cached_property
from typing import BinaryIO

from ..doc_text.ole import OLE_SIGNATURE, STORAGE, STREAM, OleError, OleFile, OleStream
from .errors import (
    ATTACHMENT_UNREADABLE,
    FILE_STRUCTURE,
    NAMED_PROPERTIES,
    TABLE_UNREADABLE,
    OtherMsgError,
    ProblemLog,
    PstError,
    PstFormatError,
)
from .items import (
    PR_ATTACH_DATA,
    PR_INTERNET_CODE_PAGE,
    PR_LOCALE,
    PR_MESSAGE_CODE_PAGE,
    Attachment,
    StoredItem,
)
from .ltp import (
    BINARY,
    BOOLEAN,
    ERROR,
    FILETIME,
    FLOAT32,
    FLOAT64,
    INT16,
    INT32,
    INT64,
    MAX_VALUE_BYTES,
    MULTIPLE,
    OBJECT,
    STRING8,
    UNICODE_STRING,
    Properties,
    Values,
)
from .named import ENTRY_STREAM, GUID_STREAM, parse_name_map
from .strings import CodePage, locale_code_page

MSG_SUFFIXES = frozenset({".msg", ".oft"})
MAX_ATTACHED_MSG_BYTES = 64 * 1024 * 1024
LISTED_OLE_STREAMS = 50
# WHY: property ids of this format have 16 bits and an entry has 16 bytes, so a longer list repeats ids.
MAX_PROPERTY_LIST_BYTES = 2 * 1024 * 1024
_PROPERTIES, _NAMES = "__properties_version1.0", "__nameid_version1.0"
_NAME_BYTES = tuple(name.encode("utf-16-le") for name in ("__substg1.0_", "__properties_version1.0"))
_VALUE = re.compile(r"__substg1\.0_([0-9a-f]{4})([0-9a-f]{4})")
_RECIPIENT = re.compile(r"__recip_version1\.0_#([0-9a-f]{8})")
_ATTACHMENT = re.compile(r"__attach_version1\.0_#([0-9a-f]{8})")
_FILE_HEADER, _EMBEDDED_HEADER, _PART_HEADER = 32, 24, 8
_CURRENCY, _APPLICATION_TIME = 0x06, 0x07
_INLINE_SIZES = {
    INT16: 2, INT32: 4, FLOAT32: 4, FLOAT64: 8, _CURRENCY: 8, _APPLICATION_TIME: 8, ERROR: 4, BOOLEAN: 1, INT64: 8, FILETIME: 8,
}  # fmt: skip
_TERMINATOR_BYTES = {STRING8: 1, UNICODE_STRING: 2}
_VARIABLE = (STRING8, UNICODE_STRING, BINARY)
# WHY: an OLE object of this format is a storage; these are the stream names under which it holds a file as a whole.
_OLE_CONTENT = ("package", "contents", "\x01ole10native")


def _shown(name: str) -> str:
    # WHY: stream names in this format can start with a control character, as in "\x01Ole10Native".
    return "".join(char if char.isprintable() else f"\\x{ord(char):02x}" for char in name)


@contextmanager
def _item_errors() -> Iterator[None]:
    try:
        yield
    except OleError as exc:
        raise PstError(str(exc)) from exc


class MsgStream(OleStream):
    """A stored value; damage is a :class:`PstError`, as in the other readers."""

    def __iter__(self) -> Iterator[bytes]:
        with _item_errors():
            yield from super().__iter__()

    def read(self, limit: int) -> bytes:
        with _item_errors():
            return super().read(limit)


class MsgProperties(Properties):
    """The properties of one storage: fixed-size ones in its property stream, the others in a stream each."""

    def __init__(
        self, ole: OleFile, storage: int, header: int, where: str, problems: ProblemLog, code_page: CodePage = CodePage()
    ) -> None:
        super().__init__(problems, where, code_page)
        self.ole = ole
        self.members = ole.members(storage)
        self.counts = (0, 0)
        self._binary_sizes: dict[int, int] = {}
        found: dict[int, tuple[int, bytes | int]] = {}
        for name, index in sorted(self.members.items()):
            match = _VALUE.fullmatch(name)
            if match:
                found[int(match[1], 16)] = int(match[2], 16), index
        if header:
            for prop, kind, value in self._listed(header):
                size = _INLINE_SIZES.get(kind)
                if size is not None:
                    found[prop] = kind, value[:size]
                    continue
                index = self.members.get(f"__substg1.0_{prop:04x}{kind:04x}")
                declared = int.from_bytes(value[:4], "little")
                if index is not None:
                    found[prop] = kind, index
                    if kind == BINARY:
                        self._binary_sizes[index] = declared
                elif prop not in found:
                    found[prop] = kind, b"" if declared <= _TERMINATOR_BYTES.get(kind, 0) else -1
        if header and not found:
            raise PstError("속성이 하나도 없음")
        self._entries = dict(sorted(found.items()))

    def _listed(self, header: int) -> Iterator[tuple[int, int, bytes]]:
        """``(id, type, value field)`` of every entry of the property stream; the ones before damage are kept."""
        data = bytearray()
        index = self.members.get(_PROPERTIES)
        try:
            if index is None:
                raise PstError("속성 목록 스트림이 없음")
            for block in MsgStream(self.ole, index):
                data += block
                if len(data) > MAX_PROPERTY_LIST_BYTES:
                    raise PstError("속성 번호의 수보다 긴 목록")
        except PstError as exc:
            self.problems.note(TABLE_UNREADABLE, f"{self.where} 속성 목록: {exc}")
        if header > _PART_HEADER and len(data) >= 24:
            self.counts = struct.unpack_from("<II", data, 16)
        for at in range(header, len(data) - 15, 16):
            kind, prop = struct.unpack_from("<HH", data, at)
            yield prop, kind, bytes(data[at + 8 : at + 16])

    def find(self, prop: int) -> tuple[int, bytes] | None:
        entry = self._entries.get(prop)
        if entry is None:
            return None
        kind, stored = entry
        if isinstance(stored, bytes):
            return kind, stored
        if stored < 0:
            raise PstError("값 스트림이 없음")
        if kind & MULTIPLE and kind & ~MULTIPLE in _VARIABLE:
            return kind, self._multiple(prop, kind, stored)
        return kind, self._stream(stored).read(MAX_VALUE_BYTES)

    def _stream(self, index: int) -> MsgStream:
        entry = self.ole.entries[index]
        if entry.kind != STREAM:
            raise PstError("값이 하나의 스트림이 아님")
        if entry.size > self.ole.length:
            raise PstError(f"기록된 크기({entry.size:,}바이트)가 파일보다 큼")
        return MsgStream(self.ole, index)

    def _multiple(self, prop: int, kind: int, lengths: int) -> bytes:
        """The parts of a multiple-value property, joined in the layout of a mailbox ([MS-PST] 2.3.3.4.2)."""
        width = 8 if kind & ~MULTIPLE == BINARY else 4
        parts, total = [], 0
        for number in range(self.ole.entries[lengths].size // width):
            index = self.members.get(f"__substg1.0_{prop:04x}{kind:04x}-{number:08x}")
            if index is None:
                raise PstError(f"{number + 1}번째 값의 스트림이 없음")
            parts.append(self._stream(index).read(MAX_VALUE_BYTES - total))
            total += len(parts[-1])
        starts, at = [], 4 + 4 * len(parts)
        for part in parts:
            starts.append(at)
            at += len(part)
        return struct.pack(f"<{len(parts) + 1}I", len(parts), *starts) + b"".join(parts)

    def stream(self, prop: int) -> MsgStream | bytes:
        """The value of a binary property of any size."""
        _kind, stored = self._entries[prop]
        if isinstance(stored, bytes):
            return stored
        if stored < 0:
            raise PstError("값 스트림이 없음")
        stream = self._stream(stored)
        declared = self._binary_sizes.get(stored)
        if declared is not None and stream.size != declared:
            raise PstError(f"속성 목록의 크기({declared:,}바이트)와 스트림 크기({stream.size:,}바이트)가 다름")
        return stream

    def storage(self, prop: int) -> int | None:
        """Entry index of the storage a PtypObject property is kept in."""
        kind, stored = self._entries.get(prop, (0, b""))
        found = kind == OBJECT and isinstance(stored, int) and stored > 0 and self.ole.entries[stored].kind == STORAGE
        return stored if found else None


class MsgAttachment(Attachment):
    _values: MsgProperties

    def __init__(self, item: MsgItem, name: str, values: MsgProperties) -> None:
        super().__init__(values, {"attachment_storage": name})
        self._item = item

    @property
    def is_message(self) -> bool:
        """By its method, or by its storage holding an item's property stream when the attachment's own list is lost."""
        storage = self._values.storage(PR_ATTACH_DATA)
        return super().is_message or (storage is not None and _PROPERTIES in self._values.ole.members(storage))

    def message(self) -> MsgItem:
        storage = self._values.storage(PR_ATTACH_DATA)
        if storage is None:
            raise PstError("첨부 메일의 내용이 없음")
        return MsgItem(self._values.ole, storage, _EMBEDDED_HEADER, self.where, self._item.problems, self._item.names)

    @cached_property
    def _ole_streams(self) -> dict[str, int]:
        """The streams of an attached OLE object, whose data is a storage ([MS-OXMSG] 2.2.2.2)."""
        storage = self._values.storage(PR_ATTACH_DATA)
        if storage is None or self.is_message:
            return {}
        ole, streams = self._values.ole, {}
        for name, index in sorted(ole.members(storage).items()):
            if ole.entries[index].kind == STREAM:
                streams[name] = index
        return streams

    def data(self) -> MsgStream | bytes:
        if not self.has_data:
            raise PstError("저장된 내용이 없음")
        if self._values.storage(PR_ATTACH_DATA) is None:
            return self._values.stream(PR_ATTACH_DATA)
        name = next((name for name in _OLE_CONTENT if name in self._ole_streams), "")
        if not name:
            raise PstError("여러 스트림으로 된 OLE 개체라 한 파일로 꺼낼 내용이 없음")
        return MsgStream(self._values.ole, self._ole_streams[name])

    def storage_facts(self) -> dict[str, object]:
        streams = self._ole_streams
        if not streams:
            return {}
        entries = self._values.ole.entries
        content = next((name for name in _OLE_CONTENT if name in streams), "")
        return {
            **({"hash_basis": f"ole-stream:{_shown(entries[streams[content]].name)}"} if content else {}),
            "ole_streams": [
                {"name": _shown(entries[index].name), "size": entries[index].size}
                for index in list(streams.values())[:LISTED_OLE_STREAMS]
            ],
            "ole_stream_count": len(streams),
        }


class MsgItem(StoredItem):
    values: MsgProperties

    def __init__(
        self, ole: OleFile, storage: int, header: int, where: str, problems: ProblemLog, names: dict[tuple[uuid.UUID, int], int]
    ) -> None:
        super().__init__(MsgProperties(ole, storage, header, where, problems), names, CodePage())
        recipients, attachments = self._numbered(_RECIPIENT), self._numbered(_ATTACHMENT)
        self._recipients, self._attachments = recipients, attachments
        listed_recipients, listed_attachments = self.values.counts
        if listed_recipients > len(recipients):
            problems.note(TABLE_UNREADABLE, f"{where} 수신자: {listed_recipients:,}명 중 {len(recipients):,}명만 있음")
        if listed_attachments > len(attachments):
            problems.note(ATTACHMENT_UNREADABLE, f"{where} 첨부: {listed_attachments:,}개 중 {len(attachments):,}개만 있음")

    def _numbered(self, pattern: re.Pattern[str]) -> dict[int, tuple[str, int]]:
        members = self.values.members
        found = {int(match[1], 16): (name, members[name]) for name in members if (match := pattern.fullmatch(name))}
        return dict(sorted(found.items()))

    def _code_page(self) -> CodePage:
        number = self.values.integer(PR_MESSAGE_CODE_PAGE)
        if number > 0 and number not in (1200, 1201):
            return CodePage(number, "message")
        # WHY: in this format the Internet code page is that of the body as it was sent ([MS-OXPROPS] PidTagInternetCodepage), often
        # UTF-8, while the 8-bit strings are in the encoding of the PC that saved the file; its locale says more about them.
        number = locale_code_page(self.values.integer(PR_LOCALE))
        if number:
            return CodePage(number, "locale")
        number = self.values.integer(PR_INTERNET_CODE_PAGE)
        return CodePage(number, "internet") if number > 0 else CodePage()

    def _part(self, storage: int, where: str) -> MsgProperties:
        values = self.values
        return MsgProperties(values.ole, storage, _PART_HEADER, where, self.problems, values.code_page)

    def _recipient_rows(self) -> Iterator[Values]:
        for number, (_name, storage) in self._recipients.items():
            where = f"{self.where} 수신자 0x{number:X}"
            try:
                yield self._part(storage, where)
            except PstError as exc:
                self.problems.note(TABLE_UNREADABLE, f"{where}: {exc}")

    @property
    def attachment_ids(self) -> list[int]:
        return list(self._attachments)

    def _attachment(self, number: int) -> MsgAttachment:
        _name, storage = self._attachments[number]
        name = self.values.ole.entries[storage].name
        return MsgAttachment(self, name, self._part(storage, f"{self.where} 첨부 0x{number:X}"))


def _holds_item_names(source: bytes | BinaryIO) -> bool:
    """Whether a file that does not open as a compound file begins as one or has the names of Outlook properties anywhere.

    WHY: format: every item keeps them in UTF-16 in its directory, which stays when the first bytes of the file are lost."""
    stream = io.BytesIO(source) if isinstance(source, bytes) else source
    stream.seek(0)
    kept = b""
    if stream.read(len(OLE_SIGNATURE)) == OLE_SIGNATURE:
        return True
    while block := stream.read(1 << 20):
        if any(name in kept + block for name in _NAME_BYTES):
            return True
        kept = block[-64:]
    return False


class MsgFile:
    """An opened .msg or .oft file: its one ``item`` and what of the file is damaged (``problems``)."""

    def __init__(self, source: bytes | BinaryIO, *, problems: ProblemLog | None = None, where: str = "MSG") -> None:
        self.problems = ProblemLog() if problems is None else problems
        try:
            ole = OleFile(source)
        except OleError as exc:
            if not _holds_item_names(source):
                raise OtherMsgError("Outlook 항목 파일(.msg)이 아님: 다른 프로그램이 같은 확장자로 만든 파일") from exc
            raise PstFormatError("Outlook 항목 파일(.msg)이 아님: OLE 복합 문서가 아니거나 머리글이 손상됨") from exc
        root = ole.members()
        if _PROPERTIES not in root and not any(map(_VALUE.fullmatch, root)):
            damage = f"({'; '.join(ole.problems[:3])})" if ole.problems else ""
            raise PstFormatError(f"Outlook 항목 파일(.msg)이 아님: 항목의 속성이 없음{damage}")
        for text in ole.problems:
            self.problems.note(FILE_STRUCTURE, f"{where}: {text}")
        self.item = MsgItem(ole, 0, _FILE_HEADER, where, self.problems, self._names(ole, root, where))

    def _names(self, ole: OleFile, root: dict[str, int], where: str) -> dict[tuple[uuid.UUID, int], int]:
        try:
            if _NAMES not in root:
                raise PstError("이름 목록 저장소가 없음")
            values = MsgProperties(ole, root[_NAMES], 0, f"{where} 이름 목록", self.problems)
            guids, entries = values.find(GUID_STREAM), values.find(ENTRY_STREAM)
        except PstError as exc:
            self.problems.note(NAMED_PROPERTIES, f"{where}: {exc}")
            return {}
        return parse_name_map(guids[1] if guids else b"", entries[1] if entries else b"")
