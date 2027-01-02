"""Messages, appointments, contacts and their attachments, and how a PST/OST stores them ([MS-PST] 2.4.5, 2.4.6)."""

from __future__ import annotations

import html
import re
import uuid
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from email.errors import HeaderParseError
from email.headerregistry import Address
from functools import cached_property, lru_cache
from typing import Protocol

from ..html_tags import TAG_REST, replace_tags
from .errors import (
    ATTACHMENT_UNREADABLE,
    TABLE_UNREADABLE,
    VALUE_UNREADABLE,
    ProblemLog,
    PstError,
)
from .ltp import (
    BINARY,
    OBJECT,
    STRING8,
    UNICODE_STRING,
    Properties,
    PropertyContext,
    TableContext,
    Values,
)
from .ndb import DataTree, Node, NodeDatabase
from .rtf import decompress, rtf_content
from .strings import CodePage, locale_code_page

RECIPIENT_TABLE_NID = 0x692
ATTACHMENT_TABLE_NID = 0x671
NID_TYPE_ATTACHMENT = 0x05
MAX_LISTED_RECIPIENTS = 20_000

PR_IMPORTANCE, PR_MESSAGE_CLASS, PR_SUBJECT, PR_CLIENT_SUBMIT_TIME = 0x0017, 0x001A, 0x0037, 0x0039
PR_REPRESENTING_NAME, PR_REPRESENTING_TYPE, PR_REPRESENTING_ADDRESS, PR_REPRESENTING_SMTP = 0x0042, 0x0064, 0x0065, 0x5D02
PR_SENDER_NAME, PR_SENDER_TYPE, PR_SENDER_ADDRESS, PR_SENDER_SMTP = 0x0C1A, 0x0C1E, 0x0C1F, 0x5D01
PR_CONVERSATION_TOPIC, PR_CONVERSATION_INDEX, PR_TRANSPORT_HEADERS = 0x0070, 0x0071, 0x007D
PR_RECIPIENT_TYPE = 0x0C15
PR_DISPLAY_BCC, PR_DISPLAY_CC, PR_DISPLAY_TO = 0x0E02, 0x0E03, 0x0E04
PR_DELIVERY_TIME, PR_MESSAGE_FLAGS, PR_MESSAGE_SIZE = 0x0E06, 0x0E07, 0x0E08
PR_BODY, PR_RTF_COMPRESSED, PR_HTML = 0x1000, 0x1009, 0x1013
PR_MESSAGE_ID, PR_REFERENCES, PR_IN_REPLY_TO = 0x1035, 0x1039, 0x1042
PR_DISPLAY_NAME, PR_ADDRESS_TYPE, PR_EMAIL_ADDRESS, PR_SMTP_ADDRESS = 0x3001, 0x3002, 0x3003, 0x39FE
PR_CREATION_TIME, PR_MODIFICATION_TIME = 0x3007, 0x3008
PR_ATTACH_DATA, PR_ATTACH_FILENAME, PR_ATTACH_METHOD, PR_ATTACH_LONG_FILENAME = 0x3701, 0x3704, 0x3705, 0x3707
PR_ATTACH_LONG_PATHNAME, PR_ATTACH_MIME_TAG, PR_ATTACH_CONTENT_ID, PR_ATTACH_FLAGS = 0x370D, 0x370E, 0x3712, 0x3714
PR_ATTACH_HIDDEN = 0x7FFE
PR_INTERNET_CODE_PAGE, PR_LOCALE, PR_MESSAGE_CODE_PAGE = 0x3FDE, 0x3FF1, 0x3FFD

ATTACH_BY_VALUE, ATTACH_EMBEDDED_MESSAGE, ATTACH_OLE = 1, 5, 6
ATTACH_METHOD_NAMES = {
    0: "none", 1: "by-value", 2: "by-reference", 3: "by-reference-resolve", 4: "by-reference-only", 5: "embedded-message",
    6: "ole", 7: "web-reference",
}  # fmt: skip
_FLAG_RENDERED_IN_BODY = 0x4
_SMTP_SHAPE = re.compile(r"[^\s<>@]+@[^\s<>@]+")


MAX_ADDRESS_LENGTH = 64 + 1 + 255


def display_address(name: str, address: str) -> str:
    if not name or not address or name == address:
        return address or name
    # WHY: format: no mail address is longer (RFC 5321 4.5.3.1); the standard parser needs minutes or ends in a recursion error for
    # a long damaged one of the evidence.
    return _quoted_address(name, address) if len(address) <= MAX_ADDRESS_LENGTH else f"{name} <{address}>"


@lru_cache(maxsize=1024)
def _quoted_address(name: str, address: str) -> str:
    local, separator, domain = address.rpartition("@")
    if separator and local and domain:
        try:
            stored = Address(addr_spec=address.strip())
            if stored.addr_spec == address.strip():
                return str(Address(display_name=name, username=stored.username, domain=stored.domain))
        except (HeaderParseError, ValueError, AttributeError, IndexError, RecursionError):
            # WHY: evidence: the standard library also fails with the last three on stored text that is no address.
            pass
        try:
            return str(Address(display_name=name, username=local, domain=domain))
        except ValueError:
            pass
    return f"{name} <{address}>"


@dataclass(frozen=True)
class Recipient:
    kind: str
    name: str
    address: str
    smtp: str

    @property
    def best_address(self) -> str:
        return self.smtp or self.address

    def __str__(self) -> str:
        address = self.best_address
        return display_address(self.name, address)


class StoredData(Protocol):
    """The bytes of a large value, read block by block; ``size`` is ``None`` when only reading tells it."""

    @property
    def size(self) -> int | None: ...

    def __iter__(self) -> Iterator[bytes]: ...

    def read(self, limit: int) -> bytes: ...


class Attachment:
    """One attachment; its data is read block by block and only when asked for."""

    def __init__(self, values: Properties, location: dict[str, str]) -> None:
        self._values = values
        self.where = values.where
        self.location = location
        self.method = values.integer(PR_ATTACH_METHOD)
        self.content_type = values.text(PR_ATTACH_MIME_TAG)
        self.content_id = values.text(PR_ATTACH_CONTENT_ID).strip("<>")
        self.reference = values.text(PR_ATTACH_LONG_PATHNAME)
        self.hidden = values.boolean(PR_ATTACH_HIDDEN) or bool(values.integer(PR_ATTACH_FLAGS) & _FLAG_RENDERED_IN_BODY)
        self.name = values.text(PR_ATTACH_LONG_FILENAME) or values.text(PR_ATTACH_FILENAME) or values.text(PR_DISPLAY_NAME)

    @property
    def is_message(self) -> bool:
        return self.method == ATTACH_EMBEDDED_MESSAGE

    @property
    def has_data(self) -> bool:
        return PR_ATTACH_DATA in self._values

    def data(self) -> StoredData | bytes:
        """The stored bytes of a file or OLE attachment (an iterable of blocks, or one value)."""
        raise NotImplementedError

    def message(self) -> StoredItem:
        """The message object of an embedded message."""
        raise NotImplementedError

    def storage_facts(self) -> dict[str, object]:
        """What there is to say about how the data is stored, for an attachment row."""
        return {}

    @property
    def stored_size(self) -> int:
        """Bytes of the stored data; 0 for a reference, an embedded message or data that cannot be read."""
        if self.is_message or not self.has_data:
            return 0
        try:
            data = self.data()
        except PstError:
            return 0
        if isinstance(data, bytes):
            return len(data)
        return data.size if data.size is not None else sum(len(block) for block in data)

    def read(self, limit: int) -> bytes:
        data = self.data()
        if not isinstance(data, bytes):
            return data.read(limit)
        if len(data) > limit:
            raise PstError(f"읽기 한도 {limit:,}바이트를 넘음")
        return data


class PstAttachment(Attachment):
    _values: PropertyContext

    def __init__(self, item: PstItem, nid: int, values: PropertyContext) -> None:
        super().__init__(values, {"attachment_node_id": f"0x{nid:X}"})
        self._item = item

    def data(self) -> DataTree | bytes:
        if not self.has_data:
            raise PstError("저장된 내용이 없음")
        return self._values.stream(PR_ATTACH_DATA)

    def message(self) -> PstItem:
        """The message object of an embedded message ([MS-PST] 2.4.6.2.2)."""
        found = self._values.find(PR_ATTACH_DATA)
        if found is None or found[0] != OBJECT:
            raise PstError("첨부 메일의 내용이 없음")
        node, item = self._values.object_node(found[1]), self._item
        if node.data_bid in item.enclosing:
            raise PstError("첨부 메일이 자기 자신을 다시 포함함")
        return PstItem(item.ndb, node, item.names, item.store_page, self.where, item.enclosing)


class StoredItem:
    """The properties, recipients and attachments of one stored item. Parts are read when first used."""

    def __init__(self, values: Properties, names: dict[tuple[uuid.UUID, int], int], store_page: CodePage) -> None:
        self.names = names
        self.store_page = store_page
        self.where = values.where
        self.problems: ProblemLog = values.problems
        self.values = values
        values.code_page = self._code_page()

    def _recipient_rows(self) -> Iterable[Values]:
        """The properties of every recipient; raises :class:`PstError` where their list ends early."""
        raise NotImplementedError

    @property
    def attachment_ids(self) -> list[int]:
        raise NotImplementedError

    def _attachment(self, number: int) -> Attachment:
        raise NotImplementedError

    def _code_page(self) -> CodePage:
        number = self.values.integer(PR_MESSAGE_CODE_PAGE)
        if number > 0 and number not in (1200, 1201):
            return CodePage(number, "message")
        if self.store_page.number:
            return self.store_page
        number = self.values.integer(PR_INTERNET_CODE_PAGE)
        if number > 0:
            return CodePage(number, "internet")
        return CodePage(locale_code_page(self.values.integer(PR_LOCALE)), "locale")

    def named(self, guid: uuid.UUID, number: int) -> int:
        """Property id of a named property, 0 (never a stored id) when the mailbox does not know it."""
        return self.names.get((guid, number), 0)

    @property
    def message_class(self) -> str:
        return self.values.text(PR_MESSAGE_CLASS)

    @cached_property
    def subject(self) -> str:
        text = self.values.text(PR_SUBJECT)
        # WHY: the format puts U+0001 and one length character before a subject with a known prefix ([MS-PST] 2.5.3.1.1.1).
        return text[2:] if text.startswith("\x01") else text

    @cached_property
    def recipients(self) -> list[Recipient]:
        found: list[Recipient] = []
        try:
            for row in self._recipient_rows():
                kind = {1: "to", 2: "cc", 3: "bcc"}.get(row.integer(PR_RECIPIENT_TYPE) & 0xF, "to")
                address, smtp = row.text(PR_EMAIL_ADDRESS), row.text(PR_SMTP_ADDRESS)
                if not smtp and _SMTP_SHAPE.fullmatch(address):
                    smtp = address
                found.append(Recipient(kind, row.text(PR_DISPLAY_NAME), address, smtp))
                self.values.text_codecs |= row.text_codecs
                if len(found) >= MAX_LISTED_RECIPIENTS:
                    raise PstError(f"수신자가 {MAX_LISTED_RECIPIENTS:,}명을 넘어 나머지는 읽지 않음")
        except PstError as exc:
            self.problems.note(TABLE_UNREADABLE, f"{self.where} 수신자: {exc}")
        return found

    @cached_property
    def attachments(self) -> list[Attachment | PstError]:
        """Every attachment in table order; one that cannot be opened is noted and stands there as its error."""
        found: list[Attachment | PstError] = []
        for number in self.attachment_ids:
            try:
                found.append(self._attachment(number))
            except PstError as exc:
                self.problems.note(ATTACHMENT_UNREADABLE, f"{self.where} 첨부 0x{number:X}: {exc}")
                found.append(exc)
        return found

    @property
    def body_formats(self) -> list[str]:
        return [name for name, prop in (("text", PR_BODY), ("html", PR_HTML), ("rtf", PR_RTF_COMPRESSED)) if prop in self.values]

    def plain_body(self) -> str:
        return self.values.text(PR_BODY)

    def html_body(self) -> str:
        found = self.values.raw(PR_HTML)
        if found is None:
            return ""
        kind, data = found
        if kind in (STRING8, UNICODE_STRING):
            return self.values.decode(kind, data).rstrip("\0")
        if kind != BINARY:
            return ""
        number = self.values.integer(PR_INTERNET_CODE_PAGE)
        page = CodePage(number, "internet") if number > 0 else self.values.code_page
        if data.isascii() and page.number not in (1200, 1201):
            return data.decode("ascii").rstrip("\0")
        text, codec = page.decode(data)
        self.values.text_codecs.add(codec)
        return text.rstrip("\0")

    def rtf_body(self) -> bytes:
        data = self.values.binary(PR_RTF_COMPRESSED)
        if not data:
            return b""
        try:
            content, intact = decompress(data)
        except PstError as exc:
            self.problems.note(VALUE_UNREADABLE, f"{self.where} RTF 본문: {exc}")
            return b""
        if not intact:
            self.problems.note(VALUE_UNREADABLE, f"{self.where} RTF 본문: 체크섬 불일치(본문은 유지)")
        return content

    def body(self) -> tuple[str, str]:
        """``(text, source)``: the plain body, else the text of the HTML body, else of the RTF body."""
        text = self.plain_body()
        if text.strip():
            return text, "text"
        text = html_text(self.html_body())
        if text:
            return text, "html"
        rtf = self.rtf_body()
        if rtf:
            content, is_html = rtf_content(rtf)
            text = html_text(content) if is_html else content.strip()
            if text:
                return text, "rtf-html" if is_html else "rtf"
        return "", ""


class PstItem(StoredItem):
    values: PropertyContext

    def __init__(
        self,
        ndb: NodeDatabase,
        node: Node,
        names: dict[tuple[uuid.UUID, int], int],
        store_page: CodePage,
        where: str = "",
        enclosing: frozenset[int] = frozenset(),
    ) -> None:
        super().__init__(PropertyContext(ndb, node, where or f"노드 0x{node.nid:X}"), names, store_page)
        self.ndb = ndb
        self.enclosing = enclosing | {node.data_bid}
        self._unlisted_attachments: set[int] = set()

    def _recipient_rows(self) -> Iterator[Values]:
        node = self.values.subnodes.get(RECIPIENT_TABLE_NID)
        if node is not None:
            table = TableContext(self.ndb, node, f"{self.where} 수신자", self.values.code_page)
            yield from (row for _row_id, row in table.rows() if row is not None)

    @cached_property
    def attachment_ids(self) -> list[int]:
        """Keep the table's numbering and append any attachment nodes missing from it."""
        ids: list[int] = []
        problems: list[str] = []
        where = f"{self.where} 첨부 목록"
        try:
            node = self.values.subnodes.get(ATTACHMENT_TABLE_NID)
            if node is not None:
                ids.extend(TableContext(self.ndb, node, where).row_ids())
        except PstError as exc:
            problems.append(str(exc))
        seen = set(ids)
        try:
            for child in self.values.subnodes:
                if child.nid & 0x1F == NID_TYPE_ATTACHMENT and child.nid not in seen:
                    self._unlisted_attachments.add(child.nid)
                    seen.add(child.nid)
                    ids.append(child.nid)
        except PstError as exc:
            problems.append(str(exc))
        if self._unlisted_attachments:
            problems.append(f"목록에 없는 첨부 {len(self._unlisted_attachments):,}개를 하위 노드에서 찾음")
        if problems:
            self.problems.note(TABLE_UNREADABLE, f"{where}: {', '.join(dict.fromkeys(problems))}")
        return ids

    def _attachment(self, number: int) -> PstAttachment:
        node = self.values.subnodes.get(number)
        if node is None:
            raise PstError("첨부 노드가 없음")
        where = f"{self.where} 첨부 0x{number:X}"
        attachment = PstAttachment(self, number, PropertyContext(self.ndb, node, where, self.values.code_page))
        if number in self._unlisted_attachments:
            attachment.location["attachment_source"] = "message-subnode"
        return attachment


_INVISIBLE = re.compile(r"<(script|style|title)\b.*?</\1\s*>|<!--.*?-->", re.IGNORECASE | re.DOTALL)
_LINE_ENDS = re.compile(
    r"<(?:[bh]r|/?(?:p|div|tr|li|h[1-6]|section|blockquote|ul|ol|dl|dt|dd|table|caption|thead|tbody|tfoot|pre|address|article|aside|center"
    r"|header|footer|main|nav|figure|figcaption|form|fieldset|legend|option|details|summary))\b" + TAG_REST,
    re.IGNORECASE,
)
_CELLS = re.compile(r"</?t[dh]\b" + TAG_REST, re.IGNORECASE)
# WHY: the HTML specification (13.2.5.6, tag open state) starts a tag only at a letter, "/", "!" or "?"; any other "<" is text.
_TAGS = re.compile(r"<(?=[A-Za-z/!?])" + TAG_REST)


def html_text(content: str) -> str:
    """Visible text of an HTML body, one line per paragraph or table row."""
    if not content:
        return ""
    text = _INVISIBLE.sub("", content)
    text = replace_tags(_LINE_ENDS, "\n", " ".join(text.split()))
    lines = (" ".join(line.split()) for line in html.unescape(replace_tags(_TAGS, "", replace_tags(_CELLS, " ", text))).splitlines())
    return "\n".join(line for line in lines if line)
