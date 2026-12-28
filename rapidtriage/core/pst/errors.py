"""What the PST/OST and .msg readers could not read, counted by kind with a few named examples."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager

LISTED_PROBLEMS = 20
LISTED_ITEM_NOTES = 10

FILE_CUT = "file-cut"
HEADER_CRC = "header-crc"
PAGE_CRC = "page-crc"
PAGE_UNREADABLE = "page-unreadable"
BLOCK_CRC = "block-crc"
BLOCK_SIGNATURE = "block-signature"
FOLDER_UNREADABLE = "folder-unreadable"
TABLE_UNREADABLE = "table-unreadable"
ITEM_UNREADABLE = "item-unreadable"
ITEM_LISTED_TWICE = "item-listed-twice"
FOLDER_PARENT_MISMATCH = "folder-parent-mismatch"
VALUE_UNREADABLE = "value-unreadable"
ATTACHMENT_UNREADABLE = "attachment-unreadable"
ATTACHMENT_LIMIT = "attachment-limit"
NAMED_PROPERTIES = "named-properties-unreadable"
FILE_STRUCTURE = "file-structure"

PROBLEM_LABELS = {
    FILE_CUT: "머리글에 적힌 크기보다 짧은 파일",
    HEADER_CRC: "파일 머리글 체크섬 불일치",
    PAGE_CRC: "색인 페이지 체크섬 불일치",
    PAGE_UNREADABLE: "읽지 못한 색인 페이지",
    BLOCK_CRC: "데이터 블록 체크섬 불일치",
    BLOCK_SIGNATURE: "데이터 블록 서명 불일치",
    FOLDER_UNREADABLE: "읽지 못한 폴더·폴더 목록",
    TABLE_UNREADABLE: "읽지 못한 수신자·첨부 목록",
    ITEM_UNREADABLE: "읽지 못한 항목",
    ITEM_LISTED_TWICE: "두 번 나온 항목",
    FOLDER_PARENT_MISMATCH: "항목의 부모와 일치하지 않는 폴더 목록",
    VALUE_UNREADABLE: "읽지 못한 속성값",
    ATTACHMENT_UNREADABLE: "읽지 못한 첨부",
    ATTACHMENT_LIMIT: "첨부 상한을 넘은 항목",
    NAMED_PROPERTIES: "읽지 못한 이름 있는 속성 목록",
    FILE_STRUCTURE: "손상된 파일 구조",
}
NOT_DAMAGE = frozenset({ITEM_LISTED_TWICE, ATTACHMENT_LIMIT})
"""The counted kinds that say nothing about a damaged file."""


class PstError(ValueError):
    """A structure of the mailbox or .msg file that cannot be read; the caller loses that item only."""


class PstFormatError(PstError):
    """The file is no PST/OST or .msg, or not one of the known format versions."""


class OtherMsgError(PstFormatError):
    """A file named .msg that another program made. WHY: format: Tcl keeps its translations and Windows servers their message
    tables under that name; evidence with Python or Git holds more than a hundred of them."""


class ProblemLog:
    """Counts of damaged structures; notes made inside :meth:`item` count once and are kept for that item."""

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.samples: list[dict[str, str]] = []
        self._item: list[str] | None = None

    def note(self, kind: str, where: str) -> None:
        text = f"{PROBLEM_LABELS[kind]}: {where}"
        if self._item is not None:
            if text in self._item:
                return
            if len(self._item) < LISTED_ITEM_NOTES:
                self._item.append(text)
        self.counts[kind] += 1
        if len(self.samples) < LISTED_PROBLEMS:
            self.samples.append({"kind": kind, "where": where})

    @contextmanager
    def item(self) -> Iterator[list[str]]:
        previous, self._item = self._item, []
        try:
            yield self._item
        finally:
            self._item = previous
