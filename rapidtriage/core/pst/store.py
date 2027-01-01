"""The mailbox: message store, folder tree and the items of every folder ([MS-PST] 2.4)."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import BinaryIO

from .encoding import CRYPT_NAMES
from .errors import (
    FOLDER_PARENT_MISMATCH,
    FOLDER_UNREADABLE,
    ITEM_LISTED_TWICE,
    ProblemLog,
    PstError,
)
from .items import PR_DISPLAY_NAME, PstItem
from .ltp import PropertyContext, TableContext, TableRow
from .named import read_named_properties
from .ndb import NodeDatabase
from .strings import CodePage

STORE_NID, ROOT_FOLDER_NID = 0x21, 0x122
NID_FOLDER, NID_MESSAGE = 0x02, 0x04
NID_HIERARCHY, NID_CONTENTS, NID_ASSOCIATED = 0x0D, 0x0E, 0x0F
PR_STORE_CODE_PAGE = 0x66C3
PR_PST_PASSWORD = 0x67FF
PR_CONTAINER_CLASS = 0x3613
STATE_ORPHAN = "orphan"
STATE_UNLISTED = "folder-table-damaged"
STATE_PARENT_CONFLICT = "folder-parent-conflict"
_PAGE_BITS = 16


class _NidSet:
    """Node ids as bits: 16 MB at most, whatever the number of items (node indexes have 27 bits)."""

    def __init__(self) -> None:
        self._pages: dict[int, bytearray] = {}

    def add(self, nid: int) -> bool:
        """Add ``nid``; ``False`` when it was there."""
        index = nid >> 5
        page = self._pages.setdefault(index >> _PAGE_BITS, bytearray(1 << _PAGE_BITS - 3))
        position, mask = (index & (1 << _PAGE_BITS) - 1) >> 3, 1 << (index & 7)
        known = page[position] & mask
        page[position] |= mask
        return not known

    def __contains__(self, nid: int) -> bool:
        index = nid >> 5
        page = self._pages.get(index >> _PAGE_BITS)
        return page is not None and bool(page[(index & (1 << _PAGE_BITS) - 1) >> 3] & 1 << (index & 7))


@dataclass(frozen=True)
class Folder:
    """``hierarchy_name``: a name in ``path`` comes from the folder list of its parent, not from the folder itself."""

    nid: int
    path: tuple[str, ...]
    container_class: str = ""
    hierarchy_name: bool = False


@dataclass
class ItemEntry:
    """An item of a folder's contents table (``state`` empty) or one that only the node index still has.

    ``orphan``: its folder's table is intact and does not list it. ``folder-table-damaged``: it may well be listed there.
    ``folder-parent-conflict``: only folder ``listed_in`` lists it, but the node index names folder ``index_parent``.
    """

    nid: int
    folder: Folder
    state: str = ""
    row: TableRow | None = field(default=None, repr=False)
    listed_in: int = 0
    index_parent: int = 0


class PstStore:
    """A PST/OST opened for reading. Not thread-safe: all reads move the one stream."""

    def __init__(self, stream: BinaryIO, size: int) -> None:
        self.problems = ProblemLog()
        self.ndb = NodeDatabase(stream, size, self.problems)
        self.names = read_named_properties(self.ndb)
        self.folder_count = 0
        self.unlinked_folder_count = 0
        self.associated_item_count = 0
        self.has_password = False
        self._complete_tables: set[int] = set()
        self._conflicting_items: dict[int, int] = {}
        self.display_name, number = "", 0
        try:
            node = self.ndb.node(STORE_NID)
            if node is None:
                raise PstError("노드가 없음")
            store = PropertyContext(self.ndb, node, "메일 저장소")
            self.display_name = store.text(PR_DISPLAY_NAME)
            number = store.integer(PR_STORE_CODE_PAGE)
            # WHY: the PST format stores the CRC of the password here, 0 without one; Outlook writes -1 into every OST.
            self.has_password = self.ndb.file_type == "PST" and store.integer(PR_PST_PASSWORD) != 0
        except PstError as exc:
            self.problems.note(FOLDER_UNREADABLE, f"메일 저장소: {exc}")
        self.code_page = CodePage(number, "store") if number > 0 else CodePage()

    @property
    def format_name(self) -> str:
        ndb = self.ndb
        return f"{ndb.file_type} {ndb.layout.name} (wVer {ndb.version}, {CRYPT_NAMES[ndb.crypt_method]})"

    def item(self, nid: int) -> PstItem:
        node = self.ndb.node(nid)
        if node is None:
            raise PstError(f"노드 0x{nid:X}이 노드 색인에 없음")
        return PstItem(self.ndb, node, self.names, self.code_page)

    def entries(self, *, with_rows: bool = False) -> Iterator[ItemEntry]:
        """Every item: folder by folder from the root, then folders and messages only the node index knows.

        ``with_rows`` adds the contents table row (subject, times, size) without opening the item itself.
        """
        seen_items = _NidSet()
        parents: dict[int, Folder] = {}
        yield from self._folder_entries(ROOT_FOLDER_NID, None, seen_items, parents, with_rows)
        # WHY: the format also keeps every folder in the node index with its parent's id, which survives a damaged table.
        unlinked = {node.nid: node.parent_nid for node in self.ndb.nodes() if node.nid & 0x1F == NID_FOLDER and node.nid not in parents}
        for start in unlinked:
            nid = start
            chain: dict[int, int] = {}
            while nid in unlinked and nid not in parents and nid not in chain:
                chain[nid] = unlinked[nid]
                nid = chain[nid]
            for folder_id in reversed(chain):
                if folder_id not in parents:
                    self.unlinked_folder_count += 1
                    yield from self._folder_entries(folder_id, parents.get(chain[folder_id]), seen_items, parents, with_rows)
        for node in self.ndb.nodes():
            if node.nid & 0x1F == NID_MESSAGE and seen_items.add(node.nid):
                if node.nid in self._conflicting_items:
                    yield ItemEntry(node.nid, Folder(0, ()), STATE_PARENT_CONFLICT,
                                    listed_in=self._conflicting_items[node.nid], index_parent=node.parent_nid)
                    continue
                # WHY: A missing child proves an orphan only after reading every source record in the parent index.
                state = STATE_ORPHAN if node.parent_nid in self._complete_tables else STATE_UNLISTED
                yield ItemEntry(node.nid, parents.get(node.parent_nid) or Folder(node.parent_nid, ()), state)

    def _folder_entries(
        self, root: int, above: Folder | None, seen_items: _NidSet, parents: dict[int, Folder], with_rows: bool
    ) -> Iterator[ItemEntry]:
        stack: list[tuple[int, Folder | None, TableRow | None]] = [(root, above, None)]
        while stack:
            nid, parent, listed = stack.pop()
            if nid in parents:
                self.problems.note(FOLDER_UNREADABLE, f"폴더 0x{nid:X}이 두 번 나옴")
                continue
            folder = self._folder(nid, parent, listed)
            if folder is None:
                continue
            parents[nid] = folder
            yield from self._contents(folder, seen_items, with_rows)
            stack.extend((child, folder, row) for child, row in reversed(self._children(folder)) if child & 0x1F == NID_FOLDER)

    def _folder(self, nid: int, parent: Folder | None, listed: TableRow | None) -> Folder | None:
        name = container_class = ""
        try:
            node = self.ndb.node(nid)
            if node is None:
                raise PstError("노드가 없음")
            if parent and node.parent_nid and node.parent_nid != parent.nid:
                # WHY: A stale Trash link cannot establish deletion of a live subtree in the evidence.
                # The other parent or the unlinked-folder pass can still recover it.
                self.problems.note(FOLDER_PARENT_MISMATCH, f"폴더 0x{nid:X}: 목록 0x{parent.nid:X}, 부모 0x{node.parent_nid:X}")
                return None
            values = PropertyContext(self.ndb, node, f"폴더 0x{nid:X}", self.code_page)
            name, container_class = values.text(PR_DISPLAY_NAME), values.text(PR_CONTAINER_CLASS)
        except PstError as exc:
            self.problems.note(FOLDER_UNREADABLE, f"폴더 0x{nid:X}: {exc}")
        self.folder_count += 1
        if nid == ROOT_FOLDER_NID:
            return Folder(nid, (), container_class)
        fallback = listed.text(PR_DISPLAY_NAME) if not name and listed is not None else ""
        parent = parent or Folder(0, ())
        return Folder(nid, (*parent.path, name or fallback or f"0x{nid:X}"), container_class, bool(fallback) or parent.hierarchy_name)

    def _table(self, folder: Folder, table_type: int) -> TableContext | None:
        node = self.ndb.node(folder.nid & ~0x1F | table_type)
        if node is None or node.data_bid == 0:
            return None
        return TableContext(self.ndb, node, f"폴더 0x{folder.nid:X}", self.code_page)

    def _children(self, folder: Folder) -> list[tuple[int, TableRow | None]]:
        """Hierarchy rows read before any damaged part, including ids whose cells could not be read."""
        found: list[tuple[int, TableRow | None]] = []
        try:
            table = self._table(folder, NID_HIERARCHY)
            if table is not None:
                found.extend(table.rows(require_row_id=True))
        except PstError as exc:
            self._note_table(folder, exc)
        return found

    def _contents(self, folder: Folder, seen_items: _NidSet, with_rows: bool) -> Iterator[ItemEntry]:
        try:
            associated = self._table(folder, NID_ASSOCIATED)
            if associated is not None:
                self.associated_item_count += sum(1 for _ in associated.row_ids())
        except PstError as exc:
            self._note_table(folder, exc)
        try:
            table = self._table(folder, NID_CONTENTS)
            if table is None:
                return
            complete = True
            rows = table.rows(require_row_id=True) if with_rows else ((nid, None) for nid in table.row_ids())
            for nid, cells in rows:
                if nid & 0x1F != NID_MESSAGE:
                    complete = False
                    self.problems.note(FOLDER_UNREADABLE, f"폴더 0x{folder.nid:X} 목록의 0x{nid:X}은 메시지 노드가 아님")
                    continue
                try:
                    node = self.ndb.node(nid)
                except PstError as exc:
                    self._note_table(folder, exc)
                    node = None
                if node is not None and node.parent_nid and node.parent_nid != folder.nid:
                    self.problems.note(FOLDER_PARENT_MISMATCH, f"항목 0x{nid:X}: 목록 0x{folder.nid:X}, 부모 0x{node.parent_nid:X}")
                    self._conflicting_items.setdefault(nid, folder.nid)
                    continue
                if not seen_items.add(nid):
                    self.problems.note(ITEM_LISTED_TWICE, f"항목 0x{nid:X}(폴더 0x{folder.nid:X})")
                    continue
                yield ItemEntry(nid, folder, "", cells)
            if complete:
                self._complete_tables.add(folder.nid)
        except PstError as exc:
            self._note_table(folder, exc)

    def _note_table(self, folder: Folder, exc: PstError) -> None:
        self.problems.note(FOLDER_UNREADABLE, f"폴더 0x{folder.nid:X}({'/'.join(folder.path)})의 목록: {exc}")
