"""Lists, tables and properties layer: heap, B-tree on heap, property and table contexts ([MS-PST] 2.3)."""

from __future__ import annotations

import struct
from collections.abc import Iterator, Mapping

from .errors import VALUE_UNREADABLE, ProblemLog, PstError
from .ndb import DataTree, Node, NodeDatabase, SubnodeTree
from .strings import CodePage

HEAP_SIGNATURE = 0xEC
CLIENT_PROPERTIES = 0xBC
CLIENT_TABLE = 0x7C
CLIENT_BTREE = 0xB5
MAX_BTREE_LEVEL = 8
MAX_VALUE_BYTES = 64 * 1024 * 1024
CACHED_HEAP_BLOCKS = 8

INT16, INT32, FLOAT32, FLOAT64, ERROR, BOOLEAN, OBJECT, INT64 = 0x02, 0x03, 0x04, 0x05, 0x0A, 0x0B, 0x0D, 0x14
STRING8, UNICODE_STRING, FILETIME, GUID, BINARY = 0x1E, 0x1F, 0x40, 0x48, 0x102
MULTIPLE = 0x1000
_INLINE_SIZES = {INT16: 2, INT32: 4, FLOAT32: 4, ERROR: 4, BOOLEAN: 1}


class Heap:
    """Heap-on-node ([MS-PST] 2.3.1); blocks are read when an item of theirs is asked for."""

    def __init__(self, ndb: NodeDatabase, node: Node, client: int) -> None:
        self._tree = DataTree(ndb, node.data_bid)
        self._index_bits = ndb.layout.heap_index_bits
        self._blocks: dict[int, tuple[bytes, tuple[int, ...]]] = {}
        first = self._block(0)[0]
        if len(first) < 12 or first[2] != HEAP_SIGNATURE or first[3] != client:
            raise PstError(f"노드 0x{node.nid:X}의 내용이 0x{client:02X} 형식이 아님")
        self.root = int.from_bytes(first[4:8], "little")

    def _block(self, index: int) -> tuple[bytes, tuple[int, ...]]:
        found = self._blocks.get(index)
        if found is None:
            data = self._tree.block(index)
            start = int.from_bytes(data[:2], "little")
            if len(data) < 4 or start + 4 > len(data):
                raise PstError("항목 표가 없는 힙 블록")
            count = int.from_bytes(data[start : start + 2], "little")
            if start + 6 + count * 2 > len(data):
                raise PstError("중간에 끊긴 힙 항목 표")
            found = data, struct.unpack_from(f"<{count + 1}H", data, start + 4)
            if len(self._blocks) >= CACHED_HEAP_BLOCKS:
                self._blocks.pop(next(iter(self._blocks)))
            self._blocks[index] = found
        return found

    def item(self, hid: int) -> bytes:
        if hid == 0:
            return b""
        index = (hid >> 5) & ((1 << self._index_bits) - 1)
        data, offsets = self._block(hid >> (5 + self._index_bits))
        if hid & 0x1F or not 1 <= index < len(offsets):
            raise PstError(f"힙 항목 0x{hid:X}이 없음")
        start, end = offsets[index - 1], offsets[index]
        if start > end or end > len(data):
            raise PstError(f"힙 항목 0x{hid:X}의 위치가 손상됨")
        return data[start:end]

    def records(self, hid: int) -> Iterator[tuple[bytes, bytes]]:
        """``(key, value)`` of every record of the B-tree-on-heap whose header is ``hid`` ([MS-PST] 2.3.2)."""
        header = self.item(hid)
        if len(header) < 8 or header[0] != CLIENT_BTREE:
            raise PstError(f"힙 항목 0x{hid:X}이 트리 머리글이 아님")
        key_size, value_size, level = header[1], header[2], header[3]
        if not key_size or level > MAX_BTREE_LEVEL:
            raise PstError(f"트리 머리글 0x{hid:X}이 손상됨")
        stack = [(int.from_bytes(header[4:8], "little"), level)]
        seen: set[int] = set()
        while stack:
            child, level = stack.pop()
            if child == 0:
                continue
            if child in seen:
                raise PstError(f"트리 0x{hid:X}가 같은 항목을 두 번 가리킴")
            seen.add(child)
            data, width = self.item(child), key_size + (4 if level else value_size)
            if level:
                stack.extend(
                    (int.from_bytes(data[at + key_size : at + width], "little"), level - 1)
                    for at in reversed(range(0, len(data) - width + 1, width))
                )
            else:
                for at in range(0, len(data) - width + 1, width):
                    yield data[at : at + key_size], data[at + key_size : at + width]


class Values:
    """Typed readers over ``find``: the property accessors of property contexts, table rows and .msg storages."""

    def __init__(self, problems: ProblemLog, where: str, code_page: CodePage) -> None:
        self.problems = problems
        self.where = where
        self.code_page = code_page
        self.text_codecs: set[str] = set()

    def find(self, prop: int) -> tuple[int, bytes] | None:
        """``(property type, raw bytes)`` or ``None``; raises :class:`PstError` for a value that cannot be read."""
        raise NotImplementedError

    def raw(self, prop: int) -> tuple[int, bytes] | None:
        """:meth:`find`, with an unreadable value noted and returned as ``None``."""
        try:
            return self.find(prop)
        except PstError as exc:
            self.problems.note(VALUE_UNREADABLE, f"{self.where} 속성 0x{prop:04X}: {exc}")
            return None

    def integer(self, prop: int, default: int = 0) -> int:
        found = self.raw(prop)
        if found is None or found[0] not in (INT16, INT32, BOOLEAN, INT64):
            return default
        return int.from_bytes(found[1], "little", signed=True)

    def boolean(self, prop: int) -> bool:
        return self.integer(prop) != 0

    def real(self, prop: int) -> float | None:
        found = self.raw(prop)
        return struct.unpack("<d", found[1])[0] if found is not None and found[0] == FLOAT64 and len(found[1]) == 8 else None

    def filetime(self, prop: int) -> int:
        found = self.raw(prop)
        return int.from_bytes(found[1], "little") if found is not None and found[0] == FILETIME and len(found[1]) == 8 else 0

    def binary(self, prop: int) -> bytes:
        found = self.raw(prop)
        return found[1] if found is not None and found[0] == BINARY else b""

    def text(self, prop: int) -> str:
        found = self.raw(prop)
        if found is None or found[0] not in (STRING8, UNICODE_STRING):
            return ""
        return self.decode(*found).rstrip("\0")

    def texts(self, prop: int) -> list[str]:
        """Values of a string property or of a multiple-value string property ([MS-PST] 2.3.3.4.2)."""
        found = self.raw(prop)
        if found is None:
            return []
        kind = found[0] & ~MULTIPLE
        if kind not in (STRING8, UNICODE_STRING):
            return []
        parts = split_multiple(found[1]) if found[0] & MULTIPLE else [found[1]]
        return [self.decode(kind, part).rstrip("\0") for part in parts]

    def decode(self, kind: int, data: bytes) -> str:
        if kind == UNICODE_STRING:
            return data[: len(data) & ~1].decode("utf-16-le", errors="replace").removeprefix("\ufeff")
        if data.isascii():
            return data.decode("ascii")
        text, codec = self.code_page.decode(data)
        self.text_codecs.add(codec)
        return text


def split_multiple(data: bytes) -> list[bytes]:
    """The parts of a multiple-value property with variable-size values."""
    count = int.from_bytes(data[:4], "little")
    if 4 + count * 4 > len(data):
        return []
    offsets = [*struct.unpack_from(f"<{count}I", data, 4), len(data)]
    return [data[start:end] for start, end in zip(offsets, offsets[1:]) if start <= end <= len(data)]


class Properties(Values):
    """Values that know which properties they hold: ``_entries`` maps a property id to its type and stored value."""

    _entries: Mapping[int, tuple[int, object]]

    def __contains__(self, prop: int) -> bool:
        return prop in self._entries

    def all_texts(self) -> Iterator[str]:
        """The value of every string property, in property id order."""
        for prop, (kind, _stored) in self._entries.items():
            if kind & ~MULTIPLE in (STRING8, UNICODE_STRING):
                yield from self.texts(prop)


class PropertyContext(Properties):
    """The properties of a node ([MS-PST] 2.3.3)."""

    def __init__(self, ndb: NodeDatabase, node: Node, where: str, code_page: CodePage = CodePage()) -> None:
        super().__init__(ndb.problems, where, code_page)
        self._ndb = ndb
        self.node = node
        self.subnodes = SubnodeTree(ndb, node.subnode_bid)
        self._heap = Heap(ndb, node, CLIENT_PROPERTIES)
        self._entries = {
            int.from_bytes(key, "little"): (int.from_bytes(value[:2], "little"), value[2:6])
            for key, value in self._heap.records(self._heap.root)
            if len(key) == 2 and len(value) == 6
        }

    def find(self, prop: int) -> tuple[int, bytes] | None:
        entry = self._entries.get(prop)
        if entry is None:
            return None
        kind, stored = entry
        size = _INLINE_SIZES.get(kind)
        if size is not None:
            return kind, stored[:size]
        reference = int.from_bytes(stored, "little")
        if reference & 0x1F == 0:
            return kind, self._heap.item(reference)
        return kind, self._stored_tree(reference).read(MAX_VALUE_BYTES)

    def _stored_tree(self, nid: int) -> DataTree:
        node = self.subnodes.get(nid)
        if node is None:
            raise PstError(f"값 노드 0x{nid:X}이 없음")
        return self._ndb.data(node.data_bid)

    def stream(self, prop: int) -> DataTree | bytes:
        """The value of a binary property of any size: its bytes, or the tree of its blocks."""
        kind, stored = self._entries[prop]
        reference = int.from_bytes(stored, "little")
        if kind != OBJECT and reference & 0x1F:
            return self._stored_tree(reference)
        value = self._heap.item(reference)
        if kind != OBJECT:
            return value
        node = self.object_node(value)
        return self._ndb.data(node.data_bid)

    def object_node(self, value: bytes) -> Node:
        """The subnode a PtypObject value names ([MS-PST] 2.3.3.5)."""
        nid = int.from_bytes(value[:4], "little")
        node = self.subnodes.get(nid) if len(value) >= 4 else None
        if node is None:
            raise PstError(f"개체 노드 0x{nid:X}이 없음")
        return node


class TableRow(Values):
    """One row of a table context; only the columns whose existence bit is set have a value."""

    def __init__(self, table: TableContext, row_id: int, data: bytes) -> None:
        super().__init__(table.ndb.problems, f"{table.where} 행 0x{row_id:X}", table.code_page)
        self.row_id = row_id
        self._table = table
        self._data = data

    def has_value(self, bit: int) -> bool:
        return bool(self._data[self._table.exists_offset + bit // 8] & 0x80 >> bit % 8)

    def find(self, prop: int) -> tuple[int, bytes] | None:
        column = self._table.columns.get(prop)
        if column is None:
            return None
        kind, offset, size, bit = column
        if not self.has_value(bit):
            return None
        cell = self._data[offset : offset + size]
        if kind in _INLINE_SIZES or kind in (FLOAT64, INT64, FILETIME, 0x06, 0x07):
            return kind, cell
        return kind, self._table.stored(int.from_bytes(cell[:4], "little"))


class TableContext:
    """A table of rows and columns ([MS-PST] 2.3.4)."""

    def __init__(self, ndb: NodeDatabase, node: Node, where: str, code_page: CodePage = CodePage()) -> None:
        self.ndb = ndb
        self.where = where
        self.code_page = code_page
        self._subnodes = SubnodeTree(ndb, node.subnode_bid)
        self._heap = Heap(ndb, node, CLIENT_TABLE)
        info = self._heap.item(self._heap.root)
        if len(info) < 22 or info[0] != CLIENT_TABLE or len(info) < 22 + info[1] * 8:
            raise PstError(f"{where}: 표 머리글이 손상됨")
        _four, _two, self.exists_offset, self._row_size = struct.unpack_from("<4H", info, 2)
        self._index, self._rows = struct.unpack_from("<II", info, 10)
        self.columns: dict[int, tuple[int, int, int, int]] = {}
        for position in range(info[1]):
            tag, offset, size, bit = struct.unpack_from("<IHBB", info, 22 + position * 8)
            if offset + size > self._row_size or self.exists_offset + bit // 8 >= self._row_size:
                raise PstError(f"{where}: 표의 열 정보가 손상됨")
            self.columns[tag >> 16] = (tag & 0xFFFF, offset, size, bit)
        self._matrix: DataTree | None = None
        self._rows_per_block = 0
        self._held: tuple[int, bytes] = (-1, b"")

    def row_ids(self) -> Iterator[int]:
        """The row ids in id order; for a folder's tables these are the node ids of its items."""
        for key, _value in self._heap.records(self._index):
            yield int.from_bytes(key, "little")

    def rows(self, *, require_row_id: bool = False) -> Iterator[tuple[int, TableRow | None]]:
        """``(row id, row)`` of every row; ``None`` stands for row data that cannot be read, which is noted."""
        for key, value in self._heap.records(self._index):
            row_id = int.from_bytes(key, "little")
            try:
                data = self._row_data(int.from_bytes(value, "little"))
                row = TableRow(self, row_id, data)
                # Compare the matrix's own PidTagLtpRowId even if its existence
                # bit is damaged. Folder listings also require a present ID.
                column = self.columns.get(0x67F2)
                if column is not None:
                    kind, offset, size, _bit = column
                    if kind != INT32 or size != 4 or data[offset : offset + size] != key:
                        raise PstError("행 색인과 데이터의 행 ID가 다름")
                if require_row_id and (column is None or not row.has_value(column[3])):
                    raise PstError("폴더 목록의 행 ID를 확인할 수 없음")
            except PstError as exc:
                self.ndb.problems.note(VALUE_UNREADABLE, f"{self.where} 행 0x{row_id:X}: {exc}")
                row = None
            yield row_id, row

    def stored(self, reference: int) -> bytes:
        if reference & 0x1F == 0:
            return self._heap.item(reference)
        node = self._subnodes.get(reference)
        if node is None:
            raise PstError(f"값 노드 0x{reference:X}이 없음")
        return self.ndb.data(node.data_bid).read(MAX_VALUE_BYTES)

    def _row_data(self, index: int) -> bytes:
        size = self._row_size
        if self._rows & 0x1F == 0:
            data, start = self._heap.item(self._rows), index * size
        else:
            matrix = self._matrix or self._open_matrix(size)
            block = index // self._rows_per_block
            if self._held[0] != block:
                self._held = (block, matrix.block(block))
            data, start = self._held[1], index % self._rows_per_block * size
        if start + size > len(data):
            raise PstError(f"행 {index}이 표의 끝을 넘음")
        return data[start : start + size]

    def _open_matrix(self, row_size: int) -> DataTree:
        node = self._subnodes.get(self._rows)
        if node is None:
            raise PstError("행 데이터 노드가 없음")
        matrix = self.ndb.data(node.data_bid)
        # WHY: in this format rows never cross a block ([MS-PST] 2.3.4.4.1), so every block but the last holds the same number.
        self._rows_per_block = len(matrix.block(0)) // row_size
        if not self._rows_per_block:
            raise PstError("행이 블록보다 큼")
        self._matrix = matrix
        return matrix
