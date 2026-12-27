"""Synthetic PST/OST files for tests, written from [MS-PST]: Unicode (wVer 23), ANSI (14) and 4 KB-page OST (36).

Only what a reader needs is written: header, NBT, BBT, blocks, heaps, property and table contexts, folders, messages,
recipients, attachments and the name map. Allocation maps are left out. All content is synthetic.
"""

from __future__ import annotations

import datetime as dt
import struct
import uuid
import zlib
from dataclasses import dataclass, field

from rapidtriage.core.pst.encoding import crc32, encode, signature

INT16, INT32, BOOL, OBJECT, INT64, STRING8, STRING, TIME, BINARY, MV_BINARY = 2, 3, 0xB, 0xD, 0x14, 0x1E, 0x1F, 0x40, 0x102, 0x1102
FIXED = {INT16: 2, INT32: 4, BOOL: 1}
PERMUTE, CYCLIC, PLAIN = 1, 2, 0
APPOINTMENT = uuid.UUID("00062002-0000-0000-c000-000000000046")
ADDRESS = uuid.UUID("00062004-0000-0000-c000-000000000046")
TASK = uuid.UUID("00062003-0000-0000-c000-000000000046")
MEETING = uuid.UUID("6ed8da90-450b-101b-98da-00aa003f1305")
MAX_HEAP_ITEM = 3580
ROOT, STORE, NAME_MAP = 0x122, 0x21, 0x61


@dataclass(frozen=True)
class Format:
    version: int
    wide: bool
    page: int
    entries: int
    checked: int
    align: int
    trailer: int
    max_block: int
    hid_bits: int

    @property
    def payload(self) -> int:
        return self.max_block - self.trailer


UNICODE = Format(23, True, 512, 488, 496, 64, 16, 8192, 11)
ANSI = Format(14, False, 512, 496, 500, 64, 12, 8192, 11)
OST_4K = Format(36, True, 4096, 4056, 4072, 512, 24, 65536, 14)


def filetime(text: str) -> int:
    moment = dt.datetime.fromisoformat(text)
    return round((moment - dt.datetime(1601, 1, 1)).total_seconds()) * 10_000_000


def compress_rtf(data: bytes) -> bytes:
    """LZFu of literals only ([MS-OXRTFCP] allows it), ended by the reference to the write position."""
    out = bytearray()
    padded = [data[at : at + 8] for at in range(0, len(data), 8)]
    if not padded or len(padded[-1]) == 8:
        padded.append(b"")
    for index, run in enumerate(padded):
        if index < len(padded) - 1:
            out += b"\0" + run
        else:
            end = (207 + len(data)) % 4096 << 4
            out += bytes([1 << len(run)]) + run + end.to_bytes(2, "big")
    return struct.pack("<IIII", len(out) + 12, len(data), 0x75465A4C, crc32(bytes(out))) + bytes(out)


@dataclass
class Item:
    """Properties ``{(id or (set, number), type): value}`` with recipients and attachments."""

    props: dict[tuple[object, int], object]
    recipients: list[dict[int, object]] = field(default_factory=list)
    attachments: list[Item] = field(default_factory=list)
    embedded: Item | None = None


class PstBuilder:
    def __init__(self, layout: Format = UNICODE, crypt: int = PERMUTE, *, code_page: str = "cp949") -> None:
        self.layout = layout
        self.crypt = crypt
        self.code_page = code_page
        self._out = bytearray(b"\0" * 0x4800)
        self._blocks: list[tuple[int, int, int]] = []
        self._nodes: dict[int, tuple[int, int, int]] = {}
        self._next = {"bid": 4, "nid": 0x400}
        self._names: dict[tuple[uuid.UUID, int], int] = {}
        self._folders: dict[int, tuple[str, int, list[int]]] = {ROOT: ("", ROOT, [])}
        self._children: dict[int, list[int]] = {ROOT: []}
        self.block_offsets: dict[int, int] = {}
        self.password_crc = 0
        self.listed_columns: list[tuple[int, int]] = []
        """Columns of the contents tables besides subject, times and size."""

    def _add_block(self, data: bytes, *, internal: bool = False) -> int:
        bid = self._next["bid"] | (2 if internal else 0)
        self._next["bid"] += 4
        layout, plain_size = self.layout, len(data)
        if not internal:
            data = encode(data, self.crypt, bid)
        if layout is OST_4K and not internal:
            packed = zlib.compress(data)
            data = packed if len(packed) < len(data) else data
        stored = -(-(len(data) + layout.trailer) // layout.align) * layout.align
        offset = -(-len(self._out) // layout.align) * layout.align
        self._out += b"\0" * (offset - len(self._out))
        sign, crc = signature(offset, bid), crc32(data)
        if layout.wide:
            trailer = struct.pack("<HHIQ", len(data), sign, crc, bid)
            trailer += struct.pack("<HHI", 0, plain_size, 0) if layout is OST_4K else b""
        else:
            trailer = struct.pack("<HHII", len(data), sign, bid, crc)
        self._out += data + b"\0" * (stored - len(data) - len(trailer)) + trailer
        self._blocks.append((bid, offset, len(data)))
        self.block_offsets[bid] = offset
        return bid

    def add_data(self, parts: bytes | list[bytes]) -> int:
        """One block, or an XBLOCK (then XXBLOCK) over the blocks of ``parts``."""
        if isinstance(parts, bytes):
            size = self.layout.payload
            parts = [parts[at : at + size] for at in range(0, len(parts), size)]
        if not parts:
            return 0
        bids, level = [self._add_block(part) for part in parts], 0
        total = sum(map(len, parts))
        per_block = (self.layout.payload - 8) // (8 if self.layout.wide else 4)
        while len(bids) > 1 or (level == 0 and len(parts) > 1):
            level += 1
            groups = [bids[at : at + per_block] for at in range(0, len(bids), per_block)]
            bids = [self._array_block(level, group, total) for group in groups]
        return bids[0]

    def _array_block(self, level: int, bids: list[int], total: int) -> int:
        ids = struct.pack(f"<{len(bids)}{'Q' if self.layout.wide else 'I'}", *bids)
        return self._add_block(struct.pack("<BBHI", 1, level, len(bids), total) + ids, internal=True)

    def _subnodes(self, nodes: dict[int, tuple[int, int]]) -> int:
        if not nodes:
            return 0
        wide = self.layout.wide
        rows = [struct.pack("<QQQ" if wide else "<III", nid, *nodes[nid]) for nid in sorted(nodes)]
        per_block = (self.layout.payload - 8) // len(rows[0])
        head = "<BBHI" if wide else "<BBH"

        def block(level: int, entries: list[bytes]) -> int:
            fields = (2, level, len(entries), 0) if wide else (2, level, len(entries))
            return self._add_block(struct.pack(head, *fields) + b"".join(entries), internal=True)

        groups = [rows[at : at + per_block] for at in range(0, len(rows), per_block)]
        if len(groups) == 1:
            return block(0, rows)
        keys = sorted(nodes)[::per_block]
        return block(1, [struct.pack("<QQ" if wide else "<II", key, block(0, group)) for key, group in zip(keys, groups)])

    def _heap(self, client: int, items: list[bytes], root: int) -> list[bytes]:
        """Heap blocks holding ``items`` in order; :meth:`_hid` gives their ids."""
        blocks, index = [], 0
        for count in self._heap_counts(items):
            head_size = self._heap_head(len(blocks))
            body, offsets = bytearray(b"\0" * head_size), []
            for item in items[index : index + count]:
                offsets.append(len(body))
                body += item
            offsets.append(len(body))
            index += count
            body += b"\0" * (len(body) % 2)
            struct.pack_into("<H", body, 0, len(body))
            if not blocks:
                struct.pack_into("<HBBII", body, 0, len(body), 0xEC, client, root, 0)
            blocks.append(bytes(body) + struct.pack(f"<HH{len(offsets)}H", count, 0, *offsets))
        return blocks

    @staticmethod
    def _heap_head(block: int) -> int:
        return 12 if block == 0 else 66 if block % 128 == 8 else 2

    def _heap_counts(self, items: list[bytes]) -> list[int]:
        counts, used, count = [], self._heap_head(0), 0
        limit = min(self.layout.payload, 8176)
        for item in items:
            if used + len(item) + 2 * (count + 4) > limit:
                counts.append(count)
                used, count = self._heap_head(len(counts)), 0
            used, count = used + len(item), count + 1
        return [*counts, count]

    def _hid(self, items: list[bytes], position: int) -> int:
        """Heap id of item ``position``, which must already be in ``items`` with every item before it."""
        block = 0
        for block, count in enumerate(self._heap_counts(items)):
            if position < count:
                break
            position -= count
        return (position + 1) << 5 | block << (5 + self.layout.hid_bits)

    def _btree(self, items: list[bytes], header: int, key_size: int, value_size: int, records: list[bytes]) -> None:
        """Append the levels of a B-tree-on-heap and set ``items[header]`` to its header."""
        level, width, root = 0, key_size + value_size, 0
        while records:
            per_item = MAX_HEAP_ITEM // width
            parents = []
            for at in range(0, len(records), per_item):
                group = records[at : at + per_item]
                items.append(b"".join(group))
                root = self._hid(items, len(items) - 1)
                parents.append(group[0][:key_size] + struct.pack("<I", root))
            if len(parents) == 1:
                break
            records, level, width = parents, level + 1, key_size + 4
        items[header] = struct.pack("<BBBBI", 0xB5, key_size, value_size, level, root)

    def _value(self, kind: int, value: object) -> bytes:
        if kind == STRING:
            return str(value).encode("utf-16-le")
        if kind == STRING8:
            return value if isinstance(value, bytes) else str(value).encode(self.code_page)
        if kind == TIME:
            return struct.pack("<Q", value if isinstance(value, int) else filetime(str(value)))
        if kind == INT64:
            return struct.pack("<q", value)
        if kind == MV_BINARY:
            start = 4 + 4 * len(value)
            offsets = [start + sum(map(len, value[:index])) for index in range(len(value))]
            return struct.pack(f"<{len(value) + 1}I", len(value), *offsets) + b"".join(value)
        return bytes(value)

    def _prop_id(self, key: object) -> int:
        return self._names.setdefault(key, 0x8000 + len(self._names)) if isinstance(key, tuple) else int(key)

    def _properties(self, props: dict[tuple[object, int], object], nodes: dict[int, tuple[int, int]]) -> int:
        """A property context; values too large for the heap go to ``nodes`` (the subnodes of its node)."""
        items = [b""]
        records = []
        for prop, kind, value in sorted(((self._prop_id(key), kind, value) for (key, kind), value in props.items()), key=lambda row: row[0]):
            if kind in FIXED:
                stored = int(value) & 0xFFFFFFFF
            else:
                data = self._value(kind, value)
                if len(data) > MAX_HEAP_ITEM:
                    stored = 0x1000 + len(nodes) << 5 | 0x1F
                    nodes[stored] = (self.add_data(data), 0)
                elif data:
                    items.append(data)
                    stored = self._hid(items, len(items) - 1)
                else:
                    stored = 0
            records.append(struct.pack("<HHI", prop, kind, stored))
        self._btree(items, 0, 2, 6, records)
        return self.add_data(self._heap(0xBC, items, 0x20))

    def _table(self, columns: list[tuple[int, int]], rows: dict[int, dict[int, object]], nodes: dict[int, tuple[int, int]]) -> int:
        """A table context; ``rows`` is ``{row id: {property: value}}``."""
        columns = [(0x67F2, INT32), (0x67F3, INT32), *columns]
        sizes = {INT32: 4, INT16: 2, BOOL: 1, TIME: 8, INT64: 8}
        ordered = sorted(range(len(columns)), key=lambda index: (index > 1, -sizes.get(columns[index][1], 4)))
        offsets, at, ends = {}, 0, {}
        for index in ordered:
            size = sizes.get(columns[index][1], 4)
            offsets[index] = (at, size)
            at += size
            ends[min(4, size)] = at
        four = ends.get(4, 0)
        two = ends.get(2, four)
        one = ends.get(1, two)
        row_size = one + (len(columns) + 7) // 8
        items: list[bytes] = [b"\0" * (22 + 8 * len(columns)), b""]
        lines, index_rows = [], []
        for number, row_id in enumerate(sorted(rows)):
            line, bits = bytearray(row_size), 0
            for index, (prop, kind) in enumerate(columns):
                value = {0x67F2: row_id, 0x67F3: number}.get(prop, rows[row_id].get(prop))
                if value is None:
                    continue
                offset, size = offsets[index]
                if kind in sizes and kind != TIME:
                    line[offset : offset + size] = (int(value) & (1 << size * 8) - 1).to_bytes(size, "little")
                elif kind == TIME:
                    line[offset : offset + size] = self._value(kind, value)
                else:
                    data = self._value(kind, value)
                    if data:
                        items.append(data)
                        line[offset : offset + 4] = struct.pack("<I", self._hid(items, len(items) - 1))
                bits |= 0x80 >> index % 8 << 8 * (index // 8)
            line[one:] = bits.to_bytes(row_size - one, "little")
            lines.append(bytes(line))
            index_rows.append(struct.pack("<II" if self.layout.wide else "<IH", row_id, number))
        self._btree(items, 1, 4, 4 if self.layout.wide else 2, index_rows)
        matrix = 0
        if lines and len(lines) * row_size <= MAX_HEAP_ITEM:
            items.append(b"".join(lines))
            matrix = self._hid(items, len(items) - 1)
        elif lines:
            per_block = self.layout.payload // row_size
            matrix = 0x1000 + len(nodes) << 5 | 0x1F
            # WHY: in this format rows never cross a block, so each block is padded to the block size.
            blocks = [b"".join(lines[at : at + per_block]) for at in range(0, len(lines), per_block)]
            nodes[matrix] = (self.add_data([block.ljust(self.layout.payload, b"\0") for block in blocks[:-1]] + blocks[-1:]), 0)
        described = b"".join(
            struct.pack("<IHBB", prop << 16 | kind, *offsets[index], index) for index, (prop, kind) in enumerate(columns)
        )
        items[0] = struct.pack("<BB4HIII", 0x7C, len(columns), four, two, one, row_size, 0x40, matrix, 0) + described
        return self.add_data(self._heap(0x7C, items, 0x20))

    def folder(self, name: str, parent: int = ROOT) -> int:
        nid = self._next["nid"] << 5 | 0x02
        self._next["nid"] += 1
        self._folders[nid] = (name, parent, [])
        self._children[nid] = []
        self._children[parent].append(nid)
        return nid

    def message(self, folder: int, item: Item, *, listed: bool = True) -> int:
        """Store ``item`` in ``folder``; ``listed=False`` leaves it out of the folder's contents table."""
        nid = self._next["nid"] << 5 | 0x04
        self._next["nid"] += 1
        self._nodes[nid] = (*self._item(item), folder)
        if listed:
            self._folders[folder][2].append(nid)
            self._subjects[nid] = item.props
        return nid

    @property
    def _subjects(self) -> dict[int, dict[tuple[object, int], object]]:
        return self.__dict__.setdefault("_listed", {})

    def _item(self, item: Item) -> tuple[int, int]:
        nodes: dict[int, tuple[int, int]] = {}
        if item.recipients:
            columns = [(0x0C15, INT32), (0x3001, self._text), (0x3003, self._text), (0x39FE, self._text)]
            inner: dict[int, tuple[int, int]] = {}
            nodes[0x692] = (self._table(columns, dict(enumerate(item.recipients)), inner), self._subnodes(inner))
        if item.attachments:
            rows = {}
            for index, attachment in enumerate(item.attachments):
                nid = 0x8000 + index << 5 | 0x05
                rows[nid] = {0x3705: attachment.props.get((0x3705, INT32), 1)}
                nodes[nid] = self._attachment(attachment)
            inner = {}
            nodes[0x671] = (self._table([(0x3705, INT32)], rows, inner), self._subnodes(inner))
        data = self._properties(item.props, nodes)
        return data, self._subnodes(nodes)

    @property
    def _text(self) -> int:
        return STRING if self.layout.wide else STRING8

    def _attachment(self, attachment: Item) -> tuple[int, int]:
        nodes: dict[int, tuple[int, int]] = {}
        props = dict(attachment.props)
        if attachment.embedded is not None:
            nid = 0x7000 << 5 | 0x04
            nodes[nid] = self._item(attachment.embedded)
            props[0x3701, OBJECT] = struct.pack("<II", nid, 0)
        data = self._properties(props, nodes)
        return data, self._subnodes(nodes)

    def _index_pages(self, page_type: int, entries: list[tuple[int, bytes]]) -> tuple[int, int]:
        """The B-tree over ``(key, packed leaf entry)``; ``(bid, offset)`` of its root page."""
        layout, level = self.layout, 0
        width = len(entries[0][1])
        while True:
            per_page = layout.entries // width
            parents = []
            for at in range(0, len(entries), per_page):
                group = entries[at : at + per_page]
                bid, offset = self._next["bid"], -(-len(self._out) // layout.page) * layout.page
                self._next["bid"] += 4
                body = b"".join(entry for _key, entry in group).ljust(layout.entries, b"\0")
                counts = "<HHBB10x" if layout is OST_4K else "<BBBB4x" if layout.wide else "<BBBB"
                body += struct.pack(counts, len(group), per_page, width, level)
                crc, sign = crc32(body), signature(offset, bid)
                if layout.wide:
                    body += struct.pack("<BBHIQ", page_type, page_type, sign, crc, bid)
                else:
                    body += struct.pack("<BBHII", page_type, page_type, sign, bid, crc)
                self._out += b"\0" * (offset - len(self._out)) + body.ljust(layout.page, b"\0")
                parents.append((group[0][0], struct.pack("<QQQ" if layout.wide else "<III", group[0][0], bid, offset)))
            if len(parents) == 1:
                return bid, offset
            entries, level, width = parents, level + 1, 24 if layout.wide else 12

    def build(self) -> bytes:
        for nid, (name, _parent, items) in self._folders.items():
            subnodes: dict[int, tuple[int, int]] = {}
            data = self._properties({(0x3001, self._text): name, (0x360A, BOOL): bool(self._children[nid])}, subnodes)
            self._nodes[nid] = (data, self._subnodes(subnodes), self._folders[nid][1])
            self._folder_table(nid, 0x0D, [(0x3001, self._text)], {child: {0x3001: self._folders[child][0]} for child in self._children[nid]})
            rows = {item: {prop: value for (prop, _kind), value in self._subjects[item].items()} for item in items}
            columns = [*self.listed_columns, (0x0037, self._text), (0x0E06, TIME), (0x0E08, INT32), (0x3008, TIME)]
            self._folder_table(nid, 0x0E, columns, rows)
        store = {(0x3001, self._text): "합성 메일함", (0x67FF, INT32): self.password_crc}
        self._nodes[STORE] = (self._properties(store, {}), 0, 0)
        self._nodes[NAME_MAP] = (self._name_map(), 0, 0)
        layout = self.layout
        node_entry = struct.Struct("<QQQI4x" if layout.wide else "<IIII")
        nbt = self._index_pages(0x81, [(nid, node_entry.pack(nid, *self._nodes[nid])) for nid in sorted(self._nodes)])
        block_entry = struct.Struct("<QQHH4x" if layout.wide else "<IIHH")
        bbt = self._index_pages(0x80, [(row[0], block_entry.pack(*row, 2)) for row in sorted(self._blocks)])
        self._out[: len(self._header(nbt, bbt))] = self._header(nbt, bbt)
        return bytes(self._out)

    def _folder_table(self, folder: int, kind: int, columns: list[tuple[int, int]], rows: dict[int, dict[int, object]]) -> None:
        nodes: dict[int, tuple[int, int]] = {}
        data = self._table(columns, rows, nodes)
        self._nodes[folder & ~0x1F | kind] = (data, self._subnodes(nodes), 0)

    def _name_map(self) -> int:
        sets = list(dict.fromkeys(guid for guid, _number in self._names))
        entries = b"".join(
            struct.pack("<IHH", number, (sets.index(guid) + 3) << 1, prop - 0x8000) for (guid, number), prop in self._names.items()
        )
        guids = b"".join(guid.bytes_le for guid in sets)
        return self._properties({(0x0001, INT32): 251, (0x0002, BINARY): guids, (0x0003, BINARY): entries}, {})

    def _header(self, nbt: tuple[int, int], bbt: tuple[int, int]) -> bytes:
        wide = self.layout.wide
        head = bytearray(568 if wide else 512)
        struct.pack_into("<4sI2sHH", head, 0, b"!BDN", 0, b"SO" if self.layout is OST_4K else b"SM", self.layout.version, 19)
        head[14:16] = b"\1\1"
        if wide:
            struct.pack_into("<QQQQ", head, 216, *nbt, *bbt)
            head[512:514] = bytes((0x80, self.crypt))
            struct.pack_into("<I", head, 524, crc32(bytes(head[8:524])))
        else:
            struct.pack_into("<IIII", head, 184, *nbt, *bbt)
            head[460:462] = bytes((0x80, self.crypt))
        struct.pack_into("<I", head, 4, crc32(bytes(head[8:479])))
        return bytes(head)


def mail(subject: str, body: str = "", *, submitted: str = "2026-01-05T00:30:00", **more: object) -> Item:
    """A Unicode-string mail with sender, times and flags; ``more`` are the fields of :class:`Item`."""
    props: dict[tuple[object, int], object] = {
        (0x001A, STRING): "IPM.Note",
        (0x0037, STRING): subject,
        (0x0039, TIME): submitted,
        (0x0E06, TIME): submitted,
        (0x3007, TIME): submitted,
        (0x3008, TIME): submitted,
        (0x0E07, INT32): 1,
        (0x0C1A, STRING): "김철수",
        (0x0C1E, STRING): "SMTP",
        (0x0C1F, STRING): "kim@example.test",
        (0x1035, STRING): f"<{abs(hash(subject)) % 10**9}@example.test>",
    }
    if body:
        props[0x1000, STRING] = body
    props.update(more.pop("props", {}))  # type: ignore[call-overload]
    return Item(props, **more)  # type: ignore[arg-type]


def attached(name: str, data: bytes, *, content_type: str = "") -> Item:
    props: dict[tuple[object, int], object] = {(0x3705, INT32): 1, (0x3707, STRING): name, (0x3701, BINARY): data}
    if content_type:
        props[0x370E, STRING] = content_type
    return Item(props)


def attached_mail(name: str, item: Item) -> Item:
    return Item({(0x3705, INT32): 5, (0x3707, STRING): name}, embedded=item)
