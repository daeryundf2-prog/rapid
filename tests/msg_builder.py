"""Synthetic .msg files for tests, written from [MS-OXMSG] and [MS-CFB]. All content is synthetic."""

from __future__ import annotations

import struct
import uuid
from dataclasses import dataclass, field

from tests.pst_builder import (
    BINARY,
    BOOL,
    INT16,
    INT32,
    INT64,
    MV_BINARY,
    OBJECT,
    STRING,
    STRING8,
    TIME,
    Item,
    filetime,
)

FLOAT64 = 0x05
END, FREE, FAT_SECTOR = 0xFFFFFFFE, 0xFFFFFFFF, 0xFFFFFFFD
_FIXED = {INT16: "<h6x", INT32: "<i4x", BOOL: "<?7x", FLOAT64: "<d", INT64: "<q"}
Tree = dict[str, "bytes | Tree"]


@dataclass
class Compound:
    """A written compound file and where its parts are, so a test can damage exactly one of them."""

    data: bytearray
    sector: int
    chains: dict[str, list[int]] = field(default_factory=dict)
    entries: dict[str, int] = field(default_factory=dict)
    fat_sectors: list[int] = field(default_factory=list)

    def link(self, sector: int, following: int) -> None:
        """Overwrite the FAT entry of ``sector``."""
        page, index = divmod(sector, self.sector // 4)
        struct.pack_into("<I", self.data, (self.fat_sectors[page] + 1) * self.sector + index * 4, following)


def write_compound(tree: Tree, *, sector: int = 512) -> Compound:
    """Streams under 4,096 bytes go to the mini stream, as the format wants; at most 109 FAT sectors."""
    directory: list[list[object]] = [["Root Entry", 5, FREE, FREE, FREE, END, 0]]
    streams: list[tuple[int, str, bytes]] = []
    paths = {"": 0}

    def add(members: Tree, parent: int, prefix: str) -> None:
        previous = parent
        for name in sorted(members, key=lambda item: (len(item), item.upper())):
            value, index = members[name], len(directory)
            directory.append([name, 1 if isinstance(value, dict) else 2, FREE, FREE, FREE, END, 0])
            directory[previous][4 if previous == parent else 3] = index
            previous, paths[prefix + name] = index, index
            if isinstance(value, dict):
                add(value, index, f"{prefix}{name}/")
            else:
                streams.append((index, prefix + name, value))

    add(tree, 0, "")
    body, fat = bytearray(), []
    chains: dict[str, list[int]] = {}

    def store(data: bytes) -> list[int]:
        first = len(fat)
        count = -(-len(data) // sector)
        body.extend(data.ljust(count * sector, b"\0"))
        fat.extend([*range(first + 1, first + count), END][:count])
        return list(range(first, first + count))

    mini, minifat = bytearray(), []
    for index, path, data in streams:
        directory[index][6] = len(data)
        if len(data) >= 4096:
            chains[path] = store(data)
            directory[index][5] = chains[path][0]
        elif data:
            first, count = len(minifat), -(-len(data) // 64)
            mini += data.ljust(count * 64, b"\0")
            minifat += [*range(first + 1, first + count), END]
            directory[index][5] = first
    chains["mini stream"] = store(bytes(mini))
    directory[0][5:] = [chains["mini stream"][0] if mini else END, len(mini)]
    packed = b"".join(_entry(*entry) for entry in directory)
    chains["directory"] = store(packed)
    chains["mini fat"] = store(struct.pack(f"<{len(minifat)}I", *minifat).ljust(-(-len(minifat) * 4 // sector) * sector, b"\xff"))
    pages = 1
    while pages * sector // 4 < len(fat) + pages:
        pages += 1
    assert pages <= 109
    fat_sectors = list(range(len(fat), len(fat) + pages))
    fat += [FAT_SECTOR] * pages
    body += struct.pack(f"<{len(fat)}I", *fat).ljust(pages * sector, b"\xff")
    header = struct.pack(
        "<8s16xHHHHH6xIIIIIIIIII",
        bytes.fromhex("d0cf11e0a1b11ae1"), 0x3E, 3 if sector == 512 else 4, 0xFFFE, sector.bit_length() - 1, 6,
        0 if sector == 512 else len(chains["directory"]), pages, chains["directory"][0], 0, 4096,
        chains["mini fat"][0] if minifat else END, len(chains["mini fat"]), END, 0,
        fat_sectors[0],
    )  # fmt: skip
    header += struct.pack(f"<{len(fat_sectors) - 1}I", *fat_sectors[1:])
    return Compound(bytearray(header.ljust(512, b"\xff").ljust(sector, b"\0") + body), sector, chains, paths, fat_sectors)


def _entry(name: str, kind: int, left: int, right: int, child: int, start: int, size: int) -> bytes:
    encoded = name.encode("utf-16-le")
    return encoded.ljust(64, b"\0") + struct.pack("<HBBIII16xI16xIQ", len(encoded) + 2, kind, 1, left, right, child, 0, start, size)


class _Writer:
    def __init__(self, code_page: str) -> None:
        self.code_page = code_page
        self.names: dict[tuple[uuid.UUID, int], int] = {}

    def item(self, item: Item, header: bytes) -> Tree:
        tree = self._storage(item.props, header)
        for index, recipient in enumerate(item.recipients):
            props = {(prop, STRING if isinstance(value, str) else INT32): value for prop, value in recipient.items()}
            tree[f"__recip_version1.0_#{index:08X}"] = self._storage(props, bytes(8))
        for index, attachment in enumerate(item.attachments):
            props = dict(attachment.props)
            if attachment.embedded is not None:
                embedded = attachment.embedded
                props[0x3701, OBJECT] = self.item(embedded, _counts(embedded))
            tree[f"__attach_version1.0_#{index:08X}"] = self._storage(props, bytes(8))
        return tree

    def _storage(self, props: dict[tuple[object, int], object], header: bytes) -> Tree:
        tree: Tree = {}
        listed = bytearray(header)
        for (key, kind), value in props.items():
            prop = self.names.setdefault(key, 0x8000 + len(self.names)) if isinstance(key, tuple) else int(key)
            stream = f"__substg1.0_{prop:04X}{kind:04X}"
            if kind in _FIXED:
                stored = struct.pack(_FIXED[kind], value)
            elif kind == TIME:
                stored = struct.pack("<Q", value if isinstance(value, int) else filetime(str(value)))
            elif isinstance(value, dict):
                tree[stream] = value
                stored = struct.pack("<II", 0xFFFFFFFF, 1)
            elif kind == MV_BINARY:
                tree[stream] = b"".join(struct.pack("<Q", len(part)) for part in value)
                tree.update({f"{stream}-{index:08X}": part for index, part in enumerate(value)})
                stored = struct.pack("<II", len(value) * 8, 0)
            else:
                data = value.encode("utf-16-le" if kind == STRING else self.code_page) if isinstance(value, str) else bytes(value)
                tree[stream] = data
                stored = struct.pack("<II", len(data) + {STRING: 2, STRING8: 1}.get(kind, 0), 0)
            listed += struct.pack("<HHI", kind, prop, 6) + stored
        tree["__properties_version1.0"] = bytes(listed)
        return tree

    def name_map(self) -> Tree:
        sets = list(dict.fromkeys(guid for guid, _number in self.names))
        entries = b"".join(
            struct.pack("<IHH", number, (sets.index(guid) + 3) << 1, prop - 0x8000) for (guid, number), prop in self.names.items()
        )
        return {
            "__substg1.0_00020102": b"".join(guid.bytes_le for guid in sets),
            "__substg1.0_00030102": entries,
            "__substg1.0_00040102": b"",
        }


def _counts(item: Item) -> bytes:
    recipients, attachments = len(item.recipients), len(item.attachments)
    return struct.pack("<8x4I", recipients, attachments, recipients, attachments)


def msg_tree(item: Item, *, code_page: str = "cp949") -> Tree:
    """The storages and streams of ``item`` (:mod:`tests.pst_builder` items; an attachment value may be a storage)."""
    writer = _Writer(code_page)
    tree = writer.item(item, _counts(item) + bytes(8))
    tree["__nameid_version1.0"] = writer.name_map()
    return tree


def msg_compound(item: Item, *, code_page: str = "cp949", sector: int = 512) -> Compound:
    return write_compound(msg_tree(item, code_page=code_page), sector=sector)


def msg_file(item: Item, **options: object) -> bytes:
    return bytes(msg_compound(item, **options).data)  # type: ignore[arg-type]
