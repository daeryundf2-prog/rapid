"""Seeded synthetic ESE databases from the slice-a parity study (a5f8531e).

The generated tables contain
every JET coltyp as fixed / variable / tagged columns, null bitmaps and null variable offsets,
records that omit trailing fixed/variable columns, tagged fields with and without the extended
flag byte, multi-value and two-value fields, 7-bit and XPRESS (plain LZ77) compressed values,
separated long values (a keyed LV b-tree with chunks across leaf pages, some chunks 7-bit
compressed), multi-value instances that are separated, key-prefix compressed nodes, deleted
nodes, multi-level b-trees, small (4/8 KiB) and large (16/32 KiB) page formats, and optional
catalog DefaultValue columns. Random but seeded; nothing comes from real evidence.
"""

from __future__ import annotations

import random
import struct

PAGE_ROOT, PAGE_LEAF, PAGE_PARENT, PAGE_LV, PAGE_NEW_RECORD = 0x1, 0x2, 0x4, 0x80, 0x800
TAG_DELETED, TAG_COMPRESSED = 0x02, 0x04
TAGFLD_COMPRESSED, TAGFLD_SEPARATED, TAGFLD_MULTI, TAGFLD_TWO, TAGFLD_NULL = 0x02, 0x04, 0x08, 0x10, 0x20
CATALOG_FIXED = [(1, 4), (2, 2), (3, 4), (4, 4), (5, 4), (6, 4), (7, 4), (8, 1), (9, 2), (10, 4), (11, 2), (12, 4)]
FIXED_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 4, 7: 8, 8: 8, 14: 4, 15: 8, 16: 16, 17: 2}


# ----------------------------------------------------------------------------- compression


def sevenbit_encode(text: bytes) -> bytes:
    """Inverse of ese_native._sevenbit_decompress (narrow): 7-bit chars packed LSB first."""
    bits = 0
    nbits = 0
    out = bytearray()
    for char in text:
        bits |= (char & 0x7F) << nbits
        nbits += 7
        while nbits >= 8:
            out.append(bits & 0xFF)
            bits >>= 8
            nbits -= 8
    if nbits:
        out.append(bits & 0xFF)
    return bytes(out)


def lzxpress_encode(data: bytes, rng: random.Random) -> bytes:
    """Plain LZ77 ([MS-XCA] 2.3) greedy encoder, all match-length encodings included."""
    items: list[tuple[bool, object]] = []
    pos = 0
    while pos < len(data):
        best_len, best_off = 0, 0
        for offset in (1, 2, 3, 4, 8, 16, 64, 256):
            if offset > pos:
                break
            length = 0
            while pos + length < len(data) and data[pos + length] == data[pos + length - offset] and length < 70000:
                length += 1
            if length > best_len:
                best_len, best_off = length, offset
        if best_len >= 3 and rng.random() < 0.9:
            items.append((True, (best_off, best_len)))
            pos += best_len
        else:
            items.append((False, data[pos]))
            pos += 1
    out = bytearray()
    nibble_at = -1
    for group in range(0, len(items), 32):
        chunk = items[group : group + 32]
        flags = 0
        for index, (is_match, _) in enumerate(chunk):
            if is_match:
                flags |= 1 << (31 - index)
        out += struct.pack("<I", flags)
        for is_match, payload in chunk:
            if not is_match:
                out.append(payload)  # type: ignore[arg-type]
                continue
            offset, length = payload  # type: ignore[misc]
            rest = length - 3
            if rest < 7:
                out += struct.pack("<H", ((offset - 1) << 3) | rest)
                continue
            out += struct.pack("<H", ((offset - 1) << 3) | 7)
            rest -= 7
            nibble = min(rest, 15)
            if nibble_at < 0:
                nibble_at = len(out)
                out.append(nibble)
            else:
                out[nibble_at] |= nibble << 4
                nibble_at = -1
            if nibble < 15:
                continue
            rest -= 15
            if rest < 255:
                out.append(rest)
                continue
            out.append(255)
            total = length - 3
            if total < 0x10000 and rng.random() < 0.7:
                out += struct.pack("<H", total)
            else:
                out += struct.pack("<H", 0) + struct.pack("<I", total)
    return bytes(out)


# ----------------------------------------------------------------------------- pages


class Builder:
    def __init__(self, page_size: int) -> None:
        self.page_size = page_size
        self.small = page_size <= 8192
        self.header = 40 if self.small else 80
        self.pages: dict[int, bytes] = {}
        self.next = 5

    def alloc(self) -> int:
        number = self.next
        self.next += 1
        return number

    def node_bytes(self, key: bytes, data: bytes, prefix: bytes, flags: int) -> bytes:
        """(node bytes, tag flags) with key-prefix compression against ``prefix``."""
        if flags & TAG_COMPRESSED:
            shared = 0
            while shared < min(len(prefix), len(key)) and prefix[shared] == key[shared]:
                shared += 1
            suffix = key[shared:]
            head = shared
            if not self.small:
                head |= flags << 13
            return struct.pack("<H", head) + struct.pack("<H", len(suffix)) + suffix + data
        head = len(key)
        if not self.small:
            head |= flags << 13
        return struct.pack("<H", head) + key + data

    def page(self, flags: int, nodes: list[tuple[bytes, bytes, int]], *, prefix: bytes = b"", next_page: int = 0) -> bytes:
        buf = bytearray(self.page_size)
        data = bytearray(prefix)
        tags = [(len(prefix), 0, 0)]
        for key, payload, tag_flags in nodes:
            body = self.node_bytes(key, payload, prefix, tag_flags)
            tags.append((len(body), len(data), tag_flags))
            data += body
        if self.header + len(data) + 4 * len(tags) > self.page_size:
            raise ValueError("page overflow")
        buf[self.header : self.header + len(data)] = data
        buf[20:24] = next_page.to_bytes(4, "little")
        buf[32:34] = len(data).to_bytes(2, "little")
        buf[34:36] = ((1 << 12) | len(tags)).to_bytes(2, "little")
        buf[36:40] = flags.to_bytes(4, "little")
        for index, (size, offset, tag_flags) in enumerate(tags):
            position = self.page_size - 4 * (index + 1)
            ib = offset | ((tag_flags << 13) if self.small else 0)
            buf[position : position + 2] = size.to_bytes(2, "little")
            buf[position + 2 : position + 4] = ib.to_bytes(2, "little")
        return bytes(buf)

    def fits(self, nodes: list[tuple[bytes, bytes, int]], prefix: bytes) -> bool:
        used = len(prefix) + sum(len(self.node_bytes(k, d, prefix, f)) for k, d, f in nodes)
        return self.header + used + 4 * (len(nodes) + 1) <= self.page_size - 16

    def tree(
        self,
        nodes: list[tuple[bytes, bytes, int]],
        *,
        leaf_flags: int = 0,
        root: int | None = None,
        compress_keys: bool = False,
        max_per_leaf: int = 10_000,
    ) -> int:
        """B-tree over (key, data, tag flags) nodes; returns the root page number."""
        leaves: list[list[tuple[bytes, bytes, int]]] = [[]]
        for node in nodes:
            trial = [*leaves[-1], node]
            if len(trial) > max_per_leaf or not self.fits(trial, self._prefix(trial) if compress_keys else b""):
                leaves.append([node])
            else:
                leaves[-1] = trial
        root = root if root is not None else self.alloc()
        if len(leaves) == 1:
            self.pages[root] = self.page(PAGE_ROOT | PAGE_LEAF | leaf_flags, leaves[0])
            return root
        numbers = [self.alloc() for _ in leaves]
        for index, leaf in enumerate(leaves):
            following = numbers[index + 1] if index + 1 < len(leaves) else 0
            prefix = self._prefix(leaf) if compress_keys else b""
            body = [(k, d, (f | TAG_COMPRESSED) if compress_keys else f) for k, d, f in leaf]
            self.pages[numbers[index]] = self.page(PAGE_LEAF | leaf_flags, body, prefix=prefix, next_page=following)
        # Branch key = exclusive upper bound of the child (first key of the next child).
        level = [
            (leaves[i + 1][0][0] if i + 1 < len(leaves) else b"\xff" * 16, numbers[i]) for i in range(len(leaves))
        ]
        fanout = max(4, (self.page_size - 200) // 40)
        while len(level) > fanout:
            upper = []
            for start in range(0, len(level), fanout):
                group = level[start : start + fanout]
                number = self.alloc()
                self.pages[number] = self.page(PAGE_PARENT, [(k, c.to_bytes(4, "little"), 0) for k, c in group])
                upper.append((group[-1][0], number))
            level = upper
        self.pages[root] = self.page(PAGE_ROOT | PAGE_PARENT, [(k, c.to_bytes(4, "little"), 0) for k, c in level])
        return root

    @staticmethod
    def _prefix(nodes: list[tuple[bytes, bytes, int]]) -> bytes:
        keys = [k for k, _, _ in nodes]
        if not keys:
            return b""
        first = keys[0]
        size = len(first)
        for key in keys[1:]:
            size = min(size, len(key))
            while size and key[:size] != first[:size]:
                size -= 1
        return first[: max(0, size - 1)]

    def image(self, *, dirty: bool = False) -> bytes:
        header = bytearray(self.page_size)
        header[4:8] = (0x89ABCDEF).to_bytes(4, "little")
        header[52:56] = (3 if dirty else 2).to_bytes(4, "little")
        header[232:236] = (0x620).to_bytes(4, "little")
        header[644:648] = (20).to_bytes(4, "little")
        header[0xEC:0xF0] = self.page_size.to_bytes(4, "little")
        out = bytearray(bytes(header) + bytes(self.page_size))
        for logical in range(1, self.next):
            out += self.pages.get(logical, bytes(self.page_size))
        return bytes(out)


# ----------------------------------------------------------------------------- records


def record(
    small: bool,
    last_fixed_id: int,
    fixed_region: bytes,
    null_fixed: set[int],
    variables: list[bytes | None],
    tagged: list[tuple[int, int, bytes, bool, bool]],
) -> bytes:
    """RECHDR; tagged = (identifier, TAGFLD flags, data, null, extended flag byte)."""
    bitmap = bytearray((last_fixed_id + 7) // 8)
    for identifier in null_fixed:
        if identifier <= last_fixed_id:
            bitmap[(identifier - 1) // 8] |= 1 << ((identifier - 1) % 8)
    vos = 4 + len(fixed_region) + len(bitmap)
    offsets = bytearray()
    var_data = bytearray()
    for value in variables:
        if value is None:
            offsets += (len(var_data) | 0x8000).to_bytes(2, "little")
        else:
            var_data += value
            offsets += len(var_data).to_bytes(2, "little")
    entries = bytearray()
    tag_data = bytearray()
    count = len(tagged)
    for identifier, flags, data, null, extended in sorted(tagged, key=lambda item: item[0]):
        offset = 4 * count + len(tag_data)
        if small:
            raw = offset | (0x4000 if extended else 0) | (0x2000 if null else 0)
            if extended:
                tag_data.append(flags)
        else:
            raw = offset
            tag_data.append(flags | (TAGFLD_NULL if null else 0))
        tag_data += b"" if null else data
        entries += (identifier | (raw << 16)).to_bytes(4, "little")
    header = bytes([last_fixed_id, 127 + len(variables)]) + vos.to_bytes(2, "little")
    return header + fixed_region + bytes(bitmap) + bytes(offsets) + bytes(var_data) + bytes(entries) + bytes(tag_data)


def catalog_record(small: bool, fields: dict[int, int], name: str, default: bytes | None = None) -> bytes:
    region = bytearray()
    for identifier, size in CATALOG_FIXED:
        region += (fields.get(identifier, 0) & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
    variables: list[bytes | None] = [name.encode("cp1252")]
    if default is not None:
        variables += [None, None, default]
    return record(small, 12, bytes(region), set(), variables, [])


# ----------------------------------------------------------------------------- values


def rand_value(rng: random.Random, coltyp: int, codepage: int) -> bytes:
    if coltyp in FIXED_SIZES:
        size = FIXED_SIZES[coltyp]
        if coltyp == 1:
            return rng.choice([b"\xff", b"\x00", bytes([rng.randrange(256)])])
        if coltyp == 8:
            pick = rng.random()
            if pick < 0.6:
                return struct.pack("<d", rng.uniform(30000, 50000))
            if pick < 0.75:
                return struct.pack("<d", rng.choice([0.0, -0.0, 1.5, -693593.0, -693594.0, 2958465.0, 2958465.9999999,
                                                     2958466.0, float("nan"), float("inf"), -1e300, 1e-300,
                                                     45000.000005787037, 0.5 / 86400e6, 1.5 / 86400e6]))
            if pick < 0.9:
                return struct.pack("<d", rng.uniform(-700000, 3000000))
            return rng.randbytes(8)
        if coltyp == 6 and rng.random() < 0.5:
            return struct.pack("<f", rng.uniform(-1e6, 1e6))
        if coltyp == 7 and rng.random() < 0.5:
            return struct.pack("<d", rng.uniform(-1e6, 1e6))
        return rng.randbytes(size)
    if coltyp in (10, 12):
        if codepage == 1200:
            units = []
            for _ in range(rng.randrange(0, 40)):
                pick = rng.random()
                if pick < 0.7:
                    units.append(rng.randrange(0x20, 0x7F))
                elif pick < 0.8:
                    units.append(rng.choice([0xD800, 0xDBFF, 0xDC00, 0xDFFF, rng.randrange(0xD800, 0xE000)]))
                elif pick < 0.9:
                    units.append(rng.randrange(0xAC00, 0xD7A4))  # Hangul
                else:
                    units.append(rng.randrange(0x10000))
            data = b"".join(u.to_bytes(2, "little") for u in units)
            if rng.random() < 0.2:
                data += b"\x00\x00" * rng.randrange(1, 3)
            if rng.random() < 0.15:
                data += bytes([rng.randrange(256)])  # odd length
            return data
        data = bytes(rng.choice([rng.randrange(0x20, 0x7F), rng.randrange(0x80, 0xA0), rng.randrange(256)])
                     for _ in range(rng.randrange(0, 40)))
        if rng.random() < 0.2:
            data += b"\x00" * rng.randrange(1, 4)
        return data
    return rng.randbytes(rng.randrange(0, 48))


FIXED_COLTYPS = [1, 2, 3, 4, 5, 6, 7, 8, 14, 15, 16, 17]
VARIABLE_COLUMNS = [(10, 1252), (10, 1200), (9, 0), (10, 20127), (10, 0), (13, 0), (12, 1200)]
TAGGED_COLUMNS = [
    ("PlainText", 12, 1200),
    ("MultiBin", 11, 0),
    ("TwoBin", 11, 0),
    ("SevenBit", 12, 1252),
    ("Xpress", 11, 0),
    ("Separated", 11, 0),
    ("MultiSeparated", 11, 0),
    ("TaggedDate", 8, 0),
    ("TaggedGuid", 16, 0),
    ("NullTagged", 11, 0),
    ("SevenWide", 12, 1200),
]


def build_rich_database(
    seed: int,
    *,
    page_size: int = 4096,
    rows: int = 400,
    tables: int = 2,
    defaults: bool = False,
    dirty: bool = False,
) -> bytes:
    rng = random.Random(seed)
    builder = Builder(page_size)
    small = builder.small
    catalog: list[tuple[bytes, bytes, int]] = []
    lv_counter = 0x01000000

    def ckey(objid: int, kind: int, ident: int) -> bytes:
        return objid.to_bytes(4, "big") + kind.to_bytes(2, "big") + ident.to_bytes(4, "big")

    for table_index in range(tables):
        objid = 10 + table_index
        name = f"{{SYNTH-{table_index:02d}}}" if table_index else "SynthTable"
        columns: list[tuple[int, str, int, int, int, bytes | None]] = []
        for index, coltyp in enumerate(FIXED_COLTYPS, start=1):
            default = None
            if defaults and index in (2, 4):
                default = rand_value(rng, coltyp, 0)
            columns.append((index, f"F{index}_t{coltyp}", coltyp, FIXED_SIZES[coltyp], 0, default))
        for index, (coltyp, codepage) in enumerate(VARIABLE_COLUMNS, start=128):
            default = rand_value(rng, coltyp, codepage) or b"x" if defaults and index == 130 else None
            columns.append((index, f"V{index}_t{coltyp}_{codepage}", coltyp, 0, codepage, default))
        for index, (label, coltyp, codepage) in enumerate(TAGGED_COLUMNS, start=256):
            columns.append((index, f"T{index}_{label}", coltyp, 0, codepage, None))
        if table_index == 1:
            columns.append((300, "F1_t1", 9, 0, 0, None))  # duplicate name: dict overwrite order

        lv_nodes: list[tuple[bytes, bytes, int]] = []

        def separated(value: bytes, lv_nodes: list[tuple[bytes, bytes, int]] = lv_nodes) -> bytes:
            nonlocal lv_counter
            lv_counter += 1
            key = lv_counter.to_bytes(4, "little")
            rkey = key[::-1]
            lv_nodes.append((rkey, struct.pack("<II", 0, len(value)), 0))
            chunk = 600 if rng.random() < 0.5 else 1500
            for offset in range(0, len(value), chunk):
                piece = value[offset : offset + chunk]
                if rng.random() < 0.2 and all(b < 0x80 for b in piece):
                    piece = bytes([1 << 3]) + sevenbit_encode(piece)
                lv_nodes.append((rkey + offset.to_bytes(4, "big"), piece, 0))
            if rng.random() < 0.05:
                return (lv_counter + 999_999).to_bytes(4, "little")  # dangling reference
            return key

        data_nodes: list[tuple[bytes, bytes, int]] = []
        for row in range(rows):
            last_fixed = len(FIXED_COLTYPS) if rng.random() < 0.85 else rng.randrange(0, len(FIXED_COLTYPS))
            fixed = b"".join(rand_value(rng, c, 0) for c in FIXED_COLTYPS[:last_fixed])
            nulls = {i for i in range(1, last_fixed + 1) if rng.random() < 0.08}
            nvar = len(VARIABLE_COLUMNS) if rng.random() < 0.85 else rng.randrange(0, len(VARIABLE_COLUMNS))
            variables: list[bytes | None] = [
                None if rng.random() < 0.1 else rand_value(rng, coltyp, codepage)
                for coltyp, codepage in VARIABLE_COLUMNS[:nvar]
            ]
            tagged: list[tuple[int, int, bytes, bool, bool]] = []
            for index, (label, coltyp, codepage) in enumerate(TAGGED_COLUMNS, start=256):
                if rng.random() < 0.2:
                    continue
                ext = (not small) or rng.random() < 0.7
                if label == "PlainText":
                    tagged.append((index, 0, rand_value(rng, 12, 1200), False, ext))
                elif label == "MultiBin":
                    values = [rng.randbytes(rng.randrange(0, 20)) for _ in range(rng.randrange(1, 5))]
                    head = 2 * len(values)
                    offsets, body = bytearray(), bytearray()
                    for value in values:
                        offsets += (head + len(body)).to_bytes(2, "little")
                        body += value
                    tagged.append((index, TAGFLD_MULTI, bytes(offsets + body), False, True))
                elif label == "TwoBin":
                    first, second = rng.randbytes(rng.randrange(0, 12)), rng.randbytes(rng.randrange(0, 12))
                    payload = bytes([len(first)]) + first + second if rng.random() < 0.9 else b""
                    tagged.append((index, TAGFLD_TWO, payload, False, True))
                elif label == "SevenBit":
                    text = bytes(rng.randrange(0x20, 0x7F) for _ in range(rng.randrange(1, 60)))
                    tagged.append((index, TAGFLD_COMPRESSED, bytes([1 << 3]) + sevenbit_encode(text), False, True))
                elif label == "SevenWide":
                    text = bytes(rng.randrange(0x20, 0x7F) for _ in range(rng.randrange(1, 60)))
                    tagged.append((index, TAGFLD_COMPRESSED, bytes([2 << 3]) + sevenbit_encode(text), False, True))
                elif label == "Xpress":
                    base = rng.choice([b"abc", b"C:\\Windows\\", bytes(rng.randrange(256) for _ in range(5))])
                    plain = (base * rng.randrange(1, 400))[: rng.randrange(1, 3000)]
                    scheme = rng.choice([3, 3, 3, 5, 6, 0, 4])
                    payload = bytes([scheme << 3, 0, 0]) + lzxpress_encode(plain, rng)
                    tagged.append((index, TAGFLD_COMPRESSED, payload, False, True))
                elif label == "Separated":
                    value = rng.randbytes(rng.randrange(1, 5000))
                    if rng.random() < 0.5:
                        value = bytes(rng.randrange(0x20, 0x7F) for _ in range(rng.randrange(1, 5000)))
                    tagged.append((index, TAGFLD_SEPARATED, separated(value), False, True))
                elif label == "MultiSeparated":
                    parts = [rng.randbytes(rng.randrange(1, 30)), separated(rng.randbytes(rng.randrange(1, 2500)))]
                    head = 4
                    first = head.to_bytes(2, "little")
                    second = ((head + len(parts[0])) | 0x8000).to_bytes(2, "little")
                    tagged.append((index, TAGFLD_MULTI, first + second + parts[0] + parts[1], False, True))
                elif label == "TaggedDate":
                    tagged.append((index, 0, rand_value(rng, 8, 0), False, ext))
                elif label == "TaggedGuid":
                    tagged.append((index, 0, rng.randbytes(rng.choice([16, 16, 8])), False, ext))
                elif label == "NullTagged":
                    tagged.append((index, 0, b"", True, ext))
            body = record(small, last_fixed, fixed, nulls, variables, tagged)
            flags = TAG_DELETED if rng.random() < 0.03 else 0
            data_nodes.append(((row + 1).to_bytes(4, "big"), body, flags))
        root = builder.tree(data_nodes, leaf_flags=PAGE_NEW_RECORD, max_per_leaf=rng.choice([8, 40, 10_000]))
        catalog.append((ckey(objid, 1, objid), catalog_record(small, {1: objid, 2: 1, 3: objid, 4: root}, name), 0))
        for ident, cname, coltyp, size, codepage, default in columns:
            fields = {1: objid, 2: 2, 3: ident, 4: coltyp, 5: size, 7: codepage}
            catalog.append((ckey(objid, 2, ident), catalog_record(small, fields, cname, default), 0))
        if lv_nodes:
            lv_nodes.sort(key=lambda node: node[0])
            lv_root = builder.tree(lv_nodes, leaf_flags=PAGE_LV, compress_keys=True, max_per_leaf=rng.choice([6, 30]))
            catalog.append(
                (ckey(objid, 4, 1), catalog_record(small, {1: objid, 2: 4, 3: 1, 4: lv_root}, f"LV{table_index}"), 0)
            )
    builder.tree(catalog, root=4, max_per_leaf=25)
    return builder.image(dirty=dirty)


def mutate(blob: bytes, rng: random.Random, *, page_size: int, edits: int) -> bytes:
    """Overwrite ``edits`` random bytes, half of them inside page headers / tag arrays."""
    out = bytearray(blob)
    pages = len(blob) // page_size
    for _ in range(edits):
        page = rng.randrange(2, pages)
        base = page * page_size
        pick = rng.random()
        if pick < 0.25:
            position = base + rng.randrange(0, 40)
        elif pick < 0.5:
            position = base + page_size - rng.randrange(1, 64)
        else:
            position = base + rng.randrange(page_size)
        out[position] = rng.randrange(256) if rng.random() < 0.7 else rng.choice([0, 0xFF, 0x80, 0x7F, 0x20, 0x08])
    return bytes(out)
