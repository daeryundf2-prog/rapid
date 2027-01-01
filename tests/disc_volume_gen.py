"""Synthetic UDF 2.01 write-once discs and multisession ISO 9660 discs, built field by field from ECMA-167,
the OSTA UDF specification and ECMA-119.

Shares no code with the reader under test. A disc is written the way a burner does: each ``session`` appends
its files and folders behind what is already there.
"""

from __future__ import annotations

import binascii
import datetime as dt
import struct

BLOCK = 2048
START = 288
"""First block of the UDF partition."""
LINK = 7
"""Blocks without data that a CD burner leaves between two packets."""
KST = dt.timezone(dt.timedelta(hours=9))
STAMP = dt.datetime(2024, 5, 1, 12, 34, 56, 120000, tzinfo=KST)
Tree = dict[str, "bytes | Tree"]


def _tag(identifier: int, location: int, body: bytes) -> bytes:
    head = struct.pack("<HHBBHHHI", identifier, 3, 0, 0, 1, binascii.crc_hqx(body, 0), len(body), location)
    return head[:4] + bytes((sum(head) & 0xFF,)) + head[5:] + body


def _characters(text: str) -> bytes:
    return b"\x10" + text.encode("utf-16-be")


def _dstring(text: str, size: int) -> bytes:
    data = _characters(text)
    return data.ljust(size - 1, b"\0") + bytes((len(data),))


def _udf_time(moment: dt.datetime) -> bytes:
    zone = int(moment.utcoffset().total_seconds() // 60) & 0xFFF
    return struct.pack(
        "<HhBBBBBBBB", 0x1000 | zone, moment.year, moment.month, moment.day, moment.hour, moment.minute, moment.second,
        moment.microsecond // 10_000, 0, 0,
    )


class UdfDisc:
    """Partition reference 0 is the disc itself, 1 the virtual partition the file entries lie in.

    A ``rewritable`` disc has no virtual partition: reference 1 is the disc as well, and only the last session is found."""

    def __init__(self, label: str, *, rewritable: bool = False) -> None:
        self.label = label
        self.rewritable = rewritable
        self.file_set = 0
        self.blocks: list[bytes] = []
        self.vat: list[int] = []
        self.previous = 0xFFFF_FFFF
        self.virtual: dict[str, int] = {}
        self.stored: dict[bytes, int] = {}
        self.sessions = 0

    def _put(self, data: bytes) -> int:
        first = len(self.blocks)
        self.blocks += [data[at : at + BLOCK].ljust(BLOCK, b"\0") for at in range(0, max(len(data), 1), BLOCK)]
        return first

    def _file_entry(self, kind: int, size: int, descriptors: bytes, form: int) -> bytes:
        body = struct.pack("<IHHHBBIHH", 0, 4, 0, 1, 0, kind, 0, 0, form) + bytes(12)
        body += struct.pack("<HBBIQQ", 1, 0, 0, 0, size, 0) + _udf_time(STAMP) + _udf_time(STAMP) + _udf_time(STAMP) + bytes(4 + 16 + 32 + 8)
        created = struct.pack("<IB3xIII", 5, 1, 32, 12, 1) + _udf_time(STAMP - dt.timedelta(days=1))
        attributes = bytes(24) + created
        body += struct.pack("<II", len(attributes), len(descriptors)) + attributes + descriptors
        return _tag(261, len(self.blocks), body)

    def _place(self, path: str, entry: bytes) -> int:
        if self.rewritable:
            return self._put(entry)
        number = self.virtual.setdefault(path, len(self.vat))
        if number == len(self.vat):
            self.vat.append(0)
        self.vat[number] = self._put(entry)
        return number

    def _write(self, path: str, node: bytes | Tree) -> int:
        if isinstance(node, bytes):
            if node not in self.stored:
                self.stored[node] = self._put(node)
            return self._place(path, self._file_entry(5, len(node), struct.pack("<IIH6x", len(node), self.stored[node], 0), 1))
        identifiers = [(b"", 0x0A, 1)]
        for name, child in node.items():
            identifiers.append((_characters(name), 0x02 if isinstance(child, dict) else 0, self._write(f"{path}/{name}", child)))
        listing = b""
        for name, flags, number in identifiers:
            body = struct.pack("<HBBIIH6xH", 1, flags, len(name), BLOCK, number, 1, 0) + name
            listing += _tag(257, 0, body.ljust((38 + len(name) + 3 & ~3) - 16, b"\0"))
        return self._place(path, self._file_entry(4, len(listing), listing, 3))

    def _file_set(self, root: int) -> int:
        return self._put(_tag(256, 0, bytes(384) + struct.pack("<IIH6x", BLOCK, root, 1) + bytes(96)))

    def session(self, files: Tree) -> None:
        if self.rewritable:
            self.file_set = self._file_set(self._write("", files))
            return
        if self.sessions:
            self.blocks += [bytes(BLOCK)] * LINK
        else:
            self.vat.append(self._file_set(1))
            self.vat.append(0)
            self.virtual[""] = 1
        self.sessions += 1
        self._write("", files)
        table = struct.pack("<HH128sIIIHHHH", 152, 0, b"", self.previous, 0, 0, 0x201, 0x201, 0x201, 0)
        table += struct.pack(f"<{len(self.vat)}I", *self.vat)
        self.previous = self._put(self._file_entry(248, len(table), table, 3))

    def image(self) -> bytes:
        head = [bytes(BLOCK)] * START
        for number, identifier in enumerate((b"BEA01", b"NSR03", b"TEA01"), start=16):
            head[number] = (b"\0" + identifier + b"\x01").ljust(BLOCK, b"\0")
        identifier = b"\0*UDF Virtual Partition".ljust(24, b"\0") + struct.pack("<H6x", 0x201)
        real = struct.pack("<BBHH", 1, 6, 1, 0)
        maps = real + (real if self.rewritable else (bytes((2, 64, 0, 0)) + identifier + struct.pack("<HH", 1, 0)).ljust(64, b"\0"))
        logical = bytes(4 + 64) + _dstring(self.label, 128) + struct.pack("<I", BLOCK)
        logical += b"\0*OSTA UDF Compliant".ljust(24, b"\0") + struct.pack("<H6x", 0x201)
        logical += struct.pack("<IIH6x", BLOCK, self.file_set, 1) + struct.pack("<II", len(maps), 2) + bytes(32 + 128 + 8) + maps
        partition = struct.pack("<IHH", 1, 1, 0) + bytes(32 + 128) + struct.pack("<III", 1, START, len(self.blocks) if self.rewritable else 300_000)
        for number, (kind, body) in enumerate(((5, partition), (6, logical), (8, bytes(496))), start=32):
            head[number] = _tag(kind, number, body).ljust(BLOCK, b"\0")
        head[256] = _tag(2, 256, struct.pack("<IIII", 16 * BLOCK, 32, 16 * BLOCK, 32) + bytes(480)).ljust(BLOCK, b"\0")
        return b"".join(head + self.blocks)


class IsoDisc:
    """Joliet names in every session; extents count from the start of the disc.

    With ``attribute_blocks`` an extended attribute record of that many blocks precedes every file and folder. A session states its size
    from its own start, or from that of the disc with ``size_of_disc``, and includes ``padding`` blocks behind its files. With ``root_first``
    the root folder lies right behind the descriptors and its files behind it."""

    def __init__(self, label: str, *, attribute_blocks: int = 0, size_of_disc: bool = False, padding: int = 0, root_first: bool = False) -> None:
        self.label = label
        self.size_of_disc = size_of_disc
        self.padding = padding
        self.root_first = root_first
        self.attribute_blocks = attribute_blocks
        self.data = bytearray()
        self.stored: dict[bytes, int] = {}

    def _put(self, data: bytes) -> int:
        first = len(self.data) // BLOCK
        self.data += b"\x55" * (self.attribute_blocks * BLOCK)
        self.data += data.ljust(-(-max(len(data), 1) // BLOCK) * BLOCK, b"\0")
        return first

    def _record(self, name: bytes, extent: int, size: int, flags: int) -> bytes:
        length = 33 + len(name) + (len(name) + 1) % 2
        stamp = bytes((STAMP.year - 1900, STAMP.month, STAMP.day, STAMP.hour, STAMP.minute, STAMP.second, 36))
        both = struct.pack("<I", extent) + struct.pack(">I", extent) + struct.pack("<I", size) + struct.pack(">I", size)
        return (bytes((length, self.attribute_blocks)) + both + stamp + bytes((flags, 0, 0, 1, 0, 0, 1, len(name))) + name).ljust(length, b"\0")

    def _write(self, node: bytes | Tree) -> tuple[int, int]:
        if isinstance(node, bytes):
            if node not in self.stored:
                self.stored[node] = self._put(node)
            return self.stored[node], len(node)
        children = [(name, isinstance(child, dict), *self._write(child)) for name, child in node.items()]
        own = len(self.data) // BLOCK
        entries = [
            self._record((name + ("" if folder else ";1")).encode("utf-16-be"), extent, size, 2 if folder else 0)
            for name, folder, extent, size in children
        ]
        content = self._sectors([self._record(name, own, 0, 2) for name in (b"\0", b"\x01")] + entries)
        dots = [self._record(name, own, len(content), 2) for name in (b"\0", b"\x01")]
        return self._put(self._sectors(dots + entries)), len(content)

    @staticmethod
    def _sectors(records: list[bytes]) -> bytes:
        """The records in whole sectors; none spans two."""
        content = bytearray()
        for record in records:
            if len(content) % BLOCK + len(record) > BLOCK:
                content += bytes(-len(content) % BLOCK)
            content += record
        return bytes(content + bytes(-len(content) % BLOCK))

    def session(self, files: Tree) -> None:
        start = 0 if self.size_of_disc else len(self.data)
        self.data += bytes(16 * BLOCK)
        descriptors = len(self.data)
        self.data += bytes(3 * BLOCK)
        root, behind = len(self.data), b""
        if self.root_first:
            self.data += bytes(BLOCK)
            for node in files.values():
                self._write(node)
            behind = bytes(self.data[root + BLOCK :])
            del self.data[root:]
        extent, size = self._write(files)
        self.data += behind
        self.data += bytes(self.padding * BLOCK)
        blocks = (len(self.data) - start) // BLOCK
        for index, (kind, encoding, escape) in enumerate(((1, "ascii", b""), (2, "utf-16-be", b"%/E"))):
            block = bytearray(BLOCK)
            block[:7] = bytes((kind,)) + b"CD001\x01"
            label = self.label.encode(encoding, "replace")
            block[40 : 40 + len(label)] = label
            block[88 : 88 + len(escape)] = escape
            block[80:88] = struct.pack("<I", blocks) + struct.pack(">I", blocks)
            struct.pack_into("<H", block, 128, BLOCK)
            block[156:190] = self._record(b"\0", extent, size, 2)
            self.data[descriptors + index * BLOCK : descriptors + (index + 1) * BLOCK] = block
        self.data[descriptors + 2 * BLOCK : descriptors + 2 * BLOCK + 7] = b"\xffCD001\x01"

    def image(self) -> bytes:
        return bytes(self.data)


class BridgeDisc:
    """Sessions with UDF 1.02 structures and, unless ``iso`` is false, ISO 9660 ones; files in the root folder only.

    The UDF partition of a session begins with that session. As with mkisofs, files of earlier sessions are then empty in its UDF folder.
    With ``one_partition`` every session has the partition of the whole disc and lists all its files with their content. Without ``joliet``
    the ISO 9660 names are short ones. With ``embed`` files of up to 500 bytes lie in their UDF file entry. The UDF folders state ``extra``
    bytes more for a file than there are."""

    GAP = 40

    def __init__(self, *, iso: bool = True, one_partition: bool = False, joliet: bool = True, embed: bool = False) -> None:
        self.iso, self.one_partition, self.joliet, self.embed = iso, one_partition, joliet, embed
        self.extra: dict[str, int] = {}
        self.blocks: list[bytes] = []
        self.stored: dict[bytes, int] = {}

    def _put(self, data: bytes) -> int:
        first = len(self.blocks)
        self.blocks += [data[at : at + BLOCK].ljust(BLOCK, b"\0") for at in range(0, max(len(data), 1), BLOCK)]
        return first

    def session(self, files: dict[str, bytes], *, written: dt.datetime = STAMP) -> None:
        start = len(self.blocks) + self.GAP if self.blocks else 0
        self.blocks += [bytes(BLOCK)] * (start + 257 - len(self.blocks))
        partition = 257 if self.one_partition else start + 257
        for data in files.values():
            if data and data not in self.stored:
                self.stored[data] = self._put(data)
        writer = UdfDisc("")
        listing = _tag(257, 0, (struct.pack("<HBBIIH6xH", 1, 0x0A, 0, BLOCK, 0, 0, 0)).ljust(24, b"\0"))
        for name, data in files.items():
            place = self.stored.get(data, 0)
            kept = place >= partition
            extents = struct.pack("<II", len(data), place - partition) if kept else b""
            small = self.embed and 0 < len(data) <= 500
            entry = self._put(writer._file_entry(5, len(data) + self.extra.get(name, 0) if kept else 0, data if small else extents, 3 if small else 0))
            field = _characters(name)
            body = struct.pack("<HBBIIH6xH", 1, 0, len(field), BLOCK, entry - partition, 0, 0) + field
            listing += _tag(257, 0, body.ljust((38 + len(field) + 3 & ~3) - 16, b"\0"))
        root = self._put(writer._file_entry(4, len(listing), listing, 3))
        file_set = self._put(_tag(256, 0, bytes(384) + struct.pack("<IIH6x", BLOCK, root - partition, 0) + bytes(96)))
        if self.iso:
            self._iso(start, files, written)
        for number, identifier in enumerate((b"BEA01", b"NSR02", b"TEA01"), start=start + 19):
            self.blocks[number] = (b"\0" + identifier + b"\x01").ljust(BLOCK, b"\0")
        logical = bytes(4 + 64) + _dstring("bridge", 128) + struct.pack("<I", BLOCK) + b"\0*OSTA UDF Compliant".ljust(24, b"\0") + struct.pack("<H6x", 0x102)
        logical += struct.pack("<IIH6x", BLOCK, file_set - partition, 0) + struct.pack("<II", 6, 1) + bytes(32 + 128 + 8) + struct.pack("<BBHH", 1, 6, 1, 0)
        volume = bytes(360) + _udf_time(written) + bytes(124)
        partitions = struct.pack("<IHH", 1, 1, 0) + bytes(32 + 128) + struct.pack("<III", 1, partition, len(self.blocks) - partition)
        for number, (kind, body) in enumerate(((1, volume), (5, partitions), (6, logical), (8, bytes(496))), start=start + 32):
            self.blocks[number] = _tag(kind, number, body).ljust(BLOCK, b"\0")
        for number in (start + 256, len(self.blocks)):
            anchor = _tag(2, number, struct.pack("<IIII", 16 * BLOCK, start + 32, 16 * BLOCK, start + 32) + bytes(480)).ljust(BLOCK, b"\0")
            self.blocks[number : number + 1] = [anchor]

    def _iso(self, start: int, files: dict[str, bytes], written: dt.datetime) -> None:
        writer, own = IsoDisc(""), len(self.blocks)
        records = [writer._record(name, own, BLOCK, 2) for name in (b"\0", b"\x01")]
        # WHY: format: an empty file states the block of the next content, as those of mkisofs do.
        following = [self.stored.get(data, 0) for data in files.values()]
        for number in range(len(following) - 2, -1, -1):
            following[number] = following[number] or following[number + 1]
        for number, (name, data) in enumerate(files.items()):
            letters, _dot, suffix = "".join(char if char.isascii() and char.isalnum() or char == "." else "_" * len(char.encode()) for char in name.upper()).partition(".")
            field = f"{name};1".encode("utf-16-be") if self.joliet else f"{letters[:5]}{number:03d}.{suffix[:3]};1".encode()
            records.append(writer._record(field, following[number], len(data) + self.extra.get(name, 0) & 0xFFFF_FFFF, 0))
        self._put(writer._sectors(records))
        size = len(self.blocks) + 1 - start
        for number, (kind, escape) in enumerate(((1, b""), (2, b"%/E" if self.joliet else b"")), start=start + 16):
            block = bytearray(BLOCK)
            block[:7] = bytes((kind,)) + b"CD001\x01"
            block[88 : 88 + len(escape)] = escape
            block[80:88] = struct.pack("<I", size) + struct.pack(">I", size)
            struct.pack_into("<H", block, 128, BLOCK)
            block[156:190] = writer._record(b"\0", own, BLOCK, 2)
            block[813:830] = f"{written.year:04d}{written:%m%d%H%M%S}00".encode() + b"\x24"
            self.blocks[number] = bytes(block)
        self.blocks[start + 18] = b"\xffCD001\x01".ljust(BLOCK, b"\0")

    def image(self) -> bytes:
        return b"".join(self.blocks)
