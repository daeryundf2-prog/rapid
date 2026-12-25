"""Folder names of an NTFS volume at a past moment: the $MFT holds the last state, the change journal how it came about."""

from __future__ import annotations

import struct
from pathlib import Path

from ....core import collection_index

_READ_BYTES = 4 * 1024 * 1024
_IN_USE, _DIRECTORY = 1, 2
_FILE_NAME, _END = 0x30, 0xFFFFFFFF
_DOS_NAME = 2
_ROOT_RECORD = 5
_MAX_DEPTH = 128


class FolderHistory:
    """The folders of one volume, first as the $MFT has them. :meth:`undo` steps back in time, newest change first."""

    def __init__(self) -> None:
        self._folders: dict[int, tuple[int, str]] = {}

    def read_mft(self, path: Path) -> None:
        """Take the folders of every record of the $MFT, deleted ones under the reference they had."""
        with collection_index.open_content(path) as table:
            head = table.read(48)
            # WHY: Record format: record 0 names the size of all records; 1024 bytes unless the volume was made otherwise.
            size = struct.unpack_from("<I", head, 28)[0] if head[:4] == b"FILE" and len(head) == 48 else 1024
            if not 512 <= size <= 65_536 or size % 512:
                return
            table.seek(0)
            number = 0
            while block := table.read(_READ_BYTES // size * size):
                for offset in range(0, len(block) - size + 1, size):
                    self._read_record(block, offset, size, number)
                    number += 1

    def _read_record(self, block: bytes, offset: int, size: int, number: int) -> None:
        if block[offset : offset + 4] != b"FILE":
            return
        sequence, _links, attribute, flags = struct.unpack_from("<HHHH", block, offset + 16)
        base = int.from_bytes(block[offset + 32 : offset + 40], "little")
        # WHY: Record format: an extension record holds attributes of its base record and does not say whether that is a folder.
        if not flags & _DIRECTORY and not base:
            return
        record = bytearray(block[offset : offset + size])
        fixups, count = struct.unpack_from("<HH", record, 4)
        for sector in range(1, min(count, size // 512 + 1)):
            record[sector * 512 - 2 : sector * 512] = record[fixups + 2 * sector : fixups + 2 * sector + 2]
        # WHY: Record format: the sequence number goes up when a record is freed.
        reference = base or ((sequence - (not flags & _IN_USE)) & 0xFFFF) << 48 | number
        while attribute + 24 <= size:
            kind, length = struct.unpack_from("<II", record, attribute)
            if kind == _END or length < 24:
                return
            if kind == _FILE_NAME:
                start = attribute + struct.unpack_from("<H", record, attribute + 20)[0]
                if start + 66 <= size:
                    characters, namespace = record[start + 64], record[start + 65]
                    name = record[start + 66 : start + 66 + 2 * characters].decode("utf-16-le", "replace")
                    if namespace != _DOS_NAME or reference not in self._folders:
                        self._folders[reference] = (int.from_bytes(record[start : start + 8], "little"), name)
            attribute += length

    def undo(self, reference: int, parent: int, name: str) -> None:
        """The journal says that the folder ``reference`` was ``name`` in ``parent`` at the moment now reached."""
        self._folders[reference] = (parent, name)

    def path(self, reference: int) -> str:
        """The full path of a folder at the moment reached; empty when a folder above it is unknown."""
        parts: list[str] = []
        while reference & 0xFFFFFFFFFFFF != _ROOT_RECORD:
            folder = self._folders.get(reference)
            if folder is None or len(parts) == _MAX_DEPTH:
                return ""
            reference, name = folder
            parts.append(name)
        return "\\" + "\\".join(reversed(parts))
