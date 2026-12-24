"""Files outside itself that a virtual disk names: parents, extents and external data files.

Read from the disk's own bytes, before any tool opens it. The format is told from the content, as qemu-img does:
QCOW2 (docs/interop/qcow2.txt), QED (docs/interop/qed_spec.txt), and VMDK (VMware Virtual Disk Format 5.0).
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from pathlib import Path

_DESCRIPTOR_BYTES = 1 << 20
_MAX_NAME_BYTES = 4096
_MAX_CLUSTER_BYTES = 1 << 21
_QCOW2_DATA_FILE = 0x44415441
_EXTENT = re.compile(rb'^[ \t]*(?:RW|RDONLY|NOACCESS)[ \t]+\d+[ \t]+\w+[ \t]+"([^"\r\n]*)"', re.MULTILINE)
_PARENT_HINT = re.compile(rb'^[ \t]*parentFileNameHint[ \t]*=[ \t]*"([^"\r\n]*)"', re.MULTILINE)
# WHY: qemu reads "name:" before the first slash as a protocol (nbd:, json:, ssh:); one letter is a drive of the evidence PC.
_PROTOCOL = re.compile(r"[^/\\\\:]{2,}:")


def _qcow_references(read: Callable[[int, int], bytes], head: bytes) -> list[bytes]:
    names = [read(int.from_bytes(head[8:16], "big"), min(int.from_bytes(head[16:20], "big"), _MAX_NAME_BYTES))]
    if int.from_bytes(head[4:8], "big") >= 3:
        at = int.from_bytes(head[100:104], "big")
        while at < _MAX_CLUSTER_BYTES:
            extension = read(at, 8)
            kind, length = int.from_bytes(extension[:4], "big"), int.from_bytes(extension[4:8], "big")
            if len(extension) < 8 or not kind:
                break
            if kind == _QCOW2_DATA_FILE:
                names.append(read(at + 8, min(length, _MAX_NAME_BYTES)))
            at += 8 + (length + 7) // 8 * 8
    return names


def _direct_references(path: Path) -> list[str]:
    with path.open("rb") as handle:

        def read(offset: int, size: int) -> bytes:
            handle.seek(offset)
            return handle.read(size)

        head = read(0, 512)
        names: list[bytes] = []
        if head[:4] == b"QFI\xfb":
            names = _qcow_references(read, head)
        elif head[:4] == b"QED\0" and head[16] & 1:
            names = [read(int.from_bytes(head[56:60], "little"), min(int.from_bytes(head[60:64], "little"), _MAX_NAME_BYTES))]
        elif head[:4] == b"KDMV":
            sectors = int.from_bytes(head[36:44], "little")
            text = read(int.from_bytes(head[28:36], "little") * 512, min(sectors * 512, _DESCRIPTOR_BYTES))
            names = _PARENT_HINT.findall(text)
            if not int.from_bytes(head[12:20], "little"):
                names += _EXTENT.findall(text)
        elif head.lstrip(b" \t\r\n").startswith((b"#", b"version=")):
            text = read(0, _DESCRIPTOR_BYTES)
            names = _PARENT_HINT.findall(text) + _EXTENT.findall(text)
    return [name.decode("utf-8", "replace") for name in names if name]


def _local_path(root: Path, folder: Path, name: str) -> Path | None:
    """``name``, written in a file of ``folder``, as a path below ``root``; ``None`` for a network address or a path outside.

    A name outside is refused by its text: looking it up would already reach the place it names.
    """
    if _PROTOCOL.match(name) or name.startswith(("//", "\\\\")) or "\0" in name:
        return None
    target = os.path.abspath(os.path.join(folder, name))
    if not os.path.normcase(target).startswith(os.path.normcase(os.path.join(root, ""))):
        return None
    resolved = Path(target).resolve()
    return resolved if resolved.is_relative_to(root) else None


def referenced_files(source: Path) -> tuple[list[Path], list[str]]:
    """``(files in the folder of source, names outside it as written)`` that ``source`` and those files lead to."""
    source = source.resolve()
    root = source.parent
    inside: list[Path] = []
    outside: list[str] = []
    pending, seen = [source], {source}
    while pending:
        current = pending.pop()
        for name in _direct_references(current):
            target = _local_path(root, current.parent, name)
            if target is None:
                outside.append(name)
            elif target not in seen:
                seen.add(target)
                inside.append(target)
                if target.is_file():
                    pending.append(target)
    return inside, outside
