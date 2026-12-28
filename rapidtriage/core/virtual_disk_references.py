"""Files outside itself that a virtual disk names: parents, extents and external data files.

Read from the disk's own bytes, before any tool opens it. The format is told from the content, as qemu-img does:
QCOW2 (docs/interop/qcow2.txt), QED (docs/interop/qed_spec.txt), and VMDK (VMware Virtual Disk Format 5.0).
A VMDK descriptor is accepted only when every line is understood: qemu-img reads lines more loosely than the format states.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

_DESCRIPTOR_BYTES = 1 << 20
_MAX_NAME_BYTES = 4096
_MAX_CLUSTER_BYTES = 1 << 21
_QCOW2_DATA_FILE = 0x44415441
# WHY: qemu looks for the parent of a sparse VMDK here, whatever descriptor offset and size the header states.
_VMDK_PARENT_OFFSET = 0x200
_SECTOR = 512
_EXTENT = re.compile(rb'\s*(?:RW|RDONLY|NOACCESS)[ \t]+(\d{1,18})[ \t]+(\w+)(?:[ \t]+"([^"\r]{1,511})"[ \t]*(\d{1,18})?[^"]*|\s*)')
_OTHER_LINE = re.compile(rb'\s*(?:#.*|[^\s"=]+\s*=.*)?', re.DOTALL)
_PARENT_KEY = b"parentFileNameHint"
_PARENT_HINT = re.compile(_PARENT_KEY + rb'\s*=\s*"([^"]*)"')
# WHY: qemu reads "name:" before the first slash as a protocol (nbd:, json:, ssh:); one letter is a drive of the evidence PC.
_PROTOCOL = re.compile(r"[^/\\\\:]{2,}:")


@dataclass
class DiskReferences:
    """``inside``: files in the folder of the disk. The others are named as written and keep it from being opened."""

    inside: list[Path] = field(default_factory=list)
    outside: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    short: list[str] = field(default_factory=list)

    def short_note(self) -> str:
        """Flat extent files that end before the size the disk states, in Korean; ``""`` when all are whole."""
        # WHY: qemu-img reads zeros behind the end of a file; they are not what the evidence disk held.
        return self.short and (
            f"가상 디스크의 조각 파일이 디스크 설명에 적힌 크기보다 작습니다: {', '.join(self.short)}. "
            "모자란 부분에 있던 파일과 기록은 결과에 없거나 0으로 채워져 있을 수 있습니다."
        ) or ""

    def refusal(self) -> str:
        """Why the disk must not be opened, with the next step; ``""`` when it may be."""
        reasons = [
            f"{text}: {', '.join(names)}."
            for text, names in (
                ("증거 폴더 밖의 파일이나 네트워크 주소를 가리킵니다", self.outside),
                ("가리키는 파일이 증거 폴더에 없습니다", self.missing),
                ("디스크 설명에 해석할 수 없는 줄이 있어 어떤 파일을 가리키는지 알 수 없습니다", self.unreadable),
            )
            if names
        ]
        if not reasons:
            return ""
        return " ".join((
            "이 가상 디스크는 변환하지 않았습니다.",
            *reasons,
            "부모·조각 파일도 증거라면 이 디스크와 같은 폴더에 두고 상대 경로로 가리키는 사본을 만들거나, "
            "신뢰하는 도구로 RAW로 변환해 넣으세요.",
        ))


def _qcow_names(read: Callable[[int, int], bytes], head: bytes) -> list[bytes]:
    names = []
    if offset := int.from_bytes(head[8:16], "big"):
        names.append(read(offset, min(int.from_bytes(head[16:20], "big"), _MAX_NAME_BYTES)))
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


def _parent_names(text: bytes) -> tuple[list[bytes], list[bytes]]:
    """``(names, unreadable)`` of every parent hint, on any line: as the format writes it, and as qemu cuts it out."""
    names, unreadable = _PARENT_HINT.findall(text), []
    at = text.find(_PARENT_KEY)
    while at >= 0:
        start = at + len(_PARENT_KEY) + 2
        end = text.find(b'"', start)
        if end < 0:
            unreadable.append(text[at : at + 80])
        else:
            names.append(text[start:end])
        at = text.find(_PARENT_KEY, at + 1)
    return names, unreadable


def _extent_names(text: bytes) -> tuple[list[bytes], list[bytes]]:
    names, unreadable = [], []
    for line in text.split(b"\n"):
        extent = _EXTENT.fullmatch(line)
        if extent is not None:
            names.append(extent[3] or b"")
        elif _OTHER_LINE.fullmatch(line) is None:
            unreadable.append(line.strip()[:80])
    return names, unreadable


def _flat_sizes(text: bytes) -> dict[bytes, int]:
    """Bytes that each file of a flat extent must have: a flat extent is a plain part of the disk."""
    sizes: dict[bytes, int] = {}
    for extent in filter(None, map(_EXTENT.fullmatch, text.split(b"\n"))):
        if extent[3] and extent[2].upper() in (b"FLAT", b"VMFS"):
            sizes[extent[3]] = max(sizes.get(extent[3], 0), (int(extent[1]) + int(extent[4] or 0)) * _SECTOR)
    return sizes


def _direct_names(path: Path) -> tuple[list[bytes], list[bytes], dict[bytes, int]]:
    """``(names, descriptor lines that cannot be understood, bytes needed of flat extents)`` in the disk ``path``."""
    with path.open("rb") as handle:
        size = handle.seek(0, os.SEEK_END)

        def read(offset: int, length: int) -> bytes:
            if offset >= size:
                return b""
            handle.seek(offset)
            return handle.read(length)

        def text_at(offset: int) -> bytes:
            return read(offset, _DESCRIPTOR_BYTES).split(b"\0", 1)[0]

        head = read(0, _MAX_NAME_BYTES)
        if head[:4] == b"QFI\xfb":
            return _qcow_names(read, head), [], {}
        if head[:4] == b"QED\0" and head[16:17] and head[16] & 1:
            offset, length = int.from_bytes(head[56:60], "little"), int.from_bytes(head[60:64], "little")
            return [read(offset, min(length, _MAX_NAME_BYTES))], [], {}
        descriptors, parents = [], []
        if head[:4] in (b"KDMV", b"COWD"):
            parents = [text_at(_VMDK_PARENT_OFFSET)]
            # WHY: qemu shifts the 64-bit sector number of the header without a check, so high bits of the byte offset drop out.
            offset = int.from_bytes(head[28:36], "little") * _SECTOR % (1 << 64)
            if head[:4] == b"KDMV" and offset:
                parents.append(text_at(offset))
                if not int.from_bytes(head[12:20], "little"):
                    descriptors = [parents[-1]]
        elif head.lstrip().startswith((b"#", b"version=")):
            descriptors = parents = [text_at(0)]
    found = [*map(_parent_names, parents), *map(_extent_names, descriptors)]
    sizes = {name: size for text in descriptors for name, size in _flat_sizes(text).items()}
    return [name for names, _lines in found for name in names], [line for _names, lines in found for line in lines], sizes


def _file_name(name: bytes) -> str:
    try:
        return name.decode("utf-8")
    except UnicodeDecodeError:
        return name.decode("mbcs", "replace") if os.name == "nt" else os.fsdecode(name)


def _local_path(root: Path, folder: Path, name: str) -> Path | None:
    """``name``, written in a file of ``folder``, as a path below ``root``; ``None`` for a network address or a path outside.

    A name outside is refused by its text: looking it up would already reach the place it names. A link is kept as
    the last part of the path, since names in the file it leads to are relative to the folder of the link.
    """
    if _PROTOCOL.match(name) or name.startswith(("//", "\\\\")) or "\0" in name:
        return None
    joined = os.path.join(folder, name)
    if not os.path.normcase(os.path.abspath(joined)).startswith(os.path.normcase(os.path.join(root, ""))):
        return None
    path = Path(joined)
    target = path.parent.resolve() / path.name
    return target if target.is_relative_to(root) and target.resolve().is_relative_to(root) else None


def _shown(text: bytes) -> str:
    return "".join(char if char.isprintable() else "\N{REPLACEMENT CHARACTER}" for char in text.decode("utf-8", "replace"))


def disk_references(source: Path) -> DiskReferences:
    """What ``source`` and the files it leads to name, each file followed once."""
    source = source.resolve()
    result = DiskReferences()
    pending, seen = [source], {source}
    while pending:
        current = pending.pop()
        names, unreadable, sizes = _direct_names(current)
        result.unreadable.extend(map(_shown, unreadable))
        for name in dict.fromkeys(filter(None, names)):
            target = _local_path(source.parent, current.parent, _file_name(name))
            if target is None:
                result.outside.append(_shown(name))
            elif not target.is_file():
                result.missing.append(_shown(name))
            elif target not in seen:
                if (size := target.stat().st_size) < sizes.get(name, 0):
                    result.short.append(f"{_shown(name)}({size:,}바이트, 설명에는 {sizes[name]:,}바이트)")
                seen.add(target)
                result.inside.append(target)
                pending.append(target)
    return result
