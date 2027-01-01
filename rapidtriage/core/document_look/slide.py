"""The text of the first slide of a PowerPoint file: of .pptx in the order of the presentation, of .ppt ([MS-PPT]) as its outline has it."""

from __future__ import annotations

import struct
import time
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple
from xml.etree import ElementTree as ET

from .. import collection_index
from ..doc_text.msoffice import ppt_is_encrypted
from ..doc_text.ole import OleError, open_ole
from ..docs.formats import TextExtractionTooLarge
from ..docs.office_text import _office_runs, _part_order
from ..safe_xml import safe_xml_fromstring
from .page import local_name
from .sheet import MAX_SECONDS, in_time, part_of

MAX_PART_BYTES = 10_000_000
_TITLES = frozenset({"title", "ctrTitle"})


class Slide(NamedTuple):
    title: str
    text: str
    note: str = ""
    encrypted: bool = False
    hidden: bool = False
    picture: bool = False


MAX_SLIDES, MAX_SLIDES_BYTES = 500, 40_000_000


def first_slide(path: Path) -> Slide:
    slide = pptx_slides(path, 1)[0][0]
    return slide._replace(note="첫 장이 발표 때 숨긴 장임" if slide.hidden else "")


def pptx_slides(path: Path, most: int = MAX_SLIDES) -> tuple[list[Slide], int]:
    """The first slides in the order of the presentation, and how many there are."""
    deadline = time.monotonic() + MAX_SECONDS
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        members = set(archive.namelist())
        slides = _order(archive, members) or sorted((name for name in members if name.startswith("ppt/slides/slide") and name.endswith(".xml")), key=_part_order)
        if not slides:
            raise KeyError("no slide")
        found: list[Slide] = []
        size = 0
        for part in slides[:most]:
            in_time(deadline)
            size += archive.getinfo(part).file_size
            if found and size > MAX_SLIDES_BYTES:
                break
            found.append(_pptx_slide(safe_xml_fromstring(_part(archive, part))))
    return found, len(slides)


def _pptx_slide(root: ET.Element) -> Slide:
    title: list[str] = []
    lines: list[str] = []
    cells: list[str] = []
    picture = False
    waiting: list[tuple[ET.Element, list[str] | None]] = [(root, None)]
    while waiting:
        node, into = waiting.pop()
        match local_name(node):
            # WHY: format: a shape of a later version stands beside the one that older programs draw instead of it.
            case "Fallback":
                continue
            case "sp":
                place = node.find("./{*}nvSpPr/{*}nvPr/{*}ph")
                into = title if place is not None and place.get("type") in _TITLES else lines
            case "tbl":
                into = cells
            case "pic" | "chart" | "oleObj" | "relIds":
                picture = True
            case "p" if into is not None:
                into.append("".join(run.text for run in _office_runs(node)))
        waiting += [(child, into) for child in reversed(node)]
    lines += cells
    return Slide(" ".join(filter(None, title)), "\n".join(lines), hidden=root.get("show") in ("0", "false"), picture=picture)


_SLIDE_LIST, _SLIDE_PERSIST, _TEXT_HEADER, _TEXT_CHARS, _TEXT_BYTES = 0x0FF0, 0x03F3, 0x0F9F, 0x0FA0, 0x0FA8
_USER_EDIT, _DIRECTORY, _SHOW_INFO, _SHAPE, _PICTURE_FRAME = 0x0FF5, 0x1772, 0x03F9, 0xF00A, 75
_TITLE_HEADERS = frozenset({0, 6})
_MAX_DEPTH, _MAX_EDITS = 12, 1_000


def first_ppt_slide(path: Path) -> Slide:
    slides, _count = ppt_slides(path, 1)
    return slides[0]._replace(hidden=False) if slides else Slide("", "", "장이 없음")


def ppt_slides(path: Path, most: int = MAX_SLIDES) -> tuple[list[Slide], int]:
    ole = open_ole(path)
    if not ole.exists("PowerPoint Document"):
        raise OleError("no PowerPoint Document stream")
    data = ole.read("PowerPoint Document")
    user = ole.read("Current User") if ole.exists("Current User") else b""
    if ole.exists("EncryptedSummary") or ppt_is_encrypted(data, user):
        return [Slide("", "", encrypted=True)], 1
    objects, document = _latest_objects(data, struct.unpack_from("<I", user, 16)[0])
    listed: list[tuple[int, list[str], list[str]]] = []
    header = 0
    deadline = time.monotonic() + MAX_SECONDS
    for kind, inside, start, end in _ppt_records(data, objects[document]):
        in_time(deadline)
        if (_SLIDE_LIST, 0) not in inside:
            continue
        if kind == _SLIDE_PERSIST:
            listed.append((struct.unpack_from("<I", data, start)[0], [], []))
        if listed:
            header = _take(data, kind, start, end, header, listed[-1][1], listed[-1][2])
    slides = []
    # WHY: format: the document lists the text of the placeholders of a slide, and the slide holds that of its other boxes.
    read: set[int] = set()
    for number, title, lines in listed[:most]:
        if number in read:
            continue
        read.add(number)
        hidden = picture = False
        for kind, _inside, start, end in _ppt_records(data, objects[number]):
            in_time(deadline)
            header = _take(data, kind, start, end, header, title, lines)
            # WHY: format: [MS-PPT] 2.5.13 SlideShowSlideInfoAtom, fHidden is the third of the flags behind the sound and the effect.
            hidden = hidden or kind == _SHOW_INFO and bool(struct.unpack_from("<H", data, start + 10)[0] & 4)
            picture = picture or kind == _SHAPE and struct.unpack_from("<H", data, start - 8)[0] >> 4 == _PICTURE_FRAME
        slides.append(Slide(" ".join(title), "\r".join(lines), hidden=hidden, picture=picture))
    return slides, len({number for number, _title, _lines in listed})


def _take(data: bytes, kind: int, start: int, end: int, header: int, title: list[str], lines: list[str]) -> int:
    if kind == _TEXT_HEADER:
        return struct.unpack_from("<I", data, start)[0]
    if kind in (_TEXT_CHARS, _TEXT_BYTES):
        (title if header in _TITLE_HEADERS else lines).append(data[start:end].decode("utf-16le" if kind == _TEXT_CHARS else "latin-1", errors="replace"))
    return header


def _latest_objects(data: bytes, edit: int) -> tuple[dict[int, int], int]:
    """[MS-PPT] 2.3.3 to 2.3.5: the place of each object as the last save left it, and the number of the document.

    WHY: format: a fast save appends the changed slides, so the old ones are still in the file."""
    deadline = time.monotonic() + MAX_SECONDS
    objects: dict[int, int] = {}
    read: set[int] = set()
    document: int | None = None
    for _round in range(_MAX_EDITS):
        _head, kind, _length, _slide, _version, before, directory, holder = struct.unpack_from("<HHIIIIII", data, edit)
        if kind != _USER_EDIT:
            raise OleError("no user edit")
        document = holder if document is None else document
        _head, kind, length = struct.unpack_from("<HHI", data, directory)
        if kind != _DIRECTORY:
            raise OleError("no persist directory")
        place, end = directory + 8, min(directory + 8 + length, len(data))
        if directory in read:
            end = place
        read.add(directory)
        while place < end:
            in_time(deadline)
            entry = struct.unpack_from("<I", data, place)[0]
            first, count = entry & 0xFFFFF, entry >> 20
            for at, offset in enumerate(struct.unpack_from(f"<{count}I", data, place + 4)):
                objects.setdefault(first + at, offset)
            place += 4 + 4 * count
        if not before or before >= edit:
            break
        edit = before
    assert document is not None
    return objects, document


def _ppt_records(data: bytes, offset: int) -> Iterator[tuple[int, tuple[tuple[int, int], ...], int, int]]:
    """``(type, the containers around it as type and instance, start, end)`` of every record of the object at ``offset``."""
    around: list[tuple[int, int, int]] = []
    last = min(offset + 8 + struct.unpack_from("<I", data, offset + 4)[0], len(data))
    while offset + 8 <= last:
        while around and offset >= around[-1][2]:
            around.pop()
        head, kind, length = struct.unpack_from("<HHI", data, offset)
        start, end = offset + 8, min(offset + 8 + length, last)
        yield kind, tuple((outer, instance) for outer, instance, _end in around), start, end
        if head & 0x0F == 0x0F and len(around) < _MAX_DEPTH:
            around.append((kind, head >> 4, end))
            offset = start
        else:
            offset = end


def _order(archive: zipfile.ZipFile, members: set[str]) -> list[str]:
    index, relations = "ppt/presentation.xml", "ppt/_rels/presentation.xml.rels"
    if not {index, relations} <= members:
        return []
    targets = {
        relation.get("Id"): part_of("ppt", relation.get("Target") or "")
        for relation in safe_xml_fromstring(_part(archive, relations)).iterfind("{*}Relationship")
        if relation.get("TargetMode") != "External"
    }
    listed = safe_xml_fromstring(_part(archive, index)).iterfind("./{*}sldIdLst/{*}sldId")
    # WHY: format: a presentation lists each slide once; a damaged or hostile one could have the same slide read hundreds of times.
    order = dict.fromkeys(targets.get(next((value for key, value in slide.attrib.items() if key.endswith("}id")), ""), "") for slide in listed)
    return [part for part in order if part in members]


def _part(archive: zipfile.ZipFile, name: str) -> bytes:
    if archive.getinfo(name).file_size > MAX_PART_BYTES:
        raise TextExtractionTooLarge(name)
    return archive.read(name)
