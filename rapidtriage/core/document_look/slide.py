"""The text of the first slide of a PowerPoint file: of .pptx in the order of the presentation, of .ppt ([MS-PPT]) as its outline has it."""

from __future__ import annotations

import posixpath
import struct
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import NamedTuple

from .. import collection_index
from ..doc_text.msoffice import ppt_is_encrypted
from ..doc_text.ole import OleError, open_ole
from ..docs.formats import TextExtractionTooLarge
from ..docs.office_text import _office_runs, _part_order
from ..safe_xml import safe_xml_fromstring

MAX_PART_BYTES = 10_000_000
_TITLES = frozenset({"title", "ctrTitle"})


class Slide(NamedTuple):
    title: str
    text: str
    note: str = ""
    encrypted: bool = False


def first_slide(path: Path) -> Slide:
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        members = set(archive.namelist())
        slides = _order(archive, members) or sorted((name for name in members if name.startswith("ppt/slides/slide") and name.endswith(".xml")), key=_part_order)
        if not slides:
            raise KeyError("no slide")
        root = safe_xml_fromstring(_part(archive, slides[0]))
    title, lines = [], []
    for shape in root.iterfind(".//{*}sp"):
        place = shape.find("./{*}nvSpPr/{*}nvPr/{*}ph")
        into = title if place is not None and place.get("type") in _TITLES else lines
        into += ["".join(run.text for run in _office_runs(paragraph)) for paragraph in shape.iterfind("./{*}txBody/{*}p")]
    lines += ["".join(run.text for run in _office_runs(paragraph)) for paragraph in root.iterfind(".//{*}tbl//{*}p")]
    note = "첫 장이 발표 때 숨긴 장임" if root.get("show") in ("0", "false") else ""
    return Slide(" ".join(filter(None, title)), "\n".join(lines), note)


_SLIDE, _SLIDE_LIST, _SLIDE_PERSIST, _TEXT_HEADER, _TEXT_CHARS, _TEXT_BYTES = 0x03EE, 0x0FF0, 0x03F3, 0x0F9F, 0x0FA0, 0x0FA8
_TITLE_HEADERS = frozenset({0, 6})
_MAX_DEPTH = 12


def first_ppt_slide(path: Path) -> Slide:
    ole = open_ole(path)
    if not ole.exists("PowerPoint Document"):
        raise OleError("no PowerPoint Document stream")
    data = ole.read("PowerPoint Document")
    if ole.exists("EncryptedSummary") or ppt_is_encrypted(data, ole.read("Current User") if ole.exists("Current User") else b""):
        return Slide("", "", encrypted=True)
    title: list[str] = []
    lines: list[str] = []
    header = slides = listed = 0
    for kind, instance, inside, start, end in _ppt_records(data):
        if kind == _SLIDE:
            slides += 1
        elif kind == _SLIDE_PERSIST and (_SLIDE_LIST, 0) in inside:
            listed += 1
        # WHY: format: the outline has the text of the placeholders, in the first list of slides, and a slide has that of its other boxes;
        # the text of masters and notes is not on the slide.
        wanted = listed == 1 if (_SLIDE_LIST, 0) in inside else slides == 1 and any(place[0] == _SLIDE for place in inside)
        if kind == _TEXT_HEADER and end - start >= 4:
            header = struct.unpack_from("<I", data, start)[0]
        elif wanted and kind in (_TEXT_CHARS, _TEXT_BYTES):
            text = data[start:end].decode("utf-16le" if kind == _TEXT_CHARS else "latin-1", errors="replace")
            (title if header in _TITLE_HEADERS else lines).append(text)
    return Slide(" ".join(title), "\r".join(lines))


def _ppt_records(data: bytes) -> Iterator[tuple[int, int, tuple[tuple[int, int], ...], int, int]]:
    """``(type, instance, the containers around it, start, end)`` of every record."""
    around: list[tuple[int, int, int]] = []
    offset = 0
    while offset + 8 <= len(data):
        while around and offset >= around[-1][2]:
            around.pop()
        head, kind, length = struct.unpack_from("<HHI", data, offset)
        start, end = offset + 8, min(offset + 8 + length, len(data))
        yield kind, head >> 4, tuple((outer, instance) for outer, instance, _end in around), start, end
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
        relation.get("Id"): posixpath.normpath(posixpath.join("ppt", relation.get("Target") or "").replace("ppt//", ""))
        for relation in safe_xml_fromstring(_part(archive, relations)).iterfind("{*}Relationship")
        if relation.get("TargetMode") != "External"
    }
    listed = safe_xml_fromstring(_part(archive, index)).iterfind("./{*}sldIdLst/{*}sldId")
    order = [targets.get(next((value for key, value in slide.attrib.items() if key.endswith("}id")), ""), "") for slide in listed]
    return [part for part in order if part in members]


def _part(archive: zipfile.ZipFile, name: str) -> bytes:
    if archive.getinfo(name).file_size > MAX_PART_BYTES:
        raise TextExtractionTooLarge(name)
    return archive.read(name)
