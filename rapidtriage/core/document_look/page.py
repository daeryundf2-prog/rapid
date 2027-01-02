"""The first lines of a Word or OpenDocument file, and of its first slide, as they stand now."""

from __future__ import annotations

import zipfile
from collections.abc import Collection
from pathlib import Path
from typing import NamedTuple
from xml.etree import ElementTree as ET

from .. import collection_index
from ..docs.formats import MAX_EXTRACT_TEXT_BYTES, TextExtractionTooLarge
from ..docs.office_text import docx_deleted_row
from ..safe_xml import safe_xml_fromstring

_ENOUGH_LINES = 400
MAX_STYLE_BYTES = 10_000_000
"""Of a part that holds the formatting: real ones have some hundred kilobytes, and one read whole takes twenty times its size."""
_PARAGRAPHS = frozenset({"p", "h"})
# WHY: evidence: what was deleted or moved away while changes were tracked, the codes of fields, notes and the drawing that only older
# programs show are not on the page; the text in the viewer has them.
_NOT_ON_THE_PAGE = frozenset({"Fallback", "annotation", "del", "delText", "instrText", "moveFrom", "notes", "tracked-changes"})
_SPACES = {"tab": "\t", "br": "\n", "cr": "\n", "line-break": "\n", "s": " "}


class Page(NamedTuple):
    text: str
    title: str = ""
    note: str = ""


def local_name(node: ET.Element) -> str:
    return node.tag.rpartition("}")[2]


def docx_page(path: Path) -> Page:
    body = _part(path, "word/document.xml").find("./{*}body")
    if body is None:
        raise KeyError("no body")
    hidden: list[ET.Element] = []
    lines = _lines(body, texts={"t"}, hidden=hidden)
    return Page("\n".join(lines), note="숨긴 글자가 있음" if hidden else "")


def open_document_page(path: Path) -> Page:
    root = _part(path, "content.xml")
    text = root.find("./{*}body/{*}text")
    if text is not None:
        return Page("\n".join(_lines(text)))
    slide = root.find("./{*}body/{*}presentation/{*}page")
    if slide is None:
        raise KeyError("no page")
    return _open_slide(slide)


def open_document_slides(path: Path, most: int) -> tuple[list[tuple[Page, bool, bool]], int]:
    """The first slides of an OpenDocument presentation, each with whether it is hidden and holds a picture, and how many there are."""
    root = _part(path, "content.xml")
    hidden = {
        value
        for style in root.iterfind("./{*}automatic-styles/{*}style")
        if any(key.endswith("}visibility") and shown == "hidden" for part in style.iterfind("./{*}drawing-page-properties") for key, shown in part.attrib.items())
        for key, value in style.attrib.items()
        if key.endswith("}name")
    }
    pages = root.findall("./{*}body/{*}presentation/{*}page")
    return [
        (_open_slide(slide), any(key.endswith("}style-name") and value in hidden for key, value in slide.attrib.items()), slide.find("./{*}frame/{*}image") is not None)
        for slide in pages[:most]
    ], len(pages)


def _open_slide(slide: ET.Element) -> Page:
    titles = [frame for frame in slide.iterfind("./{*}frame") if any(key.endswith("}class") and value == "title" for key, value in frame.attrib.items())]
    title = [line for frame in titles for line in _lines(frame)]
    return Page("\n".join(_lines(slide, without=set(titles))), " ".join(filter(None, title)))


def _lines(root: ET.Element, *, texts: Collection[str] = (), without: Collection[ET.Element] = (), hidden: list[ET.Element] | None = None) -> list[str]:
    """Each paragraph below ``root`` once. ``texts`` names the elements whose text counts, or every one does.

    WHY: evidence: one walk without recursion, since a small damaged or hostile file can nest thousands of elements."""
    lines: list[list[str]] = []
    waiting: list[tuple[ET.Element | str, int]] = [(root, -1)]
    while waiting and len(lines) < _ENOUGH_LINES:
        node, line = waiting.pop()
        if isinstance(node, str):
            if line >= 0:
                lines[line].append(node)
            continue
        name = local_name(node)
        if name in _NOT_ON_THE_PAGE or node in without or (name == "tr" and docx_deleted_row(node)):
            continue
        if hidden is not None and name == "r" and (vanish := node.find("./{*}rPr/{*}vanish")) is not None and "0" not in vanish.attrib.values() and "false" not in vanish.attrib.values():
            hidden.append(node)
            continue
        if name in _PARAGRAPHS:
            lines.append([])
            line = len(lines) - 1
        found: list[tuple[ET.Element | str, int]] = [(_SPACES[name], line)] if name in _SPACES else []
        if node.text and (not texts or name in texts):
            found.append((node.text, line))
        for child in node:
            found.append((child, line))
            if child.tail and not texts:
                found.append((child.tail, line))
        waiting += reversed(found)
    return ["".join(parts) for parts in lines]


def _part(path: Path, name: str) -> ET.Element:
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        return read_part(archive, name)


def read_part(archive: zipfile.ZipFile, name: str, most: int = MAX_EXTRACT_TEXT_BYTES) -> ET.Element:
    if archive.getinfo(name).file_size > most:
        raise TextExtractionTooLarge(name)
    return safe_xml_fromstring(archive.read(name))
