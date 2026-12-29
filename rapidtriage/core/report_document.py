"""The report as typed blocks: what the HTML, DOCX and PDF writers lay out.

The Markdown file is the one content model of a report. Its first line carries the header and footer data
in an HTML comment, pictures are reference links whose data is at the end of the file, and a table with
the header ``항목 | 내용`` is a fact sheet (label and value) that is drawn without that header.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from .evidence_text import visible_direction
from .report_markdown import MarkdownTable, inline_segments, markdown_blocks

FACT_HEADER = ("항목", "내용")
# WHY: an empty form field is written as a rule to fill in by hand; the PDF and DOCX formats draw the line.
BLANK = "\\_" * 24
_FORM = re.compile(r"<!-- rapid-blank-rows ([0-9,]+) -->")
DEFAULT_TITLE = "디지털 증거 분석 보고서"

_META = re.compile(r"<!-- rapid-report (\{.*\}) -->")
_IMAGE = re.compile(r"!\[(?P<alt>[^\]]*)\]\[(?P<name>img-\d+)\]")
_IMAGE_DATA = re.compile(r"\[(?P<name>img-\d+)\]: data:image/jpeg;base64,(?P<data>[A-Za-z0-9+/=]+)")
_HEADING = re.compile(r"(#{1,4}) (.*)")


@dataclass(frozen=True, slots=True)
class Heading:
    level: int
    text: str


@dataclass(frozen=True, slots=True)
class Paragraph:
    """``kind``: ``body``, ``hint`` (a remark to the examiner, grey) or ``code``."""

    text: str
    kind: str = "body"


@dataclass(frozen=True, slots=True)
class Bullet:
    text: str
    depth: int = 0


@dataclass(frozen=True, slots=True)
class Table:
    header: tuple[str, ...]
    rows: tuple[tuple[str, ...], ...]

    @property
    def is_facts(self) -> bool:
        return self.header == FACT_HEADER


@dataclass(frozen=True, slots=True)
class Image:
    alt: str
    jpeg: bytes
    width: int
    height: int


Block = Heading | Paragraph | Bullet | Table | Image


@dataclass(frozen=True, slots=True)
class ReportDocument:
    title: str
    case_number: str = ""
    report_id: str = ""
    blocks: tuple[Block, ...] = field(default=())


def meta_line(*, title: str, case_number: str, report_id: str) -> str:
    """The first line of a report file: header and footer data, invisible in rendered Markdown."""
    fields = {"title": title, "case_number": case_number, "report_id": report_id}
    payload = json.dumps({name: visible_direction(value) for name, value in fields.items()}, ensure_ascii=False)
    # WHY: the HTML specification ends a comment at ``--``, which a title taken from the case may hold.
    return f"<!-- rapid-report {payload.replace('--', '-' + chr(92) + 'u002d')} -->"


def image_line(alt: str, number: int) -> str:
    shown = re.sub(r"[^\w .,()-]", " ", alt)
    return f"![{shown}][img-{number}]"


def image_data_line(number: int, jpeg: bytes) -> str:
    return f"[img-{number}]: data:image/jpeg;base64,{base64.b64encode(jpeg).decode('ascii')}"


def plain_text(value: str) -> str:
    """The text of one inline Markdown run, line breaks included."""
    return "".join(text for _kind, text in inline_segments(value)).strip()


def read_report(markdown: str) -> ReportDocument:
    lines = list(markdown_blocks(markdown))
    meta: Mapping[str, object] = {}
    pictures: dict[str, bytes] = {}
    for line in lines:
        if isinstance(line, MarkdownTable):
            continue
        found = _META.fullmatch(line.strip())
        if found and not meta:
            meta = _load_meta(found[1])
        data = _IMAGE_DATA.fullmatch(line.strip())
        if data:
            pictures[data["name"]] = _decode(data["data"])
    blocks = _blocks(lines, pictures, standalone=not meta)
    title = str(meta.get("title") or "") or next(
        (plain_text(block.text) for block in blocks if isinstance(block, Heading) and block.level == 1), DEFAULT_TITLE
    )
    return ReportDocument(title, str(meta.get("case_number") or ""), str(meta.get("report_id") or ""), tuple(blocks))


def _blocks(lines: list[str | MarkdownTable], pictures: Mapping[str, bytes], *, standalone: bool) -> list[Block]:
    blocks: list[Block] = []
    fenced = False
    blank_rows: set[str] = set()
    for line in lines:
        if isinstance(line, MarkdownTable):
            rows = line.rows
            if line.header == FACT_HEADER:
                # WHY: older standalone form templates in the report format use the Markdown rule itself for an empty field.
                legacy = standalone and not blocks and not blank_rows and all(
                    label in {"사건번호", "사건명", "감정인", "분석관", "감정 기관", "소속 기관", "의뢰인", "작성일", "보고서 번호", "감정일", "감정인 서명"}
                    for label, _ in rows
                )
                rows = tuple(
                    (label, "" if value == BLANK and (str(i) in blank_rows or legacy) else value)
                    for i, (label, value) in enumerate(rows)
                )
            blocks.append(Table(line.header, rows))
            blank_rows.clear()
            continue
        text = line.strip()
        if not fenced and (form := _FORM.fullmatch(text)):
            blank_rows = set(form[1].split(","))
            continue
        if text.startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            blocks.append(Paragraph(line.rstrip(), "code"))
            continue
        if not text or _META.fullmatch(text) or _IMAGE_DATA.fullmatch(text):
            continue
        heading = _HEADING.fullmatch(text)
        picture = _IMAGE.fullmatch(text)
        if heading:
            blocks.append(Heading(len(heading[1]), heading[2].strip()))
        elif picture:
            size = _jpeg_size(pictures.get(picture["name"], b""))
            if size:
                blocks.append(Image(picture["alt"], pictures[picture["name"]], *size))
        elif text.startswith("- "):
            blocks.append(Bullet(text[2:].strip(), (len(line) - len(line.lstrip(" "))) // 2))
        elif text.startswith("> "):
            blocks.append(Paragraph(text[2:].strip(), "hint"))
        else:
            blocks.append(Paragraph(text))
    return blocks


def fitted_widths(natural: Sequence[float], total: float) -> list[float]:
    """Table columns within ``total``: those that fit their content keep it, the others share what is left."""
    widths = list(natural)
    pending = set(range(len(natural)))
    remaining = total
    while pending:
        share = remaining / len(pending)
        fitting = {column for column in pending if natural[column] <= share}
        if not fitting:
            for column in pending:
                widths[column] = share
            return widths
        remaining -= sum(natural[column] for column in fitting)
        pending -= fitting
    widths[-1] += remaining
    return widths


def _load_meta(text: str) -> Mapping[str, object]:
    try:
        payload = json.loads(text)
    except ValueError:
        return {}
    return payload if isinstance(payload, Mapping) else {}


def _decode(text: str) -> bytes:
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return b""


def _jpeg_size(data: bytes) -> tuple[int, int] | None:
    """Width and height from the frame header of a JPEG; ``None`` when there is none."""
    index = 2
    while data[:2] == b"\xff\xd8" and index + 9 <= len(data) and data[index] == 0xFF:
        marker, length = data[index + 1], int.from_bytes(data[index + 2 : index + 4], "big")
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            return int.from_bytes(data[index + 7 : index + 9], "big"), int.from_bytes(data[index + 5 : index + 7], "big")
        index += 2 + length
    return None
