"""Text of OOXML and OpenDocument files."""

from __future__ import annotations

import posixpath
import re
import zipfile
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from pathlib import Path
from typing import NamedTuple
from xml.etree import ElementTree as ET

from ...artifacts.windows.system_extras import is_secret_store_path
from .. import collection_index
from ..doc_text.inflate import ZIP_MEMBER_ERRORS
from ..safe_xml import safe_xml_fromstring
from .cell_formats import CellFormats, read_cell_formats
from .formats import (
    DOCUMENT_TEXT_MAX_CHARS,
    MAX_EXTRACT_TEXT_BYTES,
    MAX_ZIP_TEXT_MEMBER_BYTES,
    MAX_ZIP_TEXT_MEMBER_COUNT,
    MAX_ZIP_TEXT_TOTAL_BYTES,
    TextExtractionTooLarge,
)
from .redaction import redact_document_text


def _check_zip_member_limits(
    archive: zipfile.ZipFile,
    names: Sequence[str | zipfile.ZipInfo],
    *,
    max_member_bytes: int,
    max_total_bytes: int,
    max_member_count: int,
) -> int:
    if max_member_count > 0 and len(names) > max_member_count:
        raise TextExtractionTooLarge("archive contains too many text extraction members")
    total = 0
    for name in names:
        info = archive.getinfo(name) if isinstance(name, str) else name
        if max_member_bytes > 0 and info.file_size > max_member_bytes:
            raise TextExtractionTooLarge(f"archive member exceeds text extraction size limit: {info.filename}")
        total += info.file_size
        if max_total_bytes > 0 and total > max_total_bytes:
            raise TextExtractionTooLarge("archive expands beyond text extraction size limit")
    return total


OFFICE_SECRET_NOTICE = "비밀값이 있어 추적 삭제·셀 위치를 구분해 표시하지 않습니다(삭제된 텍스트 포함)"
OFFICE_UNMASKED_SECRET_NOTICE = (
    "비밀값으로 보이는 값이 있어 추적 삭제·셀 위치를 구분해 표시하지 않습니다(삭제된 텍스트 포함). 그 값이 가려지지 않았을 수 있습니다"
)
OFFICE_FLAT_TEXT_PARTS = {
    "docx": ("word/document.xml",),
    "pptx": ("ppt/slides/slide",),
    "xlsx": ("xl/sharedStrings.xml", "xl/worksheets/sheet"),
}


class _OfficeText(NamedTuple):
    """One Office document's labelled preview, its search text, and the other texts read for secrets."""

    preview: str
    search: str
    readings: list[str]


def _extract_office_open_xml_text(
    path: Path,
    kind: str,
    *,
    max_member_bytes: int = MAX_ZIP_TEXT_MEMBER_BYTES,
    max_total_bytes: int = MAX_ZIP_TEXT_TOTAL_BYTES,
    max_member_count: int = MAX_ZIP_TEXT_MEMBER_COUNT,
    include_layout: bool = False,
    preserve_cells: bool = False,
    warnings: list[str] | None = None,
) -> tuple[str, bool]:
    """``(text, masked)``: the preview with part, cell and revision labels (``include_layout``) or the search text.

    When the redactor finds a secret in any reading of the document, both are main's flat text instead (every
    XML text node space-joined, as the extraction before these labels), redacted the same way, and ``masked``
    says whether that redaction changed it, as it did there.
    """
    limits = {"max_member_bytes": max_member_bytes, "max_total_bytes": max_total_bytes, "max_member_count": max_member_count}
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        unreadable: dict[zipfile.ZipInfo, Exception] = {}
        flat = _office_flat_text(archive, kind, unreadable, **limits)
        try:
            office = _office_layout(
                archive, kind, unreadable, flat=flat, warnings=warnings, include_layout=include_layout, preserve_cells=preserve_cells, **limits,
            )
        except TextExtractionTooLarge:
            # An optional part can exceed the limit on its own. Enforce the original limits on the main parts.
            _office_layout(archive, kind, unreadable, include_layout=include_layout, main_parts_only=True, **limits)
            office = _OfficeText(flat, flat, [])
            if warnings is not None:
                warnings.append("읽기 한도를 넘어 일부만 표시함")
        if unreadable and not office.search and not flat:
            raise next(iter(unreadable.values()))
        side, side_words, side_flat = _side_text(archive, kind, unreadable, warnings, **limits)
        if unreadable and warnings is not None:
            warnings.append(f"읽지 못한 문서 부분 {len(unreadable)}개")
    if side:
        flat = f"{flat} {side_flat}".strip()
        office = _OfficeText(f"{office.preview}\n\n{side}".strip(), f"{office.search}\n\n{side_words}".strip(), [*office.readings, side_words])
    readings = (flat, *office.readings)
    if not is_secret_store_path(path) and any(_reveals_secret(path, text) for text in readings):
        # WHY: run boundaries split or glue secret evidence differently in each reading order, so a document
        # holding a secret in any of them is shown as the flat text, redacted exactly as before the labels.
        masked = redact_document_text(path, flat)
        if not include_layout:
            return masked, masked != flat
        # WHY: when only another reading order shows the secret, the flat redaction may leave that evidence visible.
        notice = OFFICE_SECRET_NOTICE if masked != flat else OFFICE_UNMASKED_SECRET_NOTICE
        return f"{notice}\n\n{masked}", masked != flat
    return (office.preview if include_layout else office.search), False


_SIDE_PARTS = {
    "docx": (
        (r"word/header[^/]*\.xml", "머리글"), (r"word/footer[^/]*\.xml", "바닥글"), (r"word/footnotes\.xml", "각주"),
        (r"word/endnotes\.xml", "미주"), (r"word/comments\.xml", "메모"),
    ),
    "pptx": ((r"ppt/notesSlides/[^/]+\.xml", "발표자 노트"), (r"ppt/comments/[^/]+\.xml", "메모")),
    "xlsx": ((r"xl/comments[^/]*\.xml|xl/comments/[^/]+\.xml|xl/threadedComments/[^/]+\.xml", "메모"), (r"xl/drawings/drawing[^/]*\.xml", "도형의 글자")),
}


_SIDE_PART_BYTES = 16 * 1024**2
_SIDE_TEXT_CHARS = 2_000_000
_SIDE_CUT_NOTE = "머리글, 각주, 메모가 아주 많아 앞부분만 읽었습니다."


def _side_text(
    archive: zipfile.ZipFile, kind: str, unreadable: dict[zipfile.ZipInfo, Exception], warnings: list[str] | None,
    *, max_member_bytes: int, max_total_bytes: int, max_member_count: int,
) -> tuple[str, str, str]:
    """What stands beside the body, as it is shown under Korean names and as it is searched: headers, notes and comments.

    WHY: evidence: such a part that cannot be read costs only itself; the body has been read by then. All of them share one
    limit, because a small file can hold parts that unpack to gigabytes."""
    shown: list[str] = []
    searched: list[str] = []
    flat: list[str] = []
    left, room = min(_SIDE_PART_BYTES, max_total_bytes or _SIDE_PART_BYTES), _SIDE_TEXT_CHARS
    cut = False
    members = sorted(archive.infolist(), key=lambda item: _part_order(item.filename))
    for pattern, label in _SIDE_PARTS[kind]:
        found: dict[str, tuple[str, str]] = {}
        for member in members:
            if not re.fullmatch(pattern, member.filename):
                continue
            size = member.file_size
            if size > left or room <= 0:
                cut = True
                continue
            left -= size
            try:
                _check_zip_member_limits(archive, [member], max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count)
                root = safe_xml_fromstring(archive.read(member))
            except collection_index.ChangedDuringCollectionError:
                raise
            except Exception as exc:
                unreadable[member] = exc.with_traceback(None)
                continue
            for preview, words, original in _side_lines(root, kind):
                if preview not in found and room > 0:
                    found[preview[:room]] = words[:room], original[:room]
                    room -= max(len(preview), len(words), len(original))
        if found:
            shown.append("\n".join((f"[{label}]", *found)))
            searched.append("\n".join(words for words, _ in found.values()))
            flat.append("\n".join(original for _, original in found.values()))
    if cut or room <= 0:
        shown.append(_SIDE_CUT_NOTE)
        if warnings is not None:
            warnings.append("읽기 한도를 넘어 일부만 표시함")
    return "\n\n".join(shown), "\n\n".join(searched), "\n\n".join(flat)


def _side_lines(root: ET.Element, kind: str) -> Iterator[tuple[str, str, str]]:
    """Preview, indexed text and original reading for redaction."""
    lines = _part_lines(root)
    if kind == "docx" and any(node.tag.rpartition("}")[2] in {"del", "delText", "moveFrom"} for node in root.iter()):
        revised = _docx_text(root)
        if revised.preview:
            yield revised.preview, revised.search, "\n".join(lines)
            return
    for line in lines:
        yield line, line, line


def _part_lines(root: ET.Element) -> list[str]:
    """The text of each paragraph or comment, in one pass: a hostile file nests them thousands deep."""
    lines: list[str] = []
    line: list[str] = []

    def end() -> None:
        if text := "".join(line).strip():
            lines.append(text)
        line.clear()

    stack: list[tuple[ET.Element, bool]] = [(root, False)]
    while stack:
        node, done = stack.pop()
        tag = node.tag.rsplit("}", 1)[-1] if isinstance(node.tag, str) else ""
        block = tag in ("p", "comment", "threadedComment", "cm")
        if block:
            end()
        if done:
            continue
        if tag in ("t", "delText", "text") and node.text:
            line.append(node.text)
        elif tag in ("tab", "br", "cr"):
            line.append(" ")
        if block:
            stack.append((node, True))
        stack.extend((child, False) for child in reversed(node))
    end()
    return lines


def _reveals_secret(path: Path, text: str) -> bool:
    """The redactor changes ``text`` or its whitespace-collapsed form."""
    return any(candidate and redact_document_text(path, candidate) != candidate for candidate in (text, " ".join(text.split())))


def _office_xml(
    archive: zipfile.ZipFile, info: zipfile.ZipInfo, unreadable: dict[zipfile.ZipInfo, Exception],
) -> ET.Element | None:
    if info in unreadable:
        return None
    try:
        return safe_xml_fromstring(archive.read(info))
    except collection_index.ChangedDuringCollectionError:
        raise
    except (*ZIP_MEMBER_ERRORS, ET.ParseError, LookupError) as exc:
        unreadable[info] = exc.with_traceback(None)
        return None


def _office_flat_text(
    archive: zipfile.ZipFile, kind: str, unreadable: dict[zipfile.ZipInfo, Exception], *,
    max_member_bytes: int, max_total_bytes: int, max_member_count: int,
) -> str:
    """Every non-blank XML text node of readable document parts in archive order."""
    names = [info for info in archive.infolist() if info.filename.endswith(".xml") and info.filename.startswith(OFFICE_FLAT_TEXT_PARTS[kind])]
    _check_zip_member_limits(
        archive, names, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
    )
    return " ".join(
        text for info in names if (root := _office_xml(archive, info, unreadable)) is not None
        for text in _xml_text(root)
    )


def part_of(folder: str, target: str) -> str:
    """The part of an Office file that a relationship of a part in ``folder`` names."""
    return posixpath.normpath(target.lstrip("/") if target.startswith("/") else posixpath.join(folder, target))


def pptx_slide_parts(
    archive: zipfile.ZipFile, members: set[str], *, max_member_bytes: int, max_total_bytes: int = 0, max_member_count: int = 0,
) -> tuple[list[str], list[str]]:
    """Slides in presentation order, then other surviving slide parts in file number order."""
    index, relations = "ppt/presentation.xml", "ppt/_rels/presentation.xml.rels"
    listed: dict[str, None] = {}
    if {index, relations} <= members:
        try:
            _check_zip_member_limits(
                archive, [index, relations], max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
            )
            targets = {
                rel.get("Id"): part_of("ppt", target)
                for rel in safe_xml_fromstring(archive.read(relations)).iterfind("{*}Relationship")
                if rel.get("TargetMode") != "External" and (target := rel.get("Target"))
                and (not rel.get("Type") or rel.get("Type", "").endswith("/slide"))
            }
            for slide in safe_xml_fromstring(archive.read(index)).iterfind("./{*}sldIdLst/{*}sldId"):
                ref = next((value for key, value in slide.attrib.items() if key.endswith("}id")), "")
                if (part := targets.get(ref)) and part in members:
                    listed[part] = None
        except collection_index.ChangedDuringCollectionError:
            raise
        except (*ZIP_MEMBER_ERRORS, ET.ParseError, LookupError):
            pass
    other = sorted(
        (name for name in members if name not in listed and re.fullmatch(r"ppt/slides/slide[^/]*\.xml", name)), key=_part_order,
    )
    return list(listed), other


def worksheet_entries(archive: zipfile.ZipFile, names: Iterable[str]) -> dict[str, list[zipfile.ZipInfo]]:
    """Opening a ZIP by name alone silently chooses the last of any duplicate entries."""
    parts: dict[str, list[zipfile.ZipInfo]] = {name: [] for name in names}
    for info in archive.infolist():
        if info.filename in parts:
            parts[info.filename].append(info)
    return parts


def _office_layout(
    archive: zipfile.ZipFile,
    kind: str,
    unreadable: dict[zipfile.ZipInfo, Exception],
    *,
    include_layout: bool,
    max_member_bytes: int,
    max_total_bytes: int,
    max_member_count: int,
    flat: str = "",
    warnings: list[str] | None = None,
    main_parts_only: bool = False,
    preserve_cells: bool = False,
) -> _OfficeText:
    """The labelled preview and search text. ``main_parts_only`` reads, once each and labelled by part name, only
    the worksheets both main's flat extraction and the layout read, without the workbook index, so it charges the
    preview's expansion guard no more than the intact layout does."""
    members = set(archive.namelist())
    if kind == "xlsx" and main_parts_only:
        sheets = [(name, name) for name in sorted(members, key=_part_order) if re.fullmatch(r"xl/worksheets/sheet[^/]*\.xml", name)]
    elif kind == "xlsx":
        sheets = _xlsx_sheet_parts(
            archive, members, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
        )
    elif kind == "pptx" and not main_parts_only:
        listed, extra = pptx_slide_parts(
            archive, members, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
        )
        sheets = [(name, name) for name in listed]
        sheets.extend(("목록에 없는 슬라이드" if listed else name, name) for name in extra)
    else:
        part_pattern = r"word/document\.xml" if kind == "docx" else r"ppt/slides/slide[^/]*\.xml"
        sheets = [(name, name) for name in sorted(members, key=_part_order) if re.fullmatch(part_pattern, name)]
    # WHY: like main's extraction, the count and total limits cover the ZIP text parts; the workbook index is checked alone.
    if kind == "xlsx" and not main_parts_only:
        entries = worksheet_entries(archive, (name for _, name in sheets))
        parts = [(label, info) for label, name in sheets for info in entries[name]]
        if len(parts) > len(sheets) and warnings is not None:
            warnings.append("시트 파일 이름 중복: 어느 내용이 최신인지 알 수 없음")
    else:
        parts = [(label, archive.getinfo(name)) for label, name in sheets]
    names = [info for _, info in parts]
    has_shared = kind == "xlsx" and XLSX_SHARED_STRINGS in members
    if has_shared:
        names.append(archive.getinfo(XLSX_SHARED_STRINGS))
    part_bytes = _check_zip_member_limits(
        archive, names, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
    )
    if kind == "docx":
        root = _office_xml(archive, archive.getinfo(sheets[0][1]), unreadable) if sheets else None
        return _docx_text(root) if root is not None else _OfficeText("", "", [])
    shared: list[tuple[str, ...]] = []
    phonetics: list[str] = []
    if has_shared and (strings := _office_xml(archive, archive.getinfo(XLSX_SHARED_STRINGS), unreadable)) is not None:
        shared = [_xlsx_nodes(item) for item in strings.findall("{*}si")]
        phonetics.extend(_xlsx_phonetics(strings))
    formats = read_cell_formats(archive, members) if kind == "xlsx" else CellFormats()
    used_shared: set[int] = set()
    sections: list[str] = []
    layouts: list[str] = []
    display: list[str] | None = []
    alone: list[str] = []
    nodes: list[str] = []
    remaining = display_budget = max_total_bytes or MAX_EXTRACT_TEXT_BYTES
    # WHY: both the case DB and direct extraction feed the shorter search index. Reserve
    # space for later values before expanding shared strings, even when the ZIP limit is higher.
    repeat_room = min(remaining, DOCUMENT_TEXT_MAX_CHARS) - part_bytes
    extra_read = False
    for label, info in parts:
        name = info.filename
        root = _office_xml(archive, info, unreadable)
        if root is None:
            continue
        extra_read |= not name.startswith(OFFICE_FLAT_TEXT_PARTS[kind])
        if kind == "pptx":
            paragraphs = [[run.text for run in _office_runs(paragraph)] for paragraph in root.iterfind(".//{*}p")]
            body = "\n".join(text for runs in paragraphs if (text := "".join(runs)).strip())
            if body:
                sections.append(body)
                title = name.rsplit("/", 1)[-1]
                layouts.append(f"{title}\n{body}" if label == name else f"{title} ({label})\n{body}")
            nodes.extend(run for runs in paragraphs for run in runs)
            continue
        heading = name if label == name else f"{label} ({name})"
        if not main_parts_only and len(entries[name]) > 1:
            heading += " (시트 파일 이름 중복)"
        # WHY: search text carries no headings, so charging them would make the guard depend on the ZIP part order.
        charge = len(heading) + 2 if include_layout else 0
        rows, sheet_budget = _xlsx_rows(
            root, shared, used_shared, formats, max_chars=remaining - charge, include_layout=include_layout, warnings=warnings
        )
        phonetics.extend(_xlsx_phonetics(root))
        cells = [cell for row in rows for cell in row]
        values, as_shown, repeat_room = _xlsx_search_values(rows, repeat_room, preserve_cells=preserve_cells)
        if cells if include_layout else values:
            remaining = sheet_budget
        if values:
            sections.append(" ".join(values))
        if as_shown:
            sections.append("\n".join(as_shown))
        if cells and include_layout:
            lines = ("\t".join(f"{cell.address}: {_with_shown(cell)}" if cell.address else _with_shown(cell) for cell in row) for row in rows)
            layouts.append("\n".join([heading, *lines]))
        if display is not None and cells:
            display_budget -= sum(len(cell.value) + 1 for cell in cells)
            # WHY: the display order repeats every shared-string reference of the evidence, which the search
            # text's byte budget does not bound; past that budget it is not read for secrets.
            display = [*display, " ".join(cell.value.strip() for cell in cells)] if display_budget >= 0 else None
        alone.extend(cell.value.strip() for cell in cells if not cell.repeated)
        nodes.extend(node for cell in cells if not cell.repeated for node in cell.nodes)
    # WHY: Unreferenced shared strings can retain evidence of earlier edits or text
    # from unreadable sheets, so keep them searchable after the sheet contents.
    unused = [(text, runs) for index, runs in enumerate(shared) if index not in used_shared and (text := "".join(runs).strip())]
    tails: list[str] = []
    if unused:
        tails.append(" ".join(text for text, _ in unused))
        layouts.append("\n".join([f"{XLSX_SHARED_STRINGS} (셀이 참조하지 않는 공유 문자열)", *(text for text, _ in unused)]))
        alone.extend(text for text, _ in unused)
        nodes.extend(run for _, runs in unused for run in runs)
    if phonetics:
        tails.append(" ".join(phonetics))
        layouts.append("\n".join(["발음 주석 (셀 값 아님)", *phonetics]))
        alone.extend(phonetics)
    search = "\n\n".join([*sections, *tails])
    readings = [search, "\n\n".join(alone), "\n\n".join(nodes)]
    if display is not None:
        displayed = "\n\n".join([*display, *tails])
        if displayed != search:
            readings.append(displayed)
    preview = "\n\n".join(layouts) if layouts else search
    # Keep the plain preview when only the original flat parts survived a damaged workbook.
    if kind == "xlsx" and unreadable and not extra_read and all(not info.filename.startswith(OFFICE_FLAT_TEXT_PARTS[kind]) for info in unreadable):
        preview = flat
    return _OfficeText(preview, search, readings)


class _OfficeRun(NamedTuple):
    text: str
    revision: str
    group: int | None
    """Search-text deletion span within the paragraph (a ``w:del`` element or a stray ``w:delText``); ``None``: live text."""


def _office_runs(node: ET.Element, revision: str = "") -> list[_OfficeRun]:
    """The paragraph's text runs in source order, without inventing spaces between formatting changes."""
    runs: list[_OfficeRun] = []
    groups = [revision] if revision else []
    stack: list[tuple[ET.Element, int | None]] = [(child, 0 if revision else None) for child in reversed(node)]
    while stack:
        child, group = stack.pop()
        tag = child.tag.rsplit("}", 1)[-1]
        if tag == "p":
            continue  # WHY: A nested paragraph supplies its own evidence text, not its anchor's.
        if group is None and tag in {"del", "delText", "moveFrom"}:
            # WHY: Keep deleted evidence separate for search, without splitting its formatting runs.
            group = len(groups)
            groups.append("이동 전" if tag == "moveFrom" else "추적 삭제")
        stack.extend((item, group) for item in reversed(child))
        match tag:
            case "t" | "delText":
                text = child.text or ""
            case "tab":
                text = "\t"
            case "br" | "cr":
                text = "\n"
            case _:
                continue
        if text:
            runs.append(_OfficeRun(text, groups[group] if group is not None else "", group))
    return runs


def docx_deleted_row(row: ET.Element) -> bool:
    return row.find("./{*}trPr/{*}del") is not None


def _docx_paragraphs(root: ET.Element) -> Iterator[list[_OfficeRun]]:
    """A row can be deleted in its properties while its cells still contain ordinary text runs."""
    stack = [(root, "")]
    while stack:
        node, revision = stack.pop()
        name = node.tag.rpartition("}")[2]
        if name == "p":
            yield _office_runs(node, revision)
        elif not revision:
            if name == "del" or (name == "tr" and docx_deleted_row(node)):
                revision = "추적 삭제"
            elif name == "moveFrom":
                revision = "이동 전"
        stack.extend((child, revision) for child in reversed(node))


def _docx_text(root: ET.Element) -> _OfficeText:
    """``word/document.xml``: preview with deletions labelled in place; search text with the live text, then
    each tracked deletion and field code as its own span."""
    paragraphs = list(_docx_paragraphs(root))
    deletions: dict[tuple[int, int], list[str]] = {}
    for number, paragraph in enumerate(paragraphs):
        for run in paragraph:
            if run.group is not None:
                deletions.setdefault((number, run.group), []).append(run.text)
    instructions = list(_docx_field_instructions(root))
    source = "\n".join(text for paragraph in paragraphs if (text := "".join(run.text for run in paragraph)).strip())
    body = "\n".join(
        text for paragraph in paragraphs if (text := "".join(run.text for run in paragraph if run.group is None)).strip()
    )
    deleted = [text for pieces in deletions.values() if (text := "".join(pieces)).strip()]
    search = "\n\n".join([*([body] if body else []), *deleted, *instructions])
    readings = [source, search, "\n\n".join([*(run.text for paragraph in paragraphs for run in paragraph), *instructions])]
    if not deleted:
        return _OfficeText(body, search, readings)
    lines: list[str] = []
    for paragraph in paragraphs:
        pieces: list[str] = []
        revision = ""
        for run in paragraph:
            if run.revision != revision:
                if revision:
                    pieces.append("]")
                revision = run.revision
                if revision:
                    pieces.append(f"[{revision}: ")
            pieces.append(run.text)
        if revision:
            pieces.append("]")
        if (line := "".join(pieces)).strip():
            lines.append(line)
    return _OfficeText("\n".join(lines), search, readings)


def _docx_field_instructions(root: ET.Element) -> Iterator[str]:
    """Read field codes for search only; join formatting runs within one instruction."""
    parts: list[str] = []
    previous = ""
    for node in root.iter():
        tag = node.tag.rsplit("}", 1)[-1]
        instruction = tag in {"instrText", "delInstrText"}
        # WHY: active and tracked-deleted field codes are separate evidence spans.
        if parts and (tag in {"fldChar", "del", "p", "t", "delText", "tab", "br", "cr"} or (instruction and tag != previous)):
            yield "".join(parts)
            parts.clear()
        if instruction and node.text:
            parts.append(node.text)
            previous = tag
    if parts:
        yield "".join(parts)


def _xlsx_nodes(node: ET.Element | None) -> tuple[str, ...]:
    """Base or formatted cell text, one string per text run; phonetic runs are annotations, not the value."""
    if node is None:
        return ("",)
    pieces: list[str] = []
    for child in node:
        match child.tag.rsplit("}", 1)[-1]:
            case "t":
                pieces.append(child.text or "")
            case "r":
                pieces.append(child.findtext("{*}t") or "")
    return tuple(pieces) or ("",)


def _xlsx_phonetics(node: ET.Element) -> list[str]:
    return [text for item in node.iterfind(".//{*}rPh/{*}t") if (text := (item.text or "").strip())]


class _XlsxCell(NamedTuple):
    address: str | None
    value: str
    nodes: tuple[str, ...]
    """The value, one string per text run."""
    cached_formula: str
    """The formula of a cell that also has a cached value (search text only)."""
    repeated: bool
    """A shared string an earlier cell already referenced."""
    shared_index: int | None
    shown: str = ""
    """What the program shows for a stored number: a day, a time or an amount; empty when it shows the number itself."""


def _with_shown(cell: _XlsxCell) -> str:
    return f"{cell.shown} [{cell.value}]" if cell.shown else cell.value


def _xlsx_distinct_rows(rows: list[list[_XlsxCell]]) -> Iterator[list[_XlsxCell]]:
    """Compact consecutive identical rows made entirely of shared strings."""
    previous: tuple[int, ...] = ()
    for row in rows:
        refs = tuple(cell.shared_index for cell in row if cell.shared_index is not None and not cell.cached_formula)
        if len(refs) == len(row) and refs == previous:
            continue
        previous = refs if len(refs) == len(row) else ()
        yield row


def _xlsx_search_values(
    rows: list[list[_XlsxCell]], room: int, *, preserve_cells: bool,
) -> tuple[list[str], list[str], int]:
    """Keep later values searchable when a long shared string would fill the index by itself."""
    values: list[str] = []
    as_shown: list[str] = []
    rows = list(_xlsx_distinct_rows(rows))
    repeats = Counter(cell.shared_index for row in rows for cell in row if cell.repeated)
    sheet_room = room
    for row in rows:
        seen: set[int] = set()
        shown: list[str] = []
        formatted = any(cell.shown for cell in row)
        for cell in row:
            if cell.cached_formula:
                values.append(cell.cached_formula)
            compact = not preserve_cells and cell.shared_index in seen
            if not preserve_cells and cell.shared_index is not None:
                seen.add(cell.shared_index)
            value = cell.value
            if cell.repeated:
                cost = (len(value) + 1) * (int(not compact) + int(formatted))
                if cost > room or cost * repeats[cell.shared_index] > sheet_room:
                    # A gap must not make the values on its two sides look adjacent.
                    value = "…"
                else:
                    room -= cost
            if not compact:
                values.append(value.strip())
            if formatted:
                shown.append((cell.shown or value).strip())
        if shown:
            as_shown.append(" ".join(shown))
    return values, as_shown, room


def shared_string_index(value: str) -> int | None:
    value = value.strip()
    return int(value) if re.fullmatch(r"[0-9]{1,12}", value) else None


def _xlsx_rows(
    sheet: ET.Element, shared: list[tuple[str, ...]], used_shared: set[int], formats: CellFormats, *, max_chars: int, include_layout: bool,
    warnings: list[str] | None,
) -> tuple[list[list[_XlsxCell]], int]:
    """``(rows of cells with a value, remaining budget)``; the budget is charged for the text ``include_layout`` renders."""
    rows: list[list[_XlsxCell]] = []
    for row in sheet.iterfind("./{*}sheetData/{*}row"):
        cells: list[_XlsxCell] = []
        for cell in row.findall("{*}c"):
            value = cell.findtext("{*}v") or ""
            nodes: tuple[str, ...] = (value,)
            repeated = False
            index = None
            shown = ""
            match cell.get("t"):
                case "s" if value.strip():
                    index = shared_string_index(value)
                    if index is None or index >= len(shared):
                        note = "참조한 공유 문자열을 읽지 못한 셀은 …로 표시함"
                        if warnings is not None and note not in warnings:
                            warnings.append(note)
                        index, value, nodes = None, "…", ("…",)
                    else:
                        repeated = index in used_shared
                        used_shared.add(index)
                        nodes = shared[index]
                        value = "".join(nodes)
                case "inlineStr":
                    nodes = _xlsx_nodes(cell.find("{*}is"))
                    value = "".join(nodes)
                case None | "n":
                    shown = formats.shown(value, cell.get("s"))
            formula = cell.findtext("{*}f") or ""
            cached_formula = formula.strip() if value else ""
            if not value and formula:
                value, nodes = f"={formula}", (formula,)
            if not value:
                continue
            address = cell.get("r")
            max_chars -= len(shown) + 3 if shown else 0
            if include_layout:
                max_chars -= len(value) + (len(address) + 2 if address else 0) + 1
            else:
                # WHY: Repeated shared strings can crowd unique evidence out of bounded search text.
                max_chars -= (0 if repeated else len(value) + 1) + (len(cached_formula) + 1 if cached_formula else 0)
            if max_chars < 0:
                raise TextExtractionTooLarge("spreadsheet text exceeds extraction size limit")
            cells.append(_XlsxCell(address, value, nodes, cached_formula, repeated, index, shown))
        if cells:
            rows.append(cells)
    return rows, max_chars


XLSX_SHARED_STRINGS = "xl/sharedStrings.xml"
XLSX_WORKBOOK = "xl/workbook.xml"
XLSX_WORKBOOK_RELS = "xl/_rels/workbook.xml.rels"
XLSX_INDEX_PARTS = (XLSX_WORKBOOK, XLSX_WORKBOOK_RELS)


def _part_order(name: str) -> tuple[int, str]:
    """``sheet2.xml`` before ``sheet10.xml``."""
    match = re.search(r"([0-9]{1,12})\.xml$", name)
    return (int(match[1]) if match else 0, name)


def _xlsx_sheet_parts(
    archive: zipfile.ZipFile,
    members: set[str],
    *,
    max_member_bytes: int,
    max_total_bytes: int,
    max_member_count: int,
) -> list[tuple[str, str]]:
    """``(sheet name, part)`` in workbook order, resolved through ``workbook.xml.rels``.

    OOXML worksheet part names are arbitrary (Excel writes ``sheetN.xml``, other producers do
    not). Worksheet parts the workbook does not list follow, labelled by part name.
    """
    sheets: list[tuple[str, str]] = []
    if XLSX_WORKBOOK in members and XLSX_WORKBOOK_RELS in members:
        try:
            _check_zip_member_limits(
                archive,
                list(XLSX_INDEX_PARTS),
                max_member_bytes=max_member_bytes,
                max_total_bytes=max_total_bytes,
                max_member_count=max_member_count,
            )
            sheets = _xlsx_listed_sheets(archive, members)
        except collection_index.ChangedDuringCollectionError:
            raise
        except Exception:
            # WHY: a workbook index damaged in recovered evidence in any way, its size limit included, loses only
            # sheet names and order; worksheets follow by part name.
            sheets = []
    listed = {part for _, part in sheets}
    extra = sorted(
        (name for name in members if re.fullmatch(r"xl/worksheets/[^/]+\.xml", name) and name not in listed),
        key=_part_order,
    )
    return [*sheets, *((name, name) for name in extra)]


def _xlsx_listed_sheets(archive: zipfile.ZipFile, members: set[str]) -> list[tuple[str, str]]:
    """``(sheet name, part)`` for each workbook sheet whose relationship names a part in the archive."""
    targets: dict[str, str] = {}
    for rel in safe_xml_fromstring(archive.read(XLSX_WORKBOOK_RELS)).iterfind("{*}Relationship"):
        target = rel.get("Target") or ""
        if rel.get("TargetMode") == "External" or not (rel.get("Type") or "").endswith("/worksheet") or not target:
            continue
        # WHY: The workbook format resolves relative worksheet targets from xl/ and absolute ones from the ZIP root.
        targets[rel.get("Id") or ""] = part_of("xl", target)
    sheets: list[tuple[str, str]] = []
    listed: set[str] = set()
    for sheet in safe_xml_fromstring(archive.read(XLSX_WORKBOOK)).iterfind("./{*}sheets/{*}sheet"):
        rel_id = next((value for key, value in sheet.attrib.items() if key.startswith("{") and key.endswith("}id")), "")
        part = targets.get(rel_id, "")
        if part in members and part not in listed:
            sheets.append((sheet.get("name") or part, part))
            listed.add(part)
    return sheets


def _extract_open_document_text(
    path: Path,
    *,
    max_member_bytes: int = MAX_ZIP_TEXT_MEMBER_BYTES,
    max_total_bytes: int = MAX_ZIP_TEXT_TOTAL_BYTES,
    max_member_count: int = MAX_ZIP_TEXT_MEMBER_COUNT,
) -> str:
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        if "content.xml" not in archive.namelist():
            return ""
        _check_zip_member_limits(
            archive,
            ["content.xml"],
            max_member_bytes=max_member_bytes,
            max_total_bytes=max_total_bytes,
            max_member_count=max_member_count,
        )
        with archive.open("content.xml") as handle:
            root = safe_xml_fromstring(handle.read())
        return " ".join("".join(_open_document_runs(root)).split())


def _open_document_runs(root: ET.Element) -> Iterator[str]:
    """Preserve inline text and tails in document order without recursing through nested spans."""
    stack: list[tuple[ET.Element | str, bool]] = [(root, False)]
    while stack:
        node, inline = stack.pop()
        if isinstance(node, str):
            yield node
            continue
        tag = node.tag.rpartition("}")[2]
        if node.tail:
            stack.append((node.tail, inline))
        if not inline or tag in {"p", "h", "annotation", "note", "table"}:
            yield " "
            stack.append((" ", False))
        if tag in {"s", "tab", "line-break"}:
            yield " "
        if node.text:
            yield node.text
        if len(node):
            child_inline = inline or tag in {"p", "h"}
            stack.extend((child, child_inline) for child in reversed(node))


def _xml_text(root: ET.Element) -> Iterator[str]:
    for node in root.iter():
        if node.text and node.text.strip():
            yield node.text.strip()
