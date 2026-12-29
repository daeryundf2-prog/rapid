"""Text of OOXML and OpenDocument files."""

from __future__ import annotations

import posixpath
import re
import zipfile
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import NamedTuple
from xml.etree import ElementTree as ET

from ...artifacts.windows.system_extras import is_secret_store_path
from .. import collection_index
from ..doc_text.inflate import ZIP_MEMBER_ERRORS
from ..safe_xml import safe_xml_fromstring
from .formats import (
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
) -> None:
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


OFFICE_SECRET_NOTICE = "비밀값이 있어 추적 삭제·셀 위치를 구분해 표시하지 않습니다(삭제된 텍스트 포함)"
OFFICE_UNMASKED_SECRET_NOTICE = (
    "비밀값으로 보이는 값이 있어 추적 삭제·셀 위치를 구분해 표시하지 않습니다(삭제된 텍스트 포함). 그 값이 가려지지 않았을 수 있습니다"
)
# WHY: carved or partly recovered Office evidence often holds a ZIP member that only the labelled layout reads (the
# XLSX workbook index, a worksheet part without the ``sheet`` prefix) and that cannot be read in some way: malformed
# or DTD XML, an unknown encoding, a bad CRC or compressed stream, an unsupported compression method, an encryption
# flag, or a damaged central directory that overstates its size or adds members past the count limit. The parts of a
# workbook are read one by one and those that cannot be are named; where the layout as a whole fails, the document keeps
# main's flat text. The extraction still fails on what the parts main reads cause by themselves (their size limits, the
# preview's expansion guard; for DOCX and PPTX any damage in them) and on a file changing during collection.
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


class _WorkbookParts:
    """The parts of a workbook, every copy of a repeated name, and what of them could not be read."""

    def __init__(self, archive: zipfile.ZipFile) -> None:
        self.archive = archive
        self._copies: dict[str, dict[tuple[int, int], zipfile.ZipInfo]] = {}
        for info in archive.infolist():
            # WHY: a repeated part with the same bytes is no conflict in the evidence.
            self._copies.setdefault(info.filename, {})[info.CRC, info.file_size] = info
        self.unreadable: dict[int, str] = {}
        """Name of each unreadable part, by its place in the archive."""
        self.invalid_cells = 0
        self.cell_warnings: list[str] = []
        self.warnings = [
            f"중복 부품 {len(self._copies[name])}개, 원본 미확정: {name}" for name in sorted(self._copies)
            if len(self._copies[name]) > 1 and (name in (*XLSX_INDEX_PARTS, XLSX_SHARED_STRINGS) or re.fullmatch(r"xl/worksheets/[^/]+\.xml", name))
        ]

    def copies(self, name: str) -> list[zipfile.ZipInfo]:
        """The different members named ``name`` in archive order; ZIP readers show the last one."""
        return list(self._copies[name].values())

    def read(self, part: zipfile.ZipInfo) -> ET.Element | None:
        if part.header_offset in self.unreadable:
            return None
        try:
            return safe_xml_fromstring(self.archive.read(part))
        except (collection_index.ChangedDuringCollectionError, TextExtractionTooLarge):
            raise
        except Exception:
            self.unreadable[part.header_offset] = part.filename
            self.warnings.append(f"부품 미판독: {part.filename}")
            return None

    def issues(self) -> list[str]:
        """At most ten lines; the last one counts those left out."""
        found = [f"공유 문자열 미판독 셀 {self.invalid_cells}개", *self.cell_warnings] if self.invalid_cells else []
        found = [*self.warnings, *found]
        return found if len(found) <= 10 else [*found[:9], f"그 밖에 {len(found) - 9}건"]


def _extract_office_open_xml_text(
    path: Path,
    kind: str,
    *,
    max_member_bytes: int = MAX_ZIP_TEXT_MEMBER_BYTES,
    max_total_bytes: int = MAX_ZIP_TEXT_TOTAL_BYTES,
    max_member_count: int = MAX_ZIP_TEXT_MEMBER_COUNT,
    include_layout: bool = False,
    warnings: list[str] | None = None,
) -> tuple[str, bool]:
    """``(text, masked)``: the preview with part, cell and revision labels (``include_layout``) or the search text.

    When the redactor finds a secret in any reading of the document, both are main's flat text instead (every
    XML text node space-joined, as the extraction before these labels), redacted the same way, and ``masked``
    says whether that redaction changed it, as it did there.
    """
    limits = {"max_member_bytes": max_member_bytes, "max_total_bytes": max_total_bytes, "max_member_count": max_member_count}
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        book = _WorkbookParts(archive) if kind == "xlsx" else None
        flat = _office_flat_text(archive, kind, book, **limits)
        try:
            office: _OfficeText | None = _office_layout(archive, kind, book, include_layout=include_layout, warnings=warnings, **limits)
        except collection_index.ChangedDuringCollectionError:
            raise
        except Exception:
            office = None
        if office is None:
            # WHY: rerunning the layout over the ZIP parts main reads raises only what those parts cause by themselves;
            # it runs after the handler so the failed layout's parsed parts are freed first.
            main = _office_layout(archive, kind, book, include_layout=include_layout, main_parts_only=True, **limits)
            if warnings is not None:
                warnings.append("일부 부품을 읽을 수 없어 기본 부품만 추출함")
            office = main if main and kind != "xlsx" else _OfficeText(flat, flat, [])
        if book and (found := book.issues()):
            issues = [redact_document_text(path, item[:500]) for item in found]
            if warnings is not None:
                warnings.extend(issues)
            if include_layout:
                office = office._replace(preview="\n".join([*filter(None, [office.preview]), *issues]))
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


def _reveals_secret(path: Path, text: str) -> bool:
    """The redactor changes ``text`` or its whitespace-collapsed form."""
    return any(candidate and redact_document_text(path, candidate) != candidate for candidate in (text, " ".join(text.split())))


def _office_flat_text(archive: zipfile.ZipFile, kind: str, book: _WorkbookParts | None, *, max_member_bytes: int, max_total_bytes: int, max_member_count: int) -> str:
    """Every non-blank XML text node of the document parts, stripped and space-joined in archive order."""
    names = [part for part in archive.infolist() if part.filename.endswith(".xml") and part.filename.startswith(OFFICE_FLAT_TEXT_PARTS[kind])]
    _check_zip_member_limits(
        archive, names, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
    )
    if book:
        return " ".join(
            value.strip() for part in names if (root := book.read(part)) is not None
            for value in root.itertext() if value.strip()
        )
    return " ".join(text for part in names for text in _extract_xml_text(archive.read(part.filename)))


def _office_layout(
    archive: zipfile.ZipFile,
    kind: str,
    book: _WorkbookParts | None,
    *,
    include_layout: bool,
    max_member_bytes: int,
    max_total_bytes: int,
    max_member_count: int,
    main_parts_only: bool = False,
    warnings: list[str] | None = None,
) -> _OfficeText | None:
    """The labelled preview and search text. ``main_parts_only`` reads, once each and labelled by part name, only
    the worksheets both main's flat extraction and the layout read, without the workbook index, so it charges the
    preview's expansion guard no more than the intact layout does."""
    members = set(archive.namelist())
    if kind == "xlsx" and main_parts_only:
        sheets = [(name, name) for name in sorted(members, key=_part_order) if re.fullmatch(r"xl/worksheets/sheet[^/]*\.xml", name)]
    elif book:
        sheets = _xlsx_sheet_parts(
            book, members, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
        )
    else:
        part_pattern = r"word/document\.xml" if kind == "docx" else r"ppt/slides/slide[^/]*\.xml"
        sheets = [(name, name) for name in sorted(members, key=_part_order) if re.fullmatch(part_pattern, name)]
    presentation = "ppt/presentation.xml"
    relationships = "ppt/_rels/presentation.xml.rels"
    if kind == "pptx" and not main_parts_only and {presentation, relationships} <= members:
        _check_zip_member_limits(archive, [presentation, relationships], max_member_bytes=max_member_bytes,
                                 max_total_bytes=max_total_bytes, max_member_count=max_member_count)
        listed = _linked_parts(archive, presentation, "slide", safe_xml_fromstring(archive.read(presentation)), members, warnings)
        seen = set(listed)
        extras = [name for _, name in sheets if name not in seen]
        if extras and warnings is not None:
            warnings.append(f"목록에서 순서를 확인하지 못한 슬라이드 {len(extras)}개를 뒤에 실음")
        sheets = [(name, name) for name in listed + extras]
    # WHY: like main's extraction, the count and total limits cover the ZIP text parts; the workbook index is checked alone.
    names: list[str | zipfile.ZipInfo] = [part for _, part in sheets]
    if book:
        if XLSX_SHARED_STRINGS in members:
            names.append(XLSX_SHARED_STRINGS)
        names = [copy for name in names for copy in book.copies(str(name))]
    _check_zip_member_limits(
        archive, names, max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes, max_member_count=max_member_count,
    )
    if kind == "docx":
        if not sheets:
            return _OfficeText("", "", [])
        source = sheets[0][1]
        root = safe_xml_fromstring(archive.read(source))
        body = _docx_text(root)
        rels = "word/_rels/document.xml.rels"
        margins = {"header": "머리글", "footer": "바닥글"}
        margins = {margin: label for margin, label in margins.items() if root.find(f".//{{*}}sectPr/{{*}}{margin}Reference") is not None}
        if main_parts_only or rels not in members or not margins:
            return body
        _check_zip_member_limits(archive, [rels], max_member_bytes=max_member_bytes, max_total_bytes=max_total_bytes,
                                 max_member_count=max_member_count)
        parts = {name: label for margin, label in margins.items() for name in _linked_parts(archive, source, margin, root, members, warnings)}
        _check_zip_member_limits(archive, [source, *parts], max_member_bytes=max_member_bytes,
                                 max_total_bytes=max_total_bytes, max_member_count=max_member_count)
        previews, searches, readings = [body.preview], [body.search], list(body.readings)
        for name, label in parts.items():
            try:
                margin_text = _docx_text(safe_xml_fromstring(archive.read(name)))
            except collection_index.ChangedDuringCollectionError:
                raise
            except (*ZIP_MEMBER_ERRORS, ET.ParseError, LookupError) as exc:
                if warnings is not None:
                    warnings.append(f"{name}: {type(exc).__name__}")
                continue
            if margin_text.preview:
                previews.append(f"{label} ({name})\n{margin_text.preview}")
            searches.append(margin_text.search)
            readings.extend(margin_text.readings)
        return _OfficeText("\n\n".join(filter(None, previews)), "\n\n".join(filter(None, searches)), readings)
    shared: list[tuple[str, ...]] = []
    phonetics: list[str] = []
    replaced: list[tuple[str, ...]] = []
    if book and XLSX_SHARED_STRINGS in members:
        for copy in book.copies(XLSX_SHARED_STRINGS):
            if (strings := book.read(copy)) is not None:
                replaced.extend(shared)
                shared = [_xlsx_nodes(item) for item in strings.findall("{*}si")]
                phonetics.extend(_xlsx_phonetics(strings))
    used_shared: set[int] = set()
    sections: list[str] = []
    worksheets: list[list[_XlsxCell]] = []
    layouts: list[str] = []
    display: list[str] | None = []
    alone: list[str] = []
    nodes: list[str] = []
    remaining = display_budget = max_total_bytes or MAX_EXTRACT_TEXT_BYTES
    has_layout_evidence = False
    for label, name, copy, note in _sheet_copies(book, sheets):
        root = book.read(copy) if book and copy else safe_xml_fromstring(archive.read(name))
        if root is None:
            continue
        has_layout_evidence |= label != name or not name.startswith("xl/worksheets/sheet")
        if kind == "pptx":
            paragraphs = [[run.text for run in _office_runs(paragraph)] for paragraph in root.iterfind(".//{*}p")]
            body = "\n".join(text for runs in paragraphs if (text := "".join(runs)).strip())
            if body:
                sections.append(body)
                layouts.append(f"{name.rsplit('/', 1)[-1]}\n{body}")
            nodes.extend(run for runs in paragraphs for run in runs)
            continue
        heading = (name if label == name else f"{label} ({name})") + note
        # WHY: search text carries no headings, so charging them would make the guard depend on the ZIP part order.
        charge = len(heading) + 2 if include_layout else 0
        assert book is not None
        rows, sheet_budget = _xlsx_rows(
            root, shared, used_shared, book=book, heading=heading, max_chars=remaining - charge, include_layout=include_layout,
        )
        phonetics.extend(_xlsx_phonetics(root))
        cells = [cell for row in rows for cell in row]
        if cells:
            worksheets.append(cells)
            remaining = sheet_budget
        if cells and include_layout:
            lines = ("\t".join(f"{cell.address}: {cell.value}" if cell.address else cell.value for cell in row) for row in rows)
            layouts.append("\n".join([heading, *lines]))
        if display is not None and cells:
            display_budget -= sum(len(cell.value) + 1 for cell in cells)
            # WHY: the display order repeats every shared-string reference of the evidence, which the search
            # text's byte budget does not bound; past that budget it is not read for secrets.
            display = [*display, " ".join(cell.value.strip() for cell in cells)] if display_budget >= 0 else None
        alone.extend(cell.value.strip() for cell in cells if not cell.repeated)
        nodes.extend(node for cell in cells if not cell.repeated for node in cell.nodes)
    # WHY: evidence from an unlisted sheet alone retains its flat reading when the workbook layout was lost.
    if book and not main_parts_only and not has_layout_evidence and any(
        not name.startswith(OFFICE_FLAT_TEXT_PARTS["xlsx"]) for name in book.unreadable.values()
    ):
        return None
    # WHY: Unreferenced shared strings can retain evidence of earlier edits or text
    # from unreadable sheets, so keep them searchable after the sheet contents.
    unused = [(text, runs) for index, runs in enumerate(shared) if index not in used_shared and (text := "".join(runs).strip())]
    current = set(shared) if replaced else set()
    unused.extend((text, runs) for runs in replaced if runs not in current and (text := "".join(runs).strip()))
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
    repeats = sum(len(cell.value) + 1 for cells in worksheets for cell in cells if cell.repeated)
    compact = not include_layout and repeats > remaining
    if compact and warnings is not None:
        warnings.append("추출 한도 초과로 반복 참조 셀의 일부 본문이 생략됨")
    for cells in worksheets:
        values: list[str] = []
        gap = False
        for cell in cells:
            if cell.cached_formula:
                values.append(cell.cached_formula)
            if compact and cell.repeated:
                gap = True
                continue
            if gap and values:
                values.append("…")
            gap = False
            values.append(cell.value.strip())
        if values:
            sections.append(" ".join(values))
    search = "\n\n".join([*sections, *tails])
    readings = [search, "\n\n".join(alone), "\n\n".join(nodes)]
    if display is not None:
        readings.append("\n\n".join([*display, *tails]))
    return _OfficeText("\n\n".join(layouts) if layouts else search, search, readings)


def _sheet_copies(
    book: _WorkbookParts | None, sheets: list[tuple[str, str]],
) -> Iterator[tuple[str, str, zipfile.ZipInfo | None, str]]:
    """``(label, part, member, heading note)``: each sheet once, and once per copy where its part name repeats."""
    for label, name in sheets:
        copies = book.copies(name) if book else [None]
        for number, copy in enumerate(copies, 1):
            yield label, name, copy, f" [같은 이름의 부품 {number}/{len(copies)}, 원본 미확정]" if len(copies) > 1 else ""


class _OfficeRun(NamedTuple):
    text: str
    revision: str
    group: int | None
    """Search-text deletion span within the paragraph (a ``w:del`` element or a stray ``w:delText``); ``None``: live text."""


def _office_runs(node: ET.Element) -> list[_OfficeRun]:
    """The paragraph's text runs in source order, without inventing spaces between formatting changes."""
    runs: list[_OfficeRun] = []
    groups: list[str] = []
    stack: list[tuple[ET.Element, int | None]] = [(child, None) for child in reversed(node)]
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
            case "noBreakHyphen":
                text = "\u2011"
            case "tab":
                text = "\t"
            case "br" | "cr":
                text = "\n"
            case _:
                continue
        if text:
            runs.append(_OfficeRun(text, groups[group] if group is not None else "", group))
    return runs


def _docx_text(root: ET.Element) -> _OfficeText:
    """``word/document.xml``: preview with deletions labelled in place; search text with the live text, then
    each tracked deletion and field code as its own span."""
    paragraphs: list[list[_OfficeRun]] = []
    deletions: dict[tuple[int, int], list[str]] = {}
    for number, paragraph in enumerate(root.iterfind(".//{*}p")):
        paragraphs.append(_office_runs(paragraph))
        for run in paragraphs[-1]:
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
        if parts and (tag in {"fldChar", "fldSimple", "noBreakHyphen", "del", "p", "t", "delText", "tab", "br", "cr"} or (instruction and tag != previous)):
            yield "".join(parts)
            parts.clear()
        if tag == "fldSimple":
            for key, value in node.attrib.items():
                if key.rsplit("}", 1)[-1] == "instr" and value.strip():
                    yield value
        if instruction and node.text:
            parts.append(node.text)
            previous = tag
    if parts:
        yield "".join(parts)


_XSTRING = re.compile(r"_x([0-9A-Fa-f]{4})_")


def _xlsx_string(text: str) -> str:
    # WHY: ECMA-376 ST_Xstring escapes a literal underscore as _x005F_. The result is evidence, never another escape.
    if "_x" not in text:
        return text
    decoded = _XSTRING.sub(lambda match: chr(int(match[1], 16)), text)
    if re.search("[\\ud800-\\udfff]", decoded):
        decoded = decoded.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "backslashreplace")
    return decoded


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
    return tuple(map(_xlsx_string, pieces)) or ("",)


def _xlsx_phonetics(node: ET.Element) -> list[str]:
    return [text for item in node.iterfind(".//{*}rPh/{*}t") if (text := _xlsx_string(item.text or "").strip())]


class _XlsxCell(NamedTuple):
    address: str | None
    value: str
    nodes: tuple[str, ...]
    """The value, one string per text run."""
    cached_formula: str
    """The formula of a cell that also has a cached value (search text only)."""
    repeated: bool
    """A shared string an earlier cell already referenced."""


def _xlsx_rows(
    sheet: ET.Element, shared: list[tuple[str, ...]], used_shared: set[int], *,
    book: _WorkbookParts, heading: str, max_chars: int, include_layout: bool,
) -> tuple[list[list[_XlsxCell]], int]:
    """``(rows of cells with a value, remaining budget)``; the budget is charged for the text ``include_layout`` renders."""
    rows: list[list[_XlsxCell]] = []
    for row in sheet.iterfind("./{*}sheetData/{*}row"):
        cells: list[_XlsxCell] = []
        for cell in row.findall("{*}c"):
            value = cell.findtext("{*}v") or ""
            nodes: tuple[str, ...] = (value,)
            repeated = False
            match cell.get("t"):
                case "s":
                    index = int(value) if re.fullmatch(r"[0-9]{1,12}", value) else -1
                    if 0 <= index < len(shared):
                        repeated = index in used_shared
                        used_shared.add(index)
                        nodes = shared[index]
                        value = "".join(nodes)
                    else:
                        book.invalid_cells += 1
                        if len(book.cell_warnings) < 9:
                            address = cell.get("r", "?")
                            book.cell_warnings.append(f"{heading[:250]} {address[:40]}: 공유 문자열 참조 {value[:80]!r}")
                        value, nodes = "", ()
                case "str":
                    value = _xlsx_string(value)
                    nodes = (value,)
                case "inlineStr":
                    nodes = _xlsx_nodes(cell.find("{*}is"))
                    value = "".join(nodes)
            formula = cell.findtext("{*}f") or ""
            cached_formula = formula.strip() if value else ""
            if not value and formula:
                value, nodes = f"={formula}", (formula,)
            if not value:
                continue
            address = cell.get("r")
            if include_layout:
                max_chars -= len(value) + (len(address) + 2 if address else 0) + 1
            else:
                # WHY: Repeated shared strings can crowd unique evidence out of bounded search text.
                max_chars -= (0 if repeated else len(value) + 1) + (len(cached_formula) + 1 if cached_formula else 0)
            if max_chars < 0:
                raise TextExtractionTooLarge("spreadsheet text exceeds extraction size limit")
            cells.append(_XlsxCell(address, value, nodes, cached_formula, repeated))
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
    book: _WorkbookParts,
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
                book.archive,
                list(XLSX_INDEX_PARTS),
                max_member_bytes=max_member_bytes,
                max_total_bytes=max_total_bytes,
                max_member_count=max_member_count,
            )
            sheets = _xlsx_listed_sheets(book, members)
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


def _office_targets(archive: zipfile.ZipFile, source: str, kind: str) -> dict[str, str]:
    folder, filename = posixpath.split(source)
    relationships = f"{folder}/_rels/{filename}.rels"
    targets: dict[str, str] = {}
    for rel in safe_xml_fromstring(archive.read(relationships)).iterfind("{*}Relationship"):
        target = rel.get("Target") or ""
        if rel.get("TargetMode") == "External" or not target or (rel.get("Type") and not rel.get("Type", "").endswith("/" + kind)):
            continue
        part = posixpath.normpath(posixpath.join(folder, target)).lstrip("/")
        if rel.get("Id") and not part.startswith("../"):
            targets[rel.get("Id", "")] = part
    return targets


def _linked_parts(archive: zipfile.ZipFile, source: str, kind: str, root: ET.Element, members: set[str],
                  warnings: list[str] | None) -> list[str]:
    targets = _office_targets(archive, source, kind)
    listed: dict[str, None] = {}
    selector = "./{*}sldIdLst/{*}sldId" if kind == "slide" else f".//{{*}}sectPr/{{*}}{kind}Reference"
    for link in root.iterfind(selector):
        key = next((v for k, v in link.attrib.items() if k.endswith("}id")), "")
        part = targets.get(key, "")
        if part in members:
            listed[part] = None
        elif warnings is not None:
            warnings.append(f"{source}: {kind} 참조 확인 불가 ({key})")
    return list(listed)


def _xlsx_listed_sheets(book: _WorkbookParts, members: set[str]) -> list[tuple[str, str]]:
    """``(sheet name, part)`` for each workbook sheet whose relationship names a part in the archive."""
    archive = book.archive
    targets = _office_targets(archive, XLSX_WORKBOOK, "worksheet")
    sheets: list[tuple[str, str]] = []
    listed: set[str] = set()
    for sheet in safe_xml_fromstring(archive.read(XLSX_WORKBOOK)).iterfind("./{*}sheets/{*}sheet"):
        rel_id = next((value for key, value in sheet.attrib.items() if key.startswith("{") and key.endswith("}id")), "")
        part = targets.get(rel_id, "")
        if part and part not in members:
            book.warnings.append(f"시트 부품 없음: {sheet.get('name', '')[:160]} ({part[:250]})")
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
            return " ".join(_extract_xml_text(handle.read(), odf=True))


def _extract_xml_text(xml_data: bytes, *, odf: bool = False) -> list[str]:
    """Preserve mixed content within ODF paragraphs. Separate blocks and explicit spaces."""
    root = safe_xml_fromstring(xml_data)
    texts = []
    # WHY: ODF specification, mixed content: text after an inline element (a span, a link) is that element's tail.
    pending: list[tuple[ET.Element, bool]] = [(root, False)]
    while pending:
        node, closed = pending.pop()
        value = node.tail if closed else node.text
        if odf:
            tag = node.tag.rsplit("}", 1)[-1]
            if tag in {"p", "h", "table-cell", "line-break", "s", "tab", "list-item"}:
                texts.append(" ")
            if value:
                texts.append(value)
        elif value and value.strip():
            texts.append(value.strip())
        if not closed:
            pending.append((node, True))
            pending.extend((child, False) for child in reversed(node))
    return "".join(texts).split() if odf else texts
