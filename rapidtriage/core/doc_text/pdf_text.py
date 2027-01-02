"""Text shown by PDF pages and form fields."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

from .decoding import (
    CUT_SHORT_NOTE,
    DAMAGED_START_NOTE,
    UNREAD_PART_NOTE,
    DocumentText,
    clean_extracted_text,
    finalize,
)
from .inflate import MAX_DECOMPRESSED_STREAM_BYTES, TextTooLarge
from .ole import read_document_bytes
from .pdf_document import _PDF_NOT_TEXT_RE, _PDF_PAGE_RE, _PdfDocument
from .pdf_fonts import (
    _UNKNOWN_FONT,
    _pdf_font_map,
    _pdf_global_font_map,
    _PdfFont,
    _UnknownFont,
)
from .pdf_syntax import (
    _PDF_REF_RE,
    _pdf_dict_value,
    _pdf_literal_end,
    _pdf_name,
    _pdf_number,
    _pdf_ref,
    _pdf_string_bytes,
    _PdfObject,
)

_PDF_TOKEN_RE = re.compile(
    rb"\((?:\\.|[^\\()]|\((?:\\.|[^\\()])*\))*\)|<[0-9A-Fa-f\s]*>|\[|\]|/[^\s/<>\[\]()%]+|[-+]?\d*\.?\d+|[A-Za-z'\"*]+|%[^\r\n]*|\(",
    re.DOTALL,
)
_PDF_DRAWING_RE = re.compile(rb"%[^\r\n]*|/[^\s/<>\[\]()%]+|[qQ]")
_PDF_END_RE = re.compile(rb"(?:\s|%[^\r\n]*)*\Z")
# WHY: ISO 32000-1 Annex C allows 32,767 bytes in a content stream string (four escape bytes each at most); parentheses
# that never close are looked up this far and this often in one stream, then skipped, so damaged data stays linear.
_PDF_LITERAL_MAX_BYTES = 4 * 32_767
_PDF_UNCLOSED_LITERALS = 64


class _TextLayout:
    """Places decoded strings using the text position (BT/Td/TD/Tm/T*).

    A line break is emitted when the baseline moves, a space when the next
    string starts clearly after the estimated end of the previous one --
    writers that position every glyph separately (BT ... Td <glyph> Tj ET)
    then still produce words instead of one glyph per line.
    """

    def __init__(self) -> None:
        self.out: list[str] = []
        self.line_x = 0.0
        self.line_y = 0.0
        self.pen_x = 0.0
        self.scale = 1.0
        self.font_size = 1.0
        self.last_y: float | None = None
        self.last_end_x: float | None = None

    @property
    def size(self) -> float:
        return max(0.1, abs(self.font_size * self.scale))

    def begin_text(self) -> None:
        self.line_x = self.line_y = self.pen_x = 0.0
        self.scale = 1.0

    def move(self, tx: float, ty: float) -> None:
        self.line_x += tx * self.scale
        self.line_y += ty * self.scale
        self.pen_x = self.line_x

    def set_matrix(self, a: float, e: float, f: float) -> None:
        self.scale = abs(a) or 1.0
        self.line_x, self.line_y = e, f
        self.pen_x = e

    def newline(self) -> None:
        self.out.append("\n")
        self.pen_x = self.line_x
        self.last_y = None
        self.last_end_x = None

    def show(self, text: str) -> None:
        if not text:
            return
        if self.last_y is not None:
            if abs(self.line_y - self.last_y) > max(1.0, self.size * 0.5):
                self.out.append("\n")
            elif self.last_end_x is not None and self.pen_x - self.last_end_x > self.size * 0.6:
                self.out.append(" ")
        self.out.append(text)
        self.last_y = self.line_y
        self.last_end_x = self.pen_x = self.pen_x + len(text) * self.size * 0.5


def _pdf_content_tokens(contents: Iterable[bytes | None]) -> Iterator[bytes]:
    """Tokens of the streams one page or form is divided into; None stands for a stream that cannot be read.

    A stream of vector drawings can still save or restore the font for later text."""
    in_text = False
    for content in contents:
        if content is None:
            in_text = True
            continue
        if not in_text and b"BT" not in content and b"Tf" not in content and b"Do" not in content:
            if b"q" not in content and b"Q" not in content and b"/" not in content:
                continue
            if b"(" not in content:
                # WHY: skip drawing coordinates but keep graphics state and a possible
                # operand of Do in the next stream. Literal strings need the balanced parser below.
                for match in _PDF_DRAWING_RE.finditer(content):
                    token = match[0]
                    if token in (b"q", b"Q") or (token.startswith(b"/") and _PDF_END_RE.match(content, match.end())):
                        yield token
                continue
        position = unclosed = 0
        while match := _PDF_TOKEN_RE.search(content, position):
            token = match.group(0)
            position = match.end()
            if token == b"(":
                # WHY: the PDF token pattern takes one inner pair of parentheses; deeper nesting is balanced by hand.
                start = match.start()
                end = _pdf_literal_end(content, start, start + _PDF_LITERAL_MAX_BYTES) if unclosed < _PDF_UNCLOSED_LITERALS else -1
                if end < 0:
                    unclosed += 1
                    continue
                token = content[start:end]
                position = end
            if token == b"BT":
                in_text = True
            elif token == b"ET":
                in_text = False
            yield token


def _pdf_content_text(contents: Iterable[bytes | None], fonts: Mapping[bytes, _PdfFont], default_font: _PdfFont,
                      draw: Callable[[bytes], str] | None = None) -> str:
    layout = _TextLayout()
    font: _PdfFont | _UnknownFont = default_font
    saved_fonts: list[tuple[_PdfFont | _UnknownFont, float]] = []
    operands: list[bytes] = []
    for token in _pdf_content_tokens(contents):
        first = token[:1]
        if first == b"%":
            continue
        if first in (b"(", b"<", b"[", b"]", b"/") or first.isdigit() or first in (b"-", b"+", b"."):
            operands.append(token)
            continue
        operator = token
        numbers = [_pdf_number(item) for item in operands]
        if operator == b"q":
            saved_fonts.append((font, layout.font_size))
        elif operator == b"Q" and saved_fonts:
            font, layout.font_size = saved_fonts.pop()
        elif operator == b"BT":
            layout.begin_text()
        elif operator == b"Do" and draw and operands:
            form = draw(_pdf_name(operands[-1].lstrip(b"/")))
            if form:
                layout.newline()
                layout.out.append(form)
                layout.newline()
        elif operator == b"Tf" and len(operands) >= 2:
            # A resource-less page (minimal writers) uses a simple font; an
            # unknown name among known fonts is undecodable (likely CID).
            font = fonts.get(_pdf_name(operands[-2].lstrip(b"/"))) or (_UNKNOWN_FONT if fonts else default_font)
            layout.font_size = numbers[-1] or 1.0
        elif operator in (b"Td", b"TD") and len(numbers) >= 2 and None not in numbers[-2:]:
            layout.move(float(numbers[-2]), float(numbers[-1]))  # type: ignore[arg-type]
        elif operator == b"Tm" and len(numbers) >= 6 and None not in numbers[-6:]:
            layout.set_matrix(float(numbers[-6]), float(numbers[-2]), float(numbers[-1]))  # type: ignore[arg-type]
        elif operator == b"T*":
            layout.newline()
        elif operator in (b"Tj", b"'", b'"'):
            if operator != b"Tj":
                layout.newline()
            strings = [item for item in operands if item[:1] in (b"(", b"<")]
            if strings:
                layout.show(font.decode(_pdf_string_bytes(strings[-1])))
        elif operator == b"TJ":
            parts: list[str] = []
            for item in operands:
                if item[:1] in (b"(", b"<"):
                    parts.append(font.decode(_pdf_string_bytes(item)))
                else:
                    value = _pdf_number(item)
                    if value is not None and value < -200:
                        parts.append(" ")
            layout.show("".join(parts))
        operands = []
    return "".join(layout.out)


def _pdf_content_refs(doc: _PdfDocument, page: bytes) -> list[int]:
    """Object numbers of a page's content streams: one reference, an array, or a reference to an array."""
    contents = _pdf_dict_value(page, b"Contents") or b""
    array = doc.get(_pdf_ref(contents))
    if array is not None and array.stream is None:
        contents = array.dictionary
    return [int(number) for number, _generation in _PDF_REF_RE.findall(contents)]


def _pdf_stream_contents(doc: _PdfDocument, streams: Iterable[_PdfObject], unread: set[int]) -> Iterator[bytes | None]:
    for obj in streams:
        content = doc.stream_bytes(obj)
        if content is None:
            unread.add(obj.number)
        yield content


_PDF_NAMED_REF_RE = re.compile(rb"/([^\s/<>\[\]()]+)\s+(\d+)\s+\d+\s+R")


@dataclass
class _Forms:
    """The XObjects that resources of the document name, each with the resources and fonts around it, and the forms drawn."""

    listed: dict[int, tuple[bytes, Mapping[bytes, _PdfFont]]] = field(default_factory=dict)
    drawn: set[int] = field(default_factory=set)


def _undrawn_form_texts(doc: _PdfDocument, forms: _Forms, default_font: _PdfFont, unread: set[int]) -> list[str]:
    """Text of the forms that no content read so far draws: content lost from the file can have drawn them."""
    texts = []
    looked_at: set[int] = set()
    while waiting := [number for number in forms.listed if number not in looked_at]:
        for number in waiting:
            looked_at.add(number)
            obj = doc.get(number) if number not in forms.drawn else None
            if obj is None or _pdf_dict_value(obj.dictionary, b"Subtype") != b"/Form":
                continue
            around, fonts = forms.listed[number]
            resources = doc.resolve_dict(_pdf_dict_value(obj.dictionary, b"Resources")) or around
            text = _draw_content(doc, [obj], resources, {**fonts, **_pdf_font_map(doc, resources)}, default_font, unread, forms, (number,))
            if text.strip():
                texts.append(text)
    return texts


def _draw_content(
    doc: _PdfDocument, streams: list[_PdfObject], resources: bytes, fonts: Mapping[bytes, _PdfFont],
    default_font: _PdfFont, unread: set[int], forms: _Forms, active: tuple[int, ...] = (),
) -> str:
    xobjects = doc.resolve_dict(_pdf_dict_value(resources, b"XObject"))
    refs = {_pdf_name(key): ref for key, ref in _PDF_NAMED_REF_RE.findall(xobjects)}
    drawn: set[int] = set()
    for ref in refs.values():
        if int(ref) not in forms.listed:
            forms.listed[int(ref)] = resources, fonts

    def draw(name: bytes) -> str:
        obj = doc.get(int(refs[name])) if name in refs else None
        # WHY: Repeated PDF watermark tiles draw the same text thousands of times.
        if obj is None or obj.number in drawn or _pdf_dict_value(obj.dictionary, b"Subtype") != b"/Form":
            return ""
        if obj.number in active or len(active) >= 5:
            unread.add(obj.number)
            return ""
        drawn.add(obj.number)
        forms.drawn.add(obj.number)
        nested = doc.resolve_dict(_pdf_dict_value(obj.dictionary, b"Resources")) or resources
        return _draw_content(doc, [obj], nested, {**fonts, **_pdf_font_map(doc, nested)}, default_font, unread, forms, (*active, obj.number))

    return _pdf_content_text(_pdf_stream_contents(doc, streams, unread), fonts, default_font, draw if refs else None).strip("\n")


def _pdf_has_older_text(doc: _PdfDocument, pages: Iterable[_PdfObject], fonts: Mapping[bytes, _PdfFont], default_font: _PdfFont, body: str) -> bool:
    """Whether content an incremental update replaced (ISO 32000-1 7.5.6) still shows text that ``body`` lacks."""
    if not doc.superseded:
        return False
    current = {ref for page in pages for ref in _pdf_content_refs(doc, page.dictionary)}
    old = {ref for page in doc.superseded if _PDF_PAGE_RE.search(page.dictionary) for ref in _pdf_content_refs(doc, page.dictionary)}
    streams = [doc.get(ref) for ref in sorted(old - current)]
    streams += [
        obj
        for obj in doc.superseded
        if obj.stream is not None and (obj.number in current or obj.number in old or re.search(rb"/Subtype\s*/Form", obj.dictionary))
    ]
    shown = " ".join(body.split())
    for obj in streams:
        if obj is None:
            continue
        try:
            content = doc.stream_bytes(obj)
        except TextTooLarge:
            continue
        # WHY: a PDF text object can begin in an earlier stream of the page, so this one is read as a continuation.
        text = " ".join(_pdf_content_text([None, content], fonts, default_font).split())
        if text and text not in shown:
            return True
    return False


UNDRAWN_FORMS_HEADING = "[페이지에서 그리는 명령을 찾지 못한 양식의 글]"


def extract_pdf_document_text(path: Path, *, max_stream_bytes: int = MAX_DECOMPRESSED_STREAM_BYTES) -> DocumentText:
    data = read_document_bytes(path)
    # WHY: PDF readers accept bytes before the header (Adobe PDF Reference, Appendix H: anywhere in the first 1,024 bytes).
    if data and not any(data[:512]):
        return DocumentText("", status="error", method="pdf-native", reason=DAMAGED_START_NOTE)
    displaced = not data.lstrip()[:5].startswith(b"%PDF")
    if displaced and b"%PDF-" not in data[:1024]:
        return DocumentText("", status="unsupported", method="pdf-native", reason="PDF 헤더 없음")
    doc = _PdfDocument(data, max_stream_bytes=max_stream_bytes)
    if not doc.readable():
        return finalize(
            "",
            method="pdf-native",
            encrypted=True,
            empty_reason=f"암호화된 PDF(/Encrypt): {doc.security_reason or '본문 복호화 미지원'}",
        )
    if displaced and not doc.pages():
        return DocumentText("", status="unsupported", method="pdf-native", reason="PDF 헤더 앞에 다른 바이트가 있고 페이지 객체가 없음")
    if doc.encrypted():
        # Owner-password-only (permissions) PDF: opened with the empty user password.
        doc.warnings.insert(0, "소유자 암호만 설정된 PDF: 빈 사용자 암호로 복호화해 본문을 추출함")
    default_font = _PdfFont(doc, b"")
    global_fonts = _pdf_global_font_map(doc)
    texts: list[str] = []
    pages = doc.pages()
    removed_pages = {id(page) for page in doc.removed_pages()}
    removed_with_text = 0
    image_only_pages = 0
    unread_streams: set[int] = set()
    missing: set[int] = set()
    forms = _Forms()
    for page in pages:
        resources = doc.page_resources(page)
        fonts = {**global_fonts, **_pdf_font_map(doc, resources)}
        refs = _pdf_content_refs(doc, page.dictionary)
        streams = [obj for ref in refs if (obj := doc.get(ref)) is not None]
        missing.update(ref for ref in refs if doc.get(ref) is None)
        text = _draw_content(doc, streams, resources, fonts, default_font, unread_streams, forms)
        if not text.strip() and b"/XObject" in resources and unread_streams.isdisjoint(refs) and missing.isdisjoint(refs):
            image_only_pages += 1
        if text.strip() and id(page) in removed_pages:
            removed_with_text += 1
        texts.append(text)
    if not pages:
        # Malformed/linearized-only PDFs: scan every non-image stream with text objects.
        for obj in doc.objects.values():
            if obj.stream is None or _PDF_NOT_TEXT_RE.search(obj.dictionary):
                continue
            content = doc.stream_bytes(obj)
            if content and b"BT" in content:
                texts.append(_pdf_content_text([content], _pdf_font_map(doc, b""), default_font))
    undrawn = _undrawn_form_texts(doc, forms, default_font, unread_streams)
    if undrawn:
        texts += [UNDRAWN_FORMS_HEADING, *undrawn]
    body = "\n".join(item for item in texts if item)
    glyph_only = sum(font.glyph_only for font in doc.fonts.values())
    glyph_note = (
        f"glyph-only: 유니코드 대응(ToUnicode·Adobe 문자 모음·내장 글꼴 cmap/글리프 이름)이 없는 CID 글꼴 글리프 "
        f"{glyph_only:,}개는 텍스트로 복원하지 않음(검색되지 않음)"
        if glyph_only
        else ""
    )
    unread_note = (
        f"페이지 내용 스트림 {len(unread_streams):,}개를 풀지 못함(손상 또는 미지원 필터): {UNREAD_PART_NOTE}"
        if unread_streams
        else ""
    )
    missing_note = (
        f"페이지 내용 스트림 유실 (객체 {', '.join(map(str, sorted(missing)[:10]))}): {UNREAD_PART_NOTE}" if missing else ""
    )
    undrawn_note = f"페이지에서 그리는 명령을 찾지 못한 양식 {len(undrawn):,}개의 글을 본문 뒤에 따로 실음" if undrawn else ""
    warnings = doc.warnings[:5]
    older_note = (
        "이전 저장본의 텍스트가 파일에 남아 있음(증분 저장): 본문은 최신 저장본이며 이전 텍스트는 검색되지 않음"
        if _pdf_has_older_text(doc, pages, global_fonts, default_font, body)
        else ""
    )
    removed_note = (
        f"현재 페이지 목록에 없는 페이지 {removed_with_text:,}개의 텍스트가 본문에 들어 있음(증분 저장으로 지운 페이지일 수 있음)"
        if removed_with_text
        else ""
    )
    # WHY: format: a PDF and each later change to it end with the marker %%EOF; other bytes can follow the last one, but no object.
    end = data.rfind(b"%%EOF")
    cut_note = f"PDF의 끝 표시가 없음: {CUT_SHORT_NOTE}" if end < 0 or re.search(rb"\d+ \d+ obj\b", data[end:]) else ""
    notes = [note for note in (cut_note, glyph_note, unread_note, missing_note, undrawn_note, older_note, removed_note) if note]
    reason = ""
    if not clean_extracted_text(body):
        if not pages or cut_note:
            return DocumentText("", status="error", method="pdf-native", reason="PDF가 손상되어 본문을 읽지 못함", warnings=warnings + notes)
        image_note = f"텍스트 레이어 없음(이미지 전용 페이지 {image_only_pages}/{len(pages)}): OCR 필요" if image_only_pages else ""
        reason = " · ".join(item for item in (glyph_note or image_note, unread_note, missing_note) if item)
        reason = reason or "텍스트 객체 없음 또는 ToUnicode 없는 CID 글꼴"
        reason = f"{reason} · {older_note}" if older_note else reason
    result = finalize(body, method="pdf-native", empty_reason=reason, warnings=warnings + notes)
    if notes and result.status == "ok":
        # WHY: what the PDF text leaves out travels with the document row (docs collection, search
        # index) so a search miss is not read as the text's absence.
        result = replace(result, reason=" · ".join(notes))
    return result
