"""PDF font encodings and character maps."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping

from .. import pdf_cid
from .pdf_document import _PdfDocument
from .pdf_syntax import _pdf_dict_value, _pdf_ref, _pdf_string_at

# Standard names of the characters 0x80-0xFF of WinAnsiEncoding (PDF 32000-1 Annex D): read at their code without a warning.
_WINANSI_GLYPH_NAMES = frozenset((
    "Euro", "quotesinglbase", "florin", "quotedblbase", "ellipsis", "dagger", "daggerdbl", "circumflex",
    "perthousand", "Scaron", "guilsinglleft", "OE", "Zcaron", "quoteleft", "quoteright", "quotedblleft",
    "quotedblright", "bullet", "endash", "emdash", "tilde", "trademark", "scaron", "guilsinglright", "oe",
    "zcaron", "Ydieresis", "nbspace", "exclamdown", "cent", "sterling", "currency", "yen", "brokenbar", "section",
    "dieresis", "copyright", "ordfeminine", "guillemotleft", "logicalnot", "sfthyphen", "registered", "macron",
    "degree", "plusminus", "twosuperior", "threesuperior", "acute", "mu", "paragraph", "periodcentered",
    "cedilla", "onesuperior", "ordmasculine", "guillemotright", "onequarter", "onehalf", "threequarters",
    "questiondown", "Agrave", "Aacute", "Acircumflex", "Atilde", "Adieresis", "Aring", "AE", "Ccedilla", "Egrave",
    "Eacute", "Ecircumflex", "Edieresis", "Igrave", "Iacute", "Icircumflex", "Idieresis", "Eth", "Ntilde",
    "Ograve", "Oacute", "Ocircumflex", "Otilde", "Odieresis", "multiply", "Oslash", "Ugrave", "Uacute",
    "Ucircumflex", "Udieresis", "Yacute", "Thorn", "germandbls", "agrave", "aacute", "acircumflex", "atilde",
    "adieresis", "aring", "ae", "ccedilla", "egrave", "eacute", "ecircumflex", "edieresis", "igrave", "iacute",
    "icircumflex", "idieresis", "eth", "ntilde", "ograve", "oacute", "ocircumflex", "otilde", "odieresis",
    "divide", "oslash", "ugrave", "uacute", "ucircumflex", "udieresis", "yacute", "thorn", "ydieresis",
))


class _PdfFont:
    def __init__(self, doc: _PdfDocument, dictionary: bytes) -> None:
        self.code_bytes = 1
        self.cmap: dict[int, str] = {}
        # WHY: codes of a composite PDF font no mapping turns into text are counted, never guessed (glyph-only).
        self.glyph_only = 0
        self._doc = doc
        self._dictionary = dictionary
        self._layers: list[Mapping[int, str]] | None = None
        self._decoder: Callable[[bytes], tuple[str, int]] | None = None
        # WHY: a PDF code becomes a CID through Identity-H/V (the code itself) or an embedded CMap
        # stream's cidrange/cidchar; with neither, no CID-based source (collection, font program) applies.
        self._cid_is_code = False
        self._code_cids: dict[int, int] | None = None
        encoding = _pdf_dict_value(dictionary, b"Encoding") or b""
        subtype = _pdf_dict_value(dictionary, b"Subtype") or b""
        self.composite = subtype.strip() == b"/Type0"
        if self.composite and encoding.startswith(b"/") and b"Identity" not in encoding:
            # WHY: a predefined CJK CMap's code is text in the encoding it names (UniKS-UCS2-H, KSCms-UHC-H ...).
            self._decoder = pdf_cid.predefined_cmap_decoder(encoding[1:].strip().decode("latin-1"))
        self.identity = b"Identity" in encoding or (self.composite and self._decoder is None)
        if self.identity or self.composite:
            self.code_bytes = 2
        if self.composite:
            self._cid_is_code = encoding.strip() in (b"/Identity-H", b"/Identity-V")
            encoding_obj = doc.get(_pdf_ref(encoding))
            embedded = doc.stream_bytes(encoding_obj) if encoding_obj is not None else None
            parsed = pdf_cid.parse_cid_cmap(embedded) if embedded else None
            if parsed is not None:
                self.code_bytes, self._code_cids = parsed
        self.codec = "cp1252"
        if not self.composite:
            encoding = doc.resolve_dict(encoding)
        if b"MacRoman" in encoding:
            self.codec = "mac_roman"
        to_unicode = doc.get(_pdf_ref(_pdf_dict_value(dictionary, b"ToUnicode")))
        if to_unicode is not None:
            content = doc.stream_bytes(to_unicode)
            if content:
                code_bytes, self.cmap = pdf_cid.parse_bf_cmap(content)
                self.code_bytes = code_bytes or self.code_bytes
        if not self.identity and not self.composite:
            # Simple fonts are single-byte by definition, whatever codespace
            # range the ToUnicode CMap declares (writers often say <0000>-<FFFF>).
            self.code_bytes = 1
            differences = doc.resolve_dict(_pdf_dict_value(encoding, b"Differences"))
            if differences:
                code = -1
                unread: list[str] = []
                for token in re.findall(rb"/[^\s\[\]/]+|\d+", differences):
                    if token.isdigit():
                        code = int(token) if len(token) <= 3 else -1
                    elif 0 <= code <= 255:
                        name = token[1:].decode("latin-1")
                        text = pdf_cid.glyph_name_text(name)
                        if not text and code not in self.cmap:
                            # WHY: names outside the ASCII list (eacute, bullet, g1, G41) mostly sit at the code of their character.
                            text = bytes([code]).decode(self.codec, errors="replace")
                            if name != ".notdef" and name not in _WINANSI_GLYPH_NAMES:
                                unread.append(name[:80])
                        self.cmap.setdefault(code, text or "\ufffd")
                        code += 1
                if unread:
                    note = "PDF 글리프 이름을 해석하지 못해 문자 코드로 읽은 글꼴이 있음: 본문이 화면과 다를 수 있음"
                    if note not in doc.warnings:
                        doc.warnings.append(note)
                for code in range(256):
                    self.cmap.setdefault(code, bytes([code]).decode(self.codec, errors="replace"))

    def _cid_layers(self) -> list[Mapping[int, str]]:
        """CID -> text sources of a CIDFont, in PDF 32000-1 §9.10.2 order.

        The Adobe character collection's UCS2 CMap first, then the embedded font program (its
        Unicode cmap / glyph names); built on first use."""
        if self._layers is None:
            self._layers = []
            descendant = _pdf_descendant_font(self._doc, self._dictionary)
            system_info = self._doc.resolve_dict(_pdf_dict_value(descendant, b"CIDSystemInfo"))
            if (_pdf_string_at(system_info, b"Registry") or b"") == b"Adobe":
                ordering = (_pdf_string_at(system_info, b"Ordering") or b"").decode("latin-1")
                collection = pdf_cid.collection_text(ordering)
                if collection:
                    self._layers.append(collection)
            program = _pdf_cid_program_text(self._doc, descendant)
            if program:
                self._layers.append(program)
        return self._layers

    def decode(self, raw: bytes) -> str:
        if self._decoder is not None and not self.cmap:
            text, missing = self._decoder(raw)
            self.glyph_only += missing
            return text
        if self.cmap or self.identity:
            # WHY: a ToUnicode CMap may cover only some glyphs of a composite PDF font: fall back per
            # code; a code no source maps stays out of the text and is counted as glyph-only.
            cid_known = self._cid_is_code or self._code_cids is not None
            layers = self._cid_layers() if self.composite and cid_known else []
            out: list[str] = []
            step = self.code_bytes
            for index in range(0, len(raw) - step + 1, step):
                code = int.from_bytes(raw[index : index + step], "big")
                text = self.cmap.get(code)
                if text is None and layers:
                    cid = code if self._code_cids is None else self._code_cids.get(code)
                    for layer in layers if cid is not None else ():
                        text = layer.get(cid)
                        if text is not None:
                            break
                if text is None and self.composite:
                    self.glyph_only += 1
                out.append(text or "")
            return "".join(out)
        return raw.decode(self.codec, errors="replace")


def _pdf_descendant_font(doc: _PdfDocument, dictionary: bytes) -> bytes:
    """The CIDFont dictionary of a Type0 font (``/DescendantFonts [n 0 R]``, inline or indirect array)."""
    match = re.search(rb"/DescendantFonts\s*", dictionary)
    if not match:
        return b""
    rest = dictionary[match.end() :]
    ref = re.match(rb"(\d+)\s+\d+\s+R", rest)
    if ref:
        obj = doc.get(int(ref.group(1)))
        rest = obj.dictionary.lstrip() if obj is not None else b""
    if not rest.startswith(b"["):
        return b""
    item = rest[1:].lstrip()
    if item.startswith(b"<<"):
        return _pdf_dict_value(b"/D " + item, b"D") or b""
    ref = re.match(rb"(\d+)\s+\d+\s+R", item)
    obj = doc.get(int(ref.group(1))) if ref else None
    return obj.dictionary if obj is not None else b""


def _pdf_cid_program_text(doc: _PdfDocument, descendant: bytes) -> dict[int, str]:
    """CID -> text read from the CIDFont's embedded font program.

    CIDFontType2 (TrueType ``FontFile2`` or OpenType ``FontFile3``): CID -> glyph id through
    ``/CIDToGIDMap``, then the font's Unicode ``cmap`` and ``post`` names. CIDFontType0 (CFF
    ``FontFile3``): a name-keyed CFF uses the CID as glyph id and names glyphs in its charset; a
    CID-keyed CFF holds no characters unless wrapped in OpenType with a cmap."""
    descriptor = doc.resolve_dict(_pdf_dict_value(descendant, b"FontDescriptor"))
    program_obj = None
    for key in (b"FontFile2", b"FontFile3"):
        program_obj = doc.get(_pdf_ref(_pdf_dict_value(descriptor, key)))
        if program_obj is not None:
            break
    program = doc.stream_bytes(program_obj) if program_obj is not None else None
    if not program:
        return {}
    glyph_text = pdf_cid.sfnt_glyph_text(program)
    cff_table = pdf_cid.sfnt_table(program, b"CFF ")
    charset = pdf_cid.cff_charset(cff_table if cff_table is not None else program)
    if charset is not None:
        for gid in range(1, len(charset.glyph_ids)):
            name_text = pdf_cid.glyph_name_text(charset.glyph_name(gid))
            if name_text:
                glyph_text.setdefault(gid, name_text)
        if charset.cid_keyed:
            return {cid: glyph_text[gid] for cid, gid in charset.cid_to_gid().items() if gid in glyph_text}
        return glyph_text
    cid_to_gid = _pdf_dict_value(descendant, b"CIDToGIDMap") or b"/Identity"
    map_obj = doc.get(_pdf_ref(cid_to_gid))
    if map_obj is None:
        return glyph_text  # WHY: /Identity is the PDF default CIDToGIDMap (CID = glyph id).
    table = (doc.stream_bytes(map_obj) or b"")[: pdf_cid.MAX_GLYPHS * 2]
    out: dict[int, str] = {}
    for cid in range(len(table) // 2):
        gid = int.from_bytes(table[cid * 2 : cid * 2 + 2], "big")
        if gid and gid in glyph_text:
            out[cid] = glyph_text[gid]
    return out


class _UnknownFont:
    """Font resource not found: glyph codes cannot be mapped to text."""

    def decode(self, raw: bytes) -> str:
        return ""


_UNKNOWN_FONT = _UnknownFont()


def _pdf_font_map(doc: _PdfDocument, resources: bytes) -> dict[bytes, _PdfFont]:
    fonts: dict[bytes, _PdfFont] = {}
    font_dict = doc.resolve_dict(_pdf_dict_value(resources, b"Font"))
    for name, number in re.findall(rb"/([^\s/<>\[\]()]+)\s+(\d+)\s+\d+\s+R", font_dict):
        font = doc.fonts.get(int(number))
        if font is None:
            obj = doc.get(int(number))
            if obj is None:
                continue
            # WHY: one _PdfFont per PDF font object: its embedded program is parsed once and its
            # glyph-only count covers every page that uses it.
            font = doc.fonts[int(number)] = _PdfFont(doc, obj.dictionary)
        fonts[name] = font
    return fonts


def _pdf_global_font_map(doc: _PdfDocument) -> dict[bytes, _PdfFont]:
    """Fonts of every resource dictionary (fallback for inherited/Form resources)."""
    fonts: dict[bytes, _PdfFont] = {}
    for obj in doc.objects.values():
        if b"/Font" not in obj.dictionary:
            continue
        value = _pdf_dict_value(obj.dictionary, b"Font")
        if not value or not (value.startswith(b"<<") or _pdf_ref(value) is not None):
            continue
        for name, font in _pdf_font_map(doc, obj.dictionary).items():
            fonts.setdefault(name, font)
    return fonts
