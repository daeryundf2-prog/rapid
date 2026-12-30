"""The first lines of a Word document as it stands now."""

from __future__ import annotations

import zipfile
from pathlib import Path

from .. import collection_index
from ..docs.formats import MAX_EXTRACT_TEXT_BYTES, TextExtractionTooLarge
from ..docs.office_text import _office_runs
from ..safe_xml import safe_xml_fromstring

_BODY = "word/document.xml"


def docx_lines(path: Path) -> str:
    """WHY: evidence: what was deleted while changes were tracked, and the codes of fields, are not on the page; the text of the viewer has them."""
    with collection_index.open_content(path) as stream, zipfile.ZipFile(stream) as archive:
        if archive.getinfo(_BODY).file_size > MAX_EXTRACT_TEXT_BYTES:
            raise TextExtractionTooLarge(_BODY)
        root = safe_xml_fromstring(archive.read(_BODY))
    instead = set(root.iterfind(".//{*}Fallback//{*}p"))
    paragraphs = (paragraph for paragraph in root.iterfind("./{*}body//{*}p") if paragraph not in instead)
    return "\n".join("".join(run.text for run in _office_runs(paragraph) if run.group is None) for paragraph in paragraphs)
