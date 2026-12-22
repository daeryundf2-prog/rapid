"""Evidence values of the artifact workbook, read back from the sheet XML as ECMA-376 defines them."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree

from rapidtriage.core.artifact_export import ArtifactTypeSource, build_artifact_export_workbook

_NS = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"


def _decoded(text: str) -> str:
    """ST_Xstring (ECMA-376 Part 1, 22.9.2.19): ``_xHHHH_`` is the character U+HHHH."""
    return re.sub(r"_x([0-9A-Fa-f]{4})_", lambda match: chr(int(match[1], 16)), text)


def _export(tmp_path: Path, values: list[object]) -> tuple[list[tuple[str, str]], dict[str, str], dict[str, object]]:
    """``(cell type, value)`` of every exported row, the cover rows and the writer's statistics."""
    output = tmp_path / "export.xlsx"
    rows = [{"value": value} for value in values]
    source = ArtifactTypeSource("startup-item", iter(rows), len(rows), [("value", "값")])
    stats = build_artifact_export_workbook(output, cover={}, type_sources=[source])
    with zipfile.ZipFile(output) as archive:
        cover, sheet = (ElementTree.fromstring(archive.read(f"xl/worksheets/sheet{index}.xml")) for index in (1, 2))

    def cells(row: ElementTree.Element) -> list[tuple[str, str]]:
        return [
            (cell.get("t", "n"), _decoded("".join(node.text or "" for node in cell.iter(f"{_NS}t"))) or cell.findtext(f"{_NS}v") or "")
            for cell in row.iter(f"{_NS}c")
        ]

    cover_rows = {row[0][1]: row[1][1] for row in map(cells, cover.iter(f"{_NS}row")) if len(row) > 1}
    return [cells(row)[0] for row in list(sheet.iter(f"{_NS}row"))[2:]], cover_rows, stats


def test_integers_past_fifteen_digits_keep_every_digit(tmp_path: Path) -> None:
    values = [2**64 - 1, 133_490_123_456_789_012, -(10**15), 999_999_999_999_999, 0, True]

    cells, _, _ = _export(tmp_path, values)

    assert cells == [
        ("inlineStr", "18446744073709551615"),
        ("inlineStr", "133490123456789012"),
        ("inlineStr", "-1000000000000000"),
        ("n", "999999999999999"),
        ("n", "0"),
        ("b", "1"),
    ]


def test_floats_a_numeric_cell_cannot_hold_are_written_as_text(tmp_path: Path) -> None:
    cells, _, _ = _export(tmp_path, [float("nan"), float("-inf"), 1.5, 1766480000.1234567])

    assert cells == [("inlineStr", "nan"), ("inlineStr", "-inf"), ("n", "1.5"), ("inlineStr", "1766480000.1234567")]


def test_text_xml_cannot_hold_keeps_the_workbook_readable(tmp_path: Path) -> None:
    cells, _, _ = _export(tmp_path, ["bad\ud800name", "\uffff\ufffe", "정상"])

    assert cells == [("inlineStr", "bad\\ud800name"), ("inlineStr", "\uffff\ufffe"), ("inlineStr", "정상")]


def test_escape_like_text_and_carriage_returns_read_back_verbatim(tmp_path: Path) -> None:
    values = ["report_x0041_.txt", "_x005F_x0041_", "line1\r\nline2\rline3", "a_xyz_", "=_x0041_"]

    cells, _, _ = _export(tmp_path, values)

    assert [text for _, text in cells] == values
