"""Evidence values of the artifact workbook, read back from the sheet XML as ECMA-376 defines them."""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from xml.etree import ElementTree

from openpyxl import load_workbook

from rapidtriage.core.artifact_export import (
    ArtifactTypeSource,
    build_artifact_export_workbook,
    build_cover_fields,
    flatten_artifact_row,
    infer_header_pairs,
)
from rapidtriage.core.models import ArtifactRecord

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


def test_whole_numbers_past_fifteen_digits_stay_text_when_a_source_stored_them_as_floats(tmp_path: Path) -> None:
    cells, _, _ = _export(tmp_path, [1_334_901_234_567_891.0, -1.334901234567891e17, 999_999_999_999_999.0, 1766480000.123456])

    assert cells == [
        ("inlineStr", "1334901234567891.0"),
        ("inlineStr", "-1.334901234567891e+17"),
        ("n", "999999999999999"),
        ("n", "1766480000.123456"),
    ]


def test_text_xml_cannot_hold_keeps_the_workbook_readable(tmp_path: Path) -> None:
    cells, _, _ = _export(tmp_path, ["bad\ud800name", "\uffff\ufffe", "정상"])

    assert cells == [("inlineStr", "bad%ud800name"), ("inlineStr", "\uffff\ufffe"), ("inlineStr", "정상")]


def test_escape_like_text_and_carriage_returns_read_back_verbatim(tmp_path: Path) -> None:
    values = ["report_x0041_.txt", "_x005F_x0041_", "line1\r\nline2\rline3", "a_xyz_", "=_x0041_"]

    cells, _, _ = _export(tmp_path, values)

    assert [text for _, text in cells] == values


def test_text_past_the_cell_limit_is_cut_with_a_mark_and_counted_on_the_cover(tmp_path: Path) -> None:
    values = ["가" * 32_767, "가" * 32_768, "\U0001f600" * 20_000, "\r" * 32_767]

    cells, cover, stats = _export(tmp_path, values)

    texts = [text for _, text in cells]
    assert texts[0] == values[0]
    for value, text in zip(values[1:], texts[1:], strict=True):
        kept, _, mark = text.partition("…[")
        assert kept and value.startswith(kept)
        assert mark == f"셀 글자 수 한도로 잘림, 전체 {len(value)}자]"
        assert len(text.encode("utf-16-le")) // 2 <= 32_767
    assert stats["cut_text_cells"] == 3
    assert stats["sheets"][0]["cut_text_cells"] == 3
    assert "3개 셀" in cover["긴 글자 잘림"]


def test_cover_says_when_no_text_was_cut(tmp_path: Path) -> None:
    _, cover, stats = _export(tmp_path, ["짧은 값"])

    assert stats["cut_text_cells"] == 0
    assert cover["긴 글자 잘림"] == "없음"


def test_cover_does_not_promise_a_utc_column_the_sheets_lack() -> None:
    cover = build_cover_fields(
        run_id="r", case_id="c", generated_at="t", generated_by=None, total_rows=1,
        time_zone_label="UTC", evidence_name="e", evidence_integrity_state="s",
    )

    assert cover["시간 기준"].startswith("UTC. ")
    assert "UTC 열" not in cover["시간 기준"]


def test_record_details_get_one_column_each_with_json_for_nested_values(tmp_path: Path) -> None:
    record = ArtifactRecord(
        provider="windows-registry",
        artifact_type="usb-device",
        path="C:\\Windows\\System32\\config\\SYSTEM",
        supported=True,
        details={
            "timestamp_utc": "2026-01-02T03:04:05Z",
            "path": "HKLM\\SYSTEM\\USBSTOR",
            "serial": "0123456789ABCDEF",
            "volume": {"label": "증거", "letter": "E:\\"},
            "flags": [True, None],
            "last_removed": None,
        },
    ).to_dict()
    rows = [flatten_artifact_row(record)]
    header_pairs = infer_header_pairs(dict.fromkeys(rows[0]))
    output = tmp_path / "export.xlsx"
    build_artifact_export_workbook(
        output, cover={}, type_sources=[ArtifactTypeSource("usb-device", iter(rows), 1, header_pairs)]
    )

    workbook = load_workbook(output, read_only=True)
    try:
        _, headers, values = workbook.worksheets[1].values
    finally:
        workbook.close()
    cells = dict(zip(headers, values, strict=True))
    assert headers[0] == "시각(UTC)"
    assert "details" not in headers
    assert cells["경로"] == "C:\\Windows\\System32\\config\\SYSTEM"
    assert cells["details.path"] == "HKLM\\SYSTEM\\USBSTOR"
    assert cells["serial"] == "0123456789ABCDEF"
    assert cells["volume"] == '{"label": "증거", "letter": "E:\\\\"}'
    assert cells["flags"] == "[true, null]"
    assert cells["last_removed"] is None
    assert cells["supported"] is True
