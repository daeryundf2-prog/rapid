"""Numbers of a case report checked against the records it was made from.

The idea follows autoresearcher's ``ars paper check-numbers``
(https://github.com/betive37/autoresearcher, Apache-2.0): numbers a report states
from records must equal the records, and numbers nobody can trace to a record are
listed for a person instead of being trusted. No autoresearcher code is copied.

Two kinds of numbers:

* **Bound fields** are the count and size lines the report generator writes from
  the records: the rows ``| 보고서 포함 항목 수 | N건 |``, the size row of an item, tied to
  the manifest by the citation of the same table, and the size in a row of the file
  hash list, tied by its citation or by the path and SHA-256 in an uncited legacy row.
  Reports made before that layout
  (``- 검토 항목 수: N``, ``- 크기: N바이트`` of evidence ``5.i``) are read too.
  A bound field whose number differs from its record is a mismatch: the verdict
  is ``failed``. A bound field that cannot be compared (its record was not given,
  its value is not a number, its citation is gone, or the cited item has no size)
  makes the verdict ``incomplete``.
* **Free numbers** are every other number in the prose (scope, conclusion,
  analyst notes, anything edited after export). Each is ``recorded`` when some
  value of the given records shows as that number at the precision written
  (a coincidence is possible, so this is a hint, not proof), otherwise
  ``typed``: a number no record carries. Free numbers never change the verdict.

Skipped as record identifiers rather than claims: code spans (paths, hashes,
times, IDs are written there verbatim from the records), dates and clock
times, long hex runs, names with a number (``SHA-256``, ``CVE-2024-1``, ``ISO 8601``),
section references (``제5장``, ``제2조``), heading and list numbering, bare
years, and bare single digits without a unit (``3건`` and ``7%`` are checked;
``3`` alone is not).
"""

from __future__ import annotations

import io
import math
import re
from collections.abc import Iterator, Mapping
from decimal import Decimal, InvalidOperation

from .evidence_display import EvidenceDisplay
from .report_evidence import size_text
from .report_items import report_file_place
from .report_markdown import LINE_BREAK, table_cell

# WHY: the report labels are the ones report_sections.py writes from these source records; the list form is in delivered reports.
BOUND_FIELDS: dict[str, tuple[str, tuple[str, ...]]] = {
    "표시한 항목 수(북마크·판정·보고서 포함)": ("case", ("summary", "bookmark_count")),
    "북마크한 항목 수": ("case", ("summary", "bookmark_count")),
    "검토 항목 수": ("case", ("summary", "bookmark_count")),
    "검토 완료 항목 수": ("case", ("summary", "bookmark_count")),
    "보고서 포함 후보 수": ("case", ("summary", "report_item_count")),
    "전체 제출 대상 수": ("manifest", ("summary", "report_candidate_count")),
    "보고서 포함 항목 수": ("case", ("summary", "report_item_count")),
    "해시 산출 항목 수": ("manifest", ("summary", "hashed_item_count")),
    "해시를 계산한 제출 항목 수": ("manifest", ("summary", "hashed_item_count")),
    "해시를 계산하지 못한 파일 수": ("manifest", ("summary", "unhashed_item_count")),
    "인계 증거 항목 수": ("manifest", ("summary", "hashed_item_count")),
    "해시 산출 제외 항목 수": ("manifest", ("summary", "skipped_count")),
    "폴더 기록 항목 수(해시 없음)": ("manifest", ("summary", "folder_item_count")),
    "처리 경고 수": ("run_summary", ("processing", "warning_count")),
    "Processing warning count": ("run_summary", ("processing", "warning_count")),
}
_BOUND_LINE = re.compile(r"^\s*-\s*(?P<label>[^:]+?)\s*:\s*(?P<value>-?[\d,]+(?:\.\d+)?)\s*$")
_EVIDENCE_HEADING = re.compile(r"^###\s+5\.(?P<index>\d+)\.\s")
_SIZE_LINE = re.compile(r"^\s*-\s*크기\s*:\s*(?P<value>[\d,]+)\s*(?:바이트|bytes)\s*$")

_BOUND_ROW = re.compile(r"^\|\s*(?P<label>[^|]+?)\s*\|\s*(?P<value>[^|]*?)\s*\|\s*$")
_COUNT = re.compile(r"(?P<value>-?[\d,]+(?:\.\d+)?)\s*건?")
_ITEM_HEADING = re.compile(r"^#{3,4}\s+\d+\.\d+\s")
_SIZE_ROW = re.compile(r"^\|\s*크기\s*\|\s*(?P<text>[^|]*?)\s*\|\s*$")
_SIZE = re.compile(r"(?:[\d.,]+\s*[KMGT]B\s*\(\s*)?(?P<value>[\d,]+)\s*바이트\s*\)?")
_CITATION_ROW = re.compile(r"^\|\s*인용 번호\s*\|\s*`(?P<citation>[^`]+)`\s*\|\s*$")
_HASH_ROW = re.compile(r"^\|\s*\d+\.\d+\s*\|(?P<cell>.*)\|\s*$")
_HASH_ROW_CITATION = re.compile(r"인용 번호 `(?P<citation>[^`]+)`\s*$")
_NO_CLAIMS = re.compile(r"^(?:<!--|\[img-\d+\]:)")

_CODE_SPAN = re.compile(r"(`+).*?\1")
_SKIPS = (
    re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?(?:Z|[+-]\d{2}:?\d{2})?"),
    re.compile(r"\b\d{1,2}:\d{2}(?::\d{2})?\b"),
    re.compile(r"\b[0-9a-fA-F]{16,}\b"),
    re.compile(r"[A-Za-z]+-\d+(?:[.-]\d+)*"),
    re.compile(r"\bISO \d+"),
    re.compile(r"제\s*\d+(?:\.\d+)*\s*(?:장|절|조|항|호|부)"),
    re.compile(r"부록 \d+"),
    re.compile(r"^\|\s*사건번호\s*\|.*"),
    re.compile(r"^\|\s*\d+\.\d+\s*\|"),
    re.compile(r"\d{4}년 \d{1,2}월 \d{1,2}일"),
    re.compile(r"[\d.,]+ [KMGT]B(?= \([\d,]+바이트\))"),
)
_LINE_PREFIX = re.compile(r"^\s*(?:#{1,6}\s+(?:\d+\.)*\d*\.?\s*|\d+\.\s+|[-*+]\s+|>\s*)")
# WHY: evidence reports put numbers next to Hangul ("47개", "총 47") and Python's \w includes Hangul, so only ASCII word bounds apply.
_NUMBER = re.compile(
    r"(?<![A-Za-z0-9_.])(?P<sign>[-+−])?(?P<mantissa>\d{1,3}(?:,\d{3})+|\d+)(?P<fraction>\.\d+)?"
    r"(?![A-Za-z0-9_]|\.\d)"
    r"\s*(?P<unit>%|퍼센트|개|건|명|회|장|대|일|시간|분|초|바이트|bytes?\b|[KMGT]i?B\b|ms\b|s\b)?"
)
_SECONDS_KEYS = ("_ms",)
_PROBLEMS = {
    "no-record": "needs {record}, which was not given",
    "unreadable": "has a value that is not a number: {reported}",
    "no-citation": "has no citation, so its record is unknown",
    "no-item": "cites an item without a recorded size",
}


def check_report_numbers(markdown: str, records: Mapping[str, object]) -> dict[str, object]:
    """Check one report markdown against named records.

    ``records`` maps ``case`` (the review payload the report was built from),
    ``manifest`` (the submission manifest) and ``run_summary`` to their payloads;
    a missing name is allowed and only matters to fields that need it."""
    result: dict[str, object] = {
        "verdict": "passed",
        "bound": [],
        "mismatches": [],
        "problems": [],
        "free": [],
        "records": sorted(name for name, payload in records.items() if payload is not None),
    }
    bound: list[dict[str, object]] = result["bound"]  # type: ignore[assignment]
    # WHY: the report format breaks lines only at CR, LF and CRLF (case_report.py), so U+2028 in an evidence name is no new line.
    lines = [line.rstrip("\n") for line in io.StringIO(markdown, newline=None)]
    legacy_paths: dict[tuple[str, str], str | None] | None = None
    bound_lines: set[int] = set()
    evidence_index: int | None = None
    in_item = False
    open_size: tuple[int, str] | None = None

    def close_item() -> None:
        # WHY: only the citation row names the evidence item in the manifest; an item table that lost it cannot vouch for its size.
        if open_size is not None:
            bound.append(_item_size_entry(*open_size, None, records))
            bound_lines.add(open_size[0])

    for number, line in enumerate(lines, start=1):
        heading = _EVIDENCE_HEADING.match(line)
        if line.startswith("#"):
            close_item()
            evidence_index = open_size = None
            in_item = bool(_ITEM_HEADING.match(line))
        if heading:
            evidence_index = int(heading["index"])
            continue
        size_row, citation = _SIZE_ROW.match(line), _CITATION_ROW.match(line)
        if size_row and in_item:
            open_size = (number, size_row["text"])
            continue
        hash_row = _HASH_ROW.match(line)
        if hash_row:
            # WHY: an evidence path in a code span can hold any text, also a line break and a size.
            parts = _CODE_SPAN.sub("", hash_row["cell"]).split(LINE_BREAK)
            size_part = next((part.strip() for part in parts if _SIZE.fullmatch(part.strip())), None)
            cited = _HASH_ROW_CITATION.search(hash_row["cell"])
            if size_part:
                item_id = cited["citation"] if cited else None
                if not cited and not any(part.strip().startswith("인용 번호") for part in parts):
                    if legacy_paths is None:
                        legacy_paths = _legacy_paths(records)
                    cell = hash_row["cell"].strip()
                    digest = re.search(r"<br>SHA-256 `([a-fA-F0-9]{64})`(?=<br>|$)", cell)
                    if digest:
                        path = cell.partition(LINE_BREAK)[0]
                        item_id = legacy_paths.get((path, digest[1].lower()))
                bound.append(_item_size_entry(number, size_part, item_id, records))
            continue
        if citation and open_size is not None:
            if _states_file_size(_cited_item(records, citation["citation"])[1]):
                bound.append(_item_size_entry(*open_size, citation["citation"], records))
                bound_lines.add(open_size[0])
            open_size = None
            continue
        size = _SIZE_LINE.match(line)
        if size and evidence_index is not None:
            path = ("items", str(evidence_index - 1), "evidence", "size")
            bound.append(_size_entry(_bound_entry(number, f"크기 (5.{evidence_index})", size["value"], "manifest", path, records)))
            bound_lines.add(number)
            continue
        field = _BOUND_LINE.match(line) or _BOUND_ROW.match(line)
        if field and field["label"] in BOUND_FIELDS:
            name, path = BOUND_FIELDS[field["label"]]
            count = _COUNT.fullmatch(field["value"])
            entry = _bound_entry(number, field["label"], count["value"] if count else field["value"], name, path, records)
            if not count:
                entry["status"] = "unreadable"
            bound.append(entry)
            bound_lines.add(number)
    close_item()
    for entry in bound:
        if entry["status"] == "mismatch":
            result["mismatches"].append(  # type: ignore[union-attr]
                f"line {entry['line']}: {entry['label']} says {entry['reported']}, "
                f"{entry['record']} gives {entry['expected']}"
            )
        elif entry["status"] != "match":
            result["problems"].append(  # type: ignore[union-attr]
                f"line {entry['line']}: {entry['label']} {_PROBLEMS[str(entry['status'])].format_map(entry)}"
            )

    values = list(_record_values(records))
    free: list[dict[str, object]] = result["free"]  # type: ignore[assignment]
    for number, line in enumerate(lines, start=1):
        if number in bound_lines or _NO_CLAIMS.match(line):
            continue
        for raw, unit in _free_numbers(line):
            source = _find_record(raw, unit, values)
            free.append(
                {
                    "line": number,
                    "number": raw + (unit or ""),
                    "text": line.strip()[:160],
                    "status": "recorded" if source else "typed",
                    "record": source,
                }
            )
    result["typed_count"] = sum(1 for item in free if item["status"] == "typed")
    if result["mismatches"]:
        result["verdict"] = "failed"
    elif result["problems"]:
        result["verdict"] = "incomplete"
    return result


def _legacy_paths(records: Mapping[str, object]) -> dict[tuple[str, str], str | None]:
    """An item of the file that an uncited 0.2.1 appendix row names by displayed path and digest; ``None``: its items differ in size."""
    summary = records.get("run_summary")
    display = EvidenceDisplay.for_run(summary if isinstance(summary, Mapping) else {})
    items = _descend(records.get("manifest"), ("items",))
    paths: dict[tuple[str, str], str | None] = {}
    sizes: dict[tuple[str, str], object] = {}
    for item in items if isinstance(items, list) else ():
        evidence = _descend(item, ("evidence",))
        digest = _descend(evidence, ("hashes", "sha256"))
        if not isinstance(evidence, Mapping) or not evidence.get("path") or not digest:
            continue
        path = report_file_place(display, str(evidence["path"]), str(evidence.get("item_path") or ""))
        key = table_cell(path), str(digest).lower()
        # WHY: evidence: several marks can name one file, and one digest has one size, so any of them proves the row.
        if sizes.setdefault(key, evidence.get("size")) != evidence.get("size"):
            paths[key] = None
        else:
            paths.setdefault(key, item.get("bookmark_id"))
    return paths


def _item_size_entry(line: int, text: str, citation: str | None, records: Mapping[str, object]) -> dict[str, object]:
    """The size ``text`` of the item cited as ``citation``; the rounded size must be the one its bytes give."""
    if citation is None:
        return {"line": line, "label": "크기", "reported": text, "record": "manifest:items", "expected": None, "status": "no-citation"}
    index, _item = _cited_item(records, citation)
    size = _SIZE.fullmatch(text)
    path = ("items", str(index), "evidence", "size")
    entry = _size_entry(_bound_entry(line, f"크기 ({citation})", size["value"] if size else text, "manifest", path, records))
    if not size:
        entry["status"] = "unreadable"
    elif entry["status"] == "match" and _unspaced(text) != _unspaced(size_text(entry["expected"])):
        entry.update(status="mismatch", reported=text, expected=size_text(entry["expected"]))
    return entry


def _cited_item(records: Mapping[str, object], citation: str) -> tuple[int, object]:
    """Position and entry of the manifest item cited as ``citation``; the position behind the last one when there is none."""
    items = _descend(records.get("manifest"), ("items",))
    items = items if isinstance(items, list) else []
    return next(((index, item) for index, item in enumerate(items) if _descend(item, ("bookmark_id",)) == citation), (len(items), None))


def _states_file_size(item: object) -> bool:
    """Whether the size row of ``item`` is the size of the file the manifest hashed.

    WHY: a record states a size of its own (a download, a mail attachment), and so does a document in a ZIP; the manifest has
    the size of the file that holds it. Such a size stays a free number."""
    command = _descend(item, ("reference", "command"))
    return not _descend(item, ("evidence", "item_path")) and command in (None, "", "files", "docs", "indicators", "compare")


def _unspaced(text: str) -> str:
    return "".join(text.split())


def _size_entry(entry: dict[str, object]) -> dict[str, object]:
    """A count absent from its record is printed as 0, a size is not: an item without one cannot confirm 0 bytes."""
    if entry["status"] == "match" and entry["expected"] is None:
        entry["status"] = "no-item"
    return entry


def _bound_entry(
    line: int,
    label: str,
    reported: str,
    record: str,
    path: tuple[str, ...],
    records: Mapping[str, object],
) -> dict[str, object]:
    entry: dict[str, object] = {
        "line": line,
        "label": label,
        "reported": reported,
        "record": f"{record}:{'.'.join(path)}",
        "expected": None,
    }
    payload = records.get(record)
    if payload is None:
        entry["status"] = "no-record"
        return entry
    expected = _descend(payload, path)
    entry["expected"] = expected
    shown = _decimal(reported)
    # WHY: case_report.py writes `.get(key, 0)`, so a field absent from the source record prints as 0 in the evidence report.
    target = _decimal(str(expected)) if isinstance(expected, (int, float)) and not isinstance(expected, bool) else (
        Decimal(0) if expected is None else None
    )
    entry["status"] = "match" if shown is not None and target is not None and shown == target else "mismatch"
    return entry


def _descend(payload: object, path: tuple[str, ...]) -> object:
    current = payload
    for key in path:
        if isinstance(current, Mapping):
            current = current.get(key)
        elif isinstance(current, list) and key.isdigit() and int(key) < len(current):
            current = current[int(key)]
        else:
            return None
    return current


def _free_numbers(line: str) -> Iterator[tuple[str, str | None]]:
    def blank(match: re.Match[str]) -> str:
        return " " * len(match.group())

    scan = _CODE_SPAN.sub(blank, line)
    for pattern in _SKIPS:
        scan = pattern.sub(blank, scan)
    scan = _LINE_PREFIX.sub(blank, scan, count=1)
    for match in _NUMBER.finditer(scan):
        digits = match["mantissa"].replace(",", "")
        unit = match["unit"]
        if not (match["sign"] or match["fraction"] or unit):
            if len(digits) < 2 or (len(digits) == 4 and 1900 <= int(digits) <= 2100):
                continue
        raw = (match["sign"] or "").replace("−", "-") + match["mantissa"] + (match["fraction"] or "")
        yield raw, unit


def _record_values(records: Mapping[str, object]) -> Iterator[tuple[str, Decimal]]:
    """Every number of the records with its place; ``*_ms`` values also as seconds."""
    for name, payload in records.items():
        stack: list[tuple[str, object]] = [(name, payload)]
        while stack:
            where, value = stack.pop()
            if isinstance(value, bool) or value is None:
                continue
            if isinstance(value, (int, float)):
                if isinstance(value, int) or math.isfinite(value):
                    exact = Decimal(value)
                    yield where, exact
                    if where.endswith(_SECONDS_KEYS):
                        yield where + "/1000", _shifted(exact, -3)
                continue
            if isinstance(value, Mapping):
                stack.extend((f"{where}.{key}", item) for key, item in value.items())
            elif isinstance(value, list):
                stack.extend((f"{where}.{index}", item) for index, item in enumerate(value))


def _shifted(value: Decimal, places: int) -> Decimal:
    """``value`` times a power of ten, exact: Decimal arithmetic would round to 28 digits."""
    sign, digits, exponent = value.as_tuple()
    return Decimal((sign, digits, int(exponent) + places))


def _find_record(raw: str, unit: str | None, values: list[tuple[str, Decimal]]) -> str | None:
    shown = _decimal(raw)
    if shown is None:
        return None
    places = max(0, -shown.as_tuple().exponent)  # type: ignore[operator]
    for where, value in values:
        candidates = (value, _shifted(value, 2)) if unit in ("%", "퍼센트") else (value,)
        for candidate in candidates:
            if _decimal(f"{candidate:.{places}f}") == shown:
                return where
    return None


def _decimal(text: str) -> Decimal | None:
    try:
        return Decimal(text.replace(",", "").replace("−", "-"))
    except InvalidOperation:
        return None
