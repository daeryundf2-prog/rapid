"""Source details, XML and text readers shared by the Windows system collectors."""

from __future__ import annotations

import hashlib
import json
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from pathlib import Path

from .constants import PARSER_VERSION


def stable_windows_system_json_sha256(value: Mapping[str, object] | Sequence[object] | str) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


def mapping_field(row: Mapping[str, object], key: str) -> Mapping[str, object]:
    """``row[key]`` when it is a mapping, otherwise an empty one."""
    value = row.get(key)
    return value if isinstance(value, Mapping) else {}


def source_details(path: Path, source_format: str) -> dict[str, object]:
    return {
        "parser": "windows-system-artifacts",
        "parser_version": PARSER_VERSION,
        "source_path": str(path.resolve()),
        "source_format": source_format,
        "source_size": path.stat().st_size,
    }


def first_text(root: ET.Element, target_name: str) -> str:
    for element in root.iter():
        if local_name(element.tag) == target_name and element.text:
            return element.text.strip()
    return ""


def all_text(root: ET.Element, target_name: str) -> list[str]:
    values: list[str] = []
    for element in root.iter():
        if local_name(element.tag) == target_name and element.text:
            values.append(element.text.strip())
    return values


def find_children(root: ET.Element, target_name: str) -> list[ET.Element]:
    for element in root.iter():
        if local_name(element.tag) == target_name:
            return list(element)
    return []


def first_element(root: ET.Element, target_name: str) -> ET.Element | None:
    for element in root.iter():
        if local_name(element.tag) == target_name:
            return element
    return None


def local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def parse_bool_text(value: str) -> bool | None:
    normalized = value.strip().lower()
    if normalized in {"true", "1", "yes"}:
        return True
    if normalized in {"false", "0", "no"}:
        return False
    return None


def unique_preserve_order(values: list[str]) -> list[str]:
    """순서를 지키며 중복을 지운다. 빈 값은 버린다.

    호출하는 쪽이 ``"flag" if condition else ""`` 로 목록을 만드는 자리가 있어서, 조건이
    거짓이면 빈 문자열이 그대로 위험 표시에 남았다(실제 사건 수집의 아이콘 캐시 행 2건).
    화면에는 빈 칩으로 보인다.
    """
    unique: list[str] = []
    seen: set[str] = set()
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        unique.append(value)
    return unique


def decode_text_auto(data: bytes) -> str:
    """Decode a small text file whose encoding is unknown.

    Windows writes many triage sources (``Report.wer``, ``*.ini`` under
    ``WER``, PowerShell transcripts) as UTF-16 LE with a BOM; some tooling drops
    the BOM. A BOM wins; otherwise NUL bytes interleaved on odd (or even)
    positions mean UTF-16 LE (BE); everything else is UTF-8 with replacement.
    """
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", errors="replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace")
    sample = data[:4096]
    if len(sample) >= 4 and sample.count(b"\x00") * 3 >= len(sample):
        odd_nuls = sample[1::2].count(b"\x00")
        even_nuls = sample[0::2].count(b"\x00")
        return data.decode("utf-16-le" if odd_nuls >= even_nuls else "utf-16-be", errors="replace")
    return data.decode("utf-8", errors="replace")


def read_lines(path: Path, *, limit: int | None) -> list[str]:
    try:
        data = path.read_bytes()
    except OSError:
        return []
    return decode_text_auto(data).splitlines()[:limit]


def read_bounded_text(path: Path, *, limit: int) -> str:
    try:
        data = path.read_bytes()[:limit]
    except OSError:
        return ""
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
    return data.decode(encoding, errors="replace")


def preview_text(path: Path, *, limit: int = 600) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    # Decode a bounded prefix (UTF-16 needs twice the bytes per character).
    return decode_text_auto(data[: max(limit * 4, 4096)])[:limit]


def safe_child_names(path: Path, *, limit: int = 25) -> list[str]:
    try:
        return sorted(child.name for child in path.iterdir())[:limit]
    except OSError:
        return []


def parse_key_value_file(path: Path, *, limit: int | None = 300) -> dict[str, str]:
    """``key=value`` 줄을 읽는다. 널 바이트는 떼어낸다.

    ``str.strip()`` 은 공백만 떼고 ``\\x00`` 은 남긴다. Zone.Identifier 같은 ADS 는 널로
    끝나는 경우가 흔해서 실제 사건 수집의 63건이 전부 ``ZoneId`` 값이 ``"2\\x00"`` 으로
    나왔다 — 화면에도 그대로 찍히고 ``"2"`` 와 비교해도 걸리지 않는다.
    """
    fields: dict[str, str] = {}
    for line in read_lines(path, limit=limit):
        stripped = line.strip().strip("\x00").strip()
        if not stripped or stripped.startswith("[") or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        fields[key.strip().strip("\x00").strip()] = value.strip().strip("\x00").strip()
    return fields
