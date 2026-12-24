"""The evidence of a run as a report names it: the image or folder the analyst chose, never the extraction folder."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path

from ..artifacts.windows.registry.timezone import TIME_ZONE_KO_LABELS
from .report_markdown import LINE_BREAK, markdown_code, markdown_text
from .report_run_record import HASH_STATUS_TEXT, UNKNOWN, mapping, rows
from .report_text import SOURCE_KIND_LABELS
from .report_times import time_cell
from .run_summary_file import recorded_path_here
from .windows_versions import windows_os_name

IMAGE_OUTPUT_NAMES = ("e01", "disk_image", "virtual_disk", "archive_image")
FILESYSTEM_NAMES = {
    "ntfs": "NTFS",
    "exfat": "exFAT",
    "fat": "FAT",
    "fat12": "FAT12",
    "fat16": "FAT16",
    "fat32": "FAT32",
    "ext": "ext",
    "apfs": "APFS",
    "hfs": "HFS+",
    "hfs+": "HFS+",
    "xfs": "XFS",
    "iso9660": "ISO 9660",
    "udf": "UDF",
    "bitlocker": "BitLocker(암호화)",
}
# WHY: folder names the shell cannot take apart from the image it names; the digest is of the file named beside it.
_NO_IMAGE_HASH = "폴더 입력이라 이미지 해시가 없습니다."
_SIZE_UNITS = ("바이트", "KB", "MB", "GB", "TB")


def size_text(size: object) -> str:
    """``6.8 MB (7,086,080바이트)``."""
    if not isinstance(size, int) or isinstance(size, bool):
        return ""
    value, unit = float(size), 0
    while value >= 1024 and unit < len(_SIZE_UNITS) - 1:
        value, unit = value / 1024, unit + 1
    exact = f"{size:,}바이트"
    return exact if not unit else f"{value:,.1f} {_SIZE_UNITS[unit]} ({exact})"


def partition_rows(payload: Mapping[str, object]) -> list[Mapping[str, object]]:
    """The partition table of an image output, whichever of its three places holds it."""
    for value in (
        mapping(payload.get("partition_selection")).get("partition_browser_rows"),
        mapping(payload.get("partition_browser")).get("rows"),
        payload.get("partition_table"),
    ):
        if value:
            return rows(value)
    return []


def image_output(run_summary: Mapping[str, object]) -> Mapping[str, object]:
    """The run's own record of the image it extracted; empty for a folder or when the file is gone."""
    outputs = mapping(run_summary.get("outputs"))
    for name in IMAGE_OUTPUT_NAMES:
        path = outputs.get(name)
        if not path:
            continue
        try:
            payload = json.loads(Path(recorded_path_here(run_summary, str(path))).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(payload, Mapping):
            return payload
    return {}


def source_parts(run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None) -> list[tuple[str, int | None, str]]:
    """``(path, size, SHA-256)`` of every file of the image, from the run summary and the run audit."""
    source = mapping(run_summary.get("source"))
    integrity = source.get("source_integrity")
    found: dict[str, tuple[str, int | None, str]] = {}
    provenance = mapping(run_audit.get("provenance")) if run_audit else {}
    inputs = [item for item in rows(provenance.get("input_files")) if item.get("label") == "image-source"]
    recorded_image = mapping(mapping(provenance.get("options")).get("source_image"))
    for item in (*rows(integrity if isinstance(integrity, list) else [integrity]), *inputs, *([recorded_image] if recorded_image else [])):
        path = str(item.get("path") or "")
        _path, size, digest = found.get(path.casefold(), (path, None, ""))
        stated = item.get("size")
        found[path.casefold()] = (path, stated if isinstance(stated, int) else size, str(item.get("sha256") or digest))
    return list(found.values())


def file_name(path: object) -> str:
    text = str(path or "").replace("\\", "/").rstrip("/")
    return text.rpartition("/")[2] or text


def evidence_name(run_summary: Mapping[str, object]) -> str:
    source = mapping(run_summary.get("source"))
    return file_name(source.get("source_path") or run_summary.get("root"))


def evidence_facts(
    run_summary: Mapping[str, object], run_audit: Mapping[str, object] | None, intake: Mapping[str, object] | None = None
) -> list[tuple[str, str]]:
    """Label and encoded value of each row of the evidence table. ``intake``: the registered evidence of the case."""
    source = mapping(run_summary.get("source"))
    kind = str(source.get("type") or "")
    parts = source_parts(run_summary, run_audit)
    intake = intake or {}
    image = image_output(run_summary)
    size = sum(part[1] for part in parts if part[1] is not None) or intake.get("size_bytes")
    name = evidence_name(run_summary)
    facts = [
        *([("증거 번호", markdown_text(intake["evidence_number"]))] if intake.get("evidence_number") else []),
        ("증거 이름", markdown_code(name) if name else UNKNOWN),
        ("종류", markdown_text(SOURCE_KIND_LABELS.get(kind) or kind or UNKNOWN) + (f", 파일 {len(parts)}개로 나뉨" if len(parts) > 1 else "")),
    ]
    if size_text(size):
        facts.append(("크기", size_text(size)))
    if image:
        facts.append(("파티션", _partitions_cell(image)))
    facts += _hash_facts(kind, parts, run_summary, run_audit, intake)
    return [*facts, *_system_facts(run_summary)]


def _partitions_cell(image: Mapping[str, object]) -> str:
    lines = []
    for number, row in enumerate(partition_rows(image), start=1):
        guess = str(row.get("filesystem_guess") or "unknown")
        filesystem = FILESYSTEM_NAMES.get(guess.lower(), "파일시스템 확인 안 됨" if guess == "unknown" else guess)
        used = ", 이 파티션을 분석함" if row.get("selected_for_recovery") else ""
        size = size_text(row.get("size_bytes")) or "크기 기록 없음"
        lines.append(markdown_text(f"파티션 {number}: {filesystem}, {size}, 시작 섹터 {row.get('start_sector', '-')}{used}"))
    report = mapping(image.get("partition_gap_report"))
    lines += [markdown_text(line) for line in report.get("lines") or [] if "빈 영역" not in str(line)]  # type: ignore[union-attr]
    return LINE_BREAK.join(lines) or "파티션 표가 없어 이미지 전체를 한 볼륨으로 읽었습니다."


def _hash_facts(
    kind: str,
    parts: list[tuple[str, int | None, str]],
    run_summary: Mapping[str, object],
    run_audit: Mapping[str, object] | None,
    intake: Mapping[str, object],
) -> list[tuple[str, str]]:
    if kind in ("folder", "directory") and not parts:
        return [("SHA-256", _NO_IMAGE_HASH), *_inventory_facts(run_audit)]
    integrity = mapping(run_summary.get("source")).get("source_integrity")
    put_off = {str(item.get("path") or "").casefold(): item.get("hash_status") for item in rows(integrity if isinstance(integrity, list) else [integrity])}
    facts = []
    for path, _size, digest in parts or [("", None, "")]:
        label = "SHA-256" if len(parts) < 2 else f"SHA-256 ({markdown_text(file_name(path))})"
        facts.append((label, markdown_code(digest) if digest else HASH_STATUS_TEXT.get(str(put_off.get(path.casefold())), UNKNOWN)))
    status = str(intake.get("hash_status") or "")
    algorithm = str(intake.get("hash_compared_algorithm") or "").upper().replace("SHA", "SHA-").replace("--", "-")
    reference = "이미지에 저장된 취득 해시" if intake.get("hash_reference") == "ewf_embedded" else "의뢰 때 받은 해시"
    if status == "matched":
        text = f"{reference}({algorithm})와 일치합니다."
    elif status == "mismatched":
        text = f"{reference}({algorithm})와 일치하지 않습니다. 증거를 다시 확인해야 합니다."
    elif any(digest for _path, _size, digest in parts):
        text = "분석할 때 이미지 파일을 읽어 계산한 값입니다. 취득 당시 해시와 비교한 기록은 없습니다."
    else:
        text = "계산한 해시가 없어 취득 당시 이미지와 같은지 확인하지 못했습니다."
    facts.append(("해시 확인", text))
    checked = time_cell(intake.get("hash_checked_at")) if status in ("matched", "mismatched") else ""
    if checked:
        facts.append(("해시 확인 시각", checked))
    return facts if parts else [*facts, *_inventory_facts(run_audit)]


def _inventory_facts(run_audit: Mapping[str, object] | None) -> list[tuple[str, str]]:
    inventory = mapping(mapping(run_audit.get("provenance")).get("input_root")) if run_audit else {}
    digest = inventory.get("inventory_sha256")
    if not digest:
        return []
    cut = " 파일이 많아 목록 일부만 넣었습니다." if inventory.get("inventory_truncated") else ""
    note = f"경로·크기·수정 시각 목록의 해시이며 파일 내용의 해시가 아닙니다.{cut}"
    return [("파일 목록 해시", f"{markdown_code(digest)}{LINE_BREAK}{note}")]


def evidence_timezone(run_summary: Mapping[str, object]) -> str:
    recorded = mapping(run_summary.get("disclosures"))
    zone = mapping(mapping(recorded.get("timezone")).get("evidence_timezone"))
    registry = mapping(mapping(recorded.get("registry_context")).get("timezone"))
    recorded_name = str(zone.get("name") or "")
    name = registry.get("time_zone_label_ko") or zone.get("label") or TIME_ZONE_KO_LABELS.get(recorded_name, recorded_name)
    if not name:
        return ""
    offset = str(zone.get("utc_offset") or "")
    if not offset or offset in str(name):
        return str(name)
    return f"{str(name).removesuffix(')')}, UTC{offset})" if str(name).endswith(")") else f"{name} (UTC{offset})"


def _system_facts(run_summary: Mapping[str, object]) -> list[tuple[str, str]]:
    registry = mapping(mapping(run_summary.get("disclosures")).get("registry_context"))
    version = registry.get("os_version")
    if isinstance(version, Mapping):
        product, build = str(version.get("product_name") or ""), str(version.get("current_build") or "")
        # WHY: provenance: runs made before os_name existed hold the registry's ProductName and build only.
        name = str(version.get("os_name") or windows_os_name(product, build))
        stored = f" (레지스트리의 제품 이름: {product})" if product and product != name else ""
        version = " ".join(str(part) for part in (name, version.get("display_version"), build) if part) + stored
    zone = evidence_timezone(run_summary)
    facts = [
        ("컴퓨터 이름", markdown_text(registry.get("computer_name") or "")),
        ("운영체제", markdown_text(version or "")),
        ("마지막 종료", time_cell(registry.get("last_shutdown_at"))),
        ("증거의 시간대", markdown_text(zone) if zone else "증거에서 확인되지 않음"),
    ]
    return [(label, value) for label, value in facts if value]
