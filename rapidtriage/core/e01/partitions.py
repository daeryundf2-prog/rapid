"""Partition table parsing, selection, and the partition browser contract."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from ..e01_native import partition_at
from ..e01_native.partitions import holds_data
from .contract import E01ExtractionError


def fsstat_filesystem_description(stdout: str) -> str:
    for line in (stdout or "").splitlines():
        if "file system type" in line.lower():
            _, _, value = line.partition(":")
            value = value.strip()
            if value:
                return value
    return ""


def build_e01_partition_browser_contract(
    *,
    partition_selection: Mapping[str, object] | None,
    partition_table: Sequence[Mapping[str, object]] | None,
    direct_extract_ready: bool,
    blocked_reason: str = "",
) -> dict[str, object]:
    selection = dict(partition_selection or {})
    rows = []
    selected_sector = _optional_int(selection.get("selected_start_sector"))
    recommended_sector = _optional_int(selection.get("recommended_start_sector"))
    requested_sector = _optional_int(selection.get("requested_start_sector"))
    for index, partition in enumerate(partition_table or [], start=1):
        start_sector = _optional_int(partition.get("start_sector"))
        row = {
            "partition_number": partition.get("partition_number", partition.get("slot", index)),
            "start_sector": start_sector,
            "byte_offset": partition.get("byte_offset"),
            "size_bytes": partition.get("size_bytes"),
            "sector_count": partition.get("sector_count"),
            "filesystem_guess": partition.get("filesystem_guess") or "unknown",
            "description": partition.get("description") or "",
            "supported_filesystem_hint": bool(partition.get("supported_filesystem_hint")),
            "recommended_for_recovery": bool(partition.get("recommended_for_recovery"))
            or (recommended_sector is not None and start_sector == recommended_sector),
            "selected_for_recovery": bool(partition.get("selected_for_recovery"))
            or (selected_sector is not None and start_sector == selected_sector),
            "manual_override_allowed": True,
        }
        if row["recommended_for_recovery"]:
            row["recommendation"] = "recommended"
        elif row["supported_filesystem_hint"]:
            row["recommendation"] = "supported-alternative"
        else:
            row["recommendation"] = "review-before-use"
        rows.append(row)
    if selected_sector is None and rows:
        selected = next((row for row in rows if row["selected_for_recovery"]), None)
        selected_sector = _optional_int((selected or {}).get("start_sector"))
    status = "ready" if rows else ("pending-mmls" if direct_extract_ready else "blocked")
    return {
        "profile_version": "e01-partition-browser-v1",
        "qc_prep_item": 2,
        "goal": "Let analysts inspect the mmls partition table, accept the recommendation, or manually override the start sector before extraction.",
        "status": status,
        "blocked_reason": blocked_reason if status == "blocked" else "",
        "columns": [
            "partition_number",
            "start_sector",
            "size_bytes",
            "filesystem_guess",
            "recommendation",
            "manual_override",
        ],
        "partition_count": len(rows),
        "supported_partition_count": sum(1 for row in rows if row["supported_filesystem_hint"]),
        "partitions": rows,
        "selected_start_sector": selected_sector,
        "recommended_start_sector": recommended_sector,
        "requested_start_sector": requested_sector,
        "manual_override": {
            "enabled": True,
            "input_id": "e01PartitionStartSectorInput",
            "field": "start_sector",
            "warning": "Only override the sector after reviewing mmls or trusted-tool partition evidence.",
        },
        "empty_state": (
            "Run E01 extraction/smoke or attach trusted mmls output to populate the partition table."
            if direct_extract_ready
            else "Resolve E01 preflight blockers before partition enumeration."
        ),
        "validation_evidence_required": [
            "mmls partition table transcript",
            "selected/recommended start-sector provenance",
            "manual override reason when the selected sector differs from the recommendation",
        ],
    }


def _optional_int(value: object) -> int | None:
    if value in (None, ""):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _enrich_native_partitions(rows: list[dict[str, object]]) -> list[dict[str, object]]:
    for row in rows:
        description = str(row.get("description") or "")
        row.setdefault("filesystem_guess", guess_partition_filesystem(description))
        row.setdefault("supported_filesystem_hint", is_supported_mmls_description(description))
        row.setdefault("recommended_for_recovery", False)
        row.setdefault("selected_for_recovery", False)
        row.setdefault("manual_override_allowed", "swap" not in description.lower())
    return rows


def unextracted_partitions_note(partitions: Sequence[Mapping[str, object]]) -> str:
    """Korean statement of the small or empty partitions a run left out; ``unread_partitions`` tells of the others."""
    left_out = [
        f"시작 섹터 {row.get('start_sector')} ({row.get('filesystem_guess') or 'unknown'}, "
        f"{int(row.get('size_bytes') or 0) / (1 << 20):,.0f} MB, {row.get('description') or '이름 없음'})"
        for row in partitions
        if not row.get("selected_for_recovery") and not holds_data(row)
    ]
    if not left_out:
        return ""
    return (
        f"이 이미지에는 추출하지 않은 파티션이 {len(left_out):,}개 있습니다: {'; '.join(left_out)}. "
        "필요하면 같은 이미지로 처리 작업을 추가하면서 고급 옵션의 ‘E01 파티션 시작 섹터’에 시작 섹터를 적으세요(명령줄은 --e01-partition-start-sector)."
    )


def _parse_mmls_row(line: str) -> tuple[str, str, int, int, int, str] | None:
    """Parse one mmls row into (slot, slot_tag, start_sector, end_sector, sector_count, description).

    Real Sleuth Kit output has five columns::

        006:  002       0000239616   1952422776   1952183161   Basic data partition

    where the second column is the GPT/DOS slot tag (``000``/``Meta``/``-------``),
    not the start sector. Legacy fixtures used a three-column form without the
    slot-tag column; both are accepted. ``Meta`` and ``Unallocated`` rows are
    dropped by the caller.
    """
    match = re.search(r"^\s*(\d+):\s+(Meta|-+|\d+(?::\d+)*)\s+(\d+)\s+(\d+)\s+(\d+)[ \t]*(.*)$", line)
    if match:
        return (
            match.group(1),
            match.group(2),
            int(match.group(3)),
            int(match.group(4)),
            int(match.group(5)),
            match.group(6).strip(),
        )
    legacy = re.search(r"^\s*(\d+):\s+(\d+)\s+(\d+)\s+(.+)$", line)
    if not legacy:
        return None
    start_sector = int(legacy.group(2))
    end_sector = int(legacy.group(3))
    if end_sector < start_sector:
        return None
    return (legacy.group(1), "", start_sector, end_sector, end_sector - start_sector + 1, legacy.group(4).strip())


def _is_mmls_partition_row(slot_tag: str, description: str) -> bool:
    lowered = description.lower()
    if "unallocated" in lowered:
        return False
    if slot_tag and (slot_tag == "Meta" or set(slot_tag) <= {"-"}):
        return False
    return True


_FILESYSTEM_NAMES = ("fat", "exfat", "ntfs", "basic data", "msdos", "ext2", "ext3", "ext4", "linux", "xfs")


def default_mmls_partition(partitions: Sequence[Mapping[str, object]]) -> int | None:
    """Start sector of the partition read when the examiner names none: the largest that can hold the user's files.

    A GPT description is the name somebody gave the partition. One that is not plain ASCII (a Korean Windows writes
    its own, and some Sleuth Kit builds print it as ``????``) says nothing about the content, so it also beats a
    smaller partition whose name does. An EFI partition counts as unnamed; a reserved one is taken only when alone.
    """

    def name(row: Mapping[str, object]) -> str:
        return str(row.get("description") or "").lower()

    def named(row: Mapping[str, object]) -> bool:
        return not name(row).startswith("efi ") and any(token in name(row) for token in _FILESYSTEM_NAMES)

    rows = [row for row in partitions if "swap" not in name(row)]
    if any(map(named, rows)):
        rows = [row for row in rows if named(row) or "?" in name(row) or not name(row).isascii()]
    else:
        rows = [row for row in rows if "reserved" not in name(row)] or rows
    largest = max(rows, key=lambda row: (int(str(row.get("sector_count") or 0)), named(row)), default=None)
    return None if largest is None else int(str(largest["start_sector"]))


def mmls_first_filesystem(text: str) -> int | None:
    return default_mmls_partition(parse_mmls_partitions(text))


def select_mmls_filesystem(text: str, *, preferred_start_sector: int | None = None) -> int | None:
    partitions = parse_mmls_partitions(text)
    if preferred_start_sector is None:
        return mmls_first_filesystem(text)
    for partition in partitions:
        if partition.get("start_sector") == preferred_start_sector:
            if not partition.get("supported_filesystem_hint") and not partition.get("manual_override_allowed"):
                raise E01ExtractionError(
                    f"requested partition start sector {preferred_start_sector} does not look like a supported filesystem"
                )
            return preferred_start_sector
    raise E01ExtractionError(f"requested partition start sector {preferred_start_sector} was not found in mmls output")


def parse_mmls_partitions(text: str) -> list[dict[str, object]]:
    partitions: list[dict[str, object]] = []
    sector_size = mmls_sector_size_bytes(text)
    for line in text.splitlines():
        parsed = _parse_mmls_row(line)
        if parsed is None:
            continue
        slot, slot_tag, start_sector, _end_sector, sector_count, description = parsed
        if not _is_mmls_partition_row(slot_tag, description):
            continue
        filesystem_guess = guess_partition_filesystem(description)
        partitions.append(
            {
                "slot": int(slot),
                "partition_number": int(slot),
                "start_sector": start_sector,
                "sector_count": sector_count,
                "sector_size_bytes": sector_size,
                "byte_offset": start_sector * sector_size,
                "size_bytes": sector_count * sector_size,
                "description": description,
                "filesystem_guess": filesystem_guess,
                "boot_flag": bool(re.search(r"\bboot\b|\*", description, re.IGNORECASE)),
                "supported_filesystem_hint": is_supported_mmls_description(description),
                "recommended_for_recovery": False,
                "selected_for_recovery": False,
                "manual_override_allowed": "swap" not in description.lower(),
            }
        )
    return partitions


def selected_partition_bytes(partition_table: Sequence[Mapping[str, object]], start_sector: int | None) -> int:
    """Size of the partition at ``start_sector``; 0 when the table has no such row or states no size."""
    row = next((row for row in partition_table if row.get("start_sector") == start_sector), {})
    return int(str(row.get("size_bytes") or 0)) or int(str(row.get("sector_count") or 0)) * int(str(row.get("sector_size_bytes") or 512))


def mark_selected_partition(
    partitions: Sequence[dict[str, object]],
    start_sector: int | None,
    *,
    recommended_start_sector: int | None = None,
) -> list[dict[str, object]]:
    marked: list[dict[str, object]] = []
    for partition in partitions:
        row = dict(partition)
        row["selected_for_recovery"] = start_sector is not None and row.get("start_sector") == start_sector
        row["recommended_for_recovery"] = (
            recommended_start_sector is not None and row.get("start_sector") == recommended_start_sector
        )
        marked.append(row)
    return marked


def build_partition_selection_metadata(
    partitions: Sequence[dict[str, object]],
    *,
    selected_start_sector: int,
    recommended_start_sector: int | None,
    requested_start_sector: int | None,
) -> dict[str, object]:
    selected = partition_at(partitions, selected_start_sector) or {}
    marked_partitions = mark_selected_partition(
        partitions,
        selected_start_sector,
        recommended_start_sector=recommended_start_sector,
    )
    return {
        "profile_version": "e01-partition-selection-v1",
        "selected_start_sector": selected_start_sector,
        "selected_byte_offset": selected.get("byte_offset"),
        "selected_size_bytes": selected.get("size_bytes"),
        "selected_filesystem_guess": selected.get("filesystem_guess", ""),
        "recommended_start_sector": recommended_start_sector,
        "requested_start_sector": requested_start_sector,
        "selection_source": (
            "user-request"
            if requested_start_sector is not None
            else (
                "largest-supported-filesystem"
                if selected.get("supported_filesystem_hint")
                else "largest-data-partition-unknown-filesystem"
            )
        ),
        "selected_supported_filesystem_hint": bool(selected.get("supported_filesystem_hint")),
        "selected_description": selected.get("description", ""),
        "partition_count": len(partitions),
        "supported_partition_count": sum(1 for item in partitions if item.get("supported_filesystem_hint")),
        "partition_browser_columns": [
            "partition_number",
            "start_sector",
            "byte_offset",
            "filesystem_guess",
            "size_bytes",
            "boot_flag",
            "recommended_for_recovery",
            "selected_for_recovery",
        ],
        "partition_browser_rows": marked_partitions,
        "manual_override": {
            "allowed": True,
            "field": "start_sector",
            "requested_start_sector": requested_start_sector,
            "warning_required_when_differs_from_recommendation": bool(
                requested_start_sector is not None and requested_start_sector != recommended_start_sector
            ),
        },
        "selection_warning": (
            ""
            if requested_start_sector is None or requested_start_sector == recommended_start_sector
            else "User-selected partition differs from the automatic recommendation; preserve the reason in case notes."
        ),
    }


def mmls_sector_size_bytes(text: str) -> int:
    match = re.search(r"Units are in\s+(\d+)[-\s]*byte sectors", text, re.IGNORECASE)
    if not match:
        return 512
    try:
        return int(match.group(1))
    except ValueError:
        return 512


def guess_partition_filesystem(description: str) -> str:
    lowered = description.lower()
    if "efi system" in lowered:
        return "fat"
    if "ntfs" in lowered:
        return "ntfs"
    if "exfat" in lowered:
        return "exfat"
    if "fat" in lowered:
        return "fat"
    if "xfs" in lowered:
        return "xfs"
    if "ext4" in lowered:
        return "ext4"
    if "ext3" in lowered:
        return "ext3"
    if "ext2" in lowered:
        return "ext2"
    if "swap" in lowered:
        return "swap"
    if "linux" in lowered:
        return "linux"
    if "basic data" in lowered:
        return "windows-basic-data"
    if "unallocated" in lowered:
        return "unallocated"
    return "unknown"


def is_supported_mmls_description(description: str) -> bool:
    lowered = description.lower()
    if "swap" in lowered:
        return False
    return any(token in lowered for token in ("fat", "exfat", "ntfs", "basic data", "efi system", "msdos", "ext2", "ext3", "ext4", "linux", "xfs"))
