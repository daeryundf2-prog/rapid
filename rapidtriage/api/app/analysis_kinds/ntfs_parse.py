"""``ntfs-meta`` row writers for $MFT, $UsnJrnl and $LogFile."""

from __future__ import annotations

import datetime as dt
import json
from array import array
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

from ....core.ntfs_logfile import ARTIFACT_TYPE as LOGFILE_TRANSACTION_TYPE
from ....core.ntfs_logfile import LogFileScan, iter_logfile_rows
from ....core.ntfs_timestamps import ARTIFACT_TYPE as TIMESTAMP_MISMATCH_TYPE
from ....core.ntfs_timestamps import (
    MISMATCH_SOURCES,
    ROW_SOURCE,
    SYSTEM_ROW_SOURCE,
    si_before_fn_threshold,
)
from ....core.ntfs_timestamps import mismatch_row as timestamp_mismatch_row
from ..analyses import AnalysisContext
from .ntfs_inputs import BOOT_SIBLING_NAMES

# parse_mft_record_headers stops after 5000 "FILE" hits (aligned or not), so a
# chunk keeps headroom for in-content "FILE" strings.
MFT_CHUNK_RECORDS = 2048
USN_WINDOW_BYTES = 16 * 1024 * 1024
USN_WINDOW_OVERLAP = 65536
USN_RECORD_LIMIT_PER_WINDOW = 10_000_000
# WHY: the limit counts per row source. Operating system files were 61,753 of the 61,941
# timestamp mismatches of a public Windows 7 NTFS image and would use up a shared limit.
TIMESTAMP_MISMATCH_MAX_ROWS = 2_000_000
# WHY: Row schema: ``path_status`` of a record that only holds more attributes of ``base_entry_number``; ``path`` is that file's.
EXTENSION_RECORD_STATUS = "extension-record-of-base-entry"

_MISSING = -1


class _NodeView(Mapping):
    """``resolve_mft_bounded_path`` node mapping over parallel arrays indexed by record number.

    Records are dense (number = offset // record size), so per record this
    keeps three ``int64`` (sequence, parent, parent sequence), a name offset
    and length into one UTF-8 ``bytearray`` and a namespace code -- no per-node
    dict or tuple. ``-1`` marks an absent record / missing reference.
    """

    def __init__(self) -> None:
        self._sequence = array("q")
        self._parent = array("q")
        self._parent_sequence = array("q")
        self._name_start = array("q")
        self._name_length = array("H")
        self._namespace = bytearray()
        self._in_use = bytearray()
        self._directory = bytearray()
        self._names = bytearray()
        self._namespaces: list[str] = []
        self._namespace_codes: dict[str, int] = {}
        self._count = 0

    def add(self, number: int, *, sequence: int, name: str, parent: object, parent_sequence: object, namespace: str, in_use: bool, directory: bool) -> None:
        if number < 0:
            return
        grow = number + 1 - len(self._sequence)
        if grow > 0:
            fill = [_MISSING] * grow
            for column in (self._sequence, self._parent, self._parent_sequence, self._name_start):
                column.extend(fill)
            self._name_length.extend([0] * grow)
            self._namespace.extend(b"\x00" * grow)
            self._in_use.extend(b"\x00" * grow)
            self._directory.extend(b"\x00" * grow)
        if self._sequence[number] == _MISSING:
            self._count += 1
        encoded = name.encode("utf-8", "surrogatepass")[:65535]
        self._sequence[number] = max(0, int(sequence))
        self._parent[number] = int(parent) if isinstance(parent, int) and parent >= 0 else _MISSING
        self._parent_sequence[number] = (
            int(parent_sequence) if isinstance(parent_sequence, int) and parent_sequence >= 0 else _MISSING
        )
        self._name_start[number] = len(self._names)
        self._name_length[number] = len(encoded)
        self._names.extend(encoded)
        code = self._namespace_codes.get(namespace)
        if code is None and len(self._namespaces) < 255:
            self._namespaces.append(namespace)
            code = self._namespace_codes[namespace] = len(self._namespaces)
        self._namespace[number] = code or 0
        self._in_use[number] = in_use
        self._directory[number] = directory

    def __contains__(self, key: object) -> bool:
        return isinstance(key, int) and 0 <= key < len(self._sequence) and self._sequence[key] != _MISSING

    def __getitem__(self, key: int) -> dict[str, object]:
        if key not in self:
            raise KeyError(key)
        start = self._name_start[key]
        parent = self._parent[key]
        parent_sequence = self._parent_sequence[key]
        code = self._namespace[key]
        return {
            "record_number": key,
            "sequence_number": self._sequence[key],
            "name": bytes(self._names[start : start + self._name_length[key]]).decode("utf-8", "surrogatepass"),
            "parent_record_number": "" if parent == _MISSING else parent,
            "parent_sequence_number": "" if parent_sequence == _MISSING else parent_sequence,
            "namespace": self._namespaces[code - 1] if code else "",
            "in_use": bool(self._in_use[key]),
            "directory": bool(self._directory[key]),
        }

    def __iter__(self) -> Iterator[int]:
        return (number for number, sequence in enumerate(self._sequence) if sequence != _MISSING)

    def __len__(self) -> int:
        return self._count


def _file_name_times(file_name: Mapping[str, object]) -> dict[str, object]:
    times = file_name.get("timestamps") if isinstance(file_name.get("timestamps"), Mapping) else {}
    return {f"fn_{name}": times.get(name) for name in ("created_at", "modified_at", "mft_modified_at", "accessed_at")}


class _ExtensionRecords:
    """Names and the unnamed stream size that extension records hold for their base record.

    A record that runs out of space moves whole attributes to extension records (``$ATTRIBUTE_LIST``); a file with
    many hard links or a fragmented file has its ``$FILE_NAME`` or the start of its ``$DATA`` there.
    """

    def __init__(self) -> None:
        self._names: dict[int, list[tuple[int, Mapping[str, object]]]] = {}
        self._sizes: dict[int, tuple[int, int]] = {}

    def add(self, record: Mapping[str, object], file_name: Mapping[str, object], base: Mapping[str, int]) -> None:
        from ....artifacts.windows.filesystem import mft_data_size

        number, sequence = base["record_number"], base["sequence_number"]
        if file_name:
            self._names.setdefault(number, []).append((sequence, file_name))
        size = mft_data_size(record)
        if size is not None:
            self._sizes[number] = (sequence, size)

    def name_base_nodes(self, nodes: _NodeView) -> dict[int, Mapping[str, object]]:
        """The ``$FILE_NAME`` that names each base record better than its own ones; ``nodes`` gets the same name."""
        from ....artifacts.windows.filesystem import (
            mft_preferred_file_name_entry,
            same_mft_generation,
        )

        chosen: dict[int, Mapping[str, object]] = {}
        for number, found in self._names.items():
            if number not in nodes:
                continue
            node = nodes[number]
            names = [name for sequence, name in found if same_mft_generation(sequence, int(node["sequence_number"]), node["in_use"])]
            own = [{"file_name": node["name"], "namespace": node["namespace"]}] if node["name"] else []
            best = mft_preferred_file_name_entry({"file_name_entries": [*own, *names]})
            parent = best.get("parent_reference")
            if not isinstance(parent, Mapping):
                continue
            chosen[number] = best
            nodes.add(
                number, sequence=int(node["sequence_number"]), name=str(best.get("file_name") or ""),
                parent=parent.get("record_number"), parent_sequence=parent.get("sequence_number"),
                namespace=str(best.get("namespace") or ""), in_use=bool(node["in_use"]),
                directory=bool(node["directory"]),
            )
        return chosen

    def size(self, details: Mapping[str, object]) -> int | None:
        """The stream size found for the base record of the row ``details``."""
        from ....artifacts.windows.filesystem import same_mft_generation

        sequence, size = self._sizes.get(int(details["entry_number"]), (-1, None))
        return size if same_mft_generation(sequence, int(details["sequence_number"]), details["in_use"]) else None


def _mft_row_details(
    record: Mapping[str, object], file_name: Mapping[str, object], parent: Mapping[str, object], *, number: int, record_offset: int
) -> dict[str, object]:
    """Row details of one FILE record, before its path is reconstructed."""
    from ....artifacts.windows.filesystem import mft_data_size, split_mft_reference

    name = str(file_name.get("file_name") or "")
    si = record.get("standard_information") if isinstance(record.get("standard_information"), Mapping) else {}
    si_times = si.get("timestamps") if isinstance(si.get("timestamps"), Mapping) else {}
    fn_times = file_name.get("timestamps") if isinstance(file_name.get("timestamps"), Mapping) else {}
    base = split_mft_reference(int(record.get("base_file_reference") or 0))
    return {
        "entry_number": number,
        "base_entry_number": base["record_number"] if any(base.values()) else None,
        "base_sequence_number": base["sequence_number"] if any(base.values()) else None,
        "sequence_number": record.get("sequence_number"),
        "in_use": bool(record.get("in_use")),
        "directory": bool(record.get("directory")),
        # Unnamed records (no $FILE_NAME: extension/unused records) carry
        # name null; the console titles them by entry_number + in_use.
        "name": name or None,
        "parent_entry_number": parent.get("record_number"),
        "size": mft_data_size(record),
        "created_at": si_times.get("created_at") or fn_times.get("created_at"),
        "modified_at": si_times.get("modified_at") or fn_times.get("modified_at"),
        "mft_modified_at": si_times.get("mft_modified_at") or fn_times.get("mft_modified_at"),
        "accessed_at": si_times.get("accessed_at") or fn_times.get("accessed_at"),
        # $STANDARD_INFORMATION and $FILE_NAME times kept apart
        # (the merged fields above prefer $SI and fall back to $FN).
        "si_created_at": si_times.get("created_at"),
        "si_modified_at": si_times.get("modified_at"),
        "si_mft_modified_at": si_times.get("mft_modified_at"),
        "si_accessed_at": si_times.get("accessed_at"),
        **_file_name_times(file_name),
        "file_attributes": si.get("file_attributes") if si else file_name.get("file_attributes"),
        "attributes": list(si.get("file_attribute_names") or [])
        if si
        else list(file_name.get("file_attribute_names") or []),
        "record_offset": record_offset,
        "flags": record.get("flags"),
        "validation_status": record.get("validation_status"),
    }


def _stage_mft_records(
    ctx: AnalysisContext, engine, mft_path: Path, nodes: _NodeView, extensions: _ExtensionRecords, record_size: int, staging: Path
) -> tuple[int, int]:
    """Write the row details of every record to ``staging`` and its name and parent to ``nodes``.

    Returns the count of the records and of the slots that hold something without a ``FILE`` signature."""
    from ....artifacts.windows.filesystem import (
        mft_preferred_file_name_entry,
        split_mft_reference,
        unreadable_mft_slots,
    )

    record_count = unreadable = 0
    with mft_path.open("rb") as handle, staging.open("w", encoding="utf-8", errors="backslashreplace") as out:
        base = 0
        while True:
            ctx.check_cancel()
            blob = handle.read(MFT_CHUNK_RECORDS * record_size)
            if not blob:
                break
            for record in engine.parse_mft_record_headers(blob):
                offset = int(record.get("record_offset") or 0)
                if offset % record_size:
                    continue  # "FILE" inside record content, not a record header
                number = (base + offset) // record_size
                file_name = mft_preferred_file_name_entry(record)
                parent = file_name.get("parent_reference") if isinstance(file_name.get("parent_reference"), Mapping) else {}
                nodes.add(
                    number,
                    sequence=int(record.get("sequence_number") or 0),
                    name=str(file_name.get("file_name") or ""),
                    parent=parent.get("record_number", ""),
                    parent_sequence=parent.get("sequence_number", ""),
                    namespace=str(file_name.get("namespace") or ""),
                    in_use=bool(record.get("in_use")),
                    directory=bool(record.get("directory")),
                )
                if record.get("base_file_reference"):
                    extensions.add(record, file_name, split_mft_reference(int(record["base_file_reference"])))
                details = _mft_row_details(record, file_name, parent, number=number, record_offset=base + offset)
                out.write(json.dumps(details, ensure_ascii=False) + "\n")
                record_count += 1
            unreadable += unreadable_mft_slots(blob, record_size)
            chunk_records = len(blob) // record_size
            base += len(blob)
            ctx.advance(chunk_records, message=f"MFT 파싱 · 레코드 {record_count:,}개")
    return record_count, unreadable


class _MismatchCounts:
    """Rows written for one ``details.source`` of the mismatch rows."""

    def __init__(self) -> None:
        self.reasons: Counter[str] = Counter()
        self.rows = 0
        self.in_use = 0
        self.deleted = 0

    def add(self, mismatch: Mapping[str, object]) -> None:
        self.reasons.update(mismatch["reasons"])  # type: ignore[arg-type]
        self.rows += 1
        # Same rule as the in_use=true/false row filter: only a boolean counts; a row
        # without one is reported apart (never as deleted).
        if mismatch.get("in_use") is True:
            self.in_use += 1
        elif mismatch.get("in_use") is False:
            self.deleted += 1

    def summary(self, prefix: str) -> dict[str, object]:
        return {
            f"{prefix}_count": self.rows,
            f"{prefix}_in_use_count": self.in_use,
            f"{prefix}_deleted_count": self.deleted,
            f"{prefix}_in_use_unknown_count": self.rows - self.in_use - self.deleted,
            f"{prefix}_reason_counts": dict(self.reasons),
        }


class _MismatchRows:
    """Writer + counters of the ``ntfs-timestamp-mismatch`` rows of one $MFT."""

    def __init__(self, ctx: AnalysisContext, reference: dt.datetime) -> None:
        self.ctx = ctx
        self.reference = reference
        self.si_before_fn_seconds = si_before_fn_threshold()
        self.written = {source: _MismatchCounts() for source in MISMATCH_SOURCES}
        self.reasons_all: Counter[str] = Counter()
        self.total = 0
        self.capped = False

    def write(self, details: Mapping[str, object], *, path: str, mft_row_index: int) -> None:
        """The mismatch row of the MFT row ``mft_row_index`` when its $SI/$FN times disagree (row cap applied)."""
        mismatch = timestamp_mismatch_row(
            details, reference=self.reference, mft_row_index=mft_row_index, si_before_fn_seconds=self.si_before_fn_seconds
        )
        if mismatch is None:
            return
        self.total += 1
        self.reasons_all.update(mismatch["reasons"])  # type: ignore[arg-type]
        counts = self.written[str(mismatch["source"])]
        if counts.rows >= TIMESTAMP_MISMATCH_MAX_ROWS:
            self.capped = True
            return
        counts.add(mismatch)
        self.ctx.write_row(self.ctx.row(mismatch, path=path, artifact_type=TIMESTAMP_MISMATCH_TYPE))

    def summary(self) -> dict[str, object]:
        return {
            "timestamp_mismatch_status": "parsed",
            **self.written[ROW_SOURCE].summary("timestamp_mismatch"),
            **self.written[SYSTEM_ROW_SOURCE].summary("timestamp_mismatch_system"),
            "timestamp_mismatch_reason_counts_all": dict(self.reasons_all),
            "timestamp_mismatch_total_count": self.total,
            "timestamp_mismatch_capped": self.capped,
            "timestamp_mismatch_si_before_fn_seconds": self.si_before_fn_seconds,
            "timestamp_mismatch_reference_time": self.reference.isoformat(),
        }


def parse_mft_file(
    ctx: AnalysisContext,
    mft_path: Path,
    nodes: _NodeView,
    record_size: int,
    *,
    mismatch_reference: dt.datetime | None = None,
) -> dict[str, object]:
    """Parse ``MFT.bin`` chunk by chunk into rows (paths via the bounded parent cache).

    With ``mismatch_reference`` (the analysis start), every MFT row whose $SI/$FN
    times disagree is followed by an ``ntfs-timestamp-mismatch`` row
    (``core.ntfs_timestamps``) that points back at it (``mft_row_index``).
    """
    from ....artifacts.windows.filesystem import (
        resolve_mft_bounded_path,
        same_mft_generation,
    )
    from ....core.ntfs_native import resolve_ntfs_engine

    # Reads no Python-only field (tests/test_rapid_ntfs_parity.py audits every key read).
    engine = resolve_ntfs_engine()

    staging = ctx.directory / "mft-records.staging.jsonl"
    extensions = _ExtensionRecords()
    record_count, unreadable = _stage_mft_records(ctx, engine, mft_path, nodes, extensions, record_size, staging)
    ctx.set_message("MFT 경로 재구성 중")
    extension_names = extensions.name_base_nodes(nodes)
    status_counts: Counter[str] = Counter()
    in_use = 0
    mismatches = _MismatchRows(ctx, mismatch_reference) if mismatch_reference is not None else None
    with staging.open("r", encoding="utf-8") as handle:
        for index, line in enumerate(handle):
            if index % 4096 == 0:
                ctx.check_cancel()
            details = json.loads(line)
            number, base_number = int(details["entry_number"]), details["base_entry_number"]
            moved_name = extension_names.get(number)
            if moved_name is not None:
                details.update(
                    name=moved_name["file_name"], parent_entry_number=moved_name["parent_reference"]["record_number"], **_file_name_times(moved_name)
                )
            if details["size"] is None and base_number is None:
                details["size"] = extensions.size(details)
            path_status = EXTENSION_RECORD_STATUS
            resolved: Mapping[str, object] = {}
            if base_number is None:
                resolved = resolve_mft_bounded_path(number, nodes)
                path_status = resolved.get("status")
            elif base_number in nodes and same_mft_generation(
                details["base_sequence_number"], int(nodes[base_number]["sequence_number"]), nodes[base_number]["in_use"]
            ):
                resolved = resolve_mft_bounded_path(base_number, nodes)
            path = str(resolved.get("path") or details.get("name") or "")
            status_counts[str(path_status or "")] += 1
            parent_path = path.rsplit("\\", 1)[0] if "\\" in path.strip("\\") else "\\"
            details.update({"source": "mft", "path": path, "parent_path": parent_path, "path_status": path_status})
            in_use += 1 if details.get("in_use") else 0
            mft_row_index = ctx.rows_written
            ctx.write_row(ctx.row(details, path=path))
            if mismatches is not None:
                mismatches.write(details, path=path, mft_row_index=mft_row_index)
    staging.unlink(missing_ok=True)
    return {
        "mft_record_size": record_size,
        "mft_record_count": record_count,
        "mft_in_use_count": in_use,
        "mft_deleted_count": record_count - in_use,
        "mft_unreadable_record_count": unreadable,
        "path_status_counts": dict(status_counts),
        **engine.provenance("mft"),
        **(mismatches.summary() if mismatches is not None else {}),
    }


def parse_usn_file(ctx: AnalysisContext, journal_path: Path, nodes: _NodeView) -> dict[str, object]:
    from ....artifacts.windows.filesystem import (
        resolve_mft_bounded_path,
        same_mft_generation,
    )
    from ....core.ntfs_native import resolve_ntfs_engine

    # Reads no Python-only field (tests/test_rapid_ntfs_parity.py audits every key read).
    engine = resolve_ntfs_engine()

    size = journal_path.stat().st_size
    parent_paths: dict[int, tuple[str, str]] = {}
    count = 0
    position = 0
    with journal_path.open("rb") as handle:
        while position < size:
            ctx.check_cancel()
            handle.seek(position)
            blob = handle.read(USN_WINDOW_BYTES + USN_WINDOW_OVERLAP)
            if len(blob) < 60:
                break
            last_window = position + len(blob) >= size
            scan = engine.parse_usn_record_scan(
                blob,
                record_limit=USN_RECORD_LIMIT_PER_WINDOW,
                max_scan_bytes=None if last_window else USN_WINDOW_BYTES,
            )
            records = scan.get("records") or []
            for record in records:
                file_ref = record.get("file_reference_number_decoded") or {}
                parent_ref = record.get("parent_file_reference_number_decoded") or {}
                parent_number = parent_ref.get("record_number") if isinstance(parent_ref, Mapping) else None
                parent_path, path_status = "", "partial-parent-outside-bounded-scan"
                if isinstance(parent_number, int) and parent_number in nodes:
                    parent_node = nodes[parent_number]
                    if not same_mft_generation(int(parent_ref["sequence_number"]), int(parent_node["sequence_number"]), parent_node["in_use"]):
                        # WHY: Record format: another sequence number is another directory in the reused record.
                        path_status = "partial-parent-sequence-mismatch"
                    else:
                        if parent_number not in parent_paths:
                            found = resolve_mft_bounded_path(parent_number, nodes)
                            parent_paths[parent_number] = str(found.get("path") or ""), str(found.get("status") or "")
                        parent_path, path_status = parent_paths[parent_number]
                file_name = str(record.get("file_name") or "")
                path = f"{parent_path.rstrip(chr(92))}\\{file_name}" if parent_path else file_name
                ctx.write_row(
                    ctx.row(
                        {
                            "source": "usn",
                            "usn": record.get("usn"),
                            "reason": record.get("reason"),
                            "reason_flags": record.get("reason_flags"),
                            "file_name": file_name,
                            "timestamp": record.get("timestamp"),
                            "entry_number": file_ref.get("record_number") if isinstance(file_ref, Mapping) else None,
                            "sequence_number": file_ref.get("sequence_number") if isinstance(file_ref, Mapping) else None,
                            "parent_entry_number": parent_number,
                            "parent_path": parent_path or None,
                            "path": path,
                            "path_status": path_status,
                            "file_attributes": record.get("file_attribute_names"),
                            "record_offset": position + int(record.get("record_offset") or 0),
                            "validation_status": record.get("validation_status"),
                        },
                        path=path,
                    )
                )
            count += len(records)
            ctx.extend(len(records), message=f"USN 파싱 · 레코드 {count:,}개")
            if last_window:
                break
            position += max(int(scan.get("last_scanned_offset") or 0), 1)
    return {"usn_record_count": count, "usn_scanned_bytes": size, **engine.provenance("usn")}


def ntfs_cluster_size(
    image: Path | None,
    partition: Mapping[str, object] | None,
    siblings: list[Path],
    *,
    sibling_boot: bool = True,
    boot_files: Sequence[Path] = (),
) -> int | None:
    """Volume cluster size from the NTFS boot sector: the partition start of a raw image, the
    ``boot_files`` (an extracted ``$Boot`` already checked), or -- with ``sibling_boot`` -- a
    ``$Boot`` next to the $MFT/$LogFile; ``None`` when none is readable (EWF images)."""
    from ....core.e01_native.media import is_ewf_file
    from ....core.ntfs_logfile import boot_sector_cluster_size

    candidates: list[tuple[Path, int]] = []
    if image is not None and isinstance(partition, Mapping) and partition.get("start_sector") is not None:
        try:
            if not is_ewf_file(image):
                offset = partition.get("byte_offset")
                # byte_offset (when known) keeps 4Kn partitions right; start_sector counts 512-byte sectors.
                byte_offset = int(offset) if offset is not None else int(partition["start_sector"]) * 512  # type: ignore[call-overload]
                candidates.append((image, byte_offset))
        except (TypeError, ValueError):
            pass
    candidates.extend((path, 0) for path in boot_files)
    if sibling_boot:
        for folder in {path.parent for path in siblings}:
            candidates.extend((folder / name, 0) for name in BOOT_SIBLING_NAMES)
    for path, offset in candidates:
        try:
            with path.open("rb") as handle:
                handle.seek(offset)
                size = boot_sector_cluster_size(handle.read(512))
        except OSError:
            continue
        if size:
            return size
    return None


def parse_logfile(
    ctx: AnalysisContext, logfile_path: Path, *, mft_record_size: int, cluster_size: int | None = None
) -> dict[str, object]:
    """``$LogFile`` -> ``ntfs-logfile-transaction`` rows (``core.ntfs_logfile``; corrupt pages isolated)."""
    scan = LogFileScan()
    count = 0
    ctx.set_message("$LogFile 파싱 중")
    try:
        for row in iter_logfile_rows(
            logfile_path, cluster_size=cluster_size, mft_record_size=mft_record_size, scan=scan,
            check_cancel=ctx.check_cancel,
        ):
            name = row.get("file_name")
            ctx.write_row(ctx.row(row, path=str(name) if name else None, artifact_type=LOGFILE_TRANSACTION_TYPE))
            count += 1
            if count % 50_000 == 0:
                ctx.extend(50_000, message=f"$LogFile 파싱 · 레코드 {count:,}개")
    except OSError as exc:
        return {"logfile_status": "failed", "logfile_error": f"$LogFile을 읽을 수 없습니다: {exc}", "logfile_path": str(logfile_path)}
    ctx.extend(count % 50_000, message=f"$LogFile 파싱 · 레코드 {count:,}개")
    return {
        "logfile_status": "parsed",
        "logfile_path": str(logfile_path),
        "logfile_transaction_count": count,
        **scan.summary(),
    }
