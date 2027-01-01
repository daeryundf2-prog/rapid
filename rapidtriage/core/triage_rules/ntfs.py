"""NTFS indicators: $MFT / $UsnJrnl / ADS / Recycle Bin (catalogue: Windows §6)."""

from __future__ import annotations

import datetime as dt
from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping
from pathlib import PureWindowsPath

from ..content_signatures import WINDOWS_PE_KIND
from ..filetime import parse_iso_utc
from ..ntfs_set_back import (
    BATCH_FILES,
    BATCH_SECONDS,
    SI_BEFORE_FN_MIN_DELTA_SECONDS,
    JournalHistory,
)
from ..ntfs_volume import previous_mft_sequence, volume_folder
from .base import (
    FlagContext,
    RowRef,
    RowView,
    Rule,
    RuleResult,
    as_list,
    evidence,
    extension,
    parse_time,
    register,
    select,
    window_groups,
)

MFT_TYPES = frozenset({"mft-record", "mft-file"})
USN_TYPES = frozenset({"usn-record"})
IMPORT_PARSER = "windows-filesystem-import"
MFT_ROWS = select(collections={"artifacts", "analysis"}, kinds={"ntfs-meta", "windows-filesystem"})
TIME_NAMES = ("created_at", "modified_at", "mft_modified_at", "accessed_at")


def row_source(row: RowView) -> str:
    """``mft`` / ``usn`` / ``""`` for an NTFS metadata row."""
    if row.collection == "analysis":
        return row.text("source")
    if row.type in MFT_TYPES:
        return "mft"
    if row.type in USN_TYPES:
        return "usn"
    return ""


def _attribute_times(attribute: object) -> Mapping[str, object]:
    times = attribute.get("timestamps") if isinstance(attribute, Mapping) else None
    return times if isinstance(times, Mapping) else {}


def mft_times(row: RowView, parse: Callable[[object], dt.datetime | None] = parse_time) -> dict[str, dt.datetime | None]:
    """``si_*`` / ``fn_*`` times of an MFT row (analysis rows: flat keys; artifact rows: nested attributes)."""
    times: dict[str, dt.datetime | None] = {}
    si, fn = _attribute_times(row.get("standard_information")), _attribute_times(next(iter(as_list(row.get("file_name_entries"))), None))
    for name in TIME_NAMES:
        times[f"si_{name}"] = parse(row.get(f"si_{name}")) or parse(si.get(name))
        times[f"fn_{name}"] = parse(row.get(f"fn_{name}")) or parse(fn.get(name))
    return times


VolumeKey = tuple[str, str, bool]
EntryKey = tuple[VolumeKey, int]


def volume_key(row: RowView) -> VolumeKey:
    """The volume of an NTFS row: the analysis (one volume each), or the evidence folder that the metadata file is the root of."""
    if row.collection == "analysis":
        return row.kind, "", False
    return row.kind, str(volume_folder(PureWindowsPath(row.text("source_path")))).lower(), row.text("parser") == IMPORT_PARSER


def usn_reasons(row: RowView) -> str:
    parts = [str(item) for item in as_list(row.get("reason_flags"))] or [row.text("reason")]
    return "|".join(parts).upper()


def mft_path(row: RowView) -> str:
    return row.text("path", "file_path", "name", "file_name")


@register("ntfs.zero_subsecond")
class ZeroSubsecond(Rule):
    """$SI Created and Modified with zero sub-seconds while $FN Created has sub-seconds (second-precision tool)."""

    selector = MFT_ROWS

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row_source(row) != "mft":
            return None
        times = mft_times(row)
        si_created, si_modified, fn_created = times["si_created_at"], times["si_modified_at"], times["fn_created_at"]
        if si_created is None or si_modified is None or fn_created is None:
            return None
        if si_created.microsecond or si_modified.microsecond or not fn_created.microsecond:
            return None
        return RuleResult(evidence(path=mft_path(row), si_created_at=si_created, si_modified_at=si_modified, fn_created_at=fn_created))


class _UsnMftJoin(Rule):
    """MFT rows and USN rows of one volume joined on the MFT entry and its generation in :meth:`joined`."""

    selector = MFT_ROWS

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.mft: dict[EntryKey, tuple[dict[str, dt.datetime | None], float | None]] = {}
        self.usn: list[tuple[RowRef, EntryKey, float | None, dt.datetime, str, str]] = []
        self.sources: dict[tuple[VolumeKey, str], set[str]] = defaultdict(set)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        source = row_source(row)
        number = row.number("entry_number", "record_number")
        if not source or number is None:
            return None
        key = volume_key(row), int(number)
        self.sources[key[0], source].add(row.text("source_path"))
        if source == "mft":
            sequence = row.number("sequence_number")
            # WHY: Record format: the sequence number is incremented when a record is freed, so the file that was
            # deleted from a free record had the number before it.
            freed = row.flag("in_use") is False or row.flag("deleted_hint") is True
            self.add_mft(row, key, previous_mft_sequence(int(sequence)) if sequence and freed else sequence)
        elif source == "usn":
            moment = row.time("timestamp")
            if moment is not None:
                self.add_usn(row, key, moment, usn_reasons(row))
        return None

    def add_mft(self, row: RowView, key: EntryKey, sequence: float | None) -> None:
        times = mft_times(row)
        if any(times.values()):
            self.mft[key] = (times, sequence)

    def add_usn(self, row: RowView, key: EntryKey, moment: dt.datetime, reasons: str) -> None:
        if self.wants(reasons):
            self.usn.append((row.ref, key, row.number("sequence_number"), moment, reasons, mft_path(row)))

    def ambiguous(self, volume: VolumeKey) -> bool:
        # WHY: Export format: neither export names its volume, so with two of a kind in one folder the source is unknown.
        return volume[2] and any(len(self.sources[volume, source]) > 1 for source in ("mft", "usn"))

    def joined(self) -> Iterator[tuple[RowRef, EntryKey, dt.datetime, str, str, dict[str, dt.datetime | None]]]:
        """USN rows with the times of their file's MFT row; a record reused by another file is left out."""
        for ref, key, sequence, moment, reasons, path in self.usn:
            if self.ambiguous(key[0]):
                continue
            times, mft_sequence = self.mft.get(key, ({}, None))
            if times and (sequence is None or mft_sequence is None or sequence == mft_sequence):
                yield ref, key, moment, reasons, path, times

    def wants(self, reasons: str) -> bool:
        raise NotImplementedError


@register("ntfs.si_before_fn")
class SiSetBack(_UsnMftJoin):
    """$SI times set back after the journal recorded the creation of the file (:mod:`rapidtriage.core.ntfs_set_back`)."""

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.history: JournalHistory[tuple[EntryKey, int]] = JournalHistory()
        self.times: dict[tuple[EntryKey, int], tuple[RowRef, str, dt.datetime, dt.datetime, dt.datetime, dt.datetime | None]] = {}

    def add_mft(self, row: RowView, key: EntryKey, sequence: float | None) -> None:
        # WHY: Timestamp format: a FILETIME just after 1601 is a value that a program wrote, so it is compared like any other.
        times = mft_times(row, parse_iso_utc)
        fn_created, created, modified = times["fn_created_at"], times["si_created_at"], times["si_modified_at"]
        if sequence is not None and fn_created is not None and created is not None and modified is not None and created < fn_created:
            self.times[key, int(sequence)] = (row.ref, mft_path(row), fn_created, created, modified, times["si_mft_modified_at"])

    def add_usn(self, row: RowView, key: EntryKey, moment: dt.datetime, reasons: str) -> None:
        sequence = row.number("sequence_number")
        if sequence is not None:
            self.history.add((key, int(sequence)), moment, reasons)

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        found = self.history.set_back(
            ((key, *times[2:]) for key, times in self.times.items() if not self.ambiguous(key[0][0])),
            min_seconds=float(self.param("min_delta_seconds", SI_BEFORE_FN_MIN_DELTA_SECONDS)),
            batch_seconds=float(self.param("batch_seconds", BATCH_SECONDS)),
            batch_files=int(self.param("batch_files", BATCH_FILES)),
        )
        for key, item in found.items():
            ref, path, fn_created, created, modified, entry_modified = self.times[key]
            if item.no_original_time:
                notes = ["원본 파일의 시각일 수 없는 값(1980년 이전): 삭제·시각 조작 도구"]
            elif item.entry_modified_set_back:
                notes = ["$SI MFT 수정 시각도 생성 전으로 되돌려짐"]
            else:
                notes = ["$SI 생성·수정만 되돌려짐: 동기화·설치 프로그램도 이렇게 함"]
            if item.batch_files > 1:
                notes.append(f"1분 안팎에 같은 변경 {item.batch_files}개 파일")
            yield ref, RuleResult(
                evidence(
                    path=path, si_created_at=created, si_modified_at=modified, si_mft_modified_at=entry_modified, fn_created_at=fn_created,
                    usn_created_at=item.created, usn_attributes_changed_at=item.changed,
                ),
                note=" · ".join(notes),
                grade=item.grade,
            )


@register("ntfs.fn_manipulation")
class FnManipulation(_UsnMftJoin):
    """$FN Created of a renamed file earlier than its creation in the journal: $SI was set back before the rename.

    A rename copies the $SI times, as they were before it, to $FN; they lie before the rename for every file. Only a
    creation time that is also earlier than the USN FILE_CREATE of the file was set by a program.
    """

    def wants(self, reasons: str) -> bool:
        return "FILE_CREATE" in reasons or "RENAME_NEW_NAME" in reasons

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        tolerance = dt.timedelta(seconds=float(self.param("tolerance_seconds", 2)))
        created: dict[EntryKey, dt.datetime] = {}
        renamed: dict[EntryKey, tuple[RowRef, dt.datetime, str, dt.datetime | None]] = {}
        for ref, key, moment, reasons, path, times in self.joined():
            if "FILE_CREATE" in reasons:
                created[key] = min(moment, created.get(key, moment))
            if "RENAME_NEW_NAME" in reasons and (key not in renamed or moment > renamed[key][1]):
                renamed[key] = (ref, moment, path, times.get("fn_created_at"))
        for key, (ref, moment, path, fn_created) in renamed.items():
            usn_created = created.get(key)
            if usn_created is not None and fn_created is not None and usn_created <= moment and fn_created < usn_created - tolerance:
                yield ref, RuleResult(
                    evidence(path=path, usn_created_at=usn_created, rename_at=moment, fn_created_at=fn_created),
                    note="USN에 기록된 파일 생성보다 $FN 생성 시각이 앞섬",
                )


@register("ntfs.usn_basic_info_change")
class UsnBasicInfoChange(_UsnMftJoin):
    """USN BASIC_INFO_CHANGE whose entry's $SI Modified lies more than ``backdate_days`` before the change (never alone)."""

    def wants(self, reasons: str) -> bool:
        return "BASIC_INFO_CHANGE" in reasons

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        backdate = dt.timedelta(days=float(self.param("backdate_days", 1)))
        for ref, _key, moment, reasons, path, times in self.joined():
            si_modified = times.get("si_modified_at")
            if si_modified is not None and si_modified < moment - backdate:
                yield ref, RuleResult(
                    evidence(path=path, usn_time=moment, si_modified_at=si_modified, reasons=reasons),
                    note="속성 변경과 같은 플래그: 단독 판단 금지",
                )


@register("ntfs.time_inversion")
class TimeInversion(Rule):
    """$SI Modified earlier than $SI Created (typical of copies, also of manipulation).

    The $MFT rows of the collector are an inventory of the volume, where a third of the files can be such copies; its
    ``mft-file`` row holds their number.
    """

    selector = MFT_ROWS

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row_source(row) != "mft" or (row.collection == "artifacts" and row.text("parser") != IMPORT_PARSER):
            return None
        times = mft_times(row)
        created, modified = times["si_created_at"], times["si_modified_at"]
        if created is None or modified is None or modified >= created - dt.timedelta(seconds=1):
            return None
        return RuleResult(evidence(path=mft_path(row), si_created_at=created, si_modified_at=modified))


@register("ntfs.ads_executable")
class AdsExecutable(Rule):
    """Alternate data stream (not Zone.Identifier) whose content is a PE (MZ) file."""

    selector = select(types={"ads-stream-candidate"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        stream = row.text("stream_name")
        if stream.lower().strip(":").removesuffix(":$data") == "zone.identifier":
            return None
        kind = row.text("detected_signature_kind").lower()
        if not kind and row.text("stream_family").lower() == f"embedded-{WINDOWS_PE_KIND}":
            kind = WINDOWS_PE_KIND
        header = row.text("header_hex", "signature_hex").lower()
        if kind != WINDOWS_PE_KIND and not header.startswith("4d5a"):
            return None
        return RuleResult(evidence(host=row.text("host_file_path", "host_file_name", "target_name"), stream_name=stream, signature=kind or header[:8]))


@register("ntfs.zone_identifier")
class ZoneIdentifierInternet(Rule):
    """Zone.Identifier ZoneId=3 (Internet) with a HostUrl: where the file was downloaded from."""

    selector = select(types={"zone-identifier"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        zone = row.text("zone_id", "app_zone_id")
        url = row.text("host_url")
        if zone != "3" or not url:
            return None
        return RuleResult(evidence(file=row.text("host_file_path", "host_file_name", "target_name"), zone_id=zone, host_url=url, referrer=row.text("referrer_url")))


@register("ntfs.deletion_trace")
class DeletionTrace(Rule):
    """Recycle-Bin $I record or deleted MFT entry of a document/archive/image (``sensitive_extensions``)."""

    selector = select(types={"recycle-bin-entry", "mft-record", "mft-file"}, collections={"artifacts", "analysis"}, kinds=None)

    def accepts(self, collection: str, source_kind: str, artifact_type: str) -> bool:
        if collection == "analysis":
            return source_kind == "ntfs-meta"
        return super().accepts(collection, source_kind, artifact_type)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        sensitive = {str(item).lower().lstrip(".") for item in self.param("sensitive_extensions", [])}
        if row.type == "recycle-bin-entry":
            path = row.text("original_path")
            if extension(path) in sensitive:
                return RuleResult(evidence(original_path=path, deleted_at=row.text("deleted_at"), size=row.get("deleted_file_size")))
            return None
        if row_source(row) != "mft" or row.flag("in_use") is not False or row.flag("directory") is True:
            return None
        path = mft_path(row)
        if extension(path) in sensitive:
            return RuleResult(evidence(path=path, entry_number=row.get("entry_number", "record_number")), note="미할당(삭제) MFT 엔트리")
        return None


@register("ntfs.mass_change")
class MassChange(Rule):
    """≥ ``min_count`` USN RENAME/DELETE records of one journal within ``window_seconds`` (ransomware/wiping pattern)."""

    selector = MFT_ROWS

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.events: dict[tuple[str, str], list[tuple[dt.datetime, RowRef]]] = defaultdict(list)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row_source(row) != "usn":
            return None
        reasons = usn_reasons(row)
        if "RENAME" not in reasons and "FILE_DELETE" not in reasons:
            return None
        moment = row.time("timestamp")
        if moment is not None:
            self.events[row.kind, row.text("source_path")].append((moment, row.ref))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        window = dt.timedelta(seconds=float(self.param("window_seconds", 60)))
        minimum = int(self.param("min_count", 1000))
        for items in self.events.values():
            for group in window_groups(items, window, minimum):
                first, last = group[0][0], group[-1][0]
                for _moment, ref in group:
                    yield ref, RuleResult(evidence(burst_count=len(group), burst_start=first, burst_end=last))
