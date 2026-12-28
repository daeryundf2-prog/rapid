"""``ntfs-meta`` runner: extraction, parse stages, volume row and row ranges."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Mapping
from pathlib import Path

from ....core.ntfs_timestamps import MISMATCH_SOURCES
from ..analyses import AnalysisContext, AnalysisFailure
from .ntfs_inputs import (
    MFT_RECORD_SIZE,
    NtfsMetaOptions,
    _sibling_boot_check,
    mft_record_size,
)
from .ntfs_parse import (
    _NodeView,
    ntfs_cluster_size,
    parse_logfile,
    parse_mft_file,
    parse_usn_file,
)

# Path reconstruction keeps every record's (sequence, name, parent) in memory:
# about 45 bytes + the UTF-8 name per record in ``_NodeView``'s arrays, i.e.
# roughly 500 MB at this many records. A larger $MFT is extracted but not
# parsed (``summary.parse_status = "too_large"``).
MFT_MAX_PARSE_RECORDS = 8_000_000
VOLUME_INFORMATION_TYPE = "ntfs-volume-information"


def _default_ntfs_extractor(*args, **kwargs):
    from ....core.ntfs_metadata import extract_ntfs_metadata

    return extract_ntfs_metadata(*args, **kwargs)


# Tests replace this hook to mock the Sleuth Kit runner.
NTFS_EXTRACTOR = _default_ntfs_extractor


def _default_native_extractor(*args, **kwargs):
    from ....core.ntfs_metadata import extract_ntfs_metadata_native

    return extract_ntfs_metadata_native(*args, **kwargs)


NTFS_NATIVE_EXTRACTOR = _default_native_extractor


def mismatch_reference_time(image: Path | None) -> tuple[dt.datetime, str]:
    """Reference of the ``future_time`` reason: the acquisition time when known.

    No time on the volume can be later than the image file that holds it, so its modification time is
    used (``image-mtime``) when it is not in the future; otherwise the analysis start
    (``analysis-start``). ``None``: the volume is read from files taken out of it.
    """
    now = dt.datetime.now(dt.timezone.utc)
    if image is None:
        # WHY: evidence: an extracted $MFT keeps the timestamp of its own record, usually the day of the format.
        return now, "analysis-start"
    try:
        acquired = dt.datetime.fromtimestamp(image.stat().st_mtime, dt.timezone.utc)
    except (OSError, OverflowError, ValueError):
        return now, "analysis-start"
    if acquired <= now:
        return acquired, "image-mtime"
    return now, "analysis-start"


def _ntfs_source_counts(summary: Mapping[str, object]) -> Counter[str]:
    """Rows per ``details.source`` (tree sub-node counts: 타임스탬프 불일치, $LogFile 트랜잭션)."""
    counts: Counter[str] = Counter()
    for source, key in (
        ("mft", "mft_record_count"),
        ("usn", "usn_record_count"),
        ("timestamp-mismatch", "timestamp_mismatch_count"),
        ("timestamp-mismatch-system", "timestamp_mismatch_system_count"),
        ("logfile-transaction", "logfile_transaction_count"),
        ("volume-information", "volume_information_count"),
    ):
        value = summary.get(key)
        if isinstance(value, int) and not isinstance(value, bool):
            counts[source] = value
    return counts


def _ntfs_source_in_use_counts(summary: Mapping[str, object]) -> dict[str, int]:
    """``<source>:in-use`` / ``<source>:deleted`` rows (타임스탬프 불일치 defaults to in-use records)."""
    counts: dict[str, int] = {}
    for key, summary_key in (
        ("timestamp-mismatch:in-use", "timestamp_mismatch_in_use_count"),
        ("timestamp-mismatch:deleted", "timestamp_mismatch_deleted_count"),
        ("timestamp-mismatch:unknown", "timestamp_mismatch_in_use_unknown_count"),
        ("timestamp-mismatch-system:in-use", "timestamp_mismatch_system_in_use_count"),
        ("timestamp-mismatch-system:deleted", "timestamp_mismatch_system_deleted_count"),
        ("timestamp-mismatch-system:unknown", "timestamp_mismatch_system_in_use_unknown_count"),
    ):
        value = summary.get(summary_key)
        if isinstance(value, int) and not isinstance(value, bool) and (value or not key.endswith(":unknown")):
            counts[key] = value  # rows without a boolean in_use are listed only when there are some
    return counts


# ``details.source`` values of ntfs-meta rows and the summary key of their row ranges.
ROW_SOURCE_NAMES = ("mft", "usn", *MISMATCH_SOURCES, "logfile-transaction", "volume-information")
SOURCE_ROW_RANGES_KEY = "source_row_ranges"


def _native_manifest(ctx: AnalysisContext, image: Path, options: NtfsMetaOptions, tool_message: str) -> Mapping[str, object]:
    """The extraction without Sleuth Kit; its failure names the missing tools too."""
    from ....core.e01_native import NativeImageError

    ctx.set_message("내장 엔진으로 $MFT·$UsnJrnl·$LogFile 추출 중")
    try:
        return NTFS_NATIVE_EXTRACTOR(
            image,
            ctx.directory / "ntfs",
            partition_start_sector=options.partition_start_sector,
            sparse_journal=not options.full_journal,
        )
    except (NativeImageError, OSError) as exc:
        raise AnalysisFailure(f"NTFS 메타 추출 실패: {exc} ({tool_message})") from exc


def _output_path(outputs: Mapping[str, object], name: str) -> Path | None:
    """Path of one extraction output, ``None`` when it was not written."""
    entry = outputs.get(name)
    return Path(str(entry["path"])) if isinstance(entry, Mapping) and entry.get("path") else None


def write_volume_information_row(ctx: AnalysisContext, outputs: Mapping[str, object]) -> None:
    """One ``ntfs-volume-information`` row from ``outputs.boot`` (VBR) and ``outputs.mft`` (record 3 =
    ``$Volume``) when either decodes; the volume serial (``%08X`` like LNK), cluster size and label
    also go to the summary, with the row's ``source_row_ranges`` entry and ``source_counts``
    (``source=volume-information`` filter / tree count). Never fails the analysis."""
    start = (ctx.rows_written, ctx.rows_bytes_written)
    _write_volume_information_row(ctx, outputs)
    end = (ctx.rows_written, ctx.rows_bytes_written)
    ranges = ctx.summary.get(SOURCE_ROW_RANGES_KEY)
    ranges = dict(ranges) if isinstance(ranges, Mapping) else {}
    ranges["volume-information"] = {"start": start[0], "end": end[0], "start_byte": start[1], "end_byte": end[1]}
    ctx.summary[SOURCE_ROW_RANGES_KEY] = ranges
    counts = ctx.summary.get("source_counts")
    counts = dict(counts) if isinstance(counts, Mapping) else {}
    counts["volume-information"] = end[0] - start[0]
    ctx.summary["source_counts"] = counts


def _write_volume_information_row(ctx: AnalysisContext, outputs: Mapping[str, object]) -> None:
    from ....core.ntfs_volume import read_volume_information, volume_information_decoded

    boot_path, mft_path = (
        path if path is not None and path.is_file() else None
        for path in (_output_path(outputs, "boot"), _output_path(outputs, "mft"))
    )
    if boot_path is None and mft_path is None:
        ctx.summary["volume_information_status"] = "absent"
        return
    fields = read_volume_information(boot_path, mft_path)
    if not volume_information_decoded(fields):
        ctx.summary["volume_information_status"] = "not-decoded"
        return
    primary = boot_path or mft_path
    ctx.write_row(
        ctx.row(
            {
                "source": "volume-information",
                "source_path": str(primary),
                "boot_source_path": str(boot_path) if boot_path else "",
                "mft_source_path": str(mft_path) if mft_path else "",
                "volume_record_number": 3 if mft_path is not None else None,
                **fields,
                "label": "NTFS 볼륨 정보",
                "evidence_note": "볼륨 일련번호(VSN)는 LNK·Prefetch·이벤트 1006의 볼륨 시리얼과 같은 값(하위 4바이트)입니다. 8바이트 전체는 volume_serial_number_64.",
                "raw_preview": f"{fields.get('volume_label') or '-'} VSN {fields.get('volume_serial_display') or '-'} NTFS {fields.get('ntfs_version') or '-'}",
                **({"risk_flags": ["ntfs-volume-dirty"]} if fields.get("volume_dirty") else {}),
            },
            path=str(primary),
            artifact_type=VOLUME_INFORMATION_TYPE,
        )
    )
    ctx.summary.update(
        {
            "volume_information_status": "parsed",
            "volume_information_count": 1,
            "volume_serial_number": fields.get("volume_serial_number"),
            "volume_serial_number_64": fields.get("volume_serial_number_64"),
            "cluster_size": fields.get("cluster_size"),
            "volume_label": fields.get("volume_label"),
        }
    )


def _raw_mft_manifest(ctx: AnalysisContext, options: NtfsMetaOptions, image: Path) -> dict[str, object]:
    """Extraction manifest of an already-extracted raw ``$MFT`` and its checked ``$Boot``."""
    # Already-extracted raw $MFT: parsed in place, no Sleuth Kit and no copy.
    ctx.set_total(2, unit="단계·레코드", message="추출한 $MFT 파일을 바로 파싱합니다")
    try:
        size = image.stat().st_size
    except OSError as exc:
        raise AnalysisFailure(f"$MFT 파일을 읽을 수 없습니다: {exc}") from exc
    manifest: dict[str, object] = {
        "extraction_status": "not-needed-raw-mft",
        "partition": None,
        "skipped": [],
        "outputs": {"mft": {"path": str(image), "size_bytes": size, "sha256": None, "extraction_mode": "raw-mft-input"}},
        "manifest_path": None,
    }
    verdict, boot_reason = _sibling_boot_check(Path(str(options.boot_path)), image) if options.boot_path else ("", "")
    if options.boot_path and verdict == "mismatch":
        # R6 S2 review: a $Boot of another volume is skipped with the reason, never used.
        manifest["skipped"].append({"target": "boot", "reason": f"{boot_reason}: {options.boot_path}"})  # type: ignore[attr-defined]
    elif options.boot_path:
        boot = Path(str(options.boot_path))
        manifest["outputs"]["boot"] = {  # type: ignore[index]
            "path": str(boot), "size_bytes": boot.stat().st_size if boot.is_file() else None,
            "sha256": None, "extraction_mode": "sibling-boot-input",
        }
        ctx.summary["boot_volume_check"] = verdict
        if boot_reason:
            ctx.summary["boot_volume_check_note"] = boot_reason
    else:
        manifest["skipped"].append({"target": "boot", "reason": "$MFT 옆에 $Boot 파일이 없습니다"})  # type: ignore[attr-defined]
    return manifest


def _raw_logfile_manifest(ctx: AnalysisContext, options: NtfsMetaOptions, logfile: Path) -> dict[str, object]:
    """Extraction manifest of an already-extracted ``$LogFile``, with a ``$Boot`` next to it for the cluster size."""
    from ....core.ntfs_metadata import raw_logfile_manifest

    ctx.set_total(2, unit="단계·레코드", message="추출한 $LogFile을 바로 파싱합니다")
    try:
        manifest = raw_logfile_manifest(logfile)
        if options.boot_path:
            boot = Path(str(options.boot_path))
            manifest["outputs"]["boot"] = {  # type: ignore[index]
                "path": str(boot), "size_bytes": boot.stat().st_size, "sha256": None, "extraction_mode": "sibling-boot-input",
            }
            manifest["skipped"] = [row for row in manifest["skipped"] if row["target"] != "boot"]  # type: ignore[attr-defined]
            ctx.summary["boot_volume_check"] = "unverified"
            ctx.summary["boot_volume_check_note"] = "$MFT가 없어 $Boot와 $LogFile이 같은 볼륨의 것인지 확인하지 못했습니다"
    except OSError as exc:
        raise AnalysisFailure(f"$LogFile을 읽을 수 없습니다: {exc}") from exc
    return manifest


def _image_manifest(ctx: AnalysisContext, options: NtfsMetaOptions, image: Path) -> Mapping[str, object]:
    """Extraction manifest of a disk image (Sleuth Kit, or the built-in reader without it)."""
    from ....core.ntfs_metadata import NTFSMetadataError

    ctx.set_total(2, unit="단계·레코드", message="$MFT·$UsnJrnl 추출 중")
    try:
        return NTFS_EXTRACTOR(
            image,
            ctx.directory / "ntfs",
            partition_start_sector=options.partition_start_sector,
            sparse_journal=not options.full_journal,
        )
    except NTFSMetadataError as exc:
        message = str(exc)
        if not message.startswith("missing Sleuth Kit tools"):
            raise AnalysisFailure(f"NTFS 메타 추출 실패: {message}") from exc
        message = f"Sleuth Kit 도구가 없습니다({message.split(':', 1)[-1].strip()}). mmls·fls·icat를 PATH에 설치하면 다시 시도할 수 있습니다"
        return _native_manifest(ctx, image, options, message)
    except OSError as exc:
        raise AnalysisFailure(f"NTFS 메타 추출 실패: {exc}") from exc


def _parse_mft_stage(
    ctx: AnalysisContext, options: NtfsMetaOptions, image: Path, mft_path: Path, nodes: _NodeView
) -> bool:
    """Parse the ``$MFT`` into rows; ``False`` when it is over the record limit (said in the summary)."""
    record_size = mft_record_size(mft_path)
    estimated = mft_path.stat().st_size // record_size
    if estimated > MFT_MAX_PARSE_RECORDS:
        ctx.summary.update(
            {
                "parse_status": "too_large",
                "mft_record_size": record_size,
                "parse_skipped_reason": (
                    f"$MFT 레코드 {estimated:,}개가 파싱 한도({MFT_MAX_PARSE_RECORDS:,}개)를 넘어 "
                    "MFT 행을 만들지 않았습니다(추출 파일은 보존됨)"
                ),
            }
        )
        return False
    ctx.set_total(2 + estimated, message="MFT 파싱 중")
    reference, basis = mismatch_reference_time(image if options.source in (None, "image") else None) if options.timestamp_mismatch else (None, "")
    ctx.summary.update(parse_mft_file(ctx, mft_path, nodes, record_size, mismatch_reference=reference))
    if reference is not None:
        ctx.summary["timestamp_mismatch_reference_basis"] = basis
    else:
        ctx.summary["timestamp_mismatch_status"] = "disabled"
    return True


def _parse_logfile_stage(
    ctx: AnalysisContext,
    options: NtfsMetaOptions,
    image: Path,
    logfile_path: Path,
    *,
    outputs: Mapping[str, object],
    partition: object,
) -> None:
    mft_path = _output_path(outputs, "mft")
    boot_path = _output_path(outputs, "boot")
    cluster = ntfs_cluster_size(
        image if options.source == "image" else None,
        partition if isinstance(partition, Mapping) else None,
        [logfile_path, *([mft_path] if mft_path else [])],
        # source="mft": only the $Boot that passed the same-volume check is used.
        sibling_boot=options.source == "image",
        boot_files=[boot_path] if boot_path else [],
    )
    mft_size = int(ctx.summary.get("mft_record_size") or MFT_RECORD_SIZE)
    ctx.summary.update(parse_logfile(ctx, logfile_path, mft_record_size=mft_size, cluster_size=cluster))


def run_ntfs_meta(ctx: AnalysisContext) -> None:
    options: NtfsMetaOptions = ctx.options  # type: ignore[assignment]
    image = Path(str(options.image_path))
    ctx.summary["image"] = str(image)
    ctx.summary["source"] = options.source or "image"
    read_manifest = {"mft": _raw_mft_manifest, "logfile": _raw_logfile_manifest}.get(str(options.source), _image_manifest)
    manifest = read_manifest(ctx, options, image)
    outputs = manifest.get("outputs") if isinstance(manifest.get("outputs"), Mapping) else {}
    ctx.summary.update(
        {
            "extraction_status": manifest.get("extraction_status"),
            "partition": manifest.get("partition"),
            "skipped": manifest.get("skipped"),
            **{key: manifest[key] for key in ("container_damage", "image_parts_problem") if manifest.get(key)},
            "outputs": {
                name: {
                    **{key: entry.get(key) for key in ("path", "size_bytes", "sha256", "extraction_mode")},
                    **({"incomplete_reason": entry["incomplete_reason"]} if "incomplete_reason" in entry else {}),
                }
                for name, entry in outputs.items()
                if isinstance(entry, Mapping)
            },
            "manifest_path": manifest.get("manifest_path"),
            "filesystem": "NTFS",
        }
    )
    given = {"mft": "$MFT", "logfile": "$LogFile"}.get(str(options.source))
    ctx.advance(2, message=f"추출 생략(추출한 {given} 입력)" if given else "추출 완료")
    ctx.check_cancel()
    if not options.parse:
        write_volume_information_row(ctx, outputs)
        return
    nodes = _NodeView()
    ctx.summary["parse_status"] = "parsed"
    ranges: dict[str, dict[str, int]] = {}

    def here() -> tuple[int, int]:
        return ctx.rows_written, ctx.rows_bytes_written

    def mark(sources: tuple[str, ...], start: tuple[int, int]) -> None:
        """Rows of ``sources`` lie in ``[start, rows_written)`` (record index and byte offset):
        the analysis-row ``source=`` filter pages from these ranges instead of scanning every row."""
        end = here()
        for source in sources:
            ranges[source] = {"start": start[0], "end": end[0], "start_byte": start[1], "end_byte": end[1]}

    mft_path = _output_path(outputs, "mft")
    if mft_path:
        mft_start = here()
        if _parse_mft_stage(ctx, options, image, mft_path, nodes):
            mark(("mft", *MISMATCH_SOURCES), mft_start)
    if "timestamp_mismatch_status" not in ctx.summary:
        ctx.summary["timestamp_mismatch_status"] = "no-mft" if ctx.summary["parse_status"] == "parsed" else "too-large"
    journal_path = _output_path(outputs, "usn_journal")
    if journal_path:
        usn_start = here()
        ctx.summary.update(parse_usn_file(ctx, journal_path, nodes))
        mark(("usn",), usn_start)
    logfile_path = _output_path(outputs, "logfile") or options.logfile_path
    if not options.logfile:
        ctx.summary["logfile_status"] = "disabled"
    elif logfile_path:
        logfile_start = here()
        _parse_logfile_stage(
            ctx, options, image, Path(logfile_path), outputs=outputs, partition=manifest.get("partition")
        )
        mark(("logfile-transaction",), logfile_start)
    else:
        ctx.summary["logfile_status"] = "absent"
    for source in ROW_SOURCE_NAMES:
        # A source with no stage this run has an empty range (its filter pages nothing, at once).
        ranges.setdefault(source, {"start": 0, "end": 0, "start_byte": 0, "end_byte": 0})
    ctx.summary[SOURCE_ROW_RANGES_KEY] = ranges
    # R6 S2: the volume row is written last so the recorded source ranges stay as they were.
    write_volume_information_row(ctx, outputs)
    ctx.summary["source_counts"] = dict(_ntfs_source_counts(ctx.summary))
    ctx.summary["source_in_use_counts"] = _ntfs_source_in_use_counts(ctx.summary)
    if options.source == "logfile":
        from ....core.ntfs_metadata import LOGFILE_ONLY_NOTE

        ctx.summary["limitation"] = LOGFILE_ONLY_NOTE
        return
    problem = str(manifest.get("image_parts_problem") or "")
    ctx.summary["limitation"] = (
        f"{problem} " * bool(problem) + "경로는 MFT 부모 참조로 재구성한 후보입니다(경로 상태 path_status 참고). "
        "USN 오프셋은 희소 구간을 뺀 추출 파일 기준일 수 있습니다."
    )
