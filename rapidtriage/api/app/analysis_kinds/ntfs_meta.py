"""``ntfs-meta`` runner: extraction, parse stages, volume row and row ranges."""

from __future__ import annotations

import datetime as dt
from collections import Counter
from collections.abc import Mapping
from pathlib import Path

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


def _default_boot_fallback(*args, **kwargs):
    from ....core.ntfs_metadata import extract_ntfs_boot_native

    return extract_ntfs_boot_native(*args, **kwargs)


# R6 S2: without Sleuth Kit, the partition boot sector is read natively (raw: stdlib, E01: pyewf).
NTFS_BOOT_FALLBACK = _default_boot_fallback


def mismatch_reference_time(image: Path) -> tuple[dt.datetime, str]:
    """Reference of the ``future_time`` reason: the acquisition time when known.

    No time on the volume can be later than the image (or extracted $MFT) file that holds it, so
    its modification time is used (``image-mtime``) when it is not in the future; otherwise the
    analysis start (``analysis-start``).
    """
    now = dt.datetime.now(dt.timezone.utc)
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
    ):
        value = summary.get(summary_key)
        if isinstance(value, int) and not isinstance(value, bool) and (value or not key.endswith(":unknown")):
            counts[key] = value  # rows without a boolean in_use are listed only when there are some
    return counts


# ``details.source`` values of ntfs-meta rows and the summary key of their row ranges.
ROW_SOURCE_NAMES = ("mft", "usn", "timestamp-mismatch", "logfile-transaction", "volume-information")
SOURCE_ROW_RANGES_KEY = "source_row_ranges"


def _native_boot_manifest(ctx: AnalysisContext, image: Path, options: NtfsMetaOptions, tool_message: str) -> Mapping[str, object]:
    """R6 S2 fallback without Sleuth Kit: only ``$Boot`` (the partition boot sector) read natively,
    so the volume serial still reaches an ``ntfs-volume-information`` row; else the Sleuth Kit failure."""
    from ....core.e01_native import NativeImageError

    ctx.set_message("Sleuth Kit이 없어 파티션 부트 섹터만 직접 읽습니다")
    try:
        return NTFS_BOOT_FALLBACK(image, ctx.directory / "ntfs", partition_start_sector=options.partition_start_sector)
    except (NativeImageError, OSError) as exc:
        raise AnalysisFailure(f"NTFS 메타 추출 실패: {tool_message} (부트 섹터 직접 읽기도 실패: {exc})") from exc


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

    def entry_path(name: str) -> Path | None:
        entry = outputs.get(name)
        if isinstance(entry, Mapping) and entry.get("path"):
            path = Path(str(entry["path"]))
            return path if path.is_file() else None
        return None

    boot_path, mft_path = entry_path("boot"), entry_path("mft")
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


def run_ntfs_meta(ctx: AnalysisContext) -> None:
    from ....core.ntfs_metadata import NTFSMetadataError

    options: NtfsMetaOptions = ctx.options  # type: ignore[assignment]
    image = Path(str(options.image_path))
    ctx.summary["image"] = str(image)
    ctx.summary["source"] = options.source or "image"
    if options.source == "mft":
        # Already-extracted raw $MFT: parsed in place, no Sleuth Kit and no copy.
        ctx.set_total(2, unit="단계·레코드", message="추출한 $MFT 파일을 바로 파싱합니다")
        try:
            size = image.stat().st_size
        except OSError as exc:
            raise AnalysisFailure(f"$MFT 파일을 읽을 수 없습니다: {exc}") from exc
        manifest: Mapping[str, object] = {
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
    else:
        ctx.set_total(2, unit="단계·레코드", message="Sleuth Kit으로 $MFT·$UsnJrnl 추출 중")
        try:
            manifest = NTFS_EXTRACTOR(
                image,
                ctx.directory / "ntfs",
                partition_start_sector=options.partition_start_sector,
                sparse_journal=not options.full_journal,
            )
        except NTFSMetadataError as exc:
            message = str(exc)
            if not message.startswith("missing Sleuth Kit tools"):
                raise AnalysisFailure(f"NTFS 메타 추출 실패: {message}") from exc
            message = f"Sleuth Kit 도구가 없습니다({message.split(':', 1)[-1].strip()}). mmls·fls·icat를 PATH에 설치하세요"
            manifest = _native_boot_manifest(ctx, image, options, message)
        except OSError as exc:
            raise AnalysisFailure(f"NTFS 메타 추출 실패: {exc}") from exc
    outputs = manifest.get("outputs") if isinstance(manifest.get("outputs"), Mapping) else {}
    ctx.summary.update(
        {
            "extraction_status": manifest.get("extraction_status"),
            "partition": manifest.get("partition"),
            "skipped": manifest.get("skipped"),
            "outputs": {
                name: {key: entry.get(key) for key in ("path", "size_bytes", "sha256", "extraction_mode")}
                for name, entry in outputs.items()
                if isinstance(entry, Mapping)
            },
            "manifest_path": manifest.get("manifest_path"),
            "filesystem": "NTFS",
        }
    )
    ctx.advance(2, message="추출 생략(추출한 $MFT 입력)" if options.source == "mft" else "추출 완료")
    ctx.check_cancel()
    if not options.parse:
        write_volume_information_row(ctx, outputs)
        return
    nodes = _NodeView()
    mft = outputs.get("mft") if isinstance(outputs.get("mft"), Mapping) else None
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

    if mft and mft.get("path"):
        mft_path = Path(str(mft["path"]))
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
        else:
            ctx.set_total(2 + estimated, message="MFT 파싱 중")
            mft_start = here()
            reference, basis = mismatch_reference_time(image) if options.timestamp_mismatch else (None, "")
            ctx.summary.update(parse_mft_file(ctx, mft_path, nodes, record_size, mismatch_reference=reference))
            mark(("mft", "timestamp-mismatch"), mft_start)
            if reference is not None:
                ctx.summary["timestamp_mismatch_reference_basis"] = basis
            if reference is None:
                ctx.summary["timestamp_mismatch_status"] = "disabled"
    if "timestamp_mismatch_status" not in ctx.summary:
        ctx.summary["timestamp_mismatch_status"] = "no-mft" if ctx.summary["parse_status"] == "parsed" else "too-large"
    journal = outputs.get("usn_journal") if isinstance(outputs.get("usn_journal"), Mapping) else None
    if journal and journal.get("path"):
        usn_start = here()
        ctx.summary.update(parse_usn_file(ctx, Path(str(journal["path"])), nodes))
        mark(("usn",), usn_start)
    logfile = outputs.get("logfile") if isinstance(outputs.get("logfile"), Mapping) else None
    logfile_path = (logfile or {}).get("path") or options.logfile_path
    if not options.logfile:
        ctx.summary["logfile_status"] = "disabled"
    elif logfile_path:
        mft_size = int(ctx.summary.get("mft_record_size") or MFT_RECORD_SIZE)
        siblings = [Path(str(logfile_path))] + ([Path(str(mft["path"]))] if mft and mft.get("path") else [])
        boot = outputs.get("boot") if isinstance(outputs.get("boot"), Mapping) else None
        boot_files = [Path(str(boot["path"]))] if boot and boot.get("path") else []
        cluster = ntfs_cluster_size(
            image if options.source != "mft" else None,
            manifest.get("partition") if isinstance(manifest.get("partition"), Mapping) else None,
            siblings,
            # source="mft": only the $Boot that passed the same-volume check is used.
            sibling_boot=options.source != "mft",
            boot_files=boot_files,
        )
        logfile_start = here()
        ctx.summary.update(parse_logfile(ctx, Path(str(logfile_path)), mft_record_size=mft_size, cluster_size=cluster))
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
    ctx.summary["limitation"] = (
        "경로는 MFT 부모 참조로 재구성한 후보입니다(경로 상태 path_status 참고). "
        "USN 오프셋은 희소 구간을 뺀 추출 파일 기준일 수 있습니다."
    )
