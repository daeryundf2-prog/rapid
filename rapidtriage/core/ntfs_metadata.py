"""Extract NTFS metadata files ($MFT, $UsnJrnl:$J, $LogFile, $Boot) from disk images.

Uses Sleuth Kit ``mmls``/``fls``/``icat`` so the same code path works on
raw/dd images and on E01/Ex01 images when the installed TSK build has
libewf support. Extraction streams tool output to disk so multi-GB
metadata files never load into memory.

This is evidence-metadata extraction for analysis, not acquisition: the
source image is read only through the tools, and every emitted artifact
carries its command line and output hash for provenance.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path

from .e01 import (
    CommandRunner,
    E01ExtractionError,
    default_runner,
    mmls_sector_size_bytes,
    parse_mmls_partitions,
    select_mmls_filesystem,
)
from .e01.workflow_records import sector_offset_arguments
from .e01_native.media import (
    NativeImageError,
    check_image_outputs,
    image_parts,
    is_ewf_file,
    open_image_media,
)
from .stream_digest import update_digests

NTFS_METADATA_REQUIRED_TOOLS = ("mmls", "fls", "icat")

MFT_INODE = 0
LOGFILE_INODE = 2
BOOT_INODE = 7
# $Boot is 8 KiB on every Windows-formatted volume (16 sectors); keep at most that much and
# refuse a stream shorter than one boot sector (R6 S2).
BOOT_MIN_BYTES = 512
BOOT_MAX_BYTES = 8 * 1024
BOOT_FILE_NAME = "$Boot"
MFT_FILE_NAME = "MFT.bin"
LOGFILE_NAME = "LogFile.bin"
JOURNAL_FILE_NAME = "UsnJrnl_J.bin"
NTFS_MANIFEST_NAME = "rapidtriage-ntfs-meta.json"
_METADATA_FILES = (BOOT_FILE_NAME, MFT_FILE_NAME, LOGFILE_NAME, JOURNAL_FILE_NAME, NTFS_MANIFEST_NAME)
EXTEND_INODE = 11
USN_JOURNAL_NAME = "$UsnJrnl"
USN_JOURNAL_DATA_STREAM = "$J"

# icat streams can be tens of GB; bound the wall-clock budget generously
# but fail rather than hang forever on a wedged tool.
ICAT_TIMEOUT_SECONDS = 6 * 60 * 60

LOGFILE_ONLY_NOTE = (
    "$MFT 없이 $LogFile만 해석했습니다. 대상 파일은 MFT 엔트리 번호 후보로만 표시합니다. "
    "파일 이름과 상위 폴더는 로그에 남은 후보만 있고 전체 경로는 알 수 없습니다."
)

StreamRunner = Callable[[Sequence[str], Path], "subprocess.CompletedProcess[bytes]"]

_FLS_ATTR_ROW = re.compile(
    r"^r/r\s+(?P<inum>\d+)-(?P<attr_type>\d+)-(?P<attr_id>\d+):\s*(?P<name>.+?)\s*$"
)


class NTFSMetadataError(RuntimeError):
    """Raised when NTFS metadata extraction cannot complete safely."""


def missing_ntfs_metadata_tools(tool_resolver: Callable[[str], str | None] = shutil.which) -> list[str]:
    return [tool for tool in NTFS_METADATA_REQUIRED_TOOLS if tool_resolver(tool) is None]


def default_stream_runner(
    command: Sequence[str], output_path: Path
) -> subprocess.CompletedProcess[bytes]:
    """Run ``command`` streaming stdout into ``output_path``.

    Returns a CompletedProcess with empty stdout (it lives in the file)
    and captured stderr for diagnostics.
    """
    with output_path.open("wb") as handle:
        proc = subprocess.run(
            list(command),
            stdout=handle,
            stderr=subprocess.PIPE,
            timeout=ICAT_TIMEOUT_SECONDS,
            check=False,
        )
    return subprocess.CompletedProcess(list(command), proc.returncode, b"", proc.stderr)


def bounded_stream_runner(
    command: Sequence[str], output_path: Path, *, max_bytes: int, chunk_bytes: int = 1024 * 1024
) -> subprocess.CompletedProcess[bytes]:
    """Like :func:`default_stream_runner` but never writes more than ``max_bytes``.

    stdout is read in chunks; once the stream goes past ``max_bytes`` the file is cut there and
    the tool is killed (a huge ``$Boot`` / ``$Bitmap`` stream is never written in full first).
    The result carries ``stream_capped`` (bool) and returncode ``0`` when the cap was hit."""
    import tempfile

    written = 0
    capped = False
    with tempfile.TemporaryFile() as stderr_file, output_path.open("wb") as handle:
        proc = subprocess.Popen(list(command), stdout=subprocess.PIPE, stderr=stderr_file)
        try:
            assert proc.stdout is not None
            while True:
                chunk = proc.stdout.read(chunk_bytes)
                if not chunk:
                    break
                room = max_bytes - written
                if len(chunk) > room:
                    handle.write(chunk[:room])
                    written += room
                    capped = True
                    break
                handle.write(chunk)
                written += len(chunk)
            if capped:
                proc.kill()
            returncode = proc.wait(timeout=ICAT_TIMEOUT_SECONDS)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            if proc.stdout is not None:
                proc.stdout.close()
        stderr_file.seek(0)
        stderr = stderr_file.read(64 * 1024)
    result = subprocess.CompletedProcess(list(command), 0 if capped else returncode, b"", stderr)
    result.stream_capped = capped  # type: ignore[attr-defined]
    return result


# The default runners honour a byte cap; injected (test) runners keep the two-argument contract
# and their output is cut afterwards.
default_stream_runner.supports_max_bytes = True  # type: ignore[attr-defined]


def run_stream_capped(
    stream_runner: StreamRunner, command: Sequence[str], output_path: Path, max_bytes: int
) -> tuple[subprocess.CompletedProcess[bytes], bool, int | None]:
    """``(result, capped, full stream size or None)``: stream ``command`` into ``output_path``
    keeping at most ``max_bytes`` (the full size is known only for an injected runner)."""
    if getattr(stream_runner, "supports_max_bytes", False):
        result = bounded_stream_runner(command, output_path, max_bytes=max_bytes)
        return result, bool(getattr(result, "stream_capped", False)), None
    result = stream_runner(command, output_path)
    size = output_path.stat().st_size if output_path.is_file() else 0
    capped = size > max_bytes
    if capped:
        with output_path.open("r+b") as handle:
            handle.truncate(max_bytes)
    return result, capped, size


def find_usn_journal_attribute(fls_output: str) -> dict[str, object] | None:
    """Parse ``fls`` output of $Extend for the $UsnJrnl:$J attribute."""
    inum: int | None = None
    for line in fls_output.splitlines():
        match = _FLS_ATTR_ROW.match(line.strip())
        if match is None:
            continue
        name = match.group("name")
        if name == USN_JOURNAL_NAME:
            inum = int(match.group("inum"))
            continue
        if name == f"{USN_JOURNAL_NAME}:{USN_JOURNAL_DATA_STREAM}":
            return {
                "inode": int(match.group("inum")),
                "attribute": f"{match.group('inum')}-{match.group('attr_type')}-{match.group('attr_id')}",
                "attribute_type": int(match.group("attr_type")),
                "attribute_id": int(match.group("attr_id")),
            }
    # $UsnJrnl present but no $J stream row yet; report the inode so the
    # caller can attempt the unnamed stream or fail with a clear reason.
    if inum is not None:
        return {"inode": inum, "attribute": str(inum), "attribute_type": None, "attribute_id": None}
    return None


def partition_has_ntfs_oem_id(image: Path, byte_offset: int) -> bool:
    """Check the NTFS OEM ID ('NTFS    ') at partition boot-sector offset +3 of a raw image, split or not."""
    try:
        with open_image_media(image) as (handle, _kind):
            handle.seek(byte_offset + 3)
            return handle.read(8) == b"NTFS    "
    except (OSError, NativeImageError):
        return False


def _image_names(source: Path) -> list[str]:
    """What a Sleuth Kit tool gets for a whole image: every part of a split raw one, the first file of an E01."""
    return [str(source)] if is_ewf_file(source) else [str(path) for path in image_parts(source).readable]


def _tsk_location(source: Path, sector: int, sector_size: int) -> list[str]:
    """Image arguments of a Sleuth Kit file system tool for the partition at ``sector``."""
    return [*sector_offset_arguments(sector, sector_size), *_image_names(source)]


def probe_partition_filesystem(
    runner: CommandRunner, image: Path, start_sector: int, sector_size: int = 512
) -> str:
    """Return the filesystem type ``fsstat`` reports, or ``""`` on failure.

    Goes through the TSK image layer so it works on both raw and E01.
    """
    result = runner(["fsstat", *_tsk_location(image, start_sector, sector_size)])
    if result.returncode != 0:
        return ""
    for line in (result.stdout or "").splitlines():
        lowered = line.strip().lower()
        if lowered.startswith("file system type"):
            return lowered.rsplit(":", 1)[-1].strip()
    return ""


def hash_file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        update_digests(handle, digest)
    return digest.hexdigest()


def _select_ntfs_partition(
    runner: CommandRunner,
    source: Path,
    mmls_output: str,
    partitions: Sequence[dict[str, object]],
    requested_sector: int | None,
) -> tuple[int, str]:
    """``(start sector, selection method)`` of the partition to read."""
    if requested_sector is not None:
        if not any(row.get("start_sector") == requested_sector for row in partitions):
            raise NTFSMetadataError(
                f"requested partition start sector {requested_sector} was not found in mmls output"
            )
        return requested_sector, "operator-specified"
    try:
        sector = select_mmls_filesystem(mmls_output)
    except E01ExtractionError as exc:
        raise NTFSMetadataError(str(exc)) from exc
    # WHY: Partition table format: type 0x07 and "Basic data" also stand for exFAT and other volumes, so a description does not
    # make a volume NTFS. Raw images can check the boot-sector OEM ID directly; EWF containers must go through fsstat.
    ewf = is_ewf_file(source)
    for row in sorted(partitions, key=lambda r: (r["start_sector"] != sector, -int(r.get("sector_count") or 0))):
        start = int(row["start_sector"])
        if not ewf:
            if partition_has_ntfs_oem_id(source, int(row.get("byte_offset") or 0)):
                return start, "mmls-description" if start == sector else "ntfs-oem-id-probe"
        elif "ntfs" in probe_partition_filesystem(runner, source, start, int(row.get("sector_size_bytes") or 512)):
            return start, "mmls-description" if start == sector else "fsstat-probe"
    if sector is not None:
        return sector, "mmls-description"
    raise NTFSMetadataError("no filesystem partition found in mmls output")


def _is_ntfs_volume(runner: CommandRunner, source: Path) -> bool:
    """Whether the image itself is an NTFS volume."""
    return "ntfs" in probe_partition_filesystem(runner, source, 0) if is_ewf_file(source) else partition_has_ntfs_oem_id(source, 0)


def _icat_failure(result: subprocess.CompletedProcess[bytes]) -> str:
    return f"icat exit {result.returncode}: {(result.stderr or b'').decode('utf-8', 'replace').strip()[:300]}"


def _extract_stream(
    stream_runner: StreamRunner, command: list[str], output_path: Path
) -> tuple[dict[str, object] | None, str]:
    """Stream ``command`` into ``output_path``; ``(path/size/hash entry, "")`` or ``(None, skip reason)``."""
    result = stream_runner(command, output_path)
    if output_path.is_file() and output_path.stat().st_size > 0:
        entry: dict[str, object] = {
            "path": str(output_path),
            "size_bytes": output_path.stat().st_size,
            "sha256": hash_file_sha256(output_path),
        }
        if result.returncode != 0:
            # WHY: icat writes a stream in order and stops at the first byte it cannot read, so what is there is evidence.
            entry["incomplete_reason"] = _icat_failure(result)
        return entry, ""
    output_path.unlink(missing_ok=True)
    return None, _icat_failure(result)


def _extract_inode(
    stream_runner: StreamRunner, location: list[str], inode: int, output_path: Path
) -> tuple[dict[str, object] | None, str]:
    """The whole unnamed stream of metadata file ``inode``; same result as :func:`_extract_stream`."""
    command = ["icat", *location, str(inode)]
    entry, reason = _extract_stream(stream_runner, command, output_path)
    if entry is not None:
        entry.update(inode=inode, command=command, extraction_mode="full-stream")
    return entry, reason


def _extract_usn_journal(
    runner: CommandRunner,
    stream_runner: StreamRunner,
    location: list[str],
    out_dir: Path,
    sparse_journal: bool,
) -> tuple[dict[str, object] | None, str]:
    fls_result = runner(["fls", *location, str(EXTEND_INODE)])
    journal = find_usn_journal_attribute(fls_result.stdout or "") if fls_result.returncode == 0 else None
    if journal is None:
        return None, f"$UsnJrnl not found under $Extend (fls exit {fls_result.returncode})"
    command = [
        "icat",
        *(["-h"] if sparse_journal else []),
        *location,
        str(journal["attribute"]),
    ]
    entry, reason = _extract_stream(stream_runner, command, out_dir / JOURNAL_FILE_NAME)
    if entry is not None:
        entry.update(
            inode=journal["inode"],
            attribute=journal["attribute"],
            command=command,
            extraction_mode="sparse-holes-omitted" if sparse_journal else "full-stream",
        )
        if sparse_journal:
            entry["limitations"] = [
                "Sparse holes were omitted during extraction; byte offsets are relative to the compacted output, not the logical $J stream.",
            ]
    return entry, reason


def extract_ntfs_metadata(
    image_path: Path,
    output_dir: Path,
    *,
    partition_start_sector: int | None = None,
    sparse_journal: bool = True,
    runner: CommandRunner = default_runner,
    stream_runner: StreamRunner = default_stream_runner,
    tool_resolver: Callable[[str], str | None] = shutil.which,
) -> dict[str, object]:
    """Extract $MFT and $UsnJrnl:$J from an image via Sleuth Kit.

    ``sparse_journal=True`` passes ``icat -h`` which omits sparse holes in
    the $J stream; byte offsets in the output are then relative to the
    compacted stream, not the logical journal — the manifest records
    this limitation explicitly.
    """
    source = Path(image_path).expanduser().resolve()
    if not source.is_file():
        raise NTFSMetadataError(f"image not found: {source}")
    missing = missing_ntfs_metadata_tools(tool_resolver)
    if missing:
        raise NTFSMetadataError(f"missing Sleuth Kit tools: {', '.join(missing)}")
    if image_parts(source).problem:
        # WHY: Sleuth Kit looks for the files of a split image itself and names no evidence that is missing.
        try:
            return extract_ntfs_metadata_native(
                source, output_dir, partition_start_sector=partition_start_sector, sparse_journal=sparse_journal
            )
        except NativeImageError as exc:
            raise NTFSMetadataError(str(exc)) from exc

    out_dir = Path(output_dir).expanduser().resolve()
    try:
        check_image_outputs(source, [out_dir / name for name in _METADATA_FILES])
    except NativeImageError as exc:
        raise NTFSMetadataError(str(exc)) from exc
    out_dir.mkdir(parents=True, exist_ok=True)

    mmls_result = runner(["mmls", *_image_names(source)])
    partitions = parse_mmls_partitions(mmls_result.stdout or "") if mmls_result.returncode == 0 else []
    sector_size = mmls_sector_size_bytes(mmls_result.stdout or "") or 512
    if partitions:
        sector, selection_method = _select_ntfs_partition(
            runner, source, mmls_result.stdout or "", partitions, partition_start_sector
        )
    elif partition_start_sector in (None, 0) and _is_ntfs_volume(runner, source):
        # WHY: Image format: an image of one volume has no partition table; its first sector is the boot sector.
        sector, selection_method = 0, "volume-image"
    elif mmls_result.returncode != 0:
        raise NTFSMetadataError(f"mmls failed: {(mmls_result.stderr or '').strip()[:400]}")
    else:
        raise NTFSMetadataError("mmls produced no partition rows")
    partition_row = next(
        (row for row in partitions if row.get("start_sector") == sector),
        {"start_sector": sector},
    )

    location = _tsk_location(source, sector, sector_size)
    manifest: dict[str, object] = {
        "command": "ntfs-meta",
        "image": str(source),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "partition": {
            "start_sector": sector,
            "byte_offset": sector * sector_size,
            "sector_size_bytes": sector_size,
            "filesystem_guess": partition_row.get("filesystem_guess", ""),
            "description": partition_row.get("description", ""),
            "selection_method": selection_method,
            "not_examined_start_sectors": [
                int(row["start_sector"]) for row in partitions if row["start_sector"] != sector and row.get("supported_filesystem_hint")
            ],
            "filesystem_verified": (
                "ntfs" in probe_partition_filesystem(runner, source, sector, sector_size)
                if is_ewf_file(source)
                else partition_has_ntfs_oem_id(source, sector * sector_size)
            ),
        },
        "tools": {
            tool: str(tool_resolver(tool))
            for tool in (*NTFS_METADATA_REQUIRED_TOOLS, "fsstat")
            if tool_resolver(tool) is not None
        },
        "outputs": {},
        "skipped": [],
        "limitations": [
            "icat output is the content stream of the metadata file, not a forensic acquisition; acquisition integrity remains the source image hash chain.",
        ],
    }

    # WHY: $LogFile (docs/plans/r3-os-depth-2026-10-17.md §3.3) and $Boot (R6 S2) are optional NTFS files, so only the first two set extraction_status.
    for target, (entry, skip_reason) in (
        ("mft", _extract_inode(stream_runner, location, MFT_INODE, out_dir / MFT_FILE_NAME)),
        ("usn_journal", _extract_usn_journal(runner, stream_runner, location, out_dir, sparse_journal)),
        ("logfile", _extract_inode(stream_runner, location, LOGFILE_INODE, out_dir / LOGFILE_NAME)),
        ("boot", _extract_boot(stream_runner, location, out_dir)),
    ):
        if entry is not None:
            manifest["outputs"][target] = entry
        else:
            manifest["skipped"].append({"target": target, "reason": skip_reason})

    required = {name for name in ("mft", "usn_journal") if name in manifest["outputs"]}
    incomplete = [name for name, entry in manifest["outputs"].items() if "incomplete_reason" in entry]
    manifest["extraction_status"] = (
        "complete" if len(required) == 2 and not required & set(incomplete) else ("partial" if required else "blocked")
    )
    manifest_path = out_dir / NTFS_MANIFEST_NAME
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8", errors="backslashreplace")
    manifest["manifest_path"] = str(manifest_path)
    return manifest


def raw_logfile_manifest(logfile: Path) -> dict[str, object]:
    """The manifest of an extracted ``$LogFile`` without its volume: nothing is copied and the other streams are absent."""
    return {
        "command": "ntfs-meta",
        "image": str(logfile),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "partition": None,
        "outputs": {
            "logfile": {
                "path": str(logfile),
                "size_bytes": logfile.stat().st_size,
                "sha256": hash_file_sha256(logfile),
                "extraction_mode": "raw-logfile-input",
            }
        },
        "skipped": [{"target": target, "reason": "$LogFile만 입력했습니다"} for target in ("mft", "usn_journal", "boot")],
        "extraction_status": "not-needed-raw-logfile",
        "limitations": [LOGFILE_ONLY_NOTE],
        "manifest_path": None,
    }


def _extract_boot(
    stream_runner: StreamRunner, location: list[str], out_dir: Path
) -> tuple[dict[str, object] | None, str]:
    """``icat`` inode 7 -> ``<out_dir>/$Boot`` (at least 512 bytes, at most 8 KiB: the default runner
    kills icat past the cap, so a huge stream is never written); ``(entry, "")`` or
    ``(None, skip reason)``."""
    boot_path = out_dir / BOOT_FILE_NAME
    command = ["icat", *location, str(BOOT_INODE)]
    result, truncated, stream_size = run_stream_capped(stream_runner, command, boot_path, BOOT_MAX_BYTES)
    size = boot_path.stat().st_size if boot_path.is_file() else 0
    if result.returncode != 0 or size < BOOT_MIN_BYTES:
        boot_path.unlink(missing_ok=True)
        if result.returncode != 0:
            return None, _icat_failure(result)
        return None, f"$Boot stream is {size} bytes (< {BOOT_MIN_BYTES})"
    entry: dict[str, object] = {
        "path": str(boot_path),
        "size_bytes": boot_path.stat().st_size,
        "sha256": hash_file_sha256(boot_path),
        "inode": BOOT_INODE,
        "command": command,
        "extraction_mode": "full-stream" if not truncated else "first-8KiB",
    }
    if truncated:
        entry["stream_capped_at_bytes"] = BOOT_MAX_BYTES
        if stream_size is not None:
            entry["stream_size_bytes"] = stream_size
    return entry, ""


def extract_ntfs_metadata_native(
    image_path: Path,
    output_dir: Path,
    *,
    partition_start_sector: int | None = None,
    sparse_journal: bool = True,
) -> dict[str, object]:
    """:func:`extract_ntfs_metadata` without Sleuth Kit: raw images with the standard library, E01/Ex01 with pyewf.

    Raises ``core.e01_native.NativeImageError`` (Korean) when no NTFS boot sector can be read; a stream
    that cannot be read is listed in ``skipped``."""
    from .e01.damage_warnings import container_damage_warnings
    from .e01.partitions import _enrich_native_partitions
    from .e01_native import (
        EwfSectorReader,
        dump_boot_sector,
        native_partition_table,
    )
    from .e01_native.damaged_files import container_damage_report
    from .e01_native.media import ewf_sector_size
    from .e01_native.ntfs_streams import LOGFILE_RECORD, NtfsMetadataStreams, NtfsStream
    from .ntfs_unalloc import NtfsUnallocError

    source = Path(image_path).expanduser().resolve()
    out_dir = Path(output_dir).expanduser().resolve()
    check_image_outputs(source, [out_dir / name for name in _METADATA_FILES])
    boot = dump_boot_sector(source, out_dir / BOOT_FILE_NAME, partition_start_sector=partition_start_sector)
    partition: dict[str, object] = boot.pop("partition")  # type: ignore[assignment]
    outputs: dict[str, object] = {}
    skipped: list[dict[str, object]] = []
    damage: dict[str, object] = {}

    def journal(volume: NtfsMetadataStreams) -> tuple[int, NtfsStream | None]:
        number = volume.find_usn_journal()
        if number is None:
            raise NativeImageError("$Extend 폴더에 $UsnJrnl이 없습니다(변경 저널이 꺼져 있던 볼륨)")
        return number, volume.open_stream(number, USN_JOURNAL_DATA_STREAM)

    with open_image_media(source) as (handle, _kind):
        parts_problem = handle.parts_problem or handle.parts_doubt
        rows = _enrich_native_partitions(native_partition_table(handle)[0])
        partition["not_examined_start_sectors"] = [
            row["start_sector"]
            for row in rows
            if row["start_sector"] != partition["start_sector"] and row.get("supported_filesystem_hint")
        ]
        reader = EwfSectorReader(handle, base=int(partition["byte_offset"]))  # type: ignore[call-overload]
        try:
            volume = NtfsMetadataStreams(reader)
        except (NativeImageError, OSError) as exc:
            volume = None
            skipped += [{"target": target, "reason": str(exc)} for target in ("mft", "usn_journal", "logfile")]
        for target, name, find in (
            ("mft", MFT_FILE_NAME, lambda ntfs: (MFT_INODE, ntfs.open_stream(MFT_INODE))),
            ("usn_journal", JOURNAL_FILE_NAME, journal),
            ("logfile", LOGFILE_NAME, lambda ntfs: (LOGFILE_RECORD, ntfs.open_stream(LOGFILE_RECORD))),
        ) if volume is not None else ():
            try:
                number, stream = find(volume)
                if stream is None:
                    raise NativeImageError(f"MFT 레코드 #{number}에 읽을 데이터 스트림이 없습니다")
                entry = volume.copy_stream(stream, out_dir / name, skip_holes=target == "usn_journal" and sparse_journal)
            except (NativeImageError, NtfsUnallocError, OSError) as exc:
                (out_dir / name).unlink(missing_ok=True)
                skipped.append({"target": target, "reason": str(exc)})
                continue
            if not entry["size_bytes"]:
                (out_dir / name).unlink(missing_ok=True)
                skipped.append({"target": target, "reason": str(entry.get("incomplete_reason") or "스트림이 비어 있습니다")})
                continue
            outputs[target] = {"inode": number, **entry}
        if hasattr(handle, "damage"):
            damage = container_damage_report(
                handle, volume, byte_offset=int(partition["byte_offset"]), sector_size=ewf_sector_size(handle)  # type: ignore[call-overload]
            )
    required = [outputs[name] for name in ("mft", "usn_journal") if name in outputs]
    complete = len(required) == 2 and not any("incomplete_reason" in entry for entry in required)
    manifest: dict[str, object] = {
        "command": "ntfs-meta",
        "image": str(source),
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "partition": partition,
        "tools": {},
        "engine": "native",
        "outputs": {**outputs, "boot": boot},
        "skipped": skipped,
        "extraction_status": "complete" if complete else ("partial" if outputs else "boot-only-native"),
        "limitations": [
            "The copies are content streams of the metadata files, not a forensic acquisition; acquisition integrity remains the source image hash chain.",
            "$Boot holds the first sector of the partition only.",
            *([parts_problem] if parts_problem else []),
            *container_damage_warnings(damage),
        ],
        **({"container_damage": damage} if damage else {}),
        **({"image_parts_problem": parts_problem} if parts_problem else {}),
    }
    manifest_path = out_dir / NTFS_MANIFEST_NAME
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8", errors="backslashreplace")
    manifest["manifest_path"] = str(manifest_path)
    return manifest
