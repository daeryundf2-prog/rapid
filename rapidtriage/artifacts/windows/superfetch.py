"""SuperFetch / SysMain ``Ag*.db`` triage (``C:\\Windows\\Prefetch\\Ag*.db``).

Alternative execution evidence for hosts where Prefetch is disabled or where the
``.pf`` files were wiped: the SysMain service keeps its own history of binaries and
referenced files in the same directory.

The SuperFetch database format is **undocumented** and changes between Windows
builds; only its containers are specified publicly
(`forensics.wiki/windows_superfetch_format <https://forensics.wiki/windows_superfetch_format/>`_,
`libyal/libagdb <https://github.com/libyal/libagdb>`_):

* ``MEMO`` -- Windows Vista, LZNT1 compressed blocks (not decompressed here).
* ``MEM0`` -- Windows 7, 8-byte header then ``(u32 compressed size, data)`` blocks of
  LZXPRESS Huffman, 64 KiB uncompressed each.
* ``MAM\\x84`` -- Windows 8+, 12-byte header (signature, uncompressed size, checksum)
  then one LZXPRESS Huffman stream; identical to the Windows 10 Prefetch container,
  so :func:`~rapidtriage.artifacts.windows.prefetch.decompress_mam_prefetch` reads it.
* uncompressed -- the database itself (first ``u32`` is ``0x0000000e``).

This module therefore never claims to decode the database: it inventories the file
and runs a **bounded string scan** over the uncompressed bytes for the UTF-16LE
volume device paths and file paths that libagdb documents (volume information entry
"Volume device path", file information entry "Path", relative to the volume root) plus
the ASCII executable filename (max 15 characters) of the source information entries.
Every row says so with ``candidate_only`` and ``validation_guidance``; truncation of
the scan or of the candidate rows is disclosed with ``scan_truncated``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from ...core.audit import compute_sha256
from ...core.models import ArtifactRecord
from ...core.unread_evidence import note_zeroed_start
from .._coverage import cut_source_rows, isolated_rows
from .._shared import mapping_field, read_prefix
from .common import build_forensic_review, isoformat_from_timestamp

PARSER = "windows-superfetch-candidate-scan"
PARSER_VERSION = "superfetch-candidate-v2"
SUPERFETCH_ROOT = ("Windows", "Prefetch")
# ``Ag*.db`` plus the ``Ag*.db.trx`` transaction files of the same service.
SUPERFETCH_NAME_PREFIX = "ag"
SUPERFETCH_SUFFIXES = (".db", ".trx")
# A real Ag*.db is a few hundred KiB to a few MiB; a larger file is inventoried without a scan.
MAX_SUPERFETCH_FILE_BYTES = 256 * 1024 * 1024
# Bytes read from one file (and bytes of decompressed output kept) before the scan is cut.
MAX_SUPERFETCH_SCAN_BYTES = 16 * 1024 * 1024
# ``superfetch-path-candidate`` rows one file may emit; the rest is counted and disclosed.
MAX_SUPERFETCH_PATH_ROWS = 2_000
# Candidate samples kept on the ``superfetch-db`` row itself.
MAX_SUPERFETCH_SAMPLES = 50
MAX_SUPERFETCH_VOLUME_CANDIDATES = 64
MAX_SUPERFETCH_NAME_CANDIDATES = 500

# ``MAM`` + one byte holding the compression-algorithm nibble and the CRC flag: SuperFetch
# ships ``MAM\x84`` (algorithm 4, CRC present), Prefetch ships the same container.
CONTAINER_MAM_PREFIX = b"MAM"
CONTAINER_MEM0 = b"MEM0"
CONTAINER_MEMO = b"MEMO"
# Uncompressed SuperFetch DB header: first u32 is 0x0000000e (forensics.wiki).
UNCOMPRESSED_DB_SIGNATURE = 0x0000000E
MEM0_BLOCK_OUTPUT_BYTES = 65536

PATH_CHARS = r'[^\\/:*?"<>|\x00-\x1f]'
# Volume device path of a volume information entry (``\DEVICE\HARDDISKVOLUME1``) and the
# ``\VOLUME{GUID}`` form Windows also stores for mounted volumes.
VOLUME_DEVICE_RE = re.compile(
    r"(?i)\\device\\harddiskvolume\d{1,4}|\\volume\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}"
)
# A file path candidate: optional volume prefix, then at least one ``\component``, ending in
# an executable/loadable extension. libagdb documents these paths as UTF-16LE strings that are
# relative to the root of the file system on the volume, so a leading ``\`` is the normal case.
EXECUTABLE_EXTENSIONS = ("exe", "dll", "sys", "com", "scr", "bat", "cmd", "ps1", "msi", "lnk")
SUPERFETCH_PATH_RE = re.compile(
    r"(?i)(?:[a-z]:|\\device\\harddiskvolume\d{1,4}|\\volume\{[0-9a-f-]{36}\})?"
    rf"(?:\\{PATH_CHARS}{{1,255}}){{1,40}}"
    rf"\.(?:{'|'.join(EXECUTABLE_EXTENSIONS)})(?![a-z0-9])"
)
# Source information entry "Executable filename": ASCII, at most 15 characters including the
# end-of-string character, so at most 14 visible characters plus the extension bound below.
ASCII_EXECUTABLE_RE = re.compile(r"(?i)(?<![\x21-\x7e])[a-z0-9][a-z0-9 _~.!#$%&'()+,\-@\[\]^`{}]{0,10}\.(?:exe|com|scr)(?![a-z0-9])")

SUPERFETCH_VALIDATION_GUIDANCE = (
    "SuperFetch(Ag*.db)는 비공개 포맷이며 빌드마다 구조가 다릅니다. 이 행의 경로는 압축 해제된 "
    "바이트에서 뽑은 UTF-16LE 문자열 후보일 뿐 디코딩된 레코드가 아닙니다. 실행 사실·실행 시각·실행 "
    "횟수는 이 행만으로 주장하지 말고 Prefetch·Amcache·SRUM·BAM·UserAssist·EVTX·$MFT/$UsnJrnl 와 "
    "교차 검증하거나 libagdb(agdbinfo) 같은 전용 파서로 재확인하십시오."
)
SUPERFETCH_BLOCKERS = [
    "superfetch-database-record-decoding-not-implemented",
    "superfetch-volume-and-file-information-entry-mapping-required",
    "superfetch-candidate-to-record-attribution-required",
    "superfetch-trusted-parser-diff-required",
]
SUPERFETCH_CAPABILITIES = {
    "file_inventory": True,
    "container_detection": True,
    "mam_xpress_huffman_decompression": True,
    "mem0_xpress_huffman_decompression": True,
    "memo_lznt1_decompression": False,
    "bounded_utf16le_path_candidate_scan": True,
    "native_database_record_decode": False,
    "native_timestamp_decode": False,
    "native_run_count_decode": False,
}


def is_superfetch_candidate(path: Path) -> bool:
    """``Ag*.db`` / ``Ag*.db.trx`` by name (the SysMain naming documented by libagdb)."""
    name = path.name.casefold()
    return name.startswith(SUPERFETCH_NAME_PREFIX) and name.endswith(SUPERFETCH_SUFFIXES)


def collect_superfetch_databases(root: Path) -> Iterable[ArtifactRecord]:
    """``superfetch-db`` and ``superfetch-path-candidate`` rows of one evidence root."""
    prefetch_root = root.joinpath(*SUPERFETCH_ROOT)
    if not prefetch_root.is_dir():
        return
    entries = [item for item in prefetch_root.iterdir() if is_superfetch_candidate(item)]
    for path in sorted(entries, key=lambda item: item.name.casefold()):
        yield from isolated_rows(
            "windows-prefetch",
            path,
            lambda path=path: superfetch_records(path) if path.is_file() else (),
            subject_ko="SuperFetch 파일을",
        )


def superfetch_records(path: Path) -> Iterable[ArtifactRecord]:
    stat_result = path.stat()
    profile = superfetch_profile(path, stat_result.st_size)
    source_hashes = {"sha256": compute_sha256(path)}
    base = {
        "parser": PARSER,
        "parser_version": PARSER_VERSION,
        "source_path": str(path.resolve()),
        "source_format": "superfetch-db",
        "entry_name": path.name,
        "source_hashes": source_hashes,
        "candidate_only": True,
        "validation_required": True,
        "validation_guidance": SUPERFETCH_VALIDATION_GUIDANCE,
    }
    # WHY: format: AgAppLaunch.db of Windows 7 starts with a value of its own, so an unknown start alone is no damage.
    note_zeroed_start(path)
    path_candidates = profile.pop("path_candidates")
    emitted = path_candidates[:MAX_SUPERFETCH_PATH_ROWS]
    yield ArtifactRecord(
        provider="windows-prefetch",
        artifact_type="superfetch-db",
        path=str(path.resolve()),
        supported=True,
        details={
            **base,
            "artifact_type": "superfetch-db",
            "coverage_status": "bounded-string-candidate-scan",
            "reportability": "triage",
            "evidence_strength": "execution-lead",
            "size": stat_result.st_size,
            # Host mtime of the acquired copy is provenance, not an execution event.
            "modified_at": isoformat_from_timestamp(stat_result.st_mtime),
            "timestamp": isoformat_from_timestamp(stat_result.st_mtime),
            "timestamp_source": "superfetch_db_modified_at",
            "timestamp_kind": "last-written",
            **profile,
            "path_candidate_sample": emitted[:MAX_SUPERFETCH_SAMPLES],
            "path_candidate_rows": len(emitted),
            "path_candidate_rows_truncated": len(path_candidates) > MAX_SUPERFETCH_PATH_ROWS,
            "path_candidate_row_cap": MAX_SUPERFETCH_PATH_ROWS,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": list(SUPERFETCH_BLOCKERS),
            "superfetch_native_capabilities": dict(SUPERFETCH_CAPABILITIES),
            "forensic_review": build_forensic_review(
                gap_id="superfetch",
                artifact_goal="SuperFetch/SysMain Ag*.db execution leads when Prefetch is disabled or wiped",
                primary_evidence=[
                    f"container={profile['container_format']}",
                    f"decompression_status={profile['decompression_status']}",
                    f"scanned_bytes={profile['scanned_bytes']}",
                    f"path_candidates={profile['path_candidate_count']}",
                    f"volume_device_candidates={len(profile['volume_device_candidates'])}",
                ],
                validation_required=True,
                blockers=SUPERFETCH_BLOCKERS,
                caveats=[
                    "Undocumented, build-specific format: rows carry string candidates, never decoded records.",
                    "No run count and no run time are available from this parser; use Prefetch/Amcache/SRUM/UserAssist.",
                ],
            ),
            "note": (
                "SuperFetch(Ag*.db) 파일을 인벤토리하고 압축 해제 후 경계 있는 문자열 후보만 추출했습니다. "
                "레코드 구조는 해석하지 않습니다."
            ),
        },
    )
    if superfetch_cut(profile, stat_result.st_size):
        yield from cut_source_rows(
            "windows-prefetch", path, f"{path.name} SuperFetch 파일이 잘렸거나 손상되어 앞부분에서만 실행 파일 경로를 찾았습니다."
        )
    for index, candidate in enumerate(emitted):
        yield ArtifactRecord(
            provider="windows-prefetch",
            artifact_type="superfetch-path-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                **base,
                "artifact_type": "superfetch-path-candidate",
                "coverage_status": "string-candidate",
                "reportability": "lead",
                "evidence_strength": "string-candidate",
                "candidate_index": index,
                "candidate_source": "utf16le-string-scan",
                "decoded_from": profile["decompression_status"],
                "container_format": profile["container_format"],
                "path_candidate": candidate,
                "executable_name": candidate.replace("/", "\\").rsplit("\\", 1)[-1],
                "volume_device": volume_device_prefix(candidate),
                # No timestamp: the scan cannot attribute a candidate to a database record.
                "timestamp": "",
                "timestamp_source": "unavailable_superfetch_record_not_decoded",
                "timestamp_kind": "",
                "note": "SuperFetch 파일에서 추출한 실행 파일 경로 문자열 후보입니다(레코드 디코딩 아님).",
            },
        )


_MAM_DAMAGE = frozenset(f"mam-not-decompressed:{status}" for status in ("crc-mismatch", "declared-size-exceeds-stream", "decompress-error"))


def superfetch_cut(profile: Mapping[str, object], size: int) -> bool:
    """Whether the file holds less than its header states."""
    status, declared = str(profile["decompression_status"]), int(str(profile["declared_uncompressed_size"]))
    if status == "raw-scan":
        return declared > size
    if size > MAX_SUPERFETCH_SCAN_BYTES:
        return False
    held = int(str(mapping_field(profile, "decompression_detail").get("decompressed_size") or 0))
    # WHY: evidence: a complete AgCx_SC4.db of Windows 7 ends 128 bytes before the stated size, within the last block.
    return status == "mem0-decompressed" and declared - held >= MEM0_BLOCK_OUTPUT_BYTES or status in _MAM_DAMAGE


def superfetch_profile(path: Path, size: int) -> dict[str, object]:
    """Container detection, bounded decompression and the candidate scan of one file."""
    if size > MAX_SUPERFETCH_FILE_BYTES:
        return {
            "container_format": "not-scanned",
            "container_signature_hex": "",
            "declared_uncompressed_size": 0,
            "decompression_status": "file-size-exceeded",
            "decompression_detail": {"max_file_bytes": MAX_SUPERFETCH_FILE_BYTES, "size": size},
            "scanned_bytes": 0,
            "scan_truncated": True,
            "scan_byte_cap": MAX_SUPERFETCH_SCAN_BYTES,
            "path_candidates": [],
            "path_candidate_count": 0,
            "volume_device_candidates": [],
            "executable_name_candidates": [],
            "executable_name_candidate_count": 0,
            "parser_confidence": "none",
        }
    raw = read_prefix(path, MAX_SUPERFETCH_SCAN_BYTES)
    signature = raw[:4]
    container, decoded, status, detail = decode_superfetch_container(raw, size)
    scan_truncated = bool(detail.get("output_truncated")) or (
        container == "uncompressed" and size > MAX_SUPERFETCH_SCAN_BYTES
    )
    paths, volumes = utf16le_candidates(decoded)
    names = ascii_executable_candidates(decoded)
    return {
        "container_format": container,
        "container_signature_hex": signature.hex(),
        "declared_uncompressed_size": int(detail.get("declared_uncompressed_size") or 0),
        "decompression_status": status,
        "decompression_detail": detail,
        "scanned_bytes": len(decoded),
        "scan_truncated": scan_truncated,
        "scan_byte_cap": MAX_SUPERFETCH_SCAN_BYTES,
        "path_candidates": paths,
        "path_candidate_count": len(paths),
        "volume_device_candidates": volumes[:MAX_SUPERFETCH_VOLUME_CANDIDATES],
        "executable_name_candidates": names[:MAX_SUPERFETCH_NAME_CANDIDATES],
        "executable_name_candidate_count": len(names),
        "parser_confidence": "low" if paths or names else "none",
    }


def decode_superfetch_container(raw: bytes, size: int) -> tuple[str, bytes, str, dict[str, object]]:
    """``(container, bytes to scan, status, detail)``; an undecodable container is scanned raw."""
    if raw[:3] == CONTAINER_MAM_PREFIX and len(raw) >= 8:
        from .prefetch import decompress_mam_prefetch

        decoded, status = decompress_mam_prefetch(raw)
        detail = dict(status)
        if decoded:
            return "mam", decoded[:MAX_SUPERFETCH_SCAN_BYTES], "mam-decompressed", {
                **detail,
                "output_truncated": len(decoded) > MAX_SUPERFETCH_SCAN_BYTES,
            }
        return "mam", raw, f"mam-not-decompressed:{detail.get('status', 'unknown')}", detail
    if raw[:4] == CONTAINER_MEM0:
        decoded, detail = decompress_mem0(raw)
        if decoded:
            return "mem0", decoded, "mem0-decompressed", detail
        return "mem0", raw, f"mem0-not-decompressed:{detail.get('status', 'unknown')}", detail
    if raw[:4] == CONTAINER_MEMO:
        return (
            "memo",
            raw,
            "memo-lznt1-not-implemented",
            {
                "declared_uncompressed_size": int.from_bytes(raw[4:8], "little") if len(raw) >= 8 else 0,
                "status": "lznt1-decompression-not-implemented",
            },
        )
    detected = len(raw) >= 4 and int.from_bytes(raw[:4], "little") == UNCOMPRESSED_DB_SIGNATURE
    return (
        "uncompressed" if detected else "unknown",
        raw,
        "raw-scan",
        {
            "status": "uncompressed-database-signature" if detected else "unrecognised-container",
            "declared_uncompressed_size": int.from_bytes(raw[4:8], "little") if detected and len(raw) >= 8 else 0,
            "file_size": size,
        },
    )


def decompress_mem0(raw: bytes) -> tuple[bytes, dict[str, object]]:
    """Windows 7 ``MEM0``: 8-byte header, then ``(u32 compressed size, data)`` LZXPRESS Huffman blocks.

    Each block decompresses to 64 KiB (or the remaining declared size). Output is bounded by
    :data:`MAX_SUPERFETCH_SCAN_BYTES`; a short or corrupt block ends the walk and is disclosed.
    """
    from .prefetch.mam import xpress_huffman_decompress
    from .xpress_huffman import MAX_OUTPUT_BYTES, XpressHuffmanError

    declared = int.from_bytes(raw[4:8], "little") if len(raw) >= 8 else 0
    detail: dict[str, object] = {"declared_uncompressed_size": declared, "blocks_decompressed": 0}
    if not 0 < declared <= MAX_OUTPUT_BYTES:
        detail["status"] = "declared-size-out-of-bounds"
        detail["max_uncompressed_size"] = MAX_OUTPUT_BYTES
        return b"", detail
    out = bytearray()
    offset = 8
    while offset + 4 <= len(raw) and len(out) < declared:
        compressed_size = int.from_bytes(raw[offset : offset + 4], "little")
        offset += 4
        if compressed_size == 0 or offset + compressed_size > len(raw):
            detail["status"] = "truncated-block"
            break
        remaining = declared - len(out)
        block_size = min(MEM0_BLOCK_OUTPUT_BYTES, remaining)
        try:
            out += xpress_huffman_decompress(raw[offset : offset + compressed_size], block_size)
        except XpressHuffmanError as exc:
            detail["status"] = "decompress-error"
            detail["error"] = str(exc)[:300]
            break
        offset += compressed_size
        detail["blocks_decompressed"] = int(detail["blocks_decompressed"]) + 1
        if len(out) >= MAX_SUPERFETCH_SCAN_BYTES:
            detail["output_truncated"] = True
            break
    detail.setdefault("status", "decompressed" if out else "no-block-decompressed")
    detail["decompressed_size"] = len(out)
    return bytes(out[:MAX_SUPERFETCH_SCAN_BYTES]), detail


def utf16le_candidates(blob: bytes) -> tuple[list[str], list[str]]:
    """``(executable path candidates, volume device candidates)`` of a UTF-16LE string scan.

    The blob is decoded at both byte alignments (a record can start on an odd offset after a
    1-byte-aligned field) and matched against the documented path shapes; non-ASCII code points
    are kept so a Korean profile path is not silently dropped.
    """
    paths: list[str] = []
    volumes: list[str] = []
    seen_paths: set[str] = set()
    seen_volumes: set[str] = set()
    for start in (0, 1):
        text = blob[start : len(blob) - ((len(blob) - start) % 2)].decode("utf-16-le", errors="replace")
        for match in SUPERFETCH_PATH_RE.finditer(text):
            candidate = match.group(0)
            key = candidate.casefold()
            if key not in seen_paths:
                seen_paths.add(key)
                paths.append(candidate)
        for match in VOLUME_DEVICE_RE.finditer(text):
            candidate = match.group(0)
            key = candidate.casefold()
            if key not in seen_volumes:
                seen_volumes.add(key)
                volumes.append(candidate)
    return paths, volumes


def ascii_executable_candidates(blob: bytes) -> list[str]:
    """Executable filenames of the source information entries (ASCII, max 15 characters)."""
    text = blob.decode("latin-1", errors="replace")
    found: list[str] = []
    seen: set[str] = set()
    for match in ASCII_EXECUTABLE_RE.finditer(text):
        candidate = match.group(0)
        key = candidate.casefold()
        if len(candidate) > 15 or key in seen:
            continue
        seen.add(key)
        found.append(candidate)
    return found


def volume_device_prefix(candidate: str) -> str:
    match = VOLUME_DEVICE_RE.match(candidate)
    return match.group(0) if match else ""
