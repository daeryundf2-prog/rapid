"""Residue memory sources for the KakaoTalk memory analyses: hiberfil.sys, pagefile.sys, swapfile.sys.

The KakaoTalk memory analyses read whole process dumps. Residue sources are
often many gigabytes, so they are read once per run as bounded segments held
in memory (at most ``segment_bytes`` plus an overlap): every analysis runs on
each segment (:func:`run_residue_pass`), and every hit is mapped back to the
original file, byte offset and page number. Hits are marked as residue
evidence with ``triage`` confidence, below a live process dump. The segments
and the offsets of the byte patterns the analyses look up come from the
Python readers below or from the Rust engine (:mod:`rapidtriage.core.memscan`),
which yield the same bytes, page maps and errors.

hiberfil.sys: Windows 8+ layout (``HIBR``/``WAKE`` header, boot and kernel
restoration sets of compression sets, plain Xpress or Xpress-Huffman),
offsets per build following the public LeechCore ``device_hibr.c`` profile
table. Page numbers are physical frame numbers from the set descriptors.
Pre-Windows 8 files, wiped headers and unknown header sizes are reported as
unsupported rather than guessed. pagefile.sys / swapfile.sys: raw 4 KiB page
scan; page number = file offset // 4096.

Any other source handed to ``iter_residue_segments`` is a process dump too
large to hold in memory (the main run's cap): it is read with the same raw
page reader, but its hits keep the process-memory evidence class.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Protocol

from ..artifacts.windows import xpress_huffman, xpress_lz77
from .collection_scope import held_decoder_executions, record_decoder_execution
from .memscan import (
    PYTHON,
    RUST,
    MemscanEngine,
    NativeMemscanError,
    PatternPlan,
    SegmentHits,
    is_engine_failure,
    python_engine,
    resolve_memscan_engine,
    segment_scanner,
)
from .on_demand_open import hold

RESIDUE_SOURCE_KINDS = {
    "hiberfil.sys": "hiberfil",
    "pagefile.sys": "pagefile",
    "swapfile.sys": "swapfile",
}
RESIDUE_PAGE_SIZE = 4096
DEFAULT_RESIDUE_SEGMENT_BYTES = 64 * 1024 * 1024
RESIDUE_SEGMENT_OVERLAP_BYTES = 64 * 1024
RESIDUE_EVIDENCE_CLASS = "memory-residue"
RESIDUE_CONFIDENCE = "triage"
SEGMENTED_DUMP_KIND = "process-dump"
SEGMENTED_DUMP_EVIDENCE_CLASS = "process-memory"
SEGMENTED_DUMP_CONFIDENCE = "needs-validation"
RESIDUE_PROVENANCE_KEYS = (
    "source_kind",
    "page_number",
    "page_offset",
    "segment_offset",
    "evidence_class",
    "confidence",
)
HIBR_SIGNATURES = {b"HIBR": "HIBR", b"WAKE": "WAKE"}
HIBR_MAX_PAGES_PER_SET = 16
HIBR_MAX_COMPRESSED_BYTES = HIBR_MAX_PAGES_PER_SET * RESIDUE_PAGE_SIZE
# PO_MEMORY_IMAGE length -> (32-bit, PageSize, NumPagesForLoader, FirstBootRestorePage,
# FirstKernelRestorePage, KernelPagesProcessed); Windows 8 (9200) through 11 24H2 (26100).
HIBR_LAYOUTS: dict[int, tuple[bool, int, int, int, int, int]] = {
    0x4D8: (False, 0x18, 0x58, 0x68, 0x70, 0x238),
    0x448: (False, 0x18, 0x58, 0x68, 0x70, 0x230),
    0x3E0: (False, 0x18, 0x58, 0x68, 0x70, 0x230),
    0x3D8: (False, 0x18, 0x58, 0x68, 0x70, 0x230),
    0x3C8: (False, 0x18, 0x58, 0x68, 0x70, 0x220),
    0x3B0: (False, 0x18, 0x58, 0x68, 0x70, 0x218),
    0x360: (False, 0x18, 0x58, 0x60, 0x68, 0x1C8),
    0x340: (True, 0x14, 0x48, 0x50, 0x54, 0x210),
    0x338: (True, 0x14, 0x48, 0x50, 0x54, 0x210),
    0x328: (True, 0x14, 0x48, 0x50, 0x54, 0x200),
    0x310: (True, 0x14, 0x48, 0x50, 0x54, 0x1F8),
    0x2C8: (True, 0x14, 0x48, 0x50, 0x54, 0x1B0),
}


class ResidueFormatError(ValueError):
    """A residue source is corrupt or uses a layout this reader does not support."""


class ShortReadError(OSError):
    """A read ended inside a range present when the source was measured."""

    def __init__(self, offset: int, expected: int, actual: int):
        super().__init__(f"short read at offset {offset}: expected {expected} bytes, read {actual}")
        self.range = {"offset": offset, "expected": expected, "read": actual}


def read_up_to(handle: BinaryIO, size: int) -> bytes:
    """Fill one unbuffered read range, retrying short successful reads until EOF."""
    data = handle.read(size)
    if not data or len(data) == size:
        return data
    partial = bytearray(data)
    while len(partial) < size:
        chunk = handle.read(size - len(partial))
        if not chunk:
            break
        partial.extend(chunk)
    return bytes(partial)


def check_measured_read(size: int, offset: int, needed: int, actual: int) -> None:
    expected = min(needed, max(0, size - offset))
    if actual < expected:
        raise ShortReadError(offset, expected, actual)


@dataclass
class ResidueSourceStatus:
    path: Path
    kind: str
    size: int
    status: str = "not-read"
    layout: str = ""
    pages_read: int = 0
    segments_scanned: int = 0
    errors: list[str] = field(default_factory=list)
    short_read: dict[str, int] | None = None

    @property
    def evidence_class(self) -> str:
        return SEGMENTED_DUMP_EVIDENCE_CLASS if self.kind == SEGMENTED_DUMP_KIND else RESIDUE_EVIDENCE_CLASS

    @property
    def confidence(self) -> str:
        return SEGMENTED_DUMP_CONFIDENCE if self.kind == SEGMENTED_DUMP_KIND else RESIDUE_CONFIDENCE

    def to_dict(self) -> dict[str, object]:
        return {
            "source_path": str(self.path),
            "source_kind": self.kind,
            "size": self.size,
            "status": self.status,
            "layout": self.layout,
            "pages_read": self.pages_read,
            "segments_scanned": self.segments_scanned,
            "errors": list(self.errors),
            **({
                "short_read": self.short_read,
                "parser_error": True,
                "reason": "io",
                "error_type": "ShortReadError",
                "error": self.errors[-1],
                "collection_status": "unreadable-partial",
            } if self.short_read is not None else {}),
            "evidence_class": self.evidence_class,
            "confidence": self.confidence,
        }


@dataclass
class ResidueSegment:
    """One bounded slice of a residue source, held in memory while every analysis scans it."""

    # ``<source stem>-<source index>-seg<segment index>.mem``: carved SQLite files are named after it.
    name: str
    data: bytes
    source: ResidueSourceStatus
    # (segment offset, source file offset, page number) for each 4 KiB page, ascending.
    pages: list[tuple[int, int, int]]
    owned_start: int
    owned_end: int
    # Offsets of the patterns of the pass (set by run_residue_pass).
    hits: SegmentHits | None = None

    def locate(self, segment_offset: int) -> dict[str, object] | None:
        """Provenance for a hit at ``segment_offset``, or None when a neighbouring segment owns it."""
        if not self.owned_start <= segment_offset < self.owned_end:
            return None
        low, high = 0, len(self.pages) - 1
        while low < high:
            middle = (low + high + 1) // 2
            if self.pages[middle][0] <= segment_offset:
                low = middle
            else:
                high = middle - 1
        page_segment_offset, page_source_offset, page_number = self.pages[low]
        within_page = segment_offset - page_segment_offset
        compressed = self.source.kind == "hiberfil"
        return {
            "source_path": str(self.source.path),
            "source_kind": self.source.kind,
            # Hiberfil pages are decompressed: the file offset is that of the compression set.
            "source_offset": page_source_offset
            if compressed
            else page_source_offset + within_page,
            "page_number": page_number,
            "page_offset": within_page,
            "evidence_class": self.source.evidence_class,
            "confidence": self.source.confidence,
        }

    def remap(
        self, hit: Mapping[str, object], *, offset_key: str = "source_offset"
    ) -> dict[str, object] | None:
        segment_offset = hit.get(offset_key)
        provenance = (
            self.locate(segment_offset) if isinstance(segment_offset, int) else None
        )
        if provenance is None:
            return None
        remapped = dict(hit)
        remapped["segment_offset"] = hit.get(offset_key, 0)
        remapped.update(provenance)
        return remapped


def find_residue_memory_sources(root: Path) -> list[Path]:
    return sorted(
        (
            path
            for path in root.rglob("*")
            if path.name.lower() in RESIDUE_SOURCE_KINDS and path.is_file()
        ),
        key=lambda item: str(item).lower(),
    )


def iter_residue_segments(
    sources: Sequence[Path],
    *,
    statuses: list[ResidueSourceStatus],
    segment_bytes: int = DEFAULT_RESIDUE_SEGMENT_BYTES,
    engine: MemscanEngine | None = None,
) -> Iterator[ResidueSegment]:
    """Yield bounded segments of every source, read by ``engine`` (default: the configured one).

    A status per source is appended to ``statuses`` (unsupported and corrupt
    files are reported there and never raise). A failure of the Rust engine
    itself raises :class:`NativeMemscanError`.
    """
    engine = engine or resolve_memscan_engine()
    for index, source in enumerate(sources):
        kind = RESIDUE_SOURCE_KINDS.get(source.name.lower(), SEGMENTED_DUMP_KIND)
        status = ResidueSourceStatus(path=source.resolve(), kind=kind, size=0)
        statuses.append(status)
        try:
            status.size = source.stat().st_size
        except OSError as exc:
            status.errors.append(str(exc))
            status.status = "error"
            continue
        if engine.active == RUST:
            segments = iter_native_segments(engine, source, status, segment_bytes)
        elif kind == "hiberfil":
            segments = iter_hiberfil_segments(source, status, segment_bytes)
        else:
            segments = iter_raw_page_segments(source, status, segment_bytes)
        try:
            for data, pages, owned_start, owned_end in segments:
                name = f"{source.stem}-{index:03d}-seg{status.segments_scanned:05d}.mem"
                status.segments_scanned += 1
                yield ResidueSegment(name, data, status, pages, owned_start, owned_end)
        except (OSError, ResidueFormatError) as exc:
            if isinstance(exc, ShortReadError):
                status.short_read = exc.range
            status.errors.append(str(exc))
            status.status = "partial" if status.pages_read else "error"


def iter_native_segments(
    engine: MemscanEngine, source: Path, status: ResidueSourceStatus, segment_bytes: int
) -> Iterator[tuple[bytes, list[tuple[int, int, int]], int, int]]:
    """The segments of the Python readers, read and decompressed by the Rust engine.

    Python opens the source first and keeps it open, as its own reader does: an unreadable source
    fails with Python's own error text, the hiberfil header page is parsed by
    :func:`read_hiberfil_header`, and a read the Rust engine fails is repeated on that handle.
    """
    readers = engine.module.ResidueReader
    if status.kind != "hiberfil":
        # Before opening, like the Python reader: an unreadable source keeps its raw layout.
        status.layout = "raw-pages"
    # WHY: provenance: opening a file of an on-demand tree can be answered from its stored head; the Rust engine needs its content there.
    with hold(source), source.open("rb") as handle:
        header: HiberfilHeader | None = None
        if status.kind == "hiberfil":
            header = read_hiberfil_header(handle, status)
        try:
            if header is None:
                reader = readers.raw(str(source), status.size, segment_bytes)
            else:
                reader = readers.hiberfil(
                    str(source), status.size, segment_bytes, header.is_32bit, header.restore_sets, engine.threads
                )
        except OSError:
            raise
        except BaseException as exc:
            if not is_engine_failure(exc):
                raise
            raise NativeMemscanError(f"ResidueReader: {exc!r}") from exc
        while True:
            try:
                item = next(reader)
            except StopIteration:
                break
            except OSError as exc:
                status.pages_read = reader.pages_read
                if short_read := getattr(reader, "short_read", None):
                    raise ShortReadError(*short_read) from None
                raise python_read_error(handle, reader.failed_read) or exc from None
            except ValueError as exc:
                # A corrupt compression set: the Python reader's ResidueFormatError, word for word.
                status.pages_read = reader.pages_read
                raise ResidueFormatError(str(exc)) from None
            except BaseException as exc:
                if not is_engine_failure(exc):
                    raise
                raise NativeMemscanError(f"ResidueReader: {exc!r}") from exc
            status.pages_read = reader.pages_read
            status.status = "read"
            yield item
        status.pages_read = reader.pages_read
        status.status = "read"


def python_read_error(handle: BinaryIO, failed_read: tuple[int, int] | None) -> OSError | None:
    """The error of Python's own read of ``failed_read`` (``(offset, length)``) on the source's open
    ``handle``, the read the Rust engine failed: the source status then carries the Python reader's
    error text (Windows reports C runtime errno values to Python, Win32 codes to Rust). None when
    Python reads it."""
    if failed_read is None:
        return None
    offset, length = failed_read
    try:
        handle.seek(offset)
        handle.read(length)
    except OSError as exc:
        return exc
    return None


class ResidueAnalysis(Protocol):
    """An analysis fed every segment of a residue pass."""

    statuses: list[ResidueSourceStatus]

    @property
    def wants_pass(self) -> bool:
        """False when the analysis has nothing to look for (no pass is needed for it)."""

    def plan(self, plan: PatternPlan) -> None:
        """Add the patterns (and how many offsets of each) the analysis reads."""

    def feed(self, segment: ResidueSegment) -> None:
        """Analyse one segment (``segment.hits`` holds the offsets of the planned patterns)."""

    def reset(self) -> None:
        """Forget every result, before the pass is redone."""


def run_residue_pass(
    sources: Sequence[Path],
    analyses: Sequence[ResidueAnalysis],
    *,
    segment_bytes: int = DEFAULT_RESIDUE_SEGMENT_BYTES,
    engine: MemscanEngine | None = None,
) -> MemscanEngine | None:
    """Read every source once and hand each segment to every analysis that wants a pass.

    Each such analysis gets the same ``statuses``. Returns the engine that produced the segments
    (None when nothing was read). When the Rust engine itself fails, the pass is redone from the
    start on the Python engine (the returned engine records why). The run audit then holds only the
    Python pass, with the Rust failure as its fallback reason, as the rows do.
    """
    active = [analysis for analysis in analyses if analysis.wants_pass]
    if not sources or not active:
        return None
    engine = engine or resolve_memscan_engine()
    plan = PatternPlan()
    for analysis in active:
        analysis.plan(plan)
    try:
        with held_decoder_executions():
            statuses = _scan_sources(sources, active, plan, engine, segment_bytes)
    except NativeMemscanError as exc:
        engine.fail(exc)
        for analysis in active:
            analysis.reset()
        with held_decoder_executions():
            record_decoder_execution("memscan", PYTHON, engine.failure, operation="segment_scan")
            statuses = _scan_sources(sources, active, plan, python_engine(), segment_bytes)
    for analysis in active:
        analysis.statuses = statuses
    return engine


def _scan_sources(
    sources: Sequence[Path],
    analyses: Sequence[ResidueAnalysis],
    plan: PatternPlan,
    engine: MemscanEngine,
    segment_bytes: int,
) -> list[ResidueSourceStatus]:
    statuses: list[ResidueSourceStatus] = []
    scan = segment_scanner(engine, plan)
    for segment in iter_residue_segments(sources, statuses=statuses, segment_bytes=segment_bytes, engine=engine):
        segment.hits = scan(segment.data)
        for analysis in analyses:
            analysis.feed(segment)
    return statuses


def iter_raw_page_segments(
    source: Path, status: ResidueSourceStatus, segment_bytes: int
) -> Iterator[tuple[bytes, list[tuple[int, int, int]], int, int]]:
    status.layout = "raw-pages"
    overlap = min(RESIDUE_SEGMENT_OVERLAP_BYTES, segment_bytes // 2)
    step = segment_bytes - overlap
    # An overlapping seek into a BufferedReader can replay read-ahead bytes that have
    # disappeared from the file. Each segment must observe its own read at this offset.
    with source.open("rb", buffering=0) as handle:
        start = 0
        while segment_bytes > 0 and start < status.size:
            handle.seek(start)
            expected = min(segment_bytes, status.size - start)
            data = read_up_to(handle, expected)
            if not data:
                raise ShortReadError(start, expected, 0)
            last = len(data) < expected or start + len(data) == status.size
            pages = [
                (offset, start + offset, (start + offset) // RESIDUE_PAGE_SIZE)
                for offset in range(0, len(data), RESIDUE_PAGE_SIZE)
            ]
            status.pages_read = max(status.pages_read, (start + len(data) + RESIDUE_PAGE_SIZE - 1) // RESIDUE_PAGE_SIZE)
            status.status = "read"
            yield data, pages, 0, len(data) if last else step
            if len(data) < expected:
                raise ShortReadError(start, expected, len(data))
            if last:
                break
            start += step
    status.status = "read"


@dataclass
class HiberfilHeader:
    layout: str
    is_32bit: bool
    restore_sets: list[tuple[int, int]]


def parse_hiberfil_header(header: bytes) -> HiberfilHeader:
    signature = header[:4]
    if signature not in HIBR_SIGNATURES:
        if signature == b"\x00\x00\x00\x00":
            raise ResidueFormatError(
                "unsupported hiberfil: header page is zeroed (typically wiped after resume)"
            )
        raise ResidueFormatError(
            f"unsupported hiberfil signature {signature!r} (Windows 8+ HIBR/WAKE expected)"
        )
    length_self = struct.unpack_from("<I", header, 0x0C)[0]
    layout = HIBR_LAYOUTS.get(length_self)
    if layout is None:
        raise ResidueFormatError(
            f"unsupported hiberfil layout: PO_MEMORY_IMAGE length 0x{length_self:x}"
        )
    is_32bit, page_size_at, loader_pages_at, boot_at, kernel_at, kernel_pages_at = (
        layout
    )
    page_size = struct.unpack_from("<I", header, page_size_at)[0]
    if page_size != RESIDUE_PAGE_SIZE:
        raise ResidueFormatError(f"unsupported hiberfil page size {page_size}")
    pointer = "<I" if is_32bit else "<Q"
    return HiberfilHeader(
        layout=f"{HIBR_SIGNATURES[signature]}-windows8+-{'x86' if is_32bit else 'x64'}-0x{length_self:x}",
        is_32bit=is_32bit,
        restore_sets=[
            (
                struct.unpack_from(pointer, header, boot_at)[0],
                struct.unpack_from("<Q", header, loader_pages_at)[0],
            ),
            (
                struct.unpack_from(pointer, header, kernel_at)[0],
                struct.unpack_from("<Q", header, kernel_pages_at)[0],
            ),
        ],
    )


def read_hiberfil_header(handle: BinaryIO, status: ResidueSourceStatus) -> HiberfilHeader:
    """Parse the header page of an open hiberfil and record its layout in ``status``."""
    header = read_up_to(handle, RESIDUE_PAGE_SIZE)
    check_measured_read(status.size, 0, RESIDUE_PAGE_SIZE, len(header))
    if len(header) < RESIDUE_PAGE_SIZE:
        raise ResidueFormatError("hiberfil is shorter than one header page")
    parsed = parse_hiberfil_header(header)
    status.layout = parsed.layout
    status.status = "read"
    return parsed


def iter_hiberfil_pages(
    source: Path, status: ResidueSourceStatus
) -> Iterator[tuple[int, int, bytes]]:
    """Yield ``(physical page number, compression set file offset, page bytes)``."""
    with source.open("rb", buffering=0) as handle:
        parsed = read_hiberfil_header(handle, status)
        descriptor_size = 4 if parsed.is_32bit else 8
        for first_page, page_total in parsed.restore_sets:
            offset = first_page * RESIDUE_PAGE_SIZE
            remaining = page_total
            while remaining > 0:
                if offset + 4 > status.size:
                    raise ResidueFormatError(
                        f"compression set at 0x{offset:x} is past the end of the file"
                    )
                handle.seek(offset)
                set_header = read_up_to(handle, 4 + HIBR_MAX_PAGES_PER_SET * descriptor_size)
                check_measured_read(status.size, offset, 4, len(set_header))
                (set_status,) = struct.unpack_from("<I", set_header, 0)
                descriptor_count = set_status & 0xFF
                # Compressed size: bits 8-28 (Volatility hib layer; bit 29 joins it before
                # Windows 11 24H2 but is not part of it there). A set holds at most 16 pages
                # (64 KiB), so the masked-off bit is never legitimately set.
                compressed_size = (set_status >> 8) & 0x1FFFFF
                huffman = bool(set_status & 0xC0000000)
                if (
                    not descriptor_count
                    or descriptor_count > HIBR_MAX_PAGES_PER_SET
                    or not compressed_size
                ):
                    raise ResidueFormatError(
                        f"corrupt compression set header at 0x{offset:x}"
                    )
                check_measured_read(status.size, offset, 4 + descriptor_count * descriptor_size, len(set_header))
                if len(set_header) < 4 + descriptor_count * descriptor_size:
                    raise ResidueFormatError(
                        f"truncated compression set descriptors at 0x{offset:x}"
                    )
                page_numbers: list[int] = []
                for index in range(descriptor_count):
                    raw = int.from_bytes(
                        set_header[
                            4 + index * descriptor_size : 4
                            + (index + 1) * descriptor_size
                        ],
                        "little",
                    )
                    page_numbers.extend(range(raw >> 4, (raw >> 4) + (raw & 0xF) + 1))
                if (
                    len(page_numbers) > HIBR_MAX_PAGES_PER_SET
                    or compressed_size > HIBR_MAX_COMPRESSED_BYTES
                ):
                    raise ResidueFormatError(
                        f"compression set at 0x{offset:x} exceeds 16 pages"
                    )
                data_offset = offset + 4 + descriptor_count * descriptor_size
                handle.seek(data_offset)
                compressed = read_up_to(handle, compressed_size)
                check_measured_read(status.size, data_offset, compressed_size, len(compressed))
                if len(compressed) != compressed_size:
                    raise ResidueFormatError(
                        f"compression set data at 0x{data_offset:x} is truncated"
                    )
                expected = len(page_numbers) * RESIDUE_PAGE_SIZE
                try:
                    if compressed_size == expected:
                        plain = compressed
                    elif huffman:
                        plain = xpress_huffman.decompress(compressed, expected)
                    else:
                        plain = xpress_lz77.decompress(compressed, expected)
                except (
                    xpress_huffman.XpressHuffmanError,
                    xpress_lz77.XpressLz77Error,
                ) as exc:
                    raise ResidueFormatError(
                        f"compression set at 0x{offset:x} failed to decompress: {exc}"
                    ) from exc
                for index, page_number in enumerate(page_numbers):
                    yield (
                        page_number,
                        offset,
                        plain[
                            index * RESIDUE_PAGE_SIZE : (index + 1) * RESIDUE_PAGE_SIZE
                        ],
                    )
                status.pages_read += len(page_numbers)
                remaining -= len(page_numbers)
                offset = data_offset + compressed_size


def iter_hiberfil_segments(
    source: Path, status: ResidueSourceStatus, segment_bytes: int
) -> Iterator[tuple[bytes, list[tuple[int, int, int]], int, int]]:
    """Decompressed pages in bounded segments, overlapping like the raw page reader.

    A segment is cut once it holds ``segment_bytes`` plus the overlap; its last
    overlap pages are carried into the next segment, which owns them, so a hit
    that starts near a boundary is scanned with its following bytes.
    """
    overlap = (
        min(RESIDUE_SEGMENT_OVERLAP_BYTES, segment_bytes // 2)
        // RESIDUE_PAGE_SIZE
        * RESIDUE_PAGE_SIZE
    )
    buffer = bytearray()
    pages: list[tuple[int, int, int]] = []
    try:
        for page_number, set_offset, page in iter_hiberfil_pages(source, status):
            pages.append((len(buffer), set_offset, page_number))
            buffer += page
            if len(buffer) >= segment_bytes + overlap:
                owned_end = len(buffer) - overlap
                yield bytes(buffer), pages, 0, owned_end
                pages = [
                    (offset - owned_end, file_offset, number)
                    for offset, file_offset, number in pages
                    if offset >= owned_end
                ]
                buffer = bytearray(buffer[owned_end:])
    except (ResidueFormatError, ShortReadError):
        if buffer:
            yield bytes(buffer), pages, 0, len(buffer)
        raise
    if buffer:
        yield bytes(buffer), pages, 0, len(buffer)
