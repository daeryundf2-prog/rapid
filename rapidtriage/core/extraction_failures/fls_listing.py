"""The fls -rpl listing: entries, name decoding and coverage classes."""

from __future__ import annotations

import datetime as dt
import locale
import os
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass, replace
from pathlib import Path

from .stage_files import extended_length_path

# WHY: names Sleuth Kit gives to structures of an HFS+ or exFAT volume format, which it lists as files.
_VOLUME_STRUCTURE_NAMES = frozenset(
    {"$ExtentsFile", "$CatalogFile", "$BadBlockFile", "$AllocationFile", "$StartupFile", "$AttributesFile", "$ALLOC_BITMAP", "$UPCASE_TABLE"}
)
_VOLUME_LABEL_SUFFIX = " (Volume Label Entry)"

FLS_LEGACY_ENCODING_ENV = "RAPIDTRIAGE_FLS_LEGACY_ENCODING"

NTFS_METAFILE_NAMES = frozenset(
    {
        "$MFT",
        "$MFTMirr",
        "$LogFile",
        "$Volume",
        "$AttrDef",
        "$Bitmap",
        "$Boot",
        "$BadClus",
        "$Secure",
        "$UpCase",
        "$Extend",
        "$OrphanFiles",
    }
)


def legacy_listing_encoding() -> str:
    override = os.environ.get(FLS_LEGACY_ENCODING_ENV, "").strip()
    if override:
        return override
    getencoding = getattr(locale, "getencoding", None)
    encoding = getencoding() if callable(getencoding) else locale.getpreferredencoding(False)
    if not encoding or encoding.lower().replace("-", "") in {"utf8", "ascii", "ansi_x3.41968"}:
        return "cp1252"
    return encoding


# --------------------------------------------------------------------------
# fls -rpl listing
# --------------------------------------------------------------------------

_FLS_META_RE = re.compile(
    rb"^(?P<name_type>\S)/(?P<meta_type>\S+)\s+(?P<deleted>\*\s+)?"
    rb"(?P<inode>\d+)(?:-(?P<attr_type>\d+)-(?P<attr_id>\d+))?\s*(?P<realloc>\(realloc\))?\s*$"
)
_FLS_TIME_RE = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2}) (?P<time>\d{2}:\d{2}:\d{2})(?:\.(?P<frac>\d+))?\s*(?:\((?P<tz>[^)]*)\)?)?"
)


@dataclass(frozen=True, slots=True)
class FlsEntry:
    name_type: str
    meta_type: str
    deleted: bool
    realloc: bool
    inode: int
    attr_type: int | None
    attr_id: int | None
    path: str
    name_hint: str
    name_lossy: bool
    size: int | None
    mtime: str | None
    atime: str | None
    ctime: str | None
    crtime: str | None

    @property
    def address(self) -> str:
        if self.attr_type is None or self.attr_id is None:
            return str(self.inode)
        return f"{self.inode}-{self.attr_type}-{self.attr_id}"

    @property
    def is_ads(self) -> bool:
        # NTFS forbids ':' in file names, so a colon in the leaf is a stream.
        return ":" in self.name_hint.rsplit("/", 1)[-1]

    @property
    def is_directory_stream(self) -> bool:
        """A named $DATA stream of a directory; fls prints it as ``d/r`` (tsk_fs_name_print)."""
        return self.name_type == "d" and self.meta_type == "r" and self.attr_type == 128 and self.is_ads

    @property
    def is_regular(self) -> bool:
        return self.name_type == "r" or (self.name_type == "-" and self.meta_type == "r") or self.is_directory_stream

    @property
    def is_directory(self) -> bool:
        return self.name_type == "d" and not self.is_directory_stream

    @property
    def is_system_metafile(self) -> bool:
        head = self.name_hint.split("/", 1)[0].split(":", 1)[0]
        return head in NTFS_METAFILE_NAMES or self._is_volume_structure

    @property
    def _is_volume_structure(self) -> bool:
        """A row of an HFS+, FAT or exFAT listing that stands for no file; such a listing has no attribute numbers."""
        if self.attr_type is not None or "/" in self.name_hint:
            return False
        if self.name_hint.endswith(_VOLUME_LABEL_SUFFIX):
            return self.size == 0
        return self.name_hint in _VOLUME_STRUCTURE_NAMES and not any(self.timestamps().values())

    @property
    def is_orphan(self) -> bool:
        return self.name_hint.startswith("$OrphanFiles/") or self.name_hint == "$OrphanFiles"

    @property
    def is_allocated_file(self) -> bool:
        return self.is_regular and not self.deleted and not self.is_orphan

    @property
    def host_hint(self) -> str:
        if not self.is_ads:
            return self.name_hint
        parent, _, leaf = self.name_hint.rpartition("/")
        host_leaf = leaf.split(":", 1)[0]
        return f"{parent}/{host_leaf}" if parent else host_leaf

    @property
    def stream_name(self) -> str:
        if not self.is_ads:
            return ""
        return self.name_hint.rsplit("/", 1)[-1].split(":", 1)[1]

    def timestamps(self) -> dict[str, str | None]:
        return {"mtime": self.mtime, "atime": self.atime, "ctime": self.ctime, "crtime": self.crtime}


def decode_listing_name(raw: bytes, legacy_encoding: str | None = None) -> tuple[str, str, bool]:
    """Return (surrogateescape path, best-effort name hint, lossy flag)."""
    path = raw.decode("utf-8", errors="surrogateescape")
    try:
        hint = raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            hint = raw.decode(legacy_encoding or legacy_listing_encoding())
        except (UnicodeDecodeError, LookupError):
            hint = raw.decode("utf-8", errors="replace")
    hint = unicodedata.normalize("NFC", hint)
    return path, hint, "?" in hint or "�" in hint


def parse_fls_timestamp(value: str) -> str | None:
    text = value.strip()
    if not text or text.startswith("0000-00-00"):
        return None
    match = _FLS_TIME_RE.match(text)
    if not match:
        return None
    date, time = match.group("date"), match.group("time")
    try:
        # Validate without strptime (hot path: four columns x ~10^6 rows).
        dt.datetime(int(date[0:4]), int(date[5:7]), int(date[8:10]), int(time[0:2]), int(time[3:5]), int(time[6:8]))
    except ValueError:
        return None
    tz = (match.group("tz") or "").strip().upper()
    if tz and tz not in {"UTC", "GMT", "UTC+0", "GMT+0"}:
        # Historical listings can contain local abbreviations even when captured
        # with -z UTC. Their offsets cannot be inferred from the label alone.
        return None
    suffix = "+00:00" if tz else ""
    return f"{date}T{time}{suffix}"


def parse_fls_line(line: bytes, legacy_encoding: str | None = None) -> FlsEntry | None:
    line = line.rstrip(b"\r\n")
    meta, sep, rest = line.partition(b":\t")
    if not sep:
        return None
    match = _FLS_META_RE.match(meta)
    if not match:
        return None
    fields = rest.split(b"\t")
    if len(fields) >= 8:
        raw_name = b"\t".join(fields[:-7])
        tail = [field.decode("ascii", errors="replace") for field in fields[-7:]]
    else:
        raw_name = rest
        tail = []
    if not raw_name:
        return None
    path, hint, lossy = decode_listing_name(raw_name, legacy_encoding)
    size: int | None = None
    times: list[str | None] = [None, None, None, None]
    if tail:
        times = [parse_fls_timestamp(value) for value in tail[:4]]
        try:
            size = int(tail[4])
        except ValueError:
            size = None
        # WHY: in the fls listing format a name without metadata has "-" as inode type and 0 in every column, which is no size.
        if size == 0 and match.group("meta_type") == b"-":
            size = None
    attr_type = match.group("attr_type")
    attr_id = match.group("attr_id")
    return FlsEntry(
        name_type=match.group("name_type").decode("ascii", errors="replace"),
        meta_type=match.group("meta_type").decode("ascii", errors="replace"),
        deleted=bool(match.group("deleted")),
        realloc=bool(match.group("realloc")),
        inode=int(match.group("inode")),
        attr_type=int(attr_type) if attr_type else None,
        attr_id=int(attr_id) if attr_id else None,
        path=path,
        name_hint=hint,
        name_lossy=lossy,
        size=size,
        mtime=times[0],
        atime=times[1],
        ctime=times[2],
        crtime=times[3],
    )


FAT_CLOCK, ISO_CLOCK = "fat", "iso9660"
_CLOCK_SAMPLE_ROWS = 100


def listing_clock(path: Path) -> str:
    """``FAT_CLOCK`` or ``ISO_CLOCK`` when the listing is of a volume that stores wall-clock times, else ``""``.

    ``fls -z UTC`` calls every time UTC, also those of FAT, which records no zone, and of exFAT and ISO 9660,
    whose recorded offset it ignores. The listing itself tells the volume: Sleuth Kit adds a virtual ``$FAT1``
    to FAT and exFAT, and gives an ISO 9660 file a creation time only.
    """
    sampled = creation_only = 0
    with open(extended_length_path(path), "rb") as handle:
        for line in handle:
            if line.startswith(b"v/v ") and b":\t$FAT1\t" in line:
                return FAT_CLOCK
            if sampled < _CLOCK_SAMPLE_ROWS and (entry := parse_fls_line(line, "cp1252")) is not None:
                if any(entry.timestamps().values()):
                    sampled += 1
                    creation_only += entry.attr_type is None and not (entry.mtime or entry.atime or entry.ctime)
    return ISO_CLOCK if sampled and creation_only == sampled else ""


def _as_stored(entry: FlsEntry, clock: str) -> FlsEntry:
    """``entry`` with its times as the volume stores them: without a zone, and the FAT access time as a day."""

    def wall(text: str | None) -> str | None:
        return None if text is None else text.removesuffix("+00:00")

    accessed = wall(entry.atime)
    return replace(
        entry,
        mtime=wall(entry.mtime),
        ctime=wall(entry.ctime),
        crtime=wall(entry.crtime),
        # WHY: FAT format: the last access has no time of day, and Sleuth Kit leaves out the one exFAT stores.
        atime=accessed[:10] if accessed and clock == FAT_CLOCK else accessed,
    )


def iter_fls_listing(path: Path, legacy_encoding: str | None = None) -> Iterator[FlsEntry]:
    encoding = legacy_encoding or legacy_listing_encoding()
    clock = listing_clock(path)
    with open(extended_length_path(path), "rb") as handle:
        for line in handle:
            entry = parse_fls_line(line, encoding)
            if entry is not None:
                yield _as_stored(entry, clock) if clock else entry


def parse_fls_listing_bytes(data: bytes, legacy_encoding: str | None = None) -> list[FlsEntry]:
    encoding = legacy_encoding or legacy_listing_encoding()
    entries = []
    for line in data.splitlines():
        entry = parse_fls_line(line, encoding)
        if entry is not None:
            entries.append(entry)
    return entries


def classify_listing_entry(entry: FlsEntry) -> str:
    """Coverage class of an fls row: ads, zero-byte, content, metafile, other."""
    if entry.is_directory:
        return "directory"
    if not entry.is_regular:
        return "other"
    if entry.deleted or entry.is_orphan:
        return "deleted"
    if entry.is_system_metafile:
        return "metafile"
    if entry.is_ads:
        return "ads"
    if entry.size is None:
        return "size-unknown"
    if entry.size == 0:
        return "zero-byte"
    return "content"
