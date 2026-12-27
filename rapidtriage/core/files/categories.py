"""File categories: extension tables, names, content magic and the category of one file."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from .. import collection_index
from ..textnorm import normalize_search_text
from ..unread_evidence import note_unread

DEFAULT_FILE_CATEGORIES: tuple[str, ...] = (
    "documents",
    "archives",
    "databases",
    "executables",
    "emails",
    "disk-images",
    "mobile-images",
    "memory-dumps",
    "vehicle-images",
    "images",
    "videos",
    "other",
)

# Category tables (parser-quality r1, finding Major 4). Membership is decided
# by extension tables, a few exact file names, and content magic for
# ambiguous or extension-less files. Path keywords never qualify a file on
# their own: they were substring matches on the absolute path ("ReportArchive"
# made archives, "Documents" made documents), so a path segment is recorded
# as a supporting reason only. ``qualifying_path_segments`` (exact segments of
# the path relative to the evidence root) qualify only for export-shaped
# categories whose contents are folder trees (mobile/vehicle exports).
CATEGORY_RULES: dict[str, dict[str, tuple[str, ...]]] = {
    "documents": {
        "extensions": (
            ".txt", ".pdf", ".doc", ".dot", ".docx", ".docm", ".dotx", ".rtf",
            ".odt", ".ods", ".odp", ".xls", ".xlt", ".xlsx", ".xlsm", ".xlsb",
            ".ppt", ".pps", ".pptx", ".pptm", ".ppsx",
            ".hwp", ".hwpx", ".hwt", ".cell", ".show", ".nxl",
            ".csv", ".tsv", ".md", ".json", ".jsonl", ".xml", ".html", ".htm",
            ".yaml", ".yml", ".ini", ".cfg", ".conf", ".log",
        ),
        "names": (),
        "magics": (),
        "path_segments": ("documents", "desktop", "downloads", "문서", "바탕 화면", "다운로드"),
        "qualifying_path_segments": (),
    },
    "archives": {
        "extensions": (
            ".zip", ".7z", ".rar", ".tar", ".gz", ".gzip", ".tgz", ".bz2", ".tbz2",
            ".xz", ".txz", ".zst", ".lz", ".lzma", ".cpio", ".cab", ".alz", ".egg",
            ".z00", ".z01", ".7z001", ".zipx", ".wim", ".swm",
        ),
        "names": (),
        "magics": ("zip-archive", "7z", "rar", "gzip", "bzip2", "xz", "cab", "zstd", "egg", "alz"),
        "path_segments": ("archive", "archives", "backup", "backups"),
        "qualifying_path_segments": (),
    },
    "databases": {
        "extensions": (
            ".db", ".db3", ".sqlite", ".sqlite3", ".sqlitedb", ".mdb", ".accdb", ".edb",
            ".sdf", ".wal", ".sqlite-wal", ".sqlite-shm", ".db-wal", ".db-shm", ".plist",
        ),
        "names": (),
        "magics": ("sqlite", "ese-database"),
        "path_segments": ("database", "databases"),
        "qualifying_path_segments": (),
    },
    "executables": {
        "extensions": (
            ".exe", ".dll", ".sys", ".msi", ".msp", ".bat", ".cmd", ".ps1", ".psm1",
            ".sh", ".com", ".scr", ".cpl", ".ocx", ".jar", ".apk", ".appimage",
            ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".py", ".pl", ".rb",
            ".elf", ".so", ".dylib", ".msix", ".appx",
        ),
        "names": (),
        "magics": ("windows-pe", "elf", "mach-o"),
        "path_segments": ("bin", "sbin", "program files", "program files (x86)", "startup"),
        "qualifying_path_segments": (),
    },
    "emails": {
        "extensions": (".eml", ".msg", ".oft", ".pst", ".ost", ".mbox"),
        "names": (),
        "magics": (),
        "path_segments": ("mail", "outlook", "thunderbird"),
        "qualifying_path_segments": (),
    },
    "disk-images": {
        "extensions": (
            ".e01", ".ex01", ".s01", ".aff", ".aff4", ".ad1", ".l01", ".lx01", ".dd",
            ".raw", ".img", ".001", ".iso", ".dmg", ".vdi", ".vhd", ".vhdx", ".vmdk",
            ".xva", ".qcow", ".qcow2", ".vfd", ".ima",
        ),
        "names": (),
        "magics": ("ewf", "vhdx", "vmdk-sparse", "qcow"),
        "path_segments": ("forensic-images", "disk-images"),
        "qualifying_path_segments": (),
    },
    "mobile-images": {
        "extensions": (".ab", ".ufd", ".ufdr", ".ufdx"),
        "names": (),
        "magics": (),
        "path_segments": ("mobile-images", "ios-backups", "android-backups", "cellebrite", "graykey"),
        "qualifying_path_segments": ("mobile-images", "ios-backups", "android-backups", "cellebrite", "graykey"),
    },
    "memory-dumps": {
        "extensions": (".dmp", ".mdmp", ".hdmp", ".vmem", ".vmsn", ".vmss", ".mem", ".lime"),
        "names": ("hiberfil.sys", "pagefile.sys", "swapfile.sys", "memory.dmp"),
        "magics": ("minidump", "windows-crash-dump", "hibernation-file"),
        "path_segments": ("memory-dumps", "memdump"),
        "qualifying_path_segments": (),
    },
    "vehicle-images": {
        "extensions": (".ivo",),
        "names": (),
        "magics": (),
        "path_segments": ("vehicle", "vehicles", "trackpoints", "waypoints"),
        "qualifying_path_segments": ("vehicle", "vehicles"),
    },
    "images": {
        "extensions": (
            ".jpg", ".jpeg", ".jfif", ".jpe", ".png", ".gif", ".bmp", ".tif", ".tiff",
            ".heic", ".heif", ".avif", ".webp", ".ico", ".dng", ".cr2", ".nef", ".arw",
        ),
        "names": (),
        "magics": ("jpeg", "png", "gif"),
        "path_segments": ("pictures", "photos", "dcim", "camera", "screenshots"),
        "qualifying_path_segments": (),
    },
    # Video is a first-class category: a seizure case without it cannot show the
    # recordings an analyst is asked about most often. Extension-driven because
    # the common containers share or shift their magic bytes (ISO-BMFF ``ftyp``
    # sits at offset 4, RIFF also fronts WAV), which a prefix match cannot see.
    "videos": {
        "extensions": (
            ".mp4", ".m4v", ".mov", ".qt", ".avi", ".mkv", ".wmv", ".asf", ".webm",
            ".mpg", ".mpeg", ".m2ts", ".mts", ".3gp", ".3g2", ".flv", ".ogv", ".rm",
            ".rmvb", ".vob", ".ts",
        ),
        "names": (),
        "magics": (),
        "path_segments": ("videos", "movies", "recordings", "dcim", "camera", "capture"),
        "qualifying_path_segments": (),
    },
    # Every allocated file that no other table claims. Selecting it makes the
    # inventory complete; leaving it out is disclosed as an exclusion reason.
    "other": {
        "extensions": (),
        "names": (),
        "magics": (),
        "path_segments": (),
        "qualifying_path_segments": (),
    },
}
ALL_FILE_CATEGORIES: tuple[str, ...] = tuple(CATEGORY_RULES)
OTHER_CATEGORY = "other"
# Magic signatures used for category membership (id, offset, bytes). Office
# Open XML / ODF / HWPX / JAR / APK are ZIP containers: the zip magic only
# qualifies "archives" when the extension is not a known container format.
CATEGORY_MAGICS: tuple[tuple[str, int, bytes], ...] = (
    ("zip-archive", 0, b"PK\x03\x04"),
    ("7z", 0, b"7z\xbc\xaf\x27\x1c"),
    ("rar", 0, b"Rar!\x1a\x07"),
    ("gzip", 0, b"\x1f\x8b\x08"),
    ("bzip2", 0, b"BZh"),
    ("xz", 0, b"\xfd7zXZ\x00"),
    ("cab", 0, b"MSCF\x00\x00\x00\x00"),
    ("zstd", 0, b"\x28\xb5\x2f\xfd"),
    # R5 L3: ALZip EGG / ALZ (archive inventory lists their entries, artifacts/generic.py).
    ("egg", 0, b"EGGA"),
    ("alz", 0, b"ALZ\x01"),
    ("sqlite", 0, b"SQLite format 3\x00"),
    ("ese-database", 4, b"\xef\xcd\xab\x89"),
    ("windows-pe", 0, b"MZ"),
    ("elf", 0, b"\x7fELF"),
    ("mach-o", 0, b"\xcf\xfa\xed\xfe"),
    ("mach-o", 0, b"\xce\xfa\xed\xfe"),
    ("minidump", 0, b"MDMP"),
    ("windows-crash-dump", 0, b"PAGEDU64"),
    ("windows-crash-dump", 0, b"PAGEDUMP"),
    ("hibernation-file", 0, b"HIBR"),
    ("hibernation-file", 0, b"hibr"),
    ("hibernation-file", 0, b"WAKE"),
    ("hibernation-file", 0, b"RSTR"),
    ("ewf", 0, b"EVF\x09\x0d\x0a\xff\x00"),
    ("ewf", 0, b"EVF2\r\n\x81\x00"),
    ("vhdx", 0, b"vhdxfile"),
    ("vmdk-sparse", 0, b"KDMV"),
    ("qcow", 0, b"QFI\xfb"),
    ("jpeg", 0, b"\xff\xd8\xff"),
    ("png", 0, b"\x89PNG\r\n\x1a\n"),
    ("gif", 0, b"GIF8"),
)
ZIP_CONTAINER_EXTENSIONS = frozenset(
    {
        ".docx", ".docm", ".dotx", ".xlsx", ".xlsm", ".xlsb", ".pptx", ".pptm", ".ppsx", ".odt", ".ods",
        ".odp", ".hwpx", ".jar", ".apk", ".msix", ".appx", ".epub", ".kmz", ".xpi", ".crx", ".nupkg",
        ".whl", ".ipa", ".aab", ".vsix", ".3mf",
    }
)
# Extensions whose header is probed for category membership because the
# extension alone is ambiguous (or there is none). Known extensions are never
# re-categorized by magic (signature mismatches are reported separately).
MAGIC_PROBE_EXTENSIONS = frozenset({"", ".bin", ".dat", ".tmp", ".raw", ".img", ".001", ".dd", ".bak", ".old"})
CATEGORY_MAGIC_HEADER_BYTES = 16


# WHY: File format: a restart page of $LogFile begins with "RSTR" too; its update sequence array is at 0x1E.
LOGFILE_FIXUP_OFFSET = b"\x1e\x00"


def relative_path_segments(path: Path, root: Path | None) -> tuple[str, ...]:
    """Directory segments of ``path`` relative to ``root`` (casefolded NFC).

    Without a root (or outside it) no segment is reported, so the evidence
    root's own folder names never categorize files.
    """
    if root is None:
        return ()
    try:
        relative = path.relative_to(root)
    except ValueError:
        return ()
    return tuple(normalize_search_text(part) for part in relative.parts[:-1])


def detect_category_magic(header: bytes, extension: str) -> str | None:
    for magic_id, offset, magic in CATEGORY_MAGICS:
        if header[offset : offset + len(magic)] == magic:
            if magic_id == "zip-archive" and extension in ZIP_CONTAINER_EXTENSIONS:
                return None
            if magic == b"RSTR" and header[4:6] == LOGFILE_FIXUP_OFFSET:
                return None
            return magic_id
    return None


def category_magic_from_head(header: bytes, extension: str, *, handle: object | None = None) -> str | None:
    """Content magic of an already-read header, for category membership.

    ``MZ`` alone is two bytes (V8 code-cache and random blobs start with it), so a PE
    needs ``e_lfanew`` pointing at a ``PE`` signature header. When the header stops
    short of ``e_lfanew`` those four bytes are read again from the ``handle`` the probe
    still holds open; without one, a header too short for the check is not a PE.
    """
    magic_id = detect_category_magic(header[:CATEGORY_MAGIC_HEADER_BYTES], extension)
    if magic_id != "windows-pe":
        return magic_id
    if len(header) >= 64:
        offset = int.from_bytes(header[60:64], "little")
    elif handle is not None:
        handle.seek(0x3C)  # type: ignore[attr-defined]
        raw = handle.read(4)  # type: ignore[attr-defined]
        offset = int.from_bytes(raw, "little") if len(raw) == 4 else 0
    else:
        return None
    if not 0x40 <= offset <= 0x10000:
        return None
    if len(header) >= offset + 4:
        return magic_id if header[offset : offset + 4] == b"PE\x00\x00" else None
    if handle is None:
        return None
    handle.seek(offset)  # type: ignore[attr-defined]
    return magic_id if handle.read(4) == b"PE\x00\x00" else None  # type: ignore[attr-defined]


def probe_category_magic(path: Path, extension: str) -> str | None:
    """Content magic of ``path`` for category membership (``None`` when unknown)."""
    try:
        head = collection_index.magic_head(path)
        if head is not None:
            return category_magic_from_head(head, extension)
        with collection_index.open_content(path) as handle:
            header = handle.read(CATEGORY_MAGIC_HEADER_BYTES)
            return category_magic_from_head(header, extension, handle=handle) if header else None
    except OSError as exc:
        note_unread(path, exc)
        return None


_KNOWN_CATEGORY_EXTENSIONS = frozenset(
    extension for rule in CATEGORY_RULES.values() for extension in rule["extensions"]
)


FileClassification = tuple[list[str], dict[str, list[str]], str | None]


def classify_file_categories(
    path: Path,
    *,
    root: Path | None,
    magic_probe: Callable[[Path, str], str | None] | None = None,
) -> FileClassification:
    """Categories a file belongs to across every table, with reasons.

    Returns ``(categories, reasons, magic_id)``; ``categories`` is
    ``["other"]`` when no table claims the file. The header is read only for
    extensions that are ambiguous or unknown (``MAGIC_PROBE_EXTENSIONS``).
    """
    extension = path.suffix.lower()
    name = normalize_search_text(path.name)
    segments = relative_path_segments(path, root)
    segment_set = set(segments)
    magic_id: str | None = None
    if extension in MAGIC_PROBE_EXTENSIONS or extension not in _KNOWN_CATEGORY_EXTENSIONS:
        magic_id = (magic_probe or probe_category_magic)(path, extension)
    matched: list[str] = []
    reasons: dict[str, list[str]] = {}
    for category, rule in CATEGORY_RULES.items():
        if category == OTHER_CATEGORY:
            continue
        qualifying: list[str] = []
        if extension and extension in rule["extensions"]:
            qualifying.append(f"extension:{extension}")
        if name in rule["names"]:
            qualifying.append(f"name:{name}")
        if magic_id and magic_id in rule["magics"]:
            qualifying.append(f"magic:{magic_id}")
        segment = next((item for item in rule["qualifying_path_segments"] if item in segment_set), None)
        if segment:
            qualifying.append(f"path-segment:{segment}")
        if not qualifying:
            continue
        supporting = [f"path-segment:{item}" for item in rule["path_segments"] if item in segment_set and item != segment]
        matched.append(category)
        reasons[category] = [*qualifying, *supporting[:2]]
    if not matched:
        matched = [OTHER_CATEGORY]
        reasons[OTHER_CATEGORY] = [f"extension:{extension}" if extension else "extension:none"]
        if magic_id:
            reasons[OTHER_CATEGORY].append(f"magic:{magic_id}")
    return matched, reasons, magic_id
