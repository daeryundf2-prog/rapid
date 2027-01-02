"""Index row model and the values read from an output row."""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import NamedTuple

from ..evidence_zone import field_time_zone
from ..filetime import (
    LOCAL_TIMEZONE_LABELS,
    WALL_CLOCK_MAX_EAST,
    WALL_CLOCK_MAX_WEST,
    is_date_only,
    parse_iso_datetime,
)
from .textutil import as_zone, epoch_ms, format_offset, normalize_hash, parse_offset

TEXT_MAX_CHARS = 64 * 1024
ARTIFACT_TEXT_MAX_CHARS = 8 * 1024
EVENTLOG_TEXT_MAX_CHARS = 64 * 1024
VALUE_MAX_CHARS = 1024
# Forensic payload fields (compared without ``_`` and case): kept whole up to the row cap.
PAYLOAD_KEYS = frozenset(
    {
        "scriptblocktext", "payload", "contextinfo", "commandline", "processcommandline", "parentcommandline",
        "imagepath", "servicefilename", "url", "title", "path", "body",
    }
)
FIELDS_MAX_CHARS = 16 * 1024
# WHY: the path column can hold a name that is not valid Unicode only as plain text; this field keeps the evidence path.
ORIGINAL_PATH_FIELD = "original_path"
FIELDS_MAX_ENTRIES = 20
LIST_MAX_ITEMS = 200
MAX_TIMES_PER_ROW = 2000

# Detail keys whose values are boilerplate (validation plans, readiness,
# provenance, per-record digests) or numbers without search value. Matching
# subtrees are never walked.
NOISE_KEY_RE = re.compile(
    r"(blocker|commercial|readiness|validation|assessment|report_grade|accuracy_gate|uplift|profile_version|"
    r"^parser|coverage_status|reportability|limitation|caveat|next_validation|analyst_|required_|qc_|matrix|"
    r"forensic_review|record_projection|data_uri|thumbnail|^evtx_|_sha256$|_sha1$|_md5$|hashes$|^hashes_|_offset|"
    r"_hex$|droid|_filetime|_100ns|transaction_log|_note$|disclosure|semantics|citation|manifest|confidence|"
    r"risk_score|^source_index$|^cell_|trusted_diff|_plan$|evidence_refs|source_refs|gap_ids|operator_action|"
    r"slot|workflow|classifier|deepfake|_raw$|raw_preview|preview|policy|contract|^schema|inventory_profile|"
    r"_profile$|_ids$|_tags$|^event_tags$|guidance|privacy_legal|^timestamp|_at$|_time$|_date$|mtime|ctime|atime|"
    r"_count$|_counts$|_size$|_bytes$|^size$|entropy|_ratio$|^source_path$|^path$|status$|^supported$|^label$|"
    r"_depth$|^depth$|sequence|chunk|^opcode$|^task$|^level$|^keywords$|^version$|_version$|^bias|_minutes$|_source$|"
    r"_encoding$|^source_format$|^hive_hint$)",
    re.IGNORECASE,
)
KEEP_KEYS = frozenset({"event_id", "record_id", "logon_type", "volume_label", "volume_serial_number", "serial_number"})
ISO_LIKE_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2}([.,]\d+)?)?\s*(Z|UTC|[+-]\d{2}:?\d{2})?", re.IGNORECASE)
LONG_HEX_RE = re.compile(r"^(0x)?[0-9a-fA-F]{24,}$")
EMPTY_VALUES = frozenset({"", "-", "0", "none", "null", "n/a", "{00000000-0000-0000-0000-000000000000}"})

HASH_DETAIL_KEYS = ("md5", "sha1", "sha256", "media_sha256", "file_sha1", "file_sha256", "file_md5", "file_id", "sha1_candidates")
FILE_HASH_FIELD = "file_hash"
# Kinds/types whose ``source_hashes`` describe the row's own subject file.
FILE_SUBJECT_KINDS = frozenset({"media-image", "synthetic-media", "generic-documents", "windows-filesystem", "android-apk", "email"})
FILE_SUBJECT_TYPE_SUFFIXES = ("-file", "-hive", "-database")
# WHY: provenance: rows of these kinds describe the whole evidence file at their ``path``, a few rows per file.
WHOLE_FILE_KINDS = frozenset({"android-apk", "generic-documents", "media-image", "synthetic-media"})
CONTAINER_KINDS = frozenset({"eventlog", "windows-registry", "windows-shellbags"})
CONTAINER_TYPES = frozenset({"prefetch-reference"})

ACTOR_KEYS = ("target_user_name", "user_name", "username", "user", "account_name", "subject_user_name", "owner")
SID_KEYS = ("target_user_sid", "user_sid", "sid", "subject_user_sid")
TITLE_KEYS = ("title", "name", "entry_name", "program_name", "executable_hint", "item_name", "label", "key_name")
# The row's target (``path2``): LNK/Jump List target, Amcache/ShimCache/BAM executable,
# Amcache shortcut target, download target, Prefetch reference.
TARGET_PATH_KEYS = (
    "target_path", "local_base_path", "shortcut_target_path", "executable_path", "current_path",
    "lower_case_long_path", "full_path", "referenced_path", "device_path", "destlist_path",
)
TARGET_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\|\\|/|%[A-Za-z0-9_]+%[\\/])")

TS_FAMILIES = (
    ("run", re.compile(r"(^run(-\d+)?$|last-run|last-execution|execut|started)")),
    ("last_written", re.compile(r"last-written|written")),
    ("created", re.compile(r"creat|install|added|first")),
    ("modified", re.compile(r"modif|changed")),
    ("accessed", re.compile(r"access")),
    ("visit", re.compile(r"visit|navigat|typed")),
    ("download", re.compile(r"download")),
    ("taken", re.compile(r"exif|taken|datetime-original")),
    ("event", re.compile(r"^event$|notification|crash|logon|ended")),
)


def ts_family(label: str) -> str:
    text = str(label or "").lower()
    for family, pattern in TS_FAMILIES:
        if pattern.search(text):
            return family
    return "other"


# ---------------------------------------------------------------------------
# documents of the index
# ---------------------------------------------------------------------------


class DocTime(NamedTuple):
    """One time of a row: a UTC instant (``millis``), or the text of a time that names none (``wall``)."""

    millis: int | None
    label: str
    labels: tuple[str, ...] = ()
    wall: str = ""


def doc_time(value: object, zone: str | None, label: str, labels: tuple[str, ...] = (), *, day_only: bool = False) -> DocTime | None:
    """The indexed time of ``value``; offset-free text in an undetermined ``zone`` and a day without a
    time of day stay as written. Keep a recorded day's offset for range checks without inventing an instant."""
    if day_only or is_date_only(value):
        day = str(value).strip()[:10]
        offset = parse_offset(zone)
        # Keep the date prefix for indexed range scans. Older rows without a suffix remain undetermined.
        if offset is not None and -WALL_CLOCK_MAX_WEST <= offset <= WALL_CLOCK_MAX_EAST:
            day += "@" + format_offset(offset)
        return DocTime(None, label, labels, day)
    moment = parse_iso_datetime(value)
    if moment is None:
        return None
    if moment.tzinfo is None:
        zone = (zone or "").strip()
        offset = parse_offset(zone)
        if zone in LOCAL_TIMEZONE_LABELS or (zone.startswith(("+", "-")) and offset is None):
            return DocTime(None, label, labels, str(value).strip())
        moment = moment.replace(tzinfo=as_zone(offset))
    millis = epoch_ms(moment)
    if millis < -11_644_473_600_000 or millis > 253_402_300_799_000:
        return None
    return DocTime(millis, label, labels)


@dataclass
class Doc:
    collection: str
    locator: str
    kind: str = ""
    analysis_id: str = ""
    domain: str = ""
    artifact_type: str = ""
    title: str = ""
    path: str = ""
    size: int | None = None
    actor: str = ""
    actor_sid: str = ""
    computer: str = ""
    body: list[str] = field(default_factory=list)
    text_cap: int = ARTIFACT_TEXT_MAX_CHARS
    list_cap: int = LIST_MAX_ITEMS
    fields: dict[str, object] = field(default_factory=dict)
    search_fields: list[tuple[str, str, int | None]] = field(default_factory=list)
    hashes: list[tuple[str, str]] = field(default_factory=list)
    file_hashes: list[str] = field(default_factory=list)
    times: list[DocTime] = field(default_factory=list)
    deleted: int = 0
    sig_mismatch: int = 0
    in_archive: int = 0
    # False for rows whose path is only their container (an EVTX file, a hive):
    # the path stays searchable with ``path:``/``under:`` but is not repeated in the text.
    text_path: bool = True
    path2: str = ""
    # "<reason>:<field>" -> count of cuts on this row (value/list/text caps).
    cuts: Counter[str] = field(default_factory=Counter)


ROWS_NOT_READ = "rows-not-read"


@dataclass
class BuildContext:
    output_dir: Path
    roots: list[str]
    domain_of: Callable[[str, str], str]
    timeline: dict[tuple[str, int], list[DocTime]]
    unlisted_paths: set[str] = field(default_factory=set)
    """Paths with a timeline event that stands for more rows than it lists."""
    doc_meta: dict[str, dict[str, str]] = field(default_factory=dict)
    skipped: Counter[str] = field(default_factory=Counter)
    skipped_fields: dict[str, Counter[str]] = field(default_factory=dict)
    shared_values: dict[str, dict[str, str]] = field(default_factory=dict)
    tz_offset: dt.timedelta | None = None
    # WHY: evidence time zone fields (``windows-timezone`` row) the offset came from (key name, daylight rule).
    zone_fields: Mapping[str, object] | None = None
    # Text/list caps of the artifact row being flattened (``_write_kind`` sets them per row).
    row_text_cap: int = ARTIFACT_TEXT_MAX_CHARS
    row_list_cap: int = LIST_MAX_ITEMS

    def rows_not_read(self, name: str, count: int) -> None:
        """Count rows that ``name`` recorded and its file no longer gives (a file that is gone counts as one)."""
        if count > 0:
            self.skipped[ROWS_NOT_READ] += count
            self.skipped_fields.setdefault(ROWS_NOT_READ, Counter())[name] += count

    def evidence_path(self, raw: str) -> str:
        """Path as the examiner reads it: the run root prefix stripped (``\\Users\\x``)."""
        text = str(raw or "")
        if not text:
            return ""
        lowered = text.lower()
        for root in self.roots:
            if root and lowered.startswith(root):
                rest = text[len(root):]
                if not rest:
                    return "\\"
                if rest.startswith(("\\", "/")):
                    return rest
        return text


def _evidence_roots(summary: Mapping[str, object]) -> list[str]:
    source = summary.get("source") if isinstance(summary.get("source"), Mapping) else {}
    values = [summary.get("root"), summary.get("scan_scope_root"), source.get("analysis_root"), source.get("stage_dir"), source.get("source_path")]
    roots: list[str] = []
    for value in values:
        if isinstance(value, str) and value.strip():
            root = value.strip().rstrip("\\/").lower()
            if root and root not in roots:
                roots.append(root)
    return sorted(roots, key=len, reverse=True)


# ---------------------------------------------------------------------------
# value walking
# ---------------------------------------------------------------------------


def _usable_text(value: str) -> str | None:
    """The value worth indexing (whole; callers apply the caps), ``None`` for noise."""
    text = value.strip()
    if not text or text.lower() in EMPTY_VALUES:
        return None
    if (len(text) <= 5 and text.isdigit()) or ISO_LIKE_RE.fullmatch(text) or LONG_HEX_RE.match(text):
        return None
    return text


def unindexed_value_note(literal: str) -> str | None:
    """Why rows that show ``literal`` may be missing although the index is complete (:func:`_usable_text`)."""
    text = literal.strip()
    if len(text) <= 5 and text.isdigit():
        return "값 전체가 5자리 이하 숫자인 항목은 색인하지 않습니다(이벤트 ID는 eventid: 필드로 찾으세요)"
    if re.match(r"\d{4}-\d{2}-\d{2}(T|$| \d{2}:)", text):
        return "값 전체가 시각인 항목은 본문 검색에서 빠집니다(시각은 time: 필드로 찾으세요)"
    if len(text) >= 8 and re.fullmatch(r"(0x)?[0-9a-fA-F]+", text) and re.search(r"[0-9]", text) and re.search(r"[a-fA-F]", text) and normalize_hash(text) is None:
        return "값 전체가 24자 이상 16진수인 항목은 색인하지 않습니다(전체 해시는 그대로 입력하면 찾습니다)"
    return None


_NUMBER_LIKE = re.compile(r"\(?\+?\d[\d\-. ()]*\d")
_GAP = r"[\s.\-]?"


def telephone_forms(literal: str) -> tuple[list[str], str] | None:
    """How records write the Korean telephone number ``literal``: the endings to look for, and the pattern of the whole
    number that a record must have around one of them. ``None`` for anything else.

    WHY: evidence: phones, exports and people write one number as ``01023456789``, ``010-2345-6789``, ``(010) 2345-6789`` or
    ``+82 10-2345-6789``, and a spreadsheet drops its first 0; ``032-345-6789`` is another number than ``02-345-6789``."""
    text = literal.strip()
    if not _NUMBER_LIKE.fullmatch(text):
        return None
    digits = re.sub(r"\D", "", text)
    national = digits.removeprefix("00").removeprefix("82") if digits.startswith(("0082", "82")) else digits
    area = national.removeprefix("0")
    abroad = r"\+?82[\s.\-]*\(?0?\)?[\s.\-]*"
    if digits != area and re.fullmatch(r"1[016789]\d{7,8}|2\d{7,8}|[3-6]\d{8,9}|70\d{8}|50\d{9}", area):
        head = 1 if area.startswith("2") and len(area) <= 9 else 3 if area.startswith("50") else 2
        code, middle, last = area[:head], area[head:-4], area[-4:]
        # WHY: format: without its 0 a mobile number is still known by its ten digits, a number of Seoul by nothing.
        before = rf"(?:{abroad}|\(?0{'|' if len(area) == 10 and code.startswith('1') else ''})"
        pattern = rf"(?<!\d){before}{code}[)\s.\-]*{middle}{_GAP}{last}(?!\d)"
    elif found := re.fullmatch(r"(1[5-9]\d\d)-?(\d{4})", text):
        middle, last = found[1], found[2]
        pattern = rf"(?<!\d){middle}{_GAP}{last}(?!\d)"
    elif found := re.fullmatch(r"(\d{3,4})-(\d{4})", text):
        middle, last = found[1], found[2]
        # WHY: evidence: eight digits alone are as well a date or an amount, so they count only behind an area code.
        pattern = rf"(?<!\d)(?:(?:{abroad}|\(?0)\d{{1,3}}[)\s.\-]*{middle}{_GAP}|{middle}[\s.\-]){last}(?!\d)"
    else:
        return None
    return [f"{middle}{gap}{last}" for gap in ("-", "", " ", ".")], pattern


NO_MATCH_NOTE = "크기·개수·시각·파서 버전·검증 상태처럼 색인하지 않는 항목에만 있는 값은 결과에 나오지 않습니다. 방식을 정규식으로 바꾸면 원본에서 찾습니다"


_PAYLOAD_CACHE: dict[str, bool] = {}


def is_payload_key(key: str) -> bool:
    cached = _PAYLOAD_CACHE.get(key)
    if cached is None:
        cached = key.replace("_", "").replace("-", "").lower() in PAYLOAD_KEYS
        if len(_PAYLOAD_CACHE) < 100_000:
            _PAYLOAD_CACHE[key] = cached
    return cached


def capped_value(text: str, key: str, budget: int, cuts: Counter[str] | None) -> str:
    """``text`` cut to ``VALUE_MAX_CHARS`` (payload keys: whole) and to the row budget; every cut counted."""
    if not is_payload_key(key) and len(text) > VALUE_MAX_CHARS:
        text = text[:VALUE_MAX_CHARS]
        if cuts is not None:
            cuts[f"value-truncated:{key}"] += 1
    if len(text) > budget:
        text = text[: max(0, budget)]
        if cuts is not None:
            cuts[f"text-truncated:{key}"] += 1
    return text


_NOISE_CACHE: dict[str, bool] = {}


def is_noise_key(key: str) -> bool:
    cached = _NOISE_CACHE.get(key)
    if cached is None:
        cached = key not in KEEP_KEYS and NOISE_KEY_RE.search(key) is not None
        if len(_NOISE_CACHE) < 100_000:
            _NOISE_CACHE[key] = cached
    return cached


def walk_values(
    details: Mapping[str, object],
    out: list[str],
    seen: set[str],
    budget: int,
    *,
    skip: frozenset[str] = frozenset(),
    list_cap: int = LIST_MAX_ITEMS,
    cuts: Counter[str] | None = None,
) -> int:
    """Append searchable string values of ``details`` (noise keys pruned); return chars left.

    Cuts (value cap, list cap, row budget) are counted in ``cuts`` as ``<reason>:<field>``.
    """
    stack: list[tuple[str, object]] = [(key, value) for key, value in reversed(list(details.items())) if key not in skip]
    while stack:
        key, value = stack.pop()
        if key and is_noise_key(key):
            continue
        if budget <= 0:
            if cuts is not None and _has_text(value):
                cuts[f"text-truncated:{key}"] += 1
            continue
        if isinstance(value, str):
            text = _usable_text(value)
            if text is not None and text not in seen:
                seen.add(text)
                text = capped_value(text, key, budget - 1, cuts)
                if text:
                    out.append(text)
                    budget -= len(text) + 1
        elif isinstance(value, Mapping):
            stack.extend((str(k), v) for k, v in reversed(list(value.items())))
        elif isinstance(value, list):
            if len(value) > list_cap and cuts is not None:
                cuts[f"list-truncated:{key}"] += 1
            stack.extend((key, item) for item in reversed(value[:list_cap]))
        elif isinstance(value, int) and not isinstance(value, bool) and key in KEEP_KEYS and value:
            text = str(value)
            if text not in seen:
                seen.add(text)
                out.append(text)
                budget -= len(text) + 1
    return budget


def _has_text(value: object) -> bool:
    """A value that would have added text (cheap check for cut accounting)."""
    if isinstance(value, str):
        return _usable_text(value) is not None
    if isinstance(value, Mapping):
        return any(not is_noise_key(str(key)) and _has_text(item) for key, item in value.items())
    if isinstance(value, list):
        return any(_has_text(item) for item in value[:50])
    return False


def target_path(details: Mapping[str, object]) -> str:
    """The row's target path (``path2``) from its details, ``""`` when it has none."""
    for key in TARGET_PATH_KEYS:
        value = details.get(key)
        if isinstance(value, str):
            text = value.strip()
            if text and "://" not in text and TARGET_PATH_RE.match(text):
                return text
    executable = _first_text(details, ("header_executable_name", "executable_hint", "filename_executable_hint"))
    references = details.get("referenced_paths")
    if executable and isinstance(references, list):
        suffix = "\\" + executable.lower()
        for item in references:
            if isinstance(item, str) and item.lower().endswith(suffix):
                return item
    return ""


def _first_text(details: Mapping[str, object], keys: Iterable[str]) -> str:
    for key in keys:
        value = details.get(key)
        if isinstance(value, str) and value.strip() and value.strip() not in ("-", "0"):
            return value.strip()
    return ""


def _int_or_none(value: object) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        try:
            return int(value.strip())
        except ValueError:
            return None
    return None


def _collect_hashes(details: Mapping[str, object], doc: Doc, *, include_source: bool) -> None:
    seen = {(alg, value) for alg, value in doc.hashes}

    def add(raw: object) -> None:
        if isinstance(raw, str):
            normalized = normalize_hash(raw)
            if normalized is not None and normalized not in seen:
                seen.add(normalized)
                doc.hashes.append(normalized)

    for key in HASH_DETAIL_KEYS:
        value = details.get(key)
        if isinstance(value, list):
            if len(value) > LIST_MAX_ITEMS:
                doc.cuts[f"list-truncated:{key}"] += 1
            for item in value[:LIST_MAX_ITEMS]:
                add(item)
        else:
            add(value)
    hashes = details.get("hashes")
    if isinstance(hashes, Mapping):
        for value in hashes.values():
            add(value)
    if include_source:
        source = details.get("source_hashes")
        if isinstance(source, Mapping):
            for value in source.values():
                add(value)


def whole_file_hashes(kind: str, details: Mapping[str, object], raw_path: str, *, include_source: bool) -> list[str]:
    """The hashes of the file at ``raw_path`` that its artifact row holds (not those of an attachment or record in it)."""
    # WHY: provenance: a collector hashes the file it names in ``source_path``; the row can point at another one.
    if not raw_path or details.get("source_path") != raw_path:
        return []
    held = [details.get("source_hashes") if include_source else None, details.get("hashes") if kind in WHOLE_FILE_KINDS else None]
    digests = [normalize_hash(value) for item in held if isinstance(item, Mapping) for value in item.values() if isinstance(value, str)]
    return list(dict.fromkeys(digest[1] for digest in digests if digest is not None))


def _compact_fields(details: Mapping[str, object], *, preferred: Iterable[str] = ()) -> dict[str, object]:
    fields: dict[str, object] = {}
    used = 0
    keys = [key for key in preferred if key in details] + [key for key in details if key not in preferred]
    for key in keys:
        if len(fields) >= FIELDS_MAX_ENTRIES:
            break
        if is_noise_key(key) and key not in preferred:
            continue
        value = details.get(key)
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, (int, float)):
            shown: object = value
        elif isinstance(value, str):
            if not value.strip():
                continue
            shown = value[:256]
        else:
            continue
        used += len(key) + len(str(shown))
        if used > FIELDS_MAX_CHARS:
            break
        fields[key] = shown
    return fields


def _detail_times(artifact_type: str, details: Mapping[str, object]) -> list[DocTime]:
    """Evidence times of a row without a timeline event (analysis rows): ``*_at``/``timestamp`` keys."""
    times: list[DocTime] = []
    seen: set[tuple[int | None, str]] = set()
    for key, value in details.items():
        if not isinstance(value, str) or not (key == "timestamp" or key.endswith(("_at", "_time"))):
            continue
        if key.startswith("source_file_") or key in {"generated_at", "indexed_at", "extracted_at"}:
            continue
        label = str(details.get("timestamp_kind") or key) if key == "timestamp" else key.removesuffix("_at").removesuffix("_time")
        time = doc_time(value, field_time_zone(artifact_type, details, key), label.replace("_", "-"))
        if time is None or (time.millis, time.wall) in seen:
            continue
        seen.add((time.millis, time.wall))
        times.append(time)
        if len(times) >= 8:
            break
    return times
