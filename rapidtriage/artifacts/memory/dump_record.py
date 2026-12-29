"""Artifact record of a memory dump file: kind, digests, flags and recommendation."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path

from ...core.models import ArtifactRecord
from ...core.submission import compute_hashes
from .._shared import open_refusal, unreadable_source_record
from .constants import (
    CRASH_DUMP_FILE_NAMES,
    DISK_MEMORY_FILE_NAMES,
    MEMORY_DUMP_GENERIC_SUFFIXES,
    MEMORY_DUMP_HASH_DEFER_BYTES,
    MEMORY_DUMP_NAME_HINTS,
    MEMORY_DUMP_PIVOT_LIMIT,
    MEMORY_DUMP_SCAN_LIMIT,
    MEMORY_DUMP_SUFFIXES,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .dump_scan import build_scan_ranges, scan_memory_dump, scanned_bytes
from .minidump import minidump_top_level_fields, parse_minidump
from .pivot_values import compute_text_sha256, environment_variables_from_pivots
from .web_urls import build_memory_web_recovery_profile

# WHY: evidence names: a hint must be a whole word of the file name ('ram.bin', 'win10_memorydump.bin'); as a bare
# substring 'ram' also matches 'program.bin', 'parameters.bin' and 'telegram_cache.bin'.
MEMORY_DUMP_NAME_TOKEN_RE = re.compile(
    "(?:" + "|".join(sorted(MEMORY_DUMP_NAME_HINTS, key=len, reverse=True)) + ")+"
)


def collect_memory_dump_indicators(path: Path) -> ArtifactRecord:
    # WHY: evidence coverage: a dump that cannot be opened was not scanned; a row of its own kind would say that
    # nothing was found in it.
    try:
        file_size = path.stat().st_size
    except OSError as exc:
        return unreadable_source_record(PROVIDER_NAME, path, exc)
    refusal = open_refusal(path)
    if refusal is not None:
        return unreadable_source_record(PROVIDER_NAME, path, refusal)
    source_hashes = safe_memory_source_hashes(path, file_size=file_size)
    scan_ranges = build_scan_ranges(file_size)
    coverage: dict[str, list[tuple[int, int]]] = {}
    read_errors: list[str] = []
    pivots = scan_memory_dump(path, scan_ranges, coverage, read_errors)
    indicator_ranges = coverage.get("indicators", [])
    memory_file_kind = classify_memory_file(path)
    web_recovery_profile = build_memory_web_recovery_profile(pivots, memory_file_kind=memory_file_kind)
    flags = build_memory_dump_flags(pivots=pivots, file_size=file_size, scan_ranges=indicator_ranges)
    if read_errors:
        flags.append("memory-dump-read-error")
    minidump = parse_minidump(path)
    if minidump and minidump.get("status") == "parsed":
        flags.append("minidump-header-parsed")
        if minidump.get("unreadable_streams"):
            flags.append("minidump-stream-unreadable")
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type=memory_artifact_type(memory_file_kind),
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "memory-dump-bounded-scan",
            "parser_version": PARSER_VERSION,
            "coverage_status": "bounded-direct-memory-scan",
            "memory_file_kind": memory_file_kind,
            "source_path": str(path.resolve()),
            "source_format": path.suffix.lower().lstrip("."),
            "source_size": file_size,
            "source_hashes": source_hashes,
            "scan_limit_bytes": MEMORY_DUMP_SCAN_LIMIT,
            # WHY: evidence coverage: these are the byte ranges searched for every indicator type, cut where the pivot
            # limit stopped the scan; BitLocker keys alone are searched on through the planned ranges.
            "scan_ranges": [{"start": start, "end": end} for start, end in indicator_ranges],
            "bitlocker_key_scan_ranges": [
                {"start": start, "end": end} for start, end in coverage.get("bitlocker_keys", [])
            ],
            "scan_truncated": scanned_bytes(indicator_ranges) < file_size,
            "read_errors": read_errors,
            "indicator_pivots": pivots,
            "pivot_limit": MEMORY_DUMP_PIVOT_LIMIT,
            "pivots_truncated": len(pivots) >= MEMORY_DUMP_PIVOT_LIMIT,
            "indicator_filtering": {
                "printf_template_urls": "dropped",
                "asn1_oid_and_version_like_dotted_quads": "dropped (OID arcs, major.minor.build.rev versions)",
                "environment_block_paths": "dropped (e.g. ComSpec=...\\cmd.exe)",
                "ansi_decoding": "utf-8, then cp949",
            },
            "environment_variables": environment_variables_from_pivots(pivots),
            **minidump_top_level_fields(minidump),
            "minidump": minidump or {},
            "web_recovery_profile": web_recovery_profile,
            "risk_flags": flags,
            "risk_score": score_memory_dump_risk(flags, pivots),
            "triage_recommendation": memory_dump_recommendation(flags),
        },
    )


def is_memory_dump_candidate(path: Path) -> bool:
    if path.name.lower() in DISK_MEMORY_FILE_NAMES or path.name.lower() in CRASH_DUMP_FILE_NAMES:
        return True
    suffix = path.suffix.lower()
    if suffix in MEMORY_DUMP_SUFFIXES:
        return True
    if suffix not in MEMORY_DUMP_GENERIC_SUFFIXES:
        return False
    # WHY: evidence names: acquisition tools also write CamelCase names (PhysicalMemory.bin, RamCapture.bin,
    # CrashDump.bin) whose words only show before lowercasing; lowercase letter runs keep 'RAMdump' and 'memorydump'.
    words = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", path.name) + re.findall(r"[a-z]+", path.name.lower())
    return any(MEMORY_DUMP_NAME_TOKEN_RE.fullmatch(word.lower()) for word in words)


def classify_memory_file(path: Path) -> str:
    lowered_name = path.name.lower()
    if lowered_name in DISK_MEMORY_FILE_NAMES:
        if lowered_name.startswith("hiberfil"):
            return "hibernation-file"
        if lowered_name.startswith("pagefile"):
            return "pagefile"
        return "swapfile"
    if lowered_name in CRASH_DUMP_FILE_NAMES or path.suffix.lower() == ".dmp":
        return "crash-dump"
    return "memory-dump"


def memory_artifact_type(memory_file_kind: str) -> str:
    if memory_file_kind in {"hibernation-file", "pagefile", "swapfile"}:
        return "disk-memory-file-indicators"
    if memory_file_kind == "crash-dump":
        return "crash-dump-indicators"
    return "memory-dump-indicators"


def safe_memory_source_hashes(path: Path, *, file_size: int) -> dict[str, str]:
    if 0 <= file_size <= MEMORY_DUMP_HASH_DEFER_BYTES:
        try:
            return compute_hashes(path)
        except OSError:
            pass
    return {
        "md5": "",
        "sha1": "",
        "sha256": "",
        "hash_status": "deferred-large-memory-file" if file_size > MEMORY_DUMP_HASH_DEFER_BYTES else "unavailable",
        "path_sha256": compute_text_sha256(str(path.resolve())),
    }


def build_memory_dump_flags(
    *,
    pivots: list[dict[str, object]],
    file_size: int,
    scan_ranges: list[tuple[int, int]],
) -> list[str]:
    pivot_types = {str(pivot.get("type", "")) for pivot in pivots}
    url_categories = {
        str(category)
        for pivot in pivots
        if pivot.get("type") == "url" and isinstance(pivot.get("classification"), Mapping)
        for category in pivot["classification"].get("categories", [])
    }
    flags: list[str] = []
    if "bitlocker-recovery-key" in pivot_types:
        if any(
            isinstance(pivot.get("validation"), Mapping) and pivot["validation"].get("status") == "valid"
            for pivot in pivots
            if pivot.get("type") == "bitlocker-recovery-key"
        ):
            flags.append("bitlocker-recovery-key-validated")
        else:
            flags.append("bitlocker-recovery-key-candidate")
    if "process-candidate" in pivot_types:
        flags.append("process-string-candidate")
    if any(
        pivot.get("type") == "process-candidate"
        and isinstance(pivot.get("value"), Mapping)
        and pivot["value"].get("command_line_indicators")
        for pivot in pivots
    ):
        flags.append("process-command-line-indicator")
    if "suspicious-string" in pivot_types:
        flags.append("suspicious-memory-string")
    if any(pivot.get("type") == "suspicious-string" and pivot.get("evidence_strength") == "triage" for pivot in pivots):
        flags.append("credential-or-antiforensics-tool-string")
    if "url" in pivot_types or any(
        pivot.get("type") == "ip" and pivot.get("evidence_strength") == "triage" for pivot in pivots
    ):
        flags.append("network-indicator")
    if "private-browsing-context" in url_categories:
        flags.append("private-browsing-url-candidate")
    if "ai-service" in url_categories:
        flags.append("ai-service-url-candidate")
    if "search-query" in url_categories:
        flags.append("search-query-url-candidate")
    if scanned_bytes(scan_ranges) < file_size:
        flags.append("bounded-scan-truncated")
    return flags


def score_memory_dump_risk(flags: list[str], pivots: list[dict[str, object]]) -> int:
    """Risk from real indicators only: weak/context pivots (LOLBin names, version-like quads,
    environment variables, header parse) carry no weight."""
    weights = {
        "bitlocker-recovery-key-validated": 55,
        "bitlocker-recovery-key-candidate": 45,
        "process-command-line-indicator": 25,
        "credential-or-antiforensics-tool-string": 30,
        "network-indicator": 10,
        "private-browsing-url-candidate": 18,
        "ai-service-url-candidate": 16,
        "search-query-url-candidate": 12,
    }
    strong_pivots = [
        pivot
        for pivot in pivots
        if pivot.get("evidence_strength") in {"strong", "triage"} and pivot.get("type") not in {"process-candidate", "suspicious-string"}
    ]
    return min(sum(weights.get(flag, 0) for flag in flags) + min(10, len(strong_pivots)), 100)


def memory_dump_recommendation(flags: list[str]) -> str:
    if "bitlocker-recovery-key-validated" in flags:
        return "Preserve the memory dump, handle the validated redacted BitLocker recovery-key candidate as sensitive evidence, and correlate with disk encryption state."
    if "bitlocker-recovery-key-candidate" in flags:
        return "Preserve the memory dump, validate the redacted BitLocker recovery-key candidate in a controlled evidence workflow, and correlate with disk encryption state."
    if "process-string-candidate" in flags:
        return "Review direct process string candidates alongside Volatility process, command-line, network, and malfind output before reporting."
    if "private-browsing-url-candidate" in flags or "ai-service-url-candidate" in flags or "search-query-url-candidate" in flags:
        return "Review memory/pagefile URL classifications as browser/AI/search residues, then correlate with browser history, WebCacheV01, DNS, and process context before reporting."
    if "suspicious-memory-string" in flags or "network-indicator" in flags:
        return "Review memory string pivots with Volatility process/network output before reporting."
    if "memory-dump-read-error" in flags:
        return "The dump could not be read to its end, so no finding here covers the unread bytes; copy the dump again and rescan before concluding that it holds nothing."
    return "No high-value bounded memory indicators were found; run Volatility/Volatility3 for full process, handle, network, and malfind analysis."
