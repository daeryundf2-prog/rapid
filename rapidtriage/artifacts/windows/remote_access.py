from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from ...core import collection_index
from ...core.audit import compute_sha256
from ...core.evidence_volumes import windows_root_notes
from ...core.filetime import UNDECLARED_WALL_CLOCK_TIMEZONE
from ...core.models import ArtifactRecord
from .._coverage import isolated_rows, without_repeated_refusals
from .._shared import file_hashes, hashed_source_or_refusal, regex_candidates
from .._walk import iter_evidence_paths, sorted_evidence_files
from .common import (
    collect_user_homes,
    evidence_profile_folder,
    isoformat_from_timestamp,
)
from .prefetch import MamRunBudget, prefetch_header_hints, run_budget_fields
from .recent_files import parse_lnk_metadata_from_bytes
from .registry import (
    NativeRegistryHive,
    RegistryCollectionContext,
    candidate_registry_hive_paths,
    registry_hive_mount,
    registry_profile_folder,
)
from .registry_depth import (
    HiveKeySource,
    RegistryValueMap,
    decode_export_bytes,
    export_sources,
)
from .registry_depth.sources import KeySource
from .registry_depth.values import text as registry_text
from .system import (
    IP_RE,
    REMOTE_CONTROL_SCAN_LIMIT,
    URL_RE,
    extract_ascii_strings,
    extract_utf16_strings,
    read_prefix,
    remote_control_log_time,
    remote_control_product_for_path,
    remote_control_risk_flags,
    remote_control_session_profile,
    teamviewer_connection_sessions,
    unique_strings,
)

PARSER_VERSION = "windows-remote-access-v6"
RDP_CACHE_ROOT = ("AppData", "Local", "Microsoft", "Terminal Server Client", "Cache")
RDP_DESTINATION_RE = re.compile(r"(?i)\\terminal server client\\(?:default|servers)\\(?P<destination>[^\\\]\"]+)")
RDP_CLIENT_KEY = r"Software\Microsoft\Terminal Server Client"
RDP_CACHE_SCAN_LIMIT = 4 * 1024 * 1024
IMAGE_SIGNATURES = (
    ("png", b"\x89PNG\r\n\x1a\n"),
    ("jpeg", b"\xff\xd8\xff"),
    ("bmp", b"BM"),
)


class WindowsRemoteAccessProvider:
    name = "windows-remote-access"
    collector_kind = "windows-remote-access"
    description = "Windows RDP configuration, cache, and exported destination artifacts"
    target_platform = "windows"

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = windows_root_notes(root)
        yield from without_repeated_refusals(
            record
            for collector in (
                collect_rdp_config_files,
                collect_rdp_cache_files,
                collect_rdp_registry_exports,
                collect_rdp_user_hives,
                collect_third_party_remote_control_artifacts,
            )
            for record in isolated_rows(self.name, root, lambda collector=collector: collector(root))
        )


def collect_rdp_config_files(root: Path) -> Iterable[ArtifactRecord]:
    return collect_user_homes(WindowsRemoteAccessProvider.name, root, _user_rdp_config_files)


def _user_rdp_config_files(user_root: Path) -> Iterable[ArtifactRecord]:
    documents = user_root / "Documents"
    candidates = list(documents.glob("*.rdp")) if documents.is_dir() else []
    default_rdp = user_root / "Documents" / "Default.rdp"
    if default_rdp.is_file() and default_rdp not in candidates:
        candidates.append(default_rdp)
    for path in sorted((item for item in candidates if item.is_file()), key=lambda item: item.name.lower()):
        source = hashed_source_or_refusal(WindowsRemoteAccessProvider.name, path, algorithms=("sha256",))
        if isinstance(source, ArtifactRecord):
            yield source
            continue
        data, source_hashes = source.read(), source.hashes
        fields = parse_rdp_text(decode_rdp_text(data))
        stat_result = path.stat()
        yield ArtifactRecord(
            provider=WindowsRemoteAccessProvider.name,
            artifact_type="rdp-config",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "rdp", source_hashes=source_hashes),
                "user": user_root.name,
                "destination": fields.get("full address", ""),
                "username_hint": fields.get("username", ""),
                "screen_mode": fields.get("screen mode id", ""),
                "gateway_hostname": fields.get("gatewayhostname", ""),
                "fields": fields,
                "source_file_mtime": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": "",
                "timestamp_source": "none-rdp-file-modified-at-is-acquisition-copy-time",
            },
        )


def collect_rdp_cache_files(root: Path) -> Iterable[ArtifactRecord]:
    return collect_user_homes(WindowsRemoteAccessProvider.name, root, _user_rdp_cache_files)


def _user_rdp_cache_files(user_root: Path) -> Iterable[ArtifactRecord]:
    cache_root = user_root.joinpath(*RDP_CACHE_ROOT)
    if not cache_root.is_dir():
        return
    for path in sorted_evidence_files(cache_root):
        stat_result = path.stat()
        thumbnail_candidates = scan_thumbnail_candidates(path)
        yield ArtifactRecord(
            provider=WindowsRemoteAccessProvider.name,
            artifact_type="rdp-cache-file",
            path=str(path.resolve()),
            supported=True,
            details={
                **source_details(path, "rdp-cache"),
                "user": user_root.name,
                "entry_name": path.name,
                "size": stat_result.st_size,
                "cache_parse_status": "image-signature-pivots",
                "thumbnail_candidate_count": len(thumbnail_candidates),
                "thumbnail_candidates": thumbnail_candidates,
                "source_file_mtime": isoformat_from_timestamp(stat_result.st_mtime),
                "timestamp": "",
                "timestamp_source": "none-rdp-cache-modified-at-is-acquisition-copy-time",
                "note": "RDP cache file inventoried with bounded image signature pivots for remote-access thumbnail review; validate important screenshots with a dedicated RDP cache decoder.",
            },
        )


def collect_rdp_registry_exports(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted(iter_evidence_paths(root, "*.reg"), key=lambda item: str(item).lower()):
        source = hashed_source_or_refusal(WindowsRemoteAccessProvider.name, path, algorithms=("sha256",))
        if isinstance(source, ArtifactRecord):
            yield source
            continue
        data, source_hashes = source.read(), source.hashes
        text = decode_export_bytes(data)
        if "Terminal Server Client" not in text:
            continue
        rows = [
            {**row, "user_sid": source.user}
            for source in export_sources(text.splitlines())
            if source.hive_kind == "NTUSER"
            for row in rdp_destinations(source)
        ]
        named = {str(row["destination"]).casefold() for row in rows}
        others = sorted({match.group("destination") for match in RDP_DESTINATION_RE.finditer(text)})
        rows.extend({"destination": destination} for destination in others if destination.casefold() not in named)
        for row in sorted(rows, key=lambda item: str(item["destination"])):
            yield _rdp_destination_record(
                path, {**source_details(path, "reg-export", source_hashes=source_hashes), **row, "raw_preview": text[:1000]}
            )


def collect_rdp_user_hives(root: Path) -> Iterable[ArtifactRecord]:
    """Computers a user connected to with the Remote Desktop client, from the ``NTUSER.DAT`` of each user."""
    context = RegistryCollectionContext(root)
    for path in candidate_registry_hive_paths(root, names={"NTUSER.DAT"}):
        hive = NativeRegistryHive.open(path)
        if hive is None:
            continue
        try:
            mount = registry_hive_mount(path, hive, context)
            for row in rdp_destinations(HiveKeySource(hive, "NTUSER")):
                yield _rdp_destination_record(
                    path,
                    {
                        **source_details(path, "registry-hive", source_hashes=file_hashes(path)),
                        **row,
                        "user": registry_profile_folder(path),
                        "user_sid": mount["user_sid"],
                        "key_path": f"{mount['mount']}\\{row['key_path']}",
                        "raw_preview": row["destination"],
                    },
                )
        finally:
            hive.close()


def rdp_destinations(source: KeySource) -> list[dict[str, object]]:
    """One row per computer: ``Servers\\<computer>`` with its user name, and the ``Default`` list (``MRU0`` is the newest)."""
    rows: dict[str, dict[str, object]] = {}
    servers = source.key(f"{RDP_CLIENT_KEY}\\Servers")
    for server in source.subkeys(servers) if servers is not None else []:
        rows[server.name.casefold()] = {
            "destination": server.name,
            "username_hint": registry_text(server.values.get("UsernameHint")),
            "key_path": server.rel,
            "mru_position": None,
            "timestamp": server.last_written,
            "timestamp_label": "last_written" if server.last_written else "",
        }
    recent = source.key(f"{RDP_CLIENT_KEY}\\Default")
    for name, value in (recent.values if recent is not None else RegistryValueMap()).items():
        slot = re.fullmatch(r"MRU(\d+)", name, re.IGNORECASE)
        destination = registry_text(value).strip()
        if slot is None or not destination:
            continue
        position = int(slot[1])
        written = recent.last_written if position == 0 else ""
        row = rows.setdefault(
            destination.casefold(),
            {
                "destination": destination,
                "username_hint": "",
                "key_path": recent.rel,
                "timestamp": written,
                "timestamp_label": "last_written_mru_head" if written else "",
            },
        )
        row["mru_position"] = position
    return list(rows.values())


def _rdp_destination_record(path: Path, details: Mapping[str, object]) -> ArtifactRecord:
    return ArtifactRecord(
        provider=WindowsRemoteAccessProvider.name,
        artifact_type="rdp-destination",
        path=str(path.resolve()),
        supported=True,
        details={**details, "evidence_strength": "remote-access-destination"},
    )


REMOTE_CONTROL_TEXT_SUFFIXES = {".log", ".txt", ".trace", ".toml", ".conf", ".ini", ".cfg", ".json", ".xml", ".csv"}
TEMPLATE_PROFILE_PARTS = {"default", "default user"}


def collect_third_party_remote_control_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    """Third-party remote-control pivots (single owner: windows-remote-access).

    The row time comes from the artifact itself: Prefetch run times, LNK
    target times, or a timestamp written inside a text log. The acquired
    copy's host mtime is kept only as ``source_file_mtime``. Session
    candidates are only extracted from text logs; shortcuts and Prefetch
    files show installation/execution, not sessions.
    """
    # WHY: evidence: collectors run side by side, so a budget shared with the Prefetch collector would cost this one run times.
    budget = MamRunBudget()
    for path in sorted_evidence_files(root):
        product = remote_control_product_for_path(path)
        if not product:
            continue
        # WHY: a catalog-only file (RAPIDTRIAGE_E01_SELECTIVE) has no real NTFS path a bare
        # path.stat() could stat; collection_index.indexed_stat answers it from the catalog row.
        stat_result = collection_index.indexed_stat(path)
        suffix = path.suffix.lower()
        profile = evidence_profile_folder(path, root)
        profile_template = profile is not None and profile.name.lower() in TEMPLATE_PROFILE_PARTS
        details: dict[str, object] = {
            **source_details(path, "third-party-remote-control"),
            "product": product,
            "size": stat_result.st_size,
            "source_file_mtime": isoformat_from_timestamp(stat_result.st_mtime),
            "profile_template": profile_template,
            "reportability": "triage",
            "validation_required": True,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "full-product-specific-session-state-decoder-required",
                "remote-peer-attribution-validation-required",
                "file-transfer-log-validation-required",
            ],
        }
        risk_flags = [f"remote-control:{product}"]
        empty_profile = remote_control_session_profile(product, [], [], [])
        if suffix == ".pf":
            header = prefetch_header_hints(path, budget)
            fields = _prefetch_fields(header)
            risk_flags.extend(fields.pop("risk_flags", ()))
            details.update(fields)
            if header.get("binary_format_detected"):
                risk_flags.append("remote-control-executed")
            session_profile = empty_profile
        elif suffix == ".lnk":
            lnk = parse_lnk_metadata_from_bytes(read_prefix(path, REMOTE_CONTROL_SCAN_LIMIT))
            details.update(_shortcut_fields(lnk, profile_template))
            risk_flags.append("remote-control-installed-shortcut")
            if profile_template:
                risk_flags.append("default-profile-template")
            session_profile = empty_profile
        else:
            blob = read_prefix(path, REMOTE_CONTROL_SCAN_LIMIT)
            strings = unique_strings([*extract_ascii_strings(blob), *extract_utf16_strings(blob)])
            urls = regex_candidates(strings, URL_RE)[:20]
            ips = sorted(set(IP_RE.findall(" ".join(strings))))[:20]
            is_text = suffix in REMOTE_CONTROL_TEXT_SUFFIXES
            session_profile = remote_control_session_profile(product, strings, urls, ips) if is_text else empty_profile
            log_times = list(session_profile.get("timestamp_candidates") or [])
            time_source = "remote_control_log_text"
            timestamp, time_zone = remote_control_log_time(product, path, log_times[0]) if log_times else ("", "")
            sessions = teamviewer_connection_sessions(path, blob)
            if sessions:
                session_profile = {
                    **session_profile,
                    "session_candidate_count": len(sessions),
                    "session_candidates": sessions,
                    "remote_id_candidates": list(dict.fromkeys(session["partner_id"] for session in sessions)),
                    "file_transfer_indicators": [session for session in sessions if session["has_transfer_terms"]],
                }
                log_times = [session["timestamp"] for session in sessions]
                time_source, timestamp, time_zone = "teamviewer_connection_start", log_times[0], "UTC"
            details.update(
                {
                    "artifact_role": "log" if is_text else "binary-file",
                    "coverage_status": "remote-control-session-pivot-inventory"
                    if session_profile["session_candidates"]
                    else "remote-control-file-inventory",
                    "parser_confidence": "medium",
                    "scan_bytes": len(blob),
                    "extracted_string_count": len(strings),
                    "string_samples": strings[:40],
                    "url_candidates": urls,
                    "ip_candidates": ips,
                    "timestamp": timestamp,
                    "timestamp_source": time_source if log_times else "none-no-artifact-time",
                    "timestamp_kind": "event" if log_times else "",
                    "timezone": (time_zone or "unknown") if log_times else "",
                    **({"timestamp_timezone": time_zone or UNDECLARED_WALL_CLOCK_TIMEZONE} if log_times else {}),
                }
            )
        details.update(
            {
                "remote_control_session_profile": session_profile,
                "session_candidates": session_profile["session_candidates"],
                "remote_id_candidates": session_profile["remote_id_candidates"],
                "file_transfer_indicators": session_profile["file_transfer_indicators"],
                "risk_flags": [*risk_flags, *remote_control_risk_flags(product, session_profile)[1:]],
                "validation_guidance": (
                    "원격 제어 도구 흔적입니다. Prefetch는 실행, 바로가기는 설치 흔적이며 세션 근거가 아닙니다. "
                    "세션 시작/종료·상대방·파일 전송은 제품별 로그 파서로 확인한 뒤 보고서에 사용하십시오."
                ),
            }
        )
        yield ArtifactRecord(
            provider=WindowsRemoteAccessProvider.name,
            artifact_type="third-party-remote-control-artifact",
            path=str(path.resolve()),
            supported=True,
            details=details,
        )


def _prefetch_fields(header: Mapping[str, object]) -> dict[str, object]:
    """Run evidence of a Prefetch file, or why a ``.pf`` file gives none: its content, or the decompression limit."""
    if undecoded := run_budget_fields(header):
        return {
            **undecoded,
            "artifact_role": "prefetch-not-decoded",
            "parser_confidence": "low",
            "timestamp": "",
            "timestamp_source": "none-prefetch-not-decoded",
        }
    if not header.get("binary_format_detected"):
        return {
            "artifact_role": "prefetch-invalid-content",
            "coverage_status": "remote-control-file-inventory",
            "parser_confidence": "low",
            "timestamp": "",
            "timestamp_source": "none-prefetch-invalid-content",
        }
    run_times = list(header.get("last_run_times") or [])
    return {
        "artifact_role": "execution-prefetch",
        "coverage_status": "remote-control-execution-evidence",
        "parser_confidence": "high",
        "executable_name": header.get("header_executable_name", ""),
        "run_count": header.get("run_count", 0),
        "last_run_times": run_times,
        "timestamp": run_times[0] if run_times else "",
        "timestamp_source": "prefetch_last_run_time" if run_times else "missing_prefetch_run_time",
        "timestamp_kind": "run",
    }


def _shortcut_fields(lnk: Mapping[str, object], profile_template: bool) -> dict[str, object]:
    """Target and target times of a remote-control shortcut."""
    times = {key: lnk.get(key, "") for key in ("target_created_at", "target_accessed_at", "target_modified_at")}
    stamp_key = next((key for key in ("target_accessed_at", "target_modified_at", "target_created_at") if times[key]), "")
    return {
        "artifact_role": "shortcut-template" if profile_template else "shortcut",
        "coverage_status": "remote-control-installation-shortcut",
        "parser_confidence": "medium",
        "lnk_parse_status": lnk.get("lnk_parse_status", ""),
        "target_path": lnk.get("target_path", ""),
        **times,
        "timestamp": times[stamp_key] if stamp_key else "",
        "timestamp_source": stamp_key or "missing_lnk_target_times",
        "timestamp_kind": f"lnk-target-{stamp_key.split('_')[1]}" if stamp_key else "",
    }


def parse_rdp_text(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for line in text.splitlines():
        parts = line.strip().split(":", 2)
        if len(parts) != 3:
            continue
        key, _value_type, value = parts
        fields[key.strip().lower()] = value.strip()
    return fields


def decode_rdp_text(data: bytes) -> str:
    encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
    return data.decode(encoding, errors="replace")


def scan_thumbnail_candidates(path: Path, *, scan_limit: int = RDP_CACHE_SCAN_LIMIT) -> list[dict[str, object]]:
    try:
        with path.open("rb") as handle:
            blob = handle.read(scan_limit)
    except OSError:
        return []
    candidates: list[dict[str, object]] = []
    for image_type, signature in IMAGE_SIGNATURES:
        start = 0
        while True:
            offset = blob.find(signature, start)
            if offset < 0:
                break
            candidate = {"type": image_type, "offset": offset, "signature": signature.hex()}
            candidate.update(image_dimensions(blob, image_type, offset))
            candidates.append(candidate)
            if len(candidates) >= 20:
                return candidates
            start = offset + max(1, len(signature))
    candidates.extend(scan_dib_candidates(blob, existing_offsets={int(item["offset"]) for item in candidates}))
    return candidates[:20]


def image_dimensions(blob: bytes, image_type: str, offset: int) -> dict[str, int]:
    if image_type == "png" and len(blob) >= offset + 24:
        return {
            "width": int.from_bytes(blob[offset + 16 : offset + 20], "big", signed=False),
            "height": int.from_bytes(blob[offset + 20 : offset + 24], "big", signed=False),
        }
    if image_type == "bmp" and len(blob) >= offset + 26:
        return {
            "width": int.from_bytes(blob[offset + 18 : offset + 22], "little", signed=True),
            "height": int.from_bytes(blob[offset + 22 : offset + 26], "little", signed=True),
        }
    return {}


def scan_dib_candidates(blob: bytes, *, existing_offsets: set[int]) -> list[dict[str, object]]:
    candidates: list[dict[str, object]] = []
    for offset in range(0, max(0, len(blob) - 16), 4):
        if offset in existing_offsets:
            continue
        header_size = int.from_bytes(blob[offset : offset + 4], "little", signed=False)
        if header_size not in {40, 108, 124}:
            continue
        width = int.from_bytes(blob[offset + 4 : offset + 8], "little", signed=True)
        height = int.from_bytes(blob[offset + 8 : offset + 12], "little", signed=True)
        planes = int.from_bytes(blob[offset + 12 : offset + 14], "little", signed=False)
        bits_per_pixel = int.from_bytes(blob[offset + 14 : offset + 16], "little", signed=False)
        if planes != 1 or bits_per_pixel not in {1, 4, 8, 16, 24, 32}:
            continue
        if not (0 < abs(width) <= 10000 and 0 < abs(height) <= 10000):
            continue
        candidates.append(
            {
                "type": "dib",
                "offset": offset,
                "signature": f"dib-header-{header_size}",
                "width": width,
                "height": height,
                "bits_per_pixel": bits_per_pixel,
            }
        )
        if len(candidates) >= 20:
            break
    return candidates


def source_details(
    path: Path, source_format: str, *, source_hashes: dict[str, str] | None = None
) -> dict[str, object]:
    """``source_hashes`` must come from the read that produced the row's parsed fields."""
    return {
        "parser": "windows-remote-access",
        "parser_version": PARSER_VERSION,
        "coverage_status": "mapped",
        "reportability": "triage",
        "source_path": str(path.resolve()),
        "source_format": source_format,
        "source_hashes": dict(source_hashes) if source_hashes is not None else {"sha256": compute_sha256(path)},
    }
