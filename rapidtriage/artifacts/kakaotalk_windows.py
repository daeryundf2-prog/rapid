from __future__ import annotations

import datetime as dt
import functools
import hashlib
import os
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import NamedTuple

from ..core import collection_index
from ..core.models import ArtifactRecord
from ..core.sqlite_snapshot import open_sqlite_snapshot
from ..core.submission import compute_hashes
from ._shared import (
    SnapshotScratchError,
    changed_source_record,
    hashed_snapshot,
    unreadable_source_record,
)
from ._walk import iter_evidence_paths, sorted_evidence_files
from .memory import MEMORY_DUMP_SCAN_LIMIT, build_scan_ranges, is_memory_dump_candidate
from .windows.common import build_forensic_review
from .windows.ese import build_ese_page_map, build_ese_string_pivots
from .windows.registry import (
    REGISTRY_HIVE_NAMES,
    parse_registry_vk_cell,
    registry_value_data_preview,
)
from .windows.search_index import WINDOWS_SEARCH_TABLE_MARKERS

SOURCE_COPY_LIMIT = 512 * 1024 * 1024
KAKAO_CONTEXT_AFTER = 400


PARSER_VERSION = "kakaotalk-windows-correlation-v2"
KAKAO_SCAN_LIMIT = 256 * 1024 * 1024
KAKAO_CHUNK_SIZE = 1024 * 1024
KAKAO_OVERLAP = 512
# Per-source cap for the EDB and memory string scans (native hives are walked cell by
# cell without a cap). Every capped row discloses ``candidates_truncated`` and the limit.
KAKAO_CANDIDATE_LIMIT = 200
KAKAO_APP_DB_LIMIT = 500
KAKAO_APP_DB_NAMES = {
    "actionlogdb.edb",
    "appstate.dat",
    "bg_v2.edb",
    "calendardb.edb",
    "carouselposition.edb",
    "chatlistinfo.edb",
    "chatlinkinfo.edb",
    "chatfolder.edb",
    "cli_http_v2.edb",
    "emoticon.edb",
    "etm_v2.edb",
    "fci_v2.edb",
    "floatinglist.edb",
    "gfve_t_v2.edb",
    "img_v2.edb",
    "labcf.dat",
    "last_pc_login.dat",
    "login_list.dat",
    "mci_v2.edb",
    "mpi_v2.edb",
    "mss.dat",
    "multiprofiledb.edb",
    "oci_v2.edb",
    "ocii_v2.edb",
    "ocrfar.edb",
    "openlinklistinfo.edb",
    "profile.dat",
    "pvi_v2.edb",
    "settings.dat",
    "tagpreset.edb",
    "throttle_store.dat",
    "talk_u~2.edb",
    "talkfile.edb",
    "talkmedia.edb",
    "talkuserdb.edb",
    "talk_user_prf.edb",
    "url_image_v2.edb",
    "wpi_v2.edb",
}
KAKAO_APP_DB_PREFIXES = ("chatlogs_",)
KAKAO_DEVICEINFO_KEY_SUFFIX = "kakaotalk\\deviceinfo"
# Bare "deviceinfo" is dropped: it hits SetupDiEnumDeviceInfo and other generic Windows strings.
# The KakaoTalk DeviceInfo key is still caught via "kakaotalk" and its hdd_/sys_uuid value names.
KAKAO_TERMS = (
    "hdd_model",
    "hdd_serial",
    "kakaotalk.exe",
    "kakaotalk",
    "kakao talk",
    "kakao",
    "login_list.dat",
    "sys_uuid",
    "talk_user",
    "talkuser",
    "chatlogs",
    "chatlog",
    "appdata\\local\\kakao",
    "appdata\\roaming\\kakao",
    "\\kakao\\kakaotalk",
    "kakao.com",
    "kakaocdn",
)
KAKAO_DEVICEINFO_FIELDS = ("sys_uuid", "hdd_model", "hdd_serial")
KAKAO_USER_ID_FIELD_NAMES = (
    "talk_user_id",
    "user_id",
    "userid",
    "userId",
    "tuid",
    "tuidb",
    "uuid",
    "uuidR",
    "login_id",
    "last_login_id",
)
KAKAO_HIGH_VALUE_TERMS = (
    "kakaotalk.exe",
    "talk_user",
    "talkuser",
    "chatlogs",
    "chatlog",
    "\\kakao\\kakaotalk",
)
WINDOWS_PATH_RE = re.compile(r"(?i)(?:[a-z]:\\|\\\\)[^\x00\r\n\t\"'<>|]{4,320}")
URL_RE = re.compile(r"(?i)https?://[^\s\x00\"'<>]{4,300}")


class KakaoTalkWindowsProvider:
    collector_kind = "kakaotalk-windows"
    name = "kakaotalk-windows-correlation"
    description = "KakaoTalk Windows correlation across Windows.edb, Registry, and memory dumps"
    target_platform = "windows"

    def __init__(self) -> None:
        self.collection_notes: list[str] = []

    def supported(self) -> bool:
        return True

    def collect(self, root: Path) -> Iterable[ArtifactRecord]:
        self.collection_notes = []
        records: list[ArtifactRecord] = []
        app_databases = list(find_kakaotalk_app_databases(root, self.collection_notes))
        for db_path in app_databases:
            records.extend(unchanged_source_rows(self.name, db_path, lambda path=db_path: [collect_kakaotalk_app_database(path)]))
        for edb_path in find_windows_edb_files(root):
            records.extend(source_rows(self.name, edb_path, collect_edb_kakao_candidates))
        registry_paths = list(find_registry_sources(root))
        for registry_path in registry_paths:
            records.extend(
                source_rows(
                    self.name,
                    registry_path,
                    collect_registry_crypto_material,
                    collect_registry_user_id_candidates,
                    collect_registry_kakao_candidates,
                )
            )
        memory_paths = list(find_memory_sources(root))
        for memory_path in memory_paths:
            records.extend(source_rows(self.name, memory_path, collect_memory_kakao_candidates))
        yield from records
        summary = build_kakaotalk_windows_summary(root, records, app_databases_truncated=bool(self.collection_notes))
        if summary is not None:
            yield summary
        # r2 M2: message rows (decrypt only with recovered key material), app inventory with
        # the Korean reason when that is not possible, and shared-picture rows. Imported here:
        # core.kakaotalk -> core.docs -> artifacts would be circular at module import time.
        from .kakaotalk_messages import collect_kakaotalk_message_rows

        yield from collect_kakaotalk_message_rows(
            root,
            app_databases=app_databases,
            registry_paths=registry_paths,
            memory_paths=memory_paths,
            has_traces=any(record.artifact_type != "collection-error" for record in records),
            notes=self.collection_notes,
        )


def find_windows_edb_files(root: Path) -> Iterable[Path]:
    for path in sorted(iter_evidence_paths(root, "Windows.edb"), key=lambda item: str(item).lower()):
        if path.is_file():
            yield path


def find_kakaotalk_app_databases(root: Path, notes: list[str] | None = None) -> Iterable[Path]:
    """KakaoTalk stores under ``root``: every chat log, and at most ``KAKAO_APP_DB_LIMIT`` other files."""
    count = 0
    for path in sorted_evidence_files(root):
        if path.suffix.lower() not in {".edb", ".db", ".dat"}:
            continue
        if not is_kakaotalk_path(path, root):
            continue
        if path.name.lower().endswith(("-wal", "-shm", ".copy0", ".copy1", ".copy2")):
            continue
        # WHY: KakaoTalk's storage format is one chatLogs_<id>.edb per room; a capped list drops conversations.
        if not path.name.lower().startswith(KAKAO_APP_DB_PREFIXES):
            if count >= KAKAO_APP_DB_LIMIT:
                if notes is not None and not notes:
                    notes.append(f"카카오톡 앱 DB 목록 상한 {KAKAO_APP_DB_LIMIT}개 도달 — 대화 DB가 아닌 나머지 파일은 목록에서 빠짐")
                continue
            count += 1
        yield path


def is_kakaotalk_path(path: Path, root: Path | None = None) -> bool:
    if root is not None and "/kakao/kakaotalk/" in f"/{root.as_posix()}/".lower():
        # WHY: the evidence root may be a folder inside the installation (…\Kakao\KakaoTalk\users\<id>).
        return True
    # WHY: only folders inside the evidence say what a file is; a case folder named after KakaoTalk does not.
    if root is not None:
        if root.name.lower() in {"kakao", "kakaotalk"}:
            return True
        try:
            path = path.relative_to(root)
        except ValueError:
            pass
    lowered_path = f"/{path}".lower()
    name = path.name.lower()
    parent = path.parent.name.lower()
    if "kakaotalk" in lowered_path or "/kakao/" in lowered_path or "\\kakao\\" in lowered_path:
        return True
    if name in KAKAO_APP_DB_NAMES or name.startswith(KAKAO_APP_DB_PREFIXES):
        return True
    return parent == "chat_data" and name.startswith(("chatlogs_", "chatlist"))


def find_registry_sources(root: Path) -> Iterable[Path]:
    for path in sorted_evidence_files(root):
        if path.suffix.lower() == ".reg" or path.name.upper() in REGISTRY_HIVE_NAMES:
            yield path


def find_memory_sources(root: Path) -> Iterable[Path]:
    for path in sorted(iter_evidence_paths(root, "*"), key=lambda item: str(item).lower()):
        if path.is_file() and is_memory_dump_candidate(path):
            yield path


def collect_kakaotalk_app_database(path: Path) -> ArtifactRecord:
    source_hashes = compute_hashes(path)
    role = classify_kakaotalk_db_role(path)
    sqlite_meta = inspect_sqlite_database(path)
    if sqlite_meta.get("parsed_sha256") not in (None, "", source_hashes.get("sha256")):
        raise collection_index.ChangedDuringCollectionError(path)
    companions = companion_files(path)
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    report_grade = {
        "report_grade_ready": False,
        "status": "database-inventory-validation-required",
        "blockers": [
            "kakaotalk-db-schema-version-validation-required",
            "kakaotalk-db-decryption-or-codec-validation-required",
            "kakaotalk-deleted-record-validation-required",
        ],
        "validated_strengths": [
            "source-hash-preserved",
            "database-role-classified",
            "wal-shm-companions-recorded",
        ],
        "commercial_gap_ids": ["#31"],
        "next_validation_step": "Validate KakaoTalk DB role, encryption/codec state, WAL/SHM replay needs, schema version, and row semantics against a known-answer KakaoTalk corpus before reporting message content.",
    }
    return ArtifactRecord(
        provider=KakaoTalkWindowsProvider.name,
        artifact_type="kakaotalk-windows-app-database",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "kakaotalk-windows-app-db-inventory",
            "parser_version": PARSER_VERSION,
            "coverage_status": "kakaotalk-app-db-inventory",
            "reportability": "inventory-triage",
            "source_path": str(path.resolve()),
            "source_hashes": dict(source_hashes),
            "source_family": "kakaotalk-app-db",
            "source_subtype": role["subtype"],
            "database_role": role["role"],
            "profile_id_hint": profile_id_hint(path),
            "source_size": size,
            "sqlite_access": sqlite_meta,
            "companion_files": companions,
            "has_wal": any(item["kind"] == "wal" for item in companions),
            "has_shm": any(item["kind"] == "shm" for item in companions),
            "has_copy_companion": any(item["kind"].startswith("copy") for item in companions),
            "kakaotalk_decryption_readiness": build_decryption_readiness(path, role, sqlite_meta, size),
            "parser_confidence": app_database_confidence(role, sqlite_meta, companions),
            "evidence_strength": "kakaotalk-application-database-presence",
            "validation_required": True,
            "validation_guidance": "This row inventories a KakaoTalk application database or store. It records role, hashes, schema access, and WAL/SHM companions but does not decrypt or testify message content.",
            "kakaotalk_windows_analysis": {
                "method": "kakaotalk-app-db-inventory",
                "source_family": "kakaotalk-app-db",
                "message_content_status": "not-decrypted-inventory-only",
                "wal_replay_needed": any(item["kind"] == "wal" for item in companions),
                "copy_companions_preserved": [item for item in companions if str(item.get("kind", "")).startswith("copy")],
                "post_bigbang_caveat": "Post-2025-08 KakaoTalk database layouts and encryption assumptions require known-answer validation.",
            },
            "forensic_review": build_forensic_review(
                gap_id="#31",
                artifact_goal="KakaoTalk application database inventory",
                primary_evidence=[
                    f"role={role['role']}",
                    f"size={size}",
                    f"sqlite={sqlite_meta['sqlite_header']}",
                    f"wal={any(item['kind'] == 'wal' for item in companions)}",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                commercial_grade_ready=False,
                caveats=[
                    "Application DB inventory only; encrypted/custom-codec stores are not decoded.",
                    "WAL/SHM companions may contain important recent state and must be preserved with the DB.",
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "privacy_legal_warning": "KakaoTalk DB files may contain private communications. Preserve hashes and validate legal authority before decoding or reporting content.",
            "risk_flags": build_app_db_flags(role, sqlite_meta, companions),
            "risk_score": app_database_risk(role, sqlite_meta, companions),
            "raw_preview": "",
        },
    )


def collect_edb_kakao_candidates(path: Path, content: SourceContent | None = None) -> list[ArtifactRecord]:
    content = content or source_content(path)
    source_hashes = content.hashes
    pivots = build_ese_string_pivots(content.path, max_strings=500)
    page_map = build_ese_page_map(content.path, table_markers=WINDOWS_SEARCH_TABLE_MARKERS)
    records: list[ArtifactRecord] = []
    seen: set[tuple[str, str, int]] = set()

    values: list[tuple[str, str, dict[str, object]]] = []
    for field, kind in (
        ("path_candidates", "path"),
        ("url_candidates", "url"),
        ("content_candidates", "content"),
        ("suspicious_strings", "text"),
        ("extracted_strings", "text"),
    ):
        for value in pivots.get(field) or []:
            values.append((kind, str(value), {"pivot_field": field}))
    for page in page_map.get("page_samples") or []:
        if not isinstance(page, Mapping):
            continue
        page_meta = {
            "page_index": int(page.get("page_index") or 0),
            "page_offset": int(page.get("page_offset") or 0),
            "page_sha256": str(page.get("page_sha256") or ""),
            "page_marker_hits": dict(page.get("table_marker_hits") or {}),
        }
        for field, kind in (
            ("path_candidates", "path"),
            ("url_candidates", "url"),
            ("content_candidates", "content"),
            ("suspicious_strings", "text"),
            ("strings", "text"),
        ):
            for value in page.get(field) or []:
                values.append((kind, str(value), {**page_meta, "pivot_field": f"page.{field}"}))

    for index, (candidate_kind, value, metadata) in enumerate(values):
        matched = matched_kakao_terms(value)
        if not matched:
            continue
        page_offset = int(metadata.get("page_offset", -1))
        key = ("edb", normalize_candidate_value(value), page_offset)
        if key in seen:
            continue
        seen.add(key)
        records.append(
            build_kakao_candidate_record(
                path,
                source_hashes,
                source_family="windows-edb",
                source_subtype="windows-search-index",
                source_index=index,
                candidate_kind=candidate_kind,
                candidate_value=value,
                matched_terms=matched,
                source_offset=page_offset,
                metadata=metadata,
            )
        )
        if len(records) >= KAKAO_CANDIDATE_LIMIT:
            break
    disclose_candidate_cap(records, total_hits=len(records))
    return records


def collect_registry_kakao_candidates(path: Path, content: SourceContent | None = None) -> list[ArtifactRecord]:
    content = content or source_content(path)
    source_hashes = content.hashes
    records: list[ArtifactRecord] = []
    if path.suffix.lower() == ".reg":
        lines = read_registry_export_lines(content.path)
        for index, line in enumerate(lines):
            matched = matched_kakao_terms(line)
            if not matched:
                continue
            records.append(
                build_kakao_candidate_record(
                    path,
                    source_hashes,
                    source_family="registry",
                    source_subtype="reg-export",
                    source_index=index,
                    candidate_kind=classify_candidate(line),
                    candidate_value=line.strip()[:1000],
                    matched_terms=matched,
                    source_offset=-1,
                    metadata={"line_number": index + 1},
                )
            )
            if len(records) >= KAKAO_CANDIDATE_LIMIT:
                break
        disclose_candidate_cap(records, total_hits=len(records))
        return records

    traces = collect_native_hive_kakao_traces(path, source_hashes, content_path=content.path)
    if traces is not None:
        return traces
    # Not a parseable regf hive (e.g. a damaged copy): fall back to a disclosed byte scan.
    scan_limit = min(KAKAO_SCAN_LIMIT, 32 * 1024 * 1024)
    hits = scan_binary_kakao_hits(content.path, limit=scan_limit)
    for index, hit in enumerate(hits):
        records.append(
            build_kakao_candidate_record(
                path,
                source_hashes,
                source_family="registry",
                source_subtype="native-hive-string-fallback",
                source_index=index,
                candidate_kind=classify_candidate(str(hit.get("value") or "")),
                candidate_value=str(hit.get("value") or ""),
                matched_terms=[str(hit.get("matched_term") or "")],
                source_offset=int(hit["offset"]),
                metadata={
                    "encoding": hit.get("encoding", ""),
                    "scan_status": "bounded-native-hive-string-scan-fallback",
                    "evidence_nature": "registry-string-trace",
                    "display_label": KAKAO_REGISTRY_TRACE_LABEL,
                },
            )
        )
    disclose_candidate_cap(records, total_hits=len(hits))
    return records


def disclose_candidate_cap(records: Sequence[ArtifactRecord], *, total_hits: int) -> None:
    truncated = total_hits >= KAKAO_CANDIDATE_LIMIT
    for record in records:
        record.details["candidates_truncated"] = truncated
        record.details["candidate_limit"] = KAKAO_CANDIDATE_LIMIT
        record.details["candidate_rows_emitted"] = len(records)


def collect_registry_crypto_material(path: Path, content: SourceContent | None = None) -> list[ArtifactRecord]:
    content = content or source_content(path)
    if path.suffix.lower() != ".reg":
        return collect_native_hive_crypto_material(path, content)
    lines = read_registry_export_lines(content.path)
    values = extract_deviceinfo_values(lines)
    if not values:
        return []
    source_hashes = content.hashes
    present = sorted(values)
    missing = [field for field in KAKAO_DEVICEINFO_FIELDS if field not in values]
    return [
        ArtifactRecord(
            provider=KakaoTalkWindowsProvider.name,
            artifact_type="kakaotalk-windows-crypto-material-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "kakaotalk-windows-deviceinfo-context",
                "parser_version": PARSER_VERSION,
                "coverage_status": "kakaotalk-deviceinfo-context",
                "reportability": "triage",
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "source_family": "registry",
                "source_subtype": "reg-export-deviceinfo",
                "candidate_kind": "crypto-material-context",
                "deviceinfo_path": r"HKCU\Software\Kakao\KakaoTalk\DeviceInfo",
                "present_fields": present,
                "missing_fields": missing,
                "field_hashes": {field: hashlib.sha256(values[field].encode("utf-8", errors="ignore")).hexdigest() for field in present},
                "values_redacted": True,
                "kakaotalk_decryption_context": {
                    "research_alignment": "DeviceInfo sys_uuid, hdd_model, and hdd_serial are commonly cited as pragma input material for legacy Windows KakaoTalk DB research.",
                    "pragma_input_fields_complete": not missing,
                    "user_id_required": True,
                    "hardcoded_application_key_required": True,
                    "hardcoded_application_key_included": False,
                    "decrypts_content": False,
                    "post_bigbang_caveat": "Post-2025-08 KakaoTalk layouts and encryption assumptions require separate known-answer validation.",
                },
                "parser_confidence": 0.72 if not missing else 0.56,
                "evidence_strength": "kakaotalk-deviceinfo-context-preserved",
                "validation_required": True,
                "validation_guidance": "Use as a preserved decryption-context inventory item only. It does not contain the proprietary app key and does not prove message content.",
                "forensic_review": build_forensic_review(
                    gap_id="#31",
                    artifact_goal="KakaoTalk Windows DeviceInfo decryption-context inventory",
                    primary_evidence=[
                        "source=registry",
                        f"present_fields={len(present)}",
                        f"missing_fields={len(missing)}",
                    ],
                    validation_required=True,
                    report_grade_assessment={
                        "report_grade_ready": False,
                        "status": "decryption-context-inventory-only",
                        "blockers": [
                            "kakaotalk-user-id-validation-required",
                            "kakaotalk-proprietary-key-not-included",
                            "post-bigbang-known-answer-validation-required",
                        ],
                        "validated_strengths": [
                            "deviceinfo-field-presence-recorded",
                            "source-hash-preserved",
                            "sensitive-values-redacted",
                        ],
                        "commercial_gap_ids": ["#31"],
                        "next_validation_step": "Correlate DeviceInfo with userId evidence, authorized app data, and known-answer decrypted SQLite headers.",
                    },
                    commercial_grade_ready=False,
                    caveats=[
                        "Sensitive device identifiers are hashed/redacted in this row.",
                        "This row is not a decryption result and should not be reported as chat content.",
                    ],
                ),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "kakaotalk-user-id-validation-required",
                    "kakaotalk-proprietary-key-not-included",
                    "post-bigbang-known-answer-validation-required",
                ],
                "privacy_legal_warning": "Device identifiers can be sensitive. Use only within authorized forensic scope.",
                "risk_flags": ["kakaotalk-deviceinfo-context", "sensitive-device-identifier-redacted"],
                "risk_score": 64 if not missing else 48,
                "raw_preview": "",
            },
        )
    ]


def collect_registry_user_id_candidates(path: Path, content: SourceContent | None = None) -> list[ArtifactRecord]:
    content = content or source_content(path)
    if path.suffix.lower() == ".reg":
        return collect_reg_export_user_id_candidates(path, content)
    return collect_native_hive_user_id_candidates(path, content)


def collect_reg_export_user_id_candidates(path: Path, content: SourceContent | None = None) -> list[ArtifactRecord]:
    content = content or source_content(path)
    values = extract_user_id_values_from_reg_export(read_registry_export_lines(content.path))
    if not values:
        return []
    return [build_user_id_candidate_record(path, "reg-export-user-id", values, content.hashes)]


def collect_native_hive_user_id_candidates(path: Path, content: SourceContent | None = None) -> list[ArtifactRecord]:
    content = content or source_content(path)
    values = extract_native_hive_user_id_values(content.path)
    if not values:
        return []
    normalized = {
        name: {
            "value": str(item.get("value") or ""),
            "offset": int(item.get("offset") or -1),
            "value_type": str(item.get("value_type") or ""),
            "value_size": int(item.get("value_size") or 0),
        }
        for name, item in values.items()
    }
    return [build_user_id_candidate_record(path, "native-hive-user-id-value", normalized, content.hashes)]


def build_user_id_candidate_record(
    path: Path,
    source_subtype: str,
    values: Mapping[str, Mapping[str, object]],
    source_hashes: Mapping[str, str] | None = None,
) -> ArtifactRecord:
    source_hashes = compute_hashes(path) if source_hashes is None else source_hashes
    field_names = sorted(values)
    value_hashes = {
        field: hashlib.sha256(str(values[field].get("value") or "").encode("utf-8", errors="ignore")).hexdigest()
        for field in field_names
    }
    value_shapes = {field: classify_user_id_shape(str(values[field].get("value") or "")) for field in field_names}
    field_offsets = {
        field: int(values[field].get("offset") or -1)
        for field in field_names
        if int(values[field].get("offset") or -1) >= 0
    }
    report_grade = {
        "report_grade_ready": False,
        "status": "user-id-candidate-validation-required",
        "blockers": [
            "kakaotalk-user-id-source-validation-required",
            "kakaotalk-decryption-header-validation-required",
            "kakaotalk-proprietary-key-not-included",
        ],
        "validated_strengths": [
            "source-hash-preserved",
            "candidate-name-recorded",
            "candidate-value-redacted-and-hashed",
        ],
        "commercial_gap_ids": ["#31"],
        "next_validation_step": "Use the candidate only inside an authorized decryption workflow, then validate the resulting SQLite header and message row counts.",
    }
    return ArtifactRecord(
        provider=KakaoTalkWindowsProvider.name,
        artifact_type="kakaotalk-windows-user-id-candidate",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "kakaotalk-windows-user-id-context",
            "parser_version": PARSER_VERSION,
            "coverage_status": "kakaotalk-user-id-candidate",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_hashes": dict(source_hashes),
            "source_family": "registry",
            "source_subtype": source_subtype,
            "candidate_kind": "account-identifier-context",
            "field_names": field_names,
            "field_hashes": value_hashes,
            "field_shapes": value_shapes,
            "field_offsets": field_offsets,
            "values_redacted": True,
            "auto_decrypt_eligible": len({value_hashes[field] for field in field_names}) == 1
            and any(value_shapes[field] in {"numeric-id", "opaque-token", "structured-token", "uuid-like"} for field in field_names),
            "kakaotalk_decryption_context": {
                "user_id_candidate_present": True,
                "deviceinfo_required": True,
                "hardcoded_application_key_required": True,
                "hardcoded_application_key_included": False,
                "decrypts_content": False,
                "post_bigbang_caveat": "Post-2025-08 KakaoTalk layouts and encryption assumptions require separate known-answer validation.",
            },
            "parser_confidence": 0.7 if source_subtype == "native-hive-user-id-value" else 0.66,
            "evidence_strength": "kakaotalk-user-id-context-preserved",
            "validation_required": True,
            "validation_guidance": "This row preserves KakaoTalk account identifier candidates needed by legacy PC KakaoTalk research workflows. Values are redacted and must be validated by successful SQLite-header decryption.",
            "forensic_review": build_forensic_review(
                gap_id="#31",
                artifact_goal="KakaoTalk Windows userId decryption-context inventory",
                primary_evidence=[
                    f"source={source_subtype}",
                    f"field_count={len(field_names)}",
                    f"auto_decrypt_eligible={len({value_hashes[field] for field in field_names}) == 1}",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                commercial_grade_ready=False,
                caveats=[
                    "Account identifiers are sensitive and are redacted in output.",
                    "A userId candidate is not chat content; report message content only after successful authorized decryption and known-answer validation.",
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "privacy_legal_warning": "KakaoTalk account identifiers can be sensitive. Use only inside an authorized forensic workflow.",
            "risk_flags": ["kakaotalk-user-id-context", "sensitive-account-identifier-redacted"],
            "risk_score": 62 if source_subtype == "native-hive-user-id-value" else 58,
            "raw_preview": "",
        },
    )


def collect_native_hive_crypto_material(path: Path, content: SourceContent | None = None) -> list[ArtifactRecord]:
    content = content or source_content(path)
    values = extract_native_hive_deviceinfo_values(content.path)
    if values:
        source_hashes = content.hashes
        present = sorted(values)
        missing = [field for field in KAKAO_DEVICEINFO_FIELDS if field not in values]
        return [
            ArtifactRecord(
                provider=KakaoTalkWindowsProvider.name,
                artifact_type="kakaotalk-windows-crypto-material-candidate",
                path=str(path.resolve()),
                supported=True,
                details={
                    "parser": "kakaotalk-windows-deviceinfo-context",
                    "parser_version": PARSER_VERSION,
                    "coverage_status": "native-hive-deviceinfo-value-candidate",
                    "reportability": "triage",
                    "source_path": str(path.resolve()),
                    "source_hashes": dict(source_hashes),
                    "source_family": "registry",
                    "source_subtype": "native-hive-deviceinfo-value",
                    "candidate_kind": "crypto-material-context",
                    "deviceinfo_path": r"HKCU\Software\Kakao\KakaoTalk\DeviceInfo",
                    "present_fields": present,
                    "missing_fields": missing,
                    "field_hashes": {
                        field: hashlib.sha256(str(values[field]["value"]).encode("utf-8", errors="ignore")).hexdigest()
                        for field in present
                    },
                    "field_offsets": {field: values[field]["offset"] for field in present},
                    "values_redacted": True,
                    "kakaotalk_decryption_context": {
                        "research_alignment": "DeviceInfo sys_uuid, hdd_model, and hdd_serial are pragma input material for legacy Windows KakaoTalk DB research.",
                        "pragma_input_fields_complete": not missing,
                        "user_id_required": True,
                        "hardcoded_application_key_required": True,
                        "hardcoded_application_key_included": False,
                        "decrypts_content": False,
                        "post_bigbang_caveat": "Post-2025-08 KakaoTalk layouts and encryption assumptions require separate known-answer validation.",
                    },
                    "parser_confidence": 0.78 if not missing else 0.6,
                    "evidence_strength": "native-hive-deviceinfo-values-preserved",
                    "validation_required": True,
                    "validation_guidance": "DeviceInfo values were decoded from native vk cells and redacted in output. They are pragma input material, not final chat content or the proprietary app key.",
                    "forensic_review": build_forensic_review(
                        gap_id="#31",
                        artifact_goal="KakaoTalk Windows native DeviceInfo value inventory",
                        primary_evidence=[
                            "source=native-registry-hive",
                            f"present_fields={len(present)}",
                            f"missing_fields={len(missing)}",
                        ],
                        validation_required=True,
                        report_grade_assessment={
                            "report_grade_ready": False,
                            "status": "decryption-context-inventory-only",
                            "blockers": [
                                "kakaotalk-user-id-validation-required",
                                "kakaotalk-proprietary-key-not-included",
                                "known-answer-decryption-validation-required",
                            ],
                            "validated_strengths": [
                                "native-vk-value-decoded",
                                "source-hash-preserved",
                                "sensitive-values-redacted",
                            ],
                            "commercial_gap_ids": ["#31"],
                            "next_validation_step": "Use decoded DeviceInfo values with authorized app-key workflow to derive pragma and validate decrypted SQLite headers.",
                        },
                        commercial_grade_ready=False,
                        caveats=[
                            "DeviceInfo values are redacted from output because they contain sensitive device identifiers.",
                            "This row is not a decryption result and should not be reported as chat content.",
                        ],
                    ),
                    "commercial_grade_ready": False,
                    "commercial_grade_blockers": [
                        "kakaotalk-user-id-validation-required",
                        "kakaotalk-proprietary-key-not-included",
                        "known-answer-decryption-validation-required",
                    ],
                    "privacy_legal_warning": "Device identifiers can be sensitive. Values are decoded for workflow readiness but redacted in output.",
                    "risk_flags": ["kakaotalk-deviceinfo-context", "native-vk-deviceinfo-decoded", "sensitive-device-identifier-redacted"],
                    "risk_score": 68 if not missing else 52,
                    "raw_preview": "",
                },
            )
        ]
    hits = [
        hit
        for hit in scan_binary_kakao_hits(content.path, limit=min(KAKAO_SCAN_LIMIT, 32 * 1024 * 1024))
        if str(hit.get("matched_term") or "") in KAKAO_DEVICEINFO_FIELDS or str(hit.get("matched_term") or "") == "deviceinfo"
    ]
    if not hits:
        return []
    source_hashes = content.hashes
    matched = sorted({str(hit.get("matched_term") or "") for hit in hits if hit.get("matched_term")})
    return [
        ArtifactRecord(
            provider=KakaoTalkWindowsProvider.name,
            artifact_type="kakaotalk-windows-crypto-material-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "kakaotalk-windows-deviceinfo-context",
                "parser_version": PARSER_VERSION,
                "coverage_status": "native-hive-deviceinfo-string-candidate",
                "reportability": "triage",
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "source_family": "registry",
                "source_subtype": "native-hive-deviceinfo-string",
                "candidate_kind": "crypto-material-context",
                "matched_terms": matched,
                "source_offsets": [int(hit["offset"]) for hit in hits[:20]],
                "values_redacted": True,
                "kakaotalk_decryption_context": {
                    "pragma_input_fields_complete": False,
                    "user_id_required": True,
                    "hardcoded_application_key_required": True,
                    "hardcoded_application_key_included": False,
                    "decrypts_content": False,
                },
                "parser_confidence": 0.48,
                "evidence_strength": "native-hive-deviceinfo-string-presence-candidate",
                "validation_required": True,
                "validation_guidance": "Native hive string hits need full registry cell parsing before use as decryption context.",
                "commercial_grade_ready": False,
                "commercial_grade_blockers": ["native-registry-deviceinfo-cell-parser-required"],
                "privacy_legal_warning": "Device identifiers can be sensitive. This row redacts values.",
                "risk_flags": ["kakaotalk-deviceinfo-context", "native-hive-validation-required"],
                "risk_score": 42,
                "raw_preview": "",
            },
        )
    ]


def collect_memory_kakao_candidates(path: Path, content: SourceContent | None = None) -> list[ArtifactRecord]:
    content = content or source_content(path)
    source_hashes = content.hashes
    records: list[ArtifactRecord] = []
    file_size = content.path.stat().st_size
    ranges = build_scan_ranges(file_size)
    for index, hit in enumerate(scan_binary_kakao_hits(content.path, ranges=ranges, limit=MEMORY_DUMP_SCAN_LIMIT)):
        value = str(hit.get("value") or "")
        records.append(
            build_kakao_candidate_record(
                path,
                source_hashes,
                source_family="memory-dump",
                source_subtype="bounded-memory-string",
                source_index=index,
                candidate_kind=classify_candidate(value),
                candidate_value=value,
                matched_terms=[str(hit.get("matched_term") or "")],
                source_offset=int(hit["offset"]),
                metadata={
                    "encoding": hit.get("encoding", ""),
                    "scan_ranges": [{"start": start, "end": end} for start, end in ranges],
                    "scan_truncated": sum(max(0, end - start) for start, end in ranges) < file_size,
                    "scan_status": "bounded-direct-memory-kakaotalk-string-scan",
                },
            )
        )
        if len(records) >= KAKAO_CANDIDATE_LIMIT:
            break
    disclose_candidate_cap(records, total_hits=len(records))
    return records


def build_kakao_candidate_record(
    path: Path,
    source_hashes: Mapping[str, str],
    *,
    source_family: str,
    source_subtype: str,
    source_index: int,
    candidate_kind: str,
    candidate_value: str,
    matched_terms: Sequence[str],
    source_offset: int,
    metadata: Mapping[str, object],
) -> ArtifactRecord:
    confidence = candidate_confidence(source_family, candidate_kind, candidate_value, matched_terms, metadata)
    report_grade = {
        "report_grade_ready": False,
        "status": "triage-correlation-validation-required",
        "blockers": [
            "kakaotalk-source-artifact-validation-required",
            "kakaotalk-message-db-decryption-not-implemented",
            "kakaotalk-post-bigbang-known-answer-validation-required",
        ],
        "validated_strengths": [
            "source-hash-preserved",
            "source-family-labeled",
            "candidate-string-preserved",
        ],
        "commercial_gap_ids": ["#31"],
        "next_validation_step": "Validate KakaoTalk candidates against known-good Windows KakaoTalk artifacts, process lists, user profile paths, and authorized application data exports before reporting message content.",
    }
    return ArtifactRecord(
        provider=KakaoTalkWindowsProvider.name,
        artifact_type="kakaotalk-windows-source-candidate",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "kakaotalk-windows-correlation",
            "parser_version": PARSER_VERSION,
            "coverage_status": "cross-source-kakaotalk-candidate",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_hashes": dict(source_hashes),
            "source_family": source_family,
            "source_subtype": source_subtype,
            "source_index": source_index,
            "source_offset": source_offset if source_offset >= 0 else "",
            "candidate_kind": candidate_kind,
            "candidate_value": candidate_value[:1000],
            "candidate_value_sha256": hashlib.sha256(candidate_value.encode("utf-8", errors="ignore")).hexdigest(),
            "matched_terms": sorted({term for term in matched_terms if term}),
            "path_candidates": extract_paths(candidate_value),
            "url_candidates": extract_urls(candidate_value),
            "page_index": metadata.get("page_index", ""),
            "page_offset": metadata.get("page_offset", ""),
            "page_sha256": metadata.get("page_sha256", ""),
            "page_marker_hits": metadata.get("page_marker_hits", {}),
            "metadata": dict(metadata),
            "parser_confidence": confidence,
            "evidence_strength": "kakaotalk-cross-source-presence-candidate",
            "validation_required": True,
            "validation_guidance": "This candidate indicates KakaoTalk-related Windows evidence in EDB, Registry, or memory. It is not decrypted chat testimony by itself.",
            "evidence_nature": str(metadata.get("evidence_nature") or f"{source_family}-string-trace"),
            "display_label": str(
                metadata.get("display_label")
                or {
                    "windows-edb": "Windows 검색 색인 문자열 흔적(카카오톡 대화 내용 아님)",
                    "memory-dump": "메모리 문자열 흔적(카카오톡 대화 내용 아님)",
                }.get(source_family, KAKAO_REGISTRY_TRACE_LABEL)
            ),
            "registry_key_path": metadata.get("registry_key_path", ""),
            "registry_value_name": metadata.get("registry_value_name", ""),
            "registry_value_type": metadata.get("registry_value_type", ""),
            "registry_key_last_written": metadata.get("registry_key_last_written", ""),
            "decoded_strings": list(metadata.get("decoded_strings") or []),
            "kakaotalk_windows_analysis": {
                "method": "edb-registry-memory-correlation",
                "source_family": source_family,
                "supports_pc_kakaotalk_triage": True,
                "message_content_status": "candidate-only-not-decrypted",
                "post_bigbang_caveat": "KakaoTalk 25.7.2 / 2025-08-13+ compatibility must be validated with a known-answer corpus.",
            },
            "forensic_review": build_forensic_review(
                gap_id="#31",
                artifact_goal="KakaoTalk Windows EDB/Registry/Memory correlation",
                primary_evidence=[
                    f"source={source_family}",
                    f"kind={candidate_kind}",
                    f"terms={len(matched_terms)}",
                    f"offset={source_offset}" if source_offset >= 0 else "",
                ],
                validation_required=True,
                report_grade_assessment=report_grade,
                commercial_grade_ready=False,
                caveats=[
                    "Cross-source candidate only; validate with app data, process timeline, and known-answer KakaoTalk corpus.",
                    "Memory strings may include volatile or stale data and are not proof of sent/received message state.",
                ],
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": report_grade["blockers"],
            "privacy_legal_warning": "KakaoTalk artifacts may contain private communications. Review only within authorized legal scope and avoid reporting raw content until validated.",
            "risk_flags": build_candidate_flags(source_family, candidate_kind, matched_terms),
            "risk_score": min(100, int(confidence * 100)),
            "raw_preview": candidate_value[:500],
        },
    )


def build_kakaotalk_windows_summary(
    root: Path, records: Sequence[ArtifactRecord], *, app_databases_truncated: bool = False
) -> ArtifactRecord | None:
    summary_artifact_types = {
        "kakaotalk-windows-source-candidate",
        "kakaotalk-windows-app-database",
        "kakaotalk-windows-crypto-material-candidate",
        "kakaotalk-windows-user-id-candidate",
    }
    candidates = [
        record
        for record in records
        if record.artifact_type in summary_artifact_types
    ]
    if not candidates:
        return None
    family_counts: dict[str, int] = {}
    kind_counts: dict[str, int] = {}
    source_files: set[str] = set()
    confidence_scores: list[float] = []
    for record in candidates:
        details = record.details
        source_family = str(details.get("source_family") or "")
        candidate_kind = str(details.get("candidate_kind") or details.get("database_role") or "")
        source_path = str(details.get("source_path") or record.path)
        if source_family:
            family_counts[source_family] = family_counts.get(source_family, 0) + 1
        if candidate_kind:
            kind_counts[candidate_kind] = kind_counts.get(candidate_kind, 0) + 1
        source_files.add(source_path)
        try:
            confidence_scores.append(float(details.get("parser_confidence") or 0.0))
        except (TypeError, ValueError):
            pass
    source_family_set = set(family_counts)
    correlation_strength = "strong" if len(source_family_set) >= 3 else "moderate" if len(source_family_set) == 2 else "single-source"
    return ArtifactRecord(
        provider=KakaoTalkWindowsProvider.name,
        artifact_type="kakaotalk-windows-correlation-summary",
        path=str(root.resolve()),
        supported=True,
        details={
            "parser": "kakaotalk-windows-correlation-summary",
            "parser_version": PARSER_VERSION,
            "coverage_status": "summarized",
            "reportability": "triage",
            "source_path": str(root.resolve()),
            "candidate_count": len(candidates),
            "app_database_count": sum(1 for record in candidates if record.artifact_type == "kakaotalk-windows-app-database"),
            "app_databases_truncated": app_databases_truncated,
            "app_database_limit": KAKAO_APP_DB_LIMIT,
            "crypto_material_candidate_count": sum(
                1 for record in candidates if record.artifact_type == "kakaotalk-windows-crypto-material-candidate"
            ),
            "user_id_candidate_count": sum(
                1 for record in candidates if record.artifact_type == "kakaotalk-windows-user-id-candidate"
            ),
            "source_family_counts": sorted_counts(family_counts),
            "candidate_kind_counts": sorted_counts(kind_counts),
            "source_files": sorted(source_files),
            "correlation_strength": correlation_strength,
            "average_confidence": round(sum(confidence_scores) / len(confidence_scores), 2) if confidence_scores else 0.0,
            "analysis_workflow": [
                "Inventory KakaoTalk application DB files first, preserving DB/WAL/SHM hashes and role classification.",
                "Use Windows.edb candidates to find indexed KakaoTalk paths/content hints.",
                "Use Registry candidates to confirm user profile, execution, MRU, install, or persistence-adjacent traces.",
                "Use memory candidates to find volatile KakaoTalk process/path/string hints.",
                "Validate all candidates against authorized KakaoTalk application data exports and known-answer fixtures before reporting chat content.",
            ],
            "validation_required": True,
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "kakaotalk-message-db-decryption-not-implemented",
                "kakaotalk-known-answer-corpus-validation-required",
                "cross-source-timeline-correlation-required",
            ],
            "privacy_legal_warning": "KakaoTalk cross-source analysis can expose private communications and account identifiers. Treat output as authorized triage evidence only until validated.",
        },
    )


def scan_binary_kakao_hits(
    path: Path,
    *,
    ranges: Sequence[tuple[int, int]] | None = None,
    limit: int,
) -> Iterable[dict[str, object]]:
    try:
        file_size = path.stat().st_size
    except OSError:
        return []
    scan_ranges = list(ranges or [(0, min(file_size, limit))])
    hits: list[dict[str, object]] = []
    seen: set[tuple[str, int]] = set()
    try:
        with path.open("rb") as handle:
            for start, end in scan_ranges:
                handle.seek(start)
                previous_tail = b""
                current_offset = start
                remaining = max(0, end - start)
                while remaining > 0 and len(hits) < KAKAO_CANDIDATE_LIMIT:
                    chunk = handle.read(min(KAKAO_CHUNK_SIZE, remaining))
                    if not chunk:
                        break
                    data = previous_tail + chunk
                    data_offset = current_offset - len(previous_tail)
                    current_offset += len(chunk)
                    remaining -= len(chunk)
                    # WHY: a match near the end of a chunk has its text cut off; the next chunk repeats these bytes.
                    scan_end = len(data) - KAKAO_CONTEXT_AFTER if remaining > 0 else len(data)
                    hits.extend(binary_hits_from_chunk(data, data_offset, seen, end=scan_end))
                    previous_tail = data[-KAKAO_OVERLAP:]
    except OSError:
        return []
    return hits[:KAKAO_CANDIDATE_LIMIT]


def classify_kakaotalk_db_role(path: Path) -> dict[str, str]:
    name = path.name.lower()
    parent = path.parent.name.lower()
    if name.startswith("chatlogs_"):
        return {"role": "chat-log", "subtype": "chatlogs"}
    if name == "chatlistinfo.edb":
        return {"role": "chat-list", "subtype": "chat-list-info"}
    if name in {"talkuserdb.edb", "talk_u~2.edb"}:
        return {"role": "talk-user", "subtype": "talk-user-db"}
    if name == "talk_user_prf.edb":
        return {"role": "user-profile", "subtype": "talk-user-profile"}
    if name in {"pvi_v2.edb", "profile.dat", "multiprofiledb.edb"}:
        return {"role": "profile-index", "subtype": name.rsplit(".", 1)[0]}
    if name == "talkmedia.edb":
        return {"role": "media-index", "subtype": "talk-media"}
    if name == "talkfile.edb":
        return {"role": "file-index", "subtype": "talk-file"}
    if name == "actionlogdb.edb":
        return {"role": "action-log", "subtype": "action-log"}
    if name in {"appstate.dat", "last_pc_login.dat", "login_list.dat"}:
        return {"role": "account-login-state", "subtype": name.rsplit(".", 1)[0]}
    if name in {"calendardb.edb", "chatfolder.edb", "tagpreset.edb"}:
        return {"role": "user-organization-state", "subtype": name.rsplit(".", 1)[0]}
    if name in {"mci_v2.edb", "fci_v2.edb", "mpi_v2.edb", "wpi_v2.edb"} or parent in {"contacts", "mci_v2", "fpi_v2"}:
        return {"role": "contact-or-profile-index", "subtype": name.rsplit(".", 1)[0]}
    if name in {"url_image_v2.edb", "cli_http_v2.edb", "chatlinkinfo.edb", "openlinklistinfo.edb", "img_v2.edb"}:
        return {"role": "link-url-media-index", "subtype": name.rsplit(".", 1)[0]}
    if name in {"bg_v2.edb", "emoticon.edb", "etm_v2.edb", "carouselposition.edb"} or parent.lower() in {"balloonfactory", "och", "x2.0"}:
        return {"role": "ui-media-cache", "subtype": name.rsplit(".", 1)[0]}
    if name in {"gfve_t_v2.edb", "oci_v2.edb", "ocii_v2.edb", "ocrfar.edb"}:
        return {"role": "chat-adjacent-index", "subtype": name.rsplit(".", 1)[0]}
    if name in {"labcf.dat", "mss.dat", "floatinglist.edb"}:
        return {"role": "client-settings-state", "subtype": name.rsplit(".", 1)[0]}
    if parent.lower() == "crashpad" or name in {"settings.dat", "throttle_store.dat"}:
        return {"role": "crashpad-state", "subtype": name.rsplit(".", 1)[0]}
    if name.endswith(".db"):
        return {"role": "sqlite-ui-or-cache", "subtype": name.rsplit(".", 1)[0]}
    return {"role": "kakaotalk-store", "subtype": name.rsplit(".", 1)[0]}


def inspect_sqlite_database(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as handle:
            header = handle.read(16)
    except OSError:
        header = b""
    sqlite_header = header.startswith(b"SQLite format 3")
    result: dict[str, object] = {
        "sqlite_header": sqlite_header,
        "open_status": "not-sqlite-header",
        "header_hex": header[:16].hex(),
        "table_names": [],
        "table_count": 0,
        "row_counts": [],
        "error": "",
    }
    if not sqlite_header:
        return result
    try:
        # Never open evidence in place: read a private snapshot copy (immutable working copy).
        provenance: dict[str, object] = {}
        with open_sqlite_snapshot(path.resolve(), provenance=provenance) as connection:
            rows = connection.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name").fetchall()
            table_names = [str(row[0]) for row in rows]
            result["table_names"] = table_names[:50]
            result["table_count"] = len(table_names)
            result["table_names_truncated"] = len(table_names) > 50
            result["row_counts"] = sqlite_row_counts(connection, table_names[:20])
            result["row_counts_truncated"] = len(table_names) > 20
            result["parsed_sha256"] = next(
                (str(row.get("sha256") or "") for row in provenance.get("files") or [] if row.get("copied")), ""
            )
            result["open_status"] = "opened-read-only"
            result["access_method"] = "sqlite-working-snapshot"
    except sqlite3.DatabaseError as exc:
        result["open_status"] = "sqlite-open-failed"
        result["error"] = str(exc)[:200]
    except OSError as exc:
        result["open_status"] = "sqlite-file-read-failed"
        result["error"] = str(exc)[:200]
    return result


def build_decryption_readiness(
    path: Path,
    role: Mapping[str, str],
    sqlite_meta: Mapping[str, object],
    size: int,
) -> dict[str, object]:
    encrypted_candidate = not bool(sqlite_meta.get("sqlite_header")) and path.suffix.lower() == ".edb"
    page_aligned = size > 0 and size % 4096 == 0
    return {
        "status": "plain-sqlite" if sqlite_meta.get("sqlite_header") else "encrypted-or-custom-store-validation-required",
        "legacy_research_model": "AES-128-CBC-4096-byte-pages",
        "encrypted_page_model_candidate": encrypted_candidate,
        "size_multiple_of_4096": page_aligned,
        "expected_success_indicator": "SQLite format 3 header after authorized decryption",
        "requires_deviceinfo_fields": list(KAKAO_DEVICEINFO_FIELDS),
        "requires_user_id": role.get("role") in {"chat-log", "chat-list", "talk-user", "profile-index", "user-profile"},
        "requires_authorized_key_material": encrypted_candidate,
        "hardcoded_application_key_included": False,
        "decrypt_attempted": False,
        "safe_next_step": "Preserve DB/WAL/SHM/copy files, correlate DeviceInfo and userId hints, then validate any authorized decoder against known-answer SQLite headers and row counts.",
    }


def extract_native_hive_deviceinfo_values(path: Path) -> dict[str, dict[str, object]]:
    try:
        blob = path.read_bytes()
    except OSError:
        return {}
    values: dict[str, dict[str, object]] = {}
    for field in KAKAO_DEVICEINFO_FIELDS:
        field_bytes = field.encode("ascii")
        start = 0
        while True:
            index = blob.find(field_bytes, start)
            if index < 0:
                break
            candidate = decode_vk_value_at_name_offset(blob, index)
            if candidate and str(candidate.get("name") or "").lower() == field:
                preview = registry_value_data_preview(blob, candidate)
                if preview:
                    values[field] = {
                        "value": preview,
                        "offset": int(candidate.get("cell_offset") or max(0, index - 24)),
                        "value_type": candidate.get("value_type", ""),
                        "value_size": candidate.get("value_data_size", 0),
                    }
                    break
            start = index + len(field_bytes)
    return values


def extract_native_hive_user_id_values(path: Path) -> dict[str, dict[str, object]]:
    try:
        blob = path.read_bytes()
    except OSError:
        return {}
    belongs = kakaotalk_hive_value_filter(blob)
    values: dict[str, dict[str, object]] = {}
    for field in KAKAO_USER_ID_FIELD_NAMES:
        candidates = [field.encode("ascii", errors="ignore")]
        if any(ch.isupper() for ch in field):
            candidates.append(field.lower().encode("ascii", errors="ignore"))
        for field_bytes in candidates:
            if not field_bytes:
                continue
            start = 0
            while True:
                index = blob.find(field_bytes, start)
                if index < 0:
                    break
                candidate = decode_vk_value_at_name_offset(blob, index)
                if candidate and str(candidate.get("name") or "").lower() == field.lower():
                    preview = registry_value_data_preview(blob, candidate)
                    normalized_preview = normalize_kakaotalk_user_id_value(preview)
                    if preview and looks_like_kakaotalk_user_id(normalized_preview) and belongs(candidate, field):
                        values[field] = {
                            "value": normalized_preview,
                            "offset": int(candidate.get("cell_offset") or max(0, index - 24)),
                            "value_type": candidate.get("value_type", ""),
                            "value_size": candidate.get("value_data_size", 0),
                        }
                        break
                start = index + len(field_bytes)
            if field in values:
                break
    return values


def decode_vk_value_at_name_offset(blob: bytes, name_offset: int) -> dict[str, object] | None:
    # In a vk cell, the value name starts 20 bytes after the "vk" signature and
    # the allocated cell size starts 4 bytes before the signature.
    signature_offset = name_offset - 20
    cell_offset = signature_offset - 4
    if cell_offset < 0 or blob[signature_offset : signature_offset + 2] != b"vk":
        return None
    cell_size_raw = int.from_bytes(blob[cell_offset:signature_offset], "little", signed=True)
    cell_size = abs(cell_size_raw)
    if cell_size <= 0 or cell_size > 4096:
        return None
    return parse_registry_vk_cell(blob, cell_offset, signature_offset, cell_size, cell_size_raw)


def sqlite_row_counts(connection: sqlite3.Connection, table_names: Sequence[str]) -> list[dict[str, object]]:
    counts: list[dict[str, object]] = []
    for table_name in table_names:
        if not re.fullmatch(r"[A-Za-z0-9_.$-]{1,128}", table_name):
            continue
        try:
            value = connection.execute(f'SELECT COUNT(*) FROM "{table_name}"').fetchone()
        except sqlite3.DatabaseError:
            continue
        counts.append({"table": table_name, "count": int(value[0]) if value else 0})
    return counts


def companion_files(path: Path) -> list[dict[str, object]]:
    companions: list[dict[str, object]] = []
    suffixes = [
        (f"{path.name}-wal", "wal"),
        (f"{path.name}-shm", "shm"),
        (f"{path.name}.copy0", "copy0"),
        (f"{path.name}.copy1", "copy1"),
        (f"{path.name}.copy2", "copy2"),
    ]
    for suffix, kind in suffixes:
        candidate = path.with_name(suffix)
        if not candidate.is_file():
            continue
        try:
            size = candidate.stat().st_size
        except OSError:
            size = 0
        companions.append(
            {
                "kind": kind,
                "path": str(candidate.resolve()),
                "size": size,
                "sha256": compute_hashes(candidate).get("sha256", ""),
            }
        )
    return companions


def profile_id_hint(path: Path) -> str:
    for part in reversed(path.parts):
        lowered = part.lower()
        if re.fullmatch(r"[a-f0-9]{32,64}", lowered):
            return part
    return ""


def app_database_confidence(
    role: Mapping[str, str],
    sqlite_meta: Mapping[str, object],
    companions: Sequence[Mapping[str, object]],
) -> float:
    score = 0.46
    if role.get("role") in {"chat-log", "chat-list", "talk-user", "action-log"}:
        score += 0.18
    if sqlite_meta.get("sqlite_header"):
        score += 0.08
    if companions:
        score += 0.06
    return round(min(score, 0.82), 2)


def build_app_db_flags(
    role: Mapping[str, str],
    sqlite_meta: Mapping[str, object],
    companions: Sequence[Mapping[str, object]],
) -> list[str]:
    flags = ["kakaotalk-windows-candidate", "kakaotalk-source:kakaotalk-app-db", f"kakaotalk-db-role:{role['role']}"]
    if role.get("role") in {"chat-log", "chat-list"}:
        flags.append("high-value-kakaotalk-artifact")
    if not sqlite_meta.get("sqlite_header"):
        flags.append("kakaotalk-custom-or-encrypted-db")
    if companions:
        flags.append("kakaotalk-db-companion-files-present")
    return sorted(set(flags))


def app_database_risk(
    role: Mapping[str, str],
    sqlite_meta: Mapping[str, object],
    companions: Sequence[Mapping[str, object]],
) -> int:
    score = 25
    if role.get("role") in {"chat-log", "chat-list"}:
        score += 35
    if not sqlite_meta.get("sqlite_header"):
        score += 10
    if companions:
        score += 10
    return min(score, 100)


def binary_hits_from_chunk(
    data: bytes, data_offset: int, seen: set[tuple[str, int]], *, end: int | None = None
) -> list[dict[str, object]]:
    """Hits that start before ``end`` (a later hit is found again, with its full text, in the next chunk)."""
    end = len(data) if end is None else end
    hits: list[dict[str, object]] = []
    for term in KAKAO_TERMS:
        utf16_needles = {
            term.encode("utf-16le"),
            term.replace("kakao", "Kakao").replace("talk", "Talk").encode("utf-16le"),
            term.replace("kakaotalk", "KakaoTalk").encode("utf-16le"),
        }
        encoded_terms = [("ascii", term.encode("ascii", errors="ignore"))]
        encoded_terms.extend(("utf-16le", needle) for needle in sorted(utf16_needles))
        for encoding, needle in encoded_terms:
            if not needle:
                continue
            start = 0
            lowered = data.lower() if encoding == "ascii" else data
            search_needle = needle.lower() if encoding == "ascii" else needle
            while True:
                index = lowered.find(search_needle, start)
                if index < 0 or index >= end:
                    break
                offset = data_offset + index
                context = decode_binary_context(data, index, encoding)
                key = (term, offset)
                if key not in seen:
                    seen.add(key)
                    hits.append(
                        {
                            "matched_term": term,
                            "offset": offset,
                            "encoding": encoding,
                            "value": context,
                        }
                    )
                start = index + max(1, len(search_needle))
                if len(hits) >= KAKAO_CANDIDATE_LIMIT:
                    return hits
    return hits


def decode_binary_context(data: bytes, index: int, encoding: str) -> str:
    if encoding == "utf-16le":
        # WHY: a string in a memory dump may start at an odd offset; the window keeps the match's own alignment.
        start = index - min(index, 160) // 2 * 2
        end = index + min(len(data) - index, 400) // 2 * 2
        text = data[start:end].decode("utf-16le", errors="ignore")
    else:
        start = max(0, index - 120)
        end = min(len(data), index + 300)
        text, _encoding = decode_ansi_registry_text(data[start:end].replace(b"\x00", b" "))
    return " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())[:1000]


def read_registry_export_lines(path: Path) -> list[str]:
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    # WHY: regedit's version 5 format is UTF-16 with a BOM, but REGEDIT4 exports use the ANSI code page
    # (cp949 on Korean Windows).
    encodings = ("utf-16",) if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else ("utf-8-sig", "cp949")
    for encoding in encodings:
        try:
            return raw.decode(encoding).splitlines()
        except UnicodeDecodeError:
            continue
    return raw.decode(encodings[-1], errors="replace").splitlines()


def extract_deviceinfo_values(lines: Sequence[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    in_deviceinfo = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            in_deviceinfo = stripped.lower().endswith(r"\software\kakao\kakaotalk\deviceinfo]") or (
                r"\software\kakao\kakaotalk\deviceinfo" in stripped.lower()
            )
            continue
        if not in_deviceinfo:
            continue
        match = re.match(r'"(?P<name>[^"]+)"=(?:"(?P<string>.*)"|(?P<raw>.+))$', stripped)
        if not match:
            continue
        name = match.group("name").lower()
        if name not in KAKAO_DEVICEINFO_FIELDS:
            continue
        value = match.group("string") if match.group("string") is not None else match.group("raw") or ""
        values[name] = value
    return values


def extract_user_id_values_from_reg_export(lines: Sequence[str]) -> dict[str, dict[str, object]]:
    values: dict[str, dict[str, object]] = {}
    in_kakaotalk = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            lowered = stripped.lower()
            in_kakaotalk = r"\software\kakao\kakaotalk" in lowered
            continue
        if not in_kakaotalk:
            continue
        match = re.match(r'"(?P<name>[^"]+)"=(?:"(?P<string>.*)"|(?P<raw>.+))$', stripped)
        if not match:
            continue
        name = match.group("name")
        normalized_name = canonical_user_id_field_name(name)
        if not normalized_name:
            continue
        value = normalize_kakaotalk_user_id_value(
            match.group("string") if match.group("string") is not None else match.group("raw") or ""
        )
        if not looks_like_kakaotalk_user_id(value):
            continue
        values[normalized_name] = {
            "value": value,
            "offset": -1,
            "value_type": "REG_EXPORT",
            "value_size": len(value),
            "line_number": index + 1,
        }
    return values


def canonical_user_id_field_name(name: str) -> str:
    lowered = name.lower()
    for field in KAKAO_USER_ID_FIELD_NAMES:
        if lowered == field.lower():
            return field
    return ""


def looks_like_kakaotalk_user_id(value: str) -> bool:
    stripped = value.strip().strip('"')
    if not stripped or len(stripped) > 160:
        return False
    if stripped.lower().startswith("hex:"):
        return False
    if re.fullmatch(r"[0-9]{3,20}", stripped):
        return True
    if re.fullmatch(r"[A-Za-z0-9+/=_-]{8,128}", stripped):
        return True
    if re.fullmatch(r"[A-Za-z0-9+/=_.:-]{8,160}", stripped):
        return True
    if re.fullmatch(r"[0-9a-fA-F-]{32,36}", stripped):
        return True
    return False


def normalize_kakaotalk_user_id_value(value: str) -> str:
    stripped = value.strip().strip('"')
    allowed = re.findall(r"[A-Za-z0-9+/=_.:-]+", stripped)
    if not allowed:
        return stripped
    return max(allowed, key=len)


def classify_user_id_shape(value: str) -> str:
    stripped = value.strip().strip('"')
    if re.fullmatch(r"[0-9]{3,20}", stripped):
        return "numeric-id"
    if re.fullmatch(r"[0-9a-fA-F-]{32,36}", stripped):
        return "uuid-like"
    if re.fullmatch(r"[A-Za-z0-9+/=_-]{8,128}", stripped):
        return "opaque-token"
    if re.fullmatch(r"[A-Za-z0-9+/=_.:-]{8,160}", stripped):
        return "structured-token"
    return "unknown"


def matched_kakao_terms(value: str) -> list[str]:
    lowered = value.lower()
    return [term for term in KAKAO_TERMS if term in lowered]


def classify_candidate(value: str) -> str:
    lowered = value.lower()
    if WINDOWS_PATH_RE.search(value):
        return "path"
    if URL_RE.search(value):
        return "url"
    if "kakaotalk.exe" in lowered or "kakaotalk" in lowered and ".exe" in lowered:
        return "process"
    if any(term in lowered for term in ("chatlog", "chatlogs", "talk_user", "talkuser")):
        return "chat-store"
    return "text"


def candidate_confidence(
    source_family: str,
    candidate_kind: str,
    candidate_value: str,
    matched_terms: Sequence[str],
    metadata: Mapping[str, object],
) -> float:
    score = 0.34
    if source_family in {"windows-edb", "registry", "memory-dump"}:
        score += 0.08
    if candidate_kind in {"path", "process", "chat-store"}:
        score += 0.14
    if any(term in matched_terms for term in KAKAO_HIGH_VALUE_TERMS):
        score += 0.14
    if extract_paths(candidate_value):
        score += 0.08
    if metadata.get("page_sha256") or metadata.get("line_number") or metadata.get("encoding"):
        score += 0.04
    return round(min(score, 0.82), 2)


def build_candidate_flags(source_family: str, candidate_kind: str, matched_terms: Sequence[str]) -> list[str]:
    flags = ["kakaotalk-windows-candidate", f"kakaotalk-source:{source_family}", f"kakaotalk-kind:{candidate_kind}"]
    if source_family == "memory-dump":
        flags.append("volatile-memory-kakaotalk-string")
    if candidate_kind == "chat-store" or any(term in KAKAO_HIGH_VALUE_TERMS for term in matched_terms):
        flags.append("high-value-kakaotalk-artifact")
    return sorted(set(flags))


def extract_paths(value: str) -> list[str]:
    return list(dict.fromkeys(match.group(0).rstrip(".,);]") for match in WINDOWS_PATH_RE.finditer(value)))[:10]


def extract_urls(value: str) -> list[str]:
    return list(dict.fromkeys(match.group(0).rstrip(".,);]") for match in URL_RE.finditer(value)))[:10]


def normalize_candidate_value(value: str) -> str:
    return " ".join(value.lower().split())[:500]


def sorted_counts(counts: Mapping[str, int]) -> list[dict[str, object]]:
    return [{"value": value, "count": count} for value, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


HIVE_BASE_BLOCK_SIZE = 0x1000
HIVE_BIG_DATA_SEGMENT = 16344
REGISTRY_VALUE_TYPE_NAMES = {
    0: "REG_NONE",
    1: "REG_SZ",
    2: "REG_EXPAND_SZ",
    3: "REG_BINARY",
    4: "REG_DWORD",
    5: "REG_DWORD_BIG_ENDIAN",
    6: "REG_LINK",
    7: "REG_MULTI_SZ",
    8: "REG_RESOURCE_LIST",
    9: "REG_FULL_RESOURCE_DESCRIPTOR",
    10: "REG_RESOURCE_REQUIREMENTS_LIST",
    11: "REG_QWORD",
}
REGISTRY_TEXT_VALUE_TYPES = {1, 2, 6, 7}
REGISTRY_DECODED_STRING_LIMIT = 50
UTF16_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00|[\x00-\xff][\xac-\xd7]|[\x00-\xff]\x30){3,}")
ANSI_RUN_RE = re.compile(rb"[\x20-\x7e\x81-\xfe]{4,}")
KAKAO_REGISTRY_TRACE_LABEL = "레지스트리 문자열 흔적(카카오톡 대화 내용 아님)"


class RegistryHiveError(ValueError):
    pass


def filetime_to_utc_iso(value: int) -> str:
    if not value:
        return ""
    try:
        moment = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=value // 10)
    except OverflowError:
        return ""
    return moment.isoformat() if 1970 <= moment.year <= 2200 else ""


def decode_ansi_registry_text(raw: bytes) -> tuple[str, str]:
    """ANSI registry/binary text: UTF-8 first, then the Korean ANSI code page (cp949)."""
    raw = raw.split(b"\x00", 1)[0]
    for encoding in ("utf-8", "cp949"):
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError:
            continue
    return raw.decode("cp949", errors="replace"), "cp949-lossy"


def iter_hive_cells(blob: bytes) -> Iterable[tuple[int, bool, bytes]]:
    """Yield ``(relative_offset, allocated, cell_payload)`` for every cell in every hbin."""
    offset = HIVE_BASE_BLOCK_SIZE
    while offset + 0x20 <= len(blob):
        if blob[offset : offset + 4] != b"hbin":
            break
        hbin_size = int.from_bytes(blob[offset + 8 : offset + 12], "little")
        if hbin_size < 0x1000 or hbin_size % 0x1000 or offset + hbin_size > len(blob):
            break
        cell = offset + 0x20
        end = offset + hbin_size
        while cell + 4 <= end:
            raw_size = int.from_bytes(blob[cell : cell + 4], "little", signed=True)
            size = abs(raw_size)
            if size < 8 or cell + size > end or size % 8:
                break
            yield cell - HIVE_BASE_BLOCK_SIZE, raw_size < 0, blob[cell + 4 : cell + size]
            cell += size
        offset = end


def hive_cell_payload(blob: bytes, relative_offset: int) -> bytes:
    absolute = HIVE_BASE_BLOCK_SIZE + relative_offset
    if relative_offset < 0 or absolute + 4 > len(blob):
        return b""
    size = abs(int.from_bytes(blob[absolute : absolute + 4], "little", signed=True))
    if size < 8 or absolute + size > len(blob):
        return b""
    return blob[absolute + 4 : absolute + size]


def read_hive_value_data(blob: bytes, data_size_raw: int, data_offset: int) -> bytes:
    if data_size_raw & 0x80000000:
        size = data_size_raw & 0x7FFFFFFF
        return data_offset.to_bytes(4, "little")[: min(size, 4)]
    size = data_size_raw
    if size <= 0:
        return b""
    payload = hive_cell_payload(blob, data_offset)
    if payload[:2] == b"db" and size > HIVE_BIG_DATA_SEGMENT:
        segment_count = int.from_bytes(payload[2:4], "little")
        segment_list = hive_cell_payload(blob, int.from_bytes(payload[4:8], "little"))
        chunks: list[bytes] = []
        for index in range(segment_count):
            pointer = segment_list[index * 4 : index * 4 + 4]
            if len(pointer) < 4:
                break
            chunks.append(hive_cell_payload(blob, int.from_bytes(pointer, "little"))[:HIVE_BIG_DATA_SEGMENT])
        return b"".join(chunks)[:size]
    return payload[:size]


def parse_hive_nk(payload: bytes) -> dict[str, object] | None:
    if len(payload) < 0x4C or payload[:2] != b"nk":
        return None
    flags = int.from_bytes(payload[2:4], "little")
    name_length = int.from_bytes(payload[0x48:0x4A], "little")
    raw_name = payload[0x4C : 0x4C + name_length]
    # KEY_COMP_NAME (0x20): name stored as Latin-1/ASCII bytes, otherwise UTF-16LE.
    name = raw_name.decode("latin-1") if flags & 0x20 else raw_name.decode("utf-16le", errors="replace")
    return {
        "flags": flags,
        "name": name,
        "last_written": int.from_bytes(payload[4:12], "little"),
        "parent": int.from_bytes(payload[0x10:0x14], "little"),
        "value_count": int.from_bytes(payload[0x24:0x28], "little"),
        "value_list": int.from_bytes(payload[0x28:0x2C], "little"),
    }


def parse_hive_vk(blob: bytes, payload: bytes) -> dict[str, object] | None:
    if len(payload) < 0x14 or payload[:2] != b"vk":
        return None
    name_length = int.from_bytes(payload[2:4], "little")
    data_size_raw = int.from_bytes(payload[4:8], "little")
    data_offset = int.from_bytes(payload[8:12], "little")
    value_type = int.from_bytes(payload[12:16], "little")
    flags = int.from_bytes(payload[16:18], "little")
    raw_name = payload[0x14 : 0x14 + name_length]
    name = raw_name.decode("latin-1") if flags & 0x1 else raw_name.decode("utf-16le", errors="replace")
    return {
        "name": name,
        "value_type": value_type,
        "value_type_name": REGISTRY_VALUE_TYPE_NAMES.get(value_type, f"0x{value_type:x}"),
        "data_size": data_size_raw & 0x7FFFFFFF,
        "data": read_hive_value_data(blob, data_size_raw, data_offset),
    }


# Hangul-ASCII-Hangul interleaving ("똕W7똕W7") is FAT/FILETIME bytes read as text.
BINARY_TEXT_INTERLEAVE_RE = re.compile(r"[가-힣][A-Za-z0-9#%()$+,]{1,2}[가-힣]")
BINARY_TEXT_RUN_RE = re.compile(r"[A-Za-z0-9]{3,}|[가-힣]{2,}")


def is_plausible_binary_value_text(text: str) -> bool:
    """Text carved from a binary registry value: reject byte noise decoded as cp949/UTF-16.

    Rejects control characters, CJK ideographs / private-use characters (cp949 Hanja and
    UTF-16 noise), Hangul-ASCII interleaving, and strings without one real run (3+ Latin
    letters/digits or 2+ Hangul syllables).
    """
    if not text or not all(ch.isprintable() for ch in text):
        return False
    for ch in text:
        code = ord(ch)
        if 0x3400 <= code <= 0x9FFF or 0xE000 <= code <= 0xFAFF or code >= 0xFFF0:
            return False
    if BINARY_TEXT_INTERLEAVE_RE.search(text):
        return False
    return bool(BINARY_TEXT_RUN_RE.search(text))


def decode_registry_value_strings(value_type: int, data: bytes) -> list[tuple[str, str]]:
    """Strings carried by one registry value, decoded inside that value's own data boundary."""
    strings: list[tuple[str, str]] = []
    if value_type in REGISTRY_TEXT_VALUE_TYPES and len(data) >= 2 and len(data) % 2 == 0 and b"\x00" in data:
        for part in data.decode("utf-16le", errors="replace").split("\x00"):
            cleaned = part.strip()
            if cleaned:
                strings.append((cleaned, "utf-16le"))
        if strings:
            return strings
    if value_type in REGISTRY_TEXT_VALUE_TYPES and data and b"\x00\x00" not in data:
        text, encoding = decode_ansi_registry_text(data)
        if text.strip():
            return [(text.strip(), encoding)]
    if value_type in {4, 5, 11}:
        return []
    found: list[tuple[int, str, str]] = []
    ansi_spans: list[tuple[int, int]] = []
    for match in ANSI_RUN_RE.finditer(data):
        text, encoding = decode_ansi_registry_text(match.group(0))
        text = text.strip()
        if len(text) >= 4 and "�" not in text and is_plausible_binary_value_text(text):
            found.append((match.start(), text, encoding))
            if not text.isascii():
                ansi_spans.append((match.start(), match.end()))
    for match in UTF16_RUN_RE.finditer(data):
        if b"\0" not in match.group(0):
            # NUL-free "UTF-16" runs are ANSI/cp949 bytes paired up by accident.
            continue
        text = match.group(0).decode("utf-16le", errors="ignore").strip()
        if not text.isascii() and any(start < match.end() and match.start() < end for start, end in ansi_spans):
            # The same bytes already decode as clean Korean ANSI text.
            continue
        hangul = sum(1 for ch in text if "가" <= ch <= "힣")
        # A lone Hangul syllable inside Latin noise is almost always binary data, not text.
        if hangul == 1 and len(text) > 1:
            continue
        if len(text) >= 3 and is_plausible_binary_value_text(text):
            found.append((match.start(), text, "utf-16le"))
    seen: set[str] = set()
    for _offset, text, encoding in sorted(found, key=lambda item: item[0]):
        if text not in seen:
            seen.add(text)
            strings.append((text, encoding))
    return strings


def walk_registry_hive_values(blob: bytes) -> dict[str, object]:
    if blob[:4] != b"regf" or len(blob) < HIVE_BASE_BLOCK_SIZE + 0x20:
        raise RegistryHiveError("not a regf hive")
    keys: dict[int, dict[str, object]] = {}
    value_cells: dict[int, tuple[bool, bytes]] = {}
    cell_count = 0
    for relative, allocated, payload in iter_hive_cells(blob):
        cell_count += 1
        signature = payload[:2]
        if signature == b"nk":
            parsed = parse_hive_nk(payload)
            if parsed is not None:
                parsed["allocated"] = allocated
                keys[relative] = parsed
        elif signature == b"vk":
            value_cells[relative] = (allocated, payload)
    if not keys:
        raise RegistryHiveError("no key cells")
    owner: dict[int, int] = {}
    for key_offset, key in keys.items():
        count = int(key["value_count"])
        if not count or count > 100_000:
            continue
        listing = hive_cell_payload(blob, int(key["value_list"]))
        for index in range(min(count, len(listing) // 4)):
            owner.setdefault(int.from_bytes(listing[index * 4 : index * 4 + 4], "little"), key_offset)
    path_cache: dict[int, str] = {}

    def key_path(offset: int) -> str:
        if offset in path_cache:
            return path_cache[offset]
        parts: list[str] = []
        current = offset
        visited: set[int] = set()
        while current in keys and current not in visited:
            visited.add(current)
            key = keys[current]
            if int(key["flags"]) & 0x4:  # KEY_HIVE_ENTRY: the root key name is not part of the path
                break
            parts.append(str(key["name"]))
            current = int(key["parent"])
        path_cache[offset] = "\\".join(reversed(parts))
        return path_cache[offset]

    values: list[dict[str, object]] = []
    for relative, (allocated, payload) in value_cells.items():
        parsed = parse_hive_vk(blob, payload)
        if parsed is None:
            continue
        key_offset = owner.get(relative)
        key = keys.get(key_offset) if key_offset is not None else None
        parsed.update(
            {
                "cell_offset": relative + HIVE_BASE_BLOCK_SIZE,
                "cell_allocated": allocated,
                "key_path": key_path(key_offset) if key_offset is not None else "",
                "key_last_written": filetime_to_utc_iso(int(key["last_written"])) if key else "",
            }
        )
        values.append(parsed)
    key_rows = [
        {
            "cell_offset": offset + HIVE_BASE_BLOCK_SIZE,
            "cell_allocated": bool(key["allocated"]),
            "name": key["name"],
            "key_path": key_path(offset),
            "key_last_written": filetime_to_utc_iso(int(key["last_written"])),
            "value_count": int(key["value_count"]),
        }
        for offset, key in keys.items()
    ]
    return {"keys": key_rows, "values": values, "cell_count": cell_count}


def collect_native_hive_kakao_traces(
    path: Path, source_hashes: Mapping[str, str], *, content_path: Path | None = None
) -> list[ArtifactRecord] | None:
    """KakaoTalk traces from a native hive, one row per registry key/value (cell boundaries respected)."""
    try:
        blob = (content_path or path).read_bytes()
        walked = walk_registry_hive_values(blob)
    except (OSError, RegistryHiveError):
        return None
    records: list[ArtifactRecord] = []
    seen: set[tuple[str, str, str]] = set()
    distinct_paths: set[str] = set()
    for key in sorted(walked["keys"], key=lambda item: int(item["cell_offset"])):
        matched = matched_kakao_terms(str(key["name"]))
        if not matched and str(key["key_path"]).lower().endswith(KAKAO_DEVICEINFO_KEY_SUFFIX):
            # Software\Kakao\KakaoTalk\DeviceInfo (hdd_model/hdd_serial/sys_uuid): the leaf alone
            # is generic, so it is matched through its KakaoTalk parent.
            matched = [KAKAO_DEVICEINFO_KEY_SUFFIX]
        if not matched:
            continue
        dedupe = ("key", str(key["key_path"]).lower(), "")
        if dedupe in seen:
            continue
        seen.add(dedupe)
        records.append(
            build_kakao_candidate_record(
                path,
                source_hashes,
                source_family="registry",
                source_subtype="native-hive-key",
                source_index=len(records),
                candidate_kind="registry-key",
                candidate_value=str(key["key_path"]),
                matched_terms=matched,
                source_offset=int(key["cell_offset"]),
                metadata={
                    "registry_key_path": key["key_path"],
                    "registry_key_last_written": key["key_last_written"],
                    "registry_value_count": key["value_count"],
                    "cell_allocated": key["cell_allocated"],
                    "scan_status": "native-hive-cell-walk",
                    "evidence_nature": "registry-string-trace",
                    "display_label": KAKAO_REGISTRY_TRACE_LABEL,
                },
            )
        )
    for value in sorted(walked["values"], key=lambda item: int(item["cell_offset"])):
        strings = decode_registry_value_strings(int(value["value_type"]), bytes(value["data"]))
        value_name = str(value["name"])
        matched_strings = [(text, encoding) for text, encoding in strings if matched_kakao_terms(text)]
        name_terms = matched_kakao_terms(value_name)
        if not matched_strings and not name_terms:
            continue
        candidate_value = value_name if name_terms else matched_strings[0][0]
        if name_terms and matched_strings:
            candidate_value = f"{value_name} = {matched_strings[0][0]}"
        elif name_terms and strings:
            candidate_value = f"{value_name} = {strings[0][0]}"
        dedupe = (str(value["key_path"]).lower(), value_name.lower(), normalize_candidate_value(candidate_value))
        if dedupe in seen:
            continue
        seen.add(dedupe)
        terms = sorted(set(name_terms).union(*(matched_kakao_terms(text) for text, _encoding in matched_strings)))
        value_paths = sorted({path_value for text, _encoding in strings for path_value in extract_paths(text)})
        distinct_paths.update(value_paths)
        records.append(
            build_kakao_candidate_record(
                path,
                source_hashes,
                source_family="registry",
                source_subtype="native-hive-value",
                source_index=len(records),
                candidate_kind=classify_candidate(candidate_value),
                candidate_value=candidate_value,
                matched_terms=terms,
                source_offset=int(value["cell_offset"]),
                metadata={
                    "registry_key_path": value["key_path"],
                    "registry_key_last_written": value["key_last_written"],
                    "registry_value_name": value_name,
                    "registry_value_type": value["value_type_name"],
                    "registry_value_size": value["data_size"],
                    "cell_allocated": value["cell_allocated"],
                    "decoded_strings": [text for text, _encoding in strings[:REGISTRY_DECODED_STRING_LIMIT]],
                    "decoded_string_encodings": sorted({encoding for _text, encoding in strings}),
                    "decoded_string_count": len(strings),
                    "decoded_strings_truncated": len(strings) > REGISTRY_DECODED_STRING_LIMIT,
                    "value_path_candidates": value_paths,
                    "scan_status": "native-hive-cell-walk",
                    "evidence_nature": "registry-string-trace",
                    "display_label": KAKAO_REGISTRY_TRACE_LABEL,
                },
            )
        )
    for record in records:
        record.details["registry_trace_total"] = len(records)
        record.details["registry_distinct_path_count"] = len(distinct_paths)
        record.details["candidates_truncated"] = False
    return records


def file_version(path: Path) -> tuple[int, ...]:
    info = path.stat()
    identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
    # WHY: On POSIX the st_ctime timestamp moves with every change; on Windows it is the creation time.
    return identity if os.name == "nt" else (*identity, info.st_ctime_ns)


class SourceContent(NamedTuple):
    """Where to read a source's bytes and the digests of exactly those bytes."""

    path: Path
    hashes: Mapping[str, str]


def source_content(path: Path) -> SourceContent:
    return SourceContent(path, compute_hashes(path))


def source_rows(
    provider: str, path: Path, *collectors: Callable[[Path, SourceContent], Iterable[ArtifactRecord]]
) -> list[ArtifactRecord]:
    """Rows of ``collectors`` for one source, all parsed from the bytes whose digest they cite."""
    try:
        if path.stat().st_size <= SOURCE_COPY_LIMIT:
            try:
                with hashed_snapshot(path, memory_limit=0) as snapshot:
                    content = SourceContent(snapshot.local_path(), snapshot.hashes)
                    return [record for collect in collectors for record in collect(path, content)]
            except SnapshotScratchError:
                # WHY: without scratch space outside the evidence the file is read in place and watched for changes.
                pass
        return unchanged_source_rows(
            provider, path, lambda: [record for collect in collectors for record in collect(path, source_content(path))]
        )
    except collection_index.ChangedDuringCollectionError:
        return [changed_source_record(provider, path)]
    except OSError as exc:
        return [unreadable_source_record(provider, path, exc)]


def unchanged_source_rows(provider: str, path: Path, collect: Callable[[], list[ArtifactRecord]]) -> list[ArtifactRecord]:
    """Rows of ``collect``, or a refusal row when the file is unreadable or changes while it is hashed and parsed."""
    # WHY: Windows.edb and memory dumps can be many gigabytes, too much for a private copy; a changed file version
    # says that the recorded digest may not be of the bytes parsed.
    try:
        version = file_version(path)
        rows = collect()
        if file_version(path) != version:
            raise collection_index.ChangedDuringCollectionError(path)
    except collection_index.ChangedDuringCollectionError:
        return [changed_source_record(provider, path)]
    except OSError as exc:
        return [unreadable_source_record(provider, path, exc)]
    return rows


def kakaotalk_hive_value_filter(blob: bytes) -> Callable[[Mapping[str, object], str], bool]:
    """Test whether a decoded value cell of ``blob`` belongs to KakaoTalk (the hive is walked on first use)."""

    @functools.cache
    def key_paths() -> Mapping[int, str] | None:
        try:
            return {int(value["cell_offset"]): str(value["key_path"]) for value in walk_registry_hive_values(blob)["values"]}
        except RegistryHiveError:
            return None

    def belongs(candidate: Mapping[str, object], name: str) -> bool:
        # WHY: userid, uuid and login_id are value names of many programs; the owning key is the evidence of whose
        # account it is. A deleted value has lost its key, and only talk_user_id still names KakaoTalk by itself.
        paths = key_paths()
        if paths is None:
            return True
        key_path = paths.get(int(candidate.get("cell_offset") or -1), "").lower()
        return "\\kakao\\kakaotalk" in f"\\{key_path}" or (not key_path and name == "talk_user_id")

    return belongs


def is_unchanged(path: Path, version: tuple[int, ...]) -> bool:
    try:
        return file_version(path) == version
    except OSError:
        return False
