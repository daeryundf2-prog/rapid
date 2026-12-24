"""Document metadata rows and Office lock-owner files."""

from __future__ import annotations

import io
import struct
from collections.abc import Iterable, Mapping
from pathlib import Path

from ...core.models import ArtifactRecord
from .._shared import hashed_source_or_refusal, read_prefix
from .._walk import sorted_evidence_files
from .compound_file import CFB_MAGIC
from .constants import (
    DOCUMENT_METADATA_SUFFIXES,
    LARGE_FILE_HASH_DEFER_BYTES,
    OFFICE_LOCK_SUFFIXES,
    PARSER_VERSION,
    PROVIDER_NAME,
)
from .ole import ole_document_profile
from .pdf import pdf_document_profile
from .values import (
    decode_ansi_text,
    safe_source_hashes,
    safe_stat,
    unhashed_source_hashes,
)
from .zip_document import zip_document_profile

DOCUMENT_CONTENT_KEYS = (
    "incremental_update_count",
    "tracked_change_authors",
    "comment_authors",
    "ole_object_count",
    "dde_present",
    "content_parts_not_read",
)


def collect_document_metadata_risk(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        suffix = path.suffix.lower()
        if path.name.startswith("~$") and suffix in OFFICE_LOCK_SUFFIXES:
            lock_record = document_lock_owner_record(path)
            if lock_record is not None:
                yield lock_record
                continue
        if suffix not in DOCUMENT_METADATA_SUFFIXES:
            continue
        # WHY: the metadata and the digest must come from the same bytes, up to the size that is hashed at all.
        size = int(safe_stat(path).get("size", 0) or 0)
        if size <= LARGE_FILE_HASH_DEFER_BYTES:
            source = hashed_source_or_refusal(PROVIDER_NAME, path)
            if isinstance(source, ArtifactRecord):
                yield source
                continue
            profile, source_hashes = document_metadata_profile(path, source.read()), source.hashes
        else:
            profile, source_hashes = document_metadata_profile(path), unhashed_source_hashes(path, size)
        if profile.get("analysis_status") in {"not-a-zip-document", "unrecognized-document-container"}:
            continue
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="document-metadata-risk",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "document-metadata-risk",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "document_family": profile.get("document_family", ""),
                "container_format": profile.get("container_format", ""),
                **document_top_level_fields(profile),
                **{key: profile[key] for key in DOCUMENT_CONTENT_KEYS if key in profile},
                "metadata_profile": profile,
                "author_candidates": profile.get("author_candidates", []),
                "timestamp_candidates": profile.get("timestamp_candidates", {}),
                "macro_profile": profile.get("macro_profile", {}),
                "external_reference_candidates": profile.get("external_reference_candidates", []),
                "coverage_status": "document-metadata-and-risk-profile",
                "validation_required": bool(profile.get("risk_flags")),
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "office-version-metadata-fixture-required",
                    "macro-static-analysis-not-complete",
                    "trusted-document-parser-diff-required",
                ],
                "risk_flags": profile.get("risk_flags", []),
            },
        )


def document_metadata_profile(path: Path, data: bytes | None = None) -> dict[str, object]:
    """Metadata of the document at ``path``, read from ``data`` when its bytes are already in memory."""
    suffix = path.suffix.lower()
    head = read_prefix(path, 1024) if data is None else data[:1024]
    if head.startswith(CFB_MAGIC):
        return ole_document_profile(path, suffix, data)
    if b"%PDF-" in head:
        return pdf_document_profile(path, data)
    if head.startswith(b"PK"):
        return zip_document_profile(path if data is None else io.BytesIO(data), suffix)
    if head.startswith(b"HWP Document File V3"):
        return {
            "profile_version": "document-metadata-risk-profile-v2",
            "analysis_status": "parsed-header-only",
            "document_family": "hwp",
            "container_format": "hwp3-binary",
            "hwp_file_header": {"status": "hwp3", "version": head[19:23].decode("ascii", errors="replace")},
            "normalized_metadata": {},
            "encryption": {"encrypted": False, "encryption_check": "not-implemented-for-hwp3"},
            "risk_flags": ["document-metadata-profile"],
            "validation_guidance": "HWP 3.0 형식은 헤더만 확인했습니다. 메타데이터는 한컴오피스로 확인하세요.",
        }
    if suffix == ".pdf":
        return {"analysis_status": "unrecognized-document-container", "document_family": "pdf"}
    return {"analysis_status": "not-a-zip-document", "document_family": suffix.lstrip(".")}


DOCUMENT_TOP_LEVEL_KEYS = (
    "title",
    "subject",
    "author",
    "last_modified_by",
    "keywords",
    "comments",
    "category",
    "company",
    "manager",
    "template",
    "revision",
    "created_at",
    "modified_at",
    "last_printed_at",
    "total_edit_time_seconds",
    "total_edit_time",
    "application",
    "application_version",
    "page_count",
    "word_count",
    "timestamps_without_zone",
)


def document_top_level_fields(profile: Mapping[str, object]) -> dict[str, object]:
    metadata = profile.get("normalized_metadata")
    fields: dict[str, object] = {}
    if isinstance(metadata, Mapping):
        for key in DOCUMENT_TOP_LEVEL_KEYS:
            value = metadata.get(key)
            if value not in (None, "", []):
                fields[key] = value
    encryption = profile.get("encryption")
    encrypted = bool(isinstance(encryption, Mapping) and encryption.get("encrypted"))
    fields["encrypted"] = encrypted
    if encrypted and isinstance(encryption, Mapping):
        fields["encryption_reason"] = str(encryption.get("encryption_reason") or "")
        fields["encryption_note"] = "암호화된 문서입니다. 본문·일부 메타데이터는 복호화 없이 확인할 수 없습니다."
    return fields


def document_lock_owner_record(path: Path) -> ArtifactRecord | None:
    data = read_prefix(path, 4096)
    owner = parse_office_lock_owner(data)
    if not owner:
        return None
    stat_result = safe_stat(path)
    target_name = path.name[2:]
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="document-lock-owner",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "office-owner-lock-file",
            "parser_version": PARSER_VERSION,
            "source_path": str(path.resolve()),
            "source_hashes": safe_source_hashes(path),
            "source_size": stat_result.get("size", 0),
            "source_file_mtime": stat_result.get("modified_at", ""),
            "lock_format": owner["lock_format"],
            "lock_owner": owner.get("lock_owner", ""),
            "lock_owner_host": owner.get("lock_owner_host", ""),
            "lock_owner_ansi": owner.get("lock_owner_ansi", ""),
            "locked_document_name_hint": target_name,
            "display_label": "문서 잠금 파일(편집 중이던 사용자)",
            "interpretation": (
                "Office/한컴 소유자 잠금 파일(~$)은 문서를 열어 둔 사용자 이름을 기록합니다. 비정상 종료 등으로 남은 "
                "파일이며, 대상 문서 이름은 앞 두 글자가 잘린 형태일 수 있습니다."
            ),
            "coverage_status": "owner-lock-file-parsed",
            "validation_required": True,
            "commercial_grade_ready": False,
            "risk_flags": ["document-lock-owner"],
        },
    )


def parse_office_lock_owner(data: bytes) -> dict[str, str]:
    hancom_magic = "HCellShareFileInfo".encode("utf-16le")
    if data.startswith(hancom_magic) and len(data) >= 0x90:
        host = data[0x50:0x6E].decode("utf-16le", errors="replace").split("\0", 1)[0]
        user = data[0x6E:0x6E + 128].decode("utf-16le", errors="replace").split("\x00", 1)[0]
        if host or user:
            return {"lock_format": "hancom-cell-share-info", "lock_owner": user.strip(), "lock_owner_host": host.strip()}
        return {}
    if len(data) < 2 or not 0 < data[0] <= 54:
        return {}
    length = data[0]
    ansi = decode_ansi_text(data[1 : 1 + length]).strip()
    for offset in range(0x34, 0x3A):
        if offset + 2 + length * 2 > len(data):
            break
        if struct.unpack_from("<H", data, offset)[0] != length:
            continue
        candidate = data[offset + 2 : offset + 2 + length * 2].decode("utf-16le", errors="replace")
        if candidate and "�" not in candidate and candidate.strip("\x00"):
            return {"lock_format": "office-owner-file", "lock_owner": candidate.strip(), "lock_owner_ansi": ansi}
    if ansi and ansi.isprintable():
        return {"lock_format": "office-owner-file-ansi-only", "lock_owner": ansi, "lock_owner_ansi": ansi}
    return {}
