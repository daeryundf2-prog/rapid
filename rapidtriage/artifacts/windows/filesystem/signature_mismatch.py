"""Files whose content does not match their extension."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import NamedTuple

from ....core import collection_index
from ....core.content_signatures import (
    RECYCLE_BIN_NAME,
    WINDOWS_MEMORY_FILE_NAMES,
    is_swept_recycle_index,
)
from ....core.deleted_storage import mismatch_reuse
from ....core.models import ArtifactRecord
from ....core.provider_progress import (
    PROVIDER_SCAN_REPORT_EVERY,
    CountMessage,
    report_provider_progress,
)
from ....core.read_ahead import read_ahead
from ..._coverage import failed_source_record
from ..._walk import sorted_evidence_files
from .constants import PARSER_VERSION, PROVIDER_NAME
from .signatures import SIGNATURE_SCAN_LIMIT, sniff_content_kind
from .source_files import HashedPrefix, read_hashed_prefix

SHOWN_UNREADABLE = 5


def collect_signature_mismatch_artifacts(root: Path) -> Iterable[ArtifactRecord]:
    """Scan every evidence file's header (streaming, no file-count cap).

    Two mismatch directions are reported:

    * ``magic-not-expected-for-extension`` - a recognised magic (JPEG, PE, ...)
      sits behind an extension that expects a different format;
    * ``extension-expected-signature-missing`` - a strict extension (``.pf``,
      ``.lnk``, ``.jpg``, ``.exe`` ...) whose content does not carry the
      expected structure (zero-filled, random, foreign text ...).

    Extensionless files are skipped (no expectation to compare against) and
    counted; the scan totals ride on every mismatch row as
    ``signature_scan_summary`` so the scope is disclosed without adding a row
    to clean evidence sets. Mismatch rows are buffered (they are few) until the
    totals are known.
    """
    stats = {
        "files_seen": 0,
        "files_scanned": 0,
        "skipped_extensionless": 0,
        "skipped_recycle_bin_index_or_data": 0,
        "skipped_extension_without_rule": 0,
        "skipped_empty": 0,
        "skipped_office_owner_lock_files": 0,
        "skipped_appledouble_resource_forks": 0,
        "mismatch_count": 0,
    }
    by_extension: dict[str, int] = {}
    pending: list[ArtifactRecord] = []
    refusals: list[ArtifactRecord] = []
    unreadable: list[Path] = []
    paths = sorted_evidence_files(root)
    for checked, (path, head) in enumerate(read_ahead(paths, _scanned_head)):
        if checked and checked % PROVIDER_SCAN_REPORT_EVERY == 0:
            # Mismatch rows are buffered until the totals are known: this message is the
            # scan's only progress (about an hour on a full Windows volume).
            report_provider_progress(
                CountMessage(
                    "파일 서명 검사 중 ·", checked, len(paths),
                    detail=f" 확인 · 불일치 {stats['mismatch_count']:,}개",
                )
            )
        stats["files_seen"] += 1
        actual_extension = path.suffix.lower()
        skip_counter = _signature_skip_counter(path.name, actual_extension)
        if skip_counter:
            stats[skip_counter] += 1
            continue
        expected_kinds = _expected_kinds(path)
        if head is None:
            unreadable.append(path)
            continue
        blob, hashes, refused = head.source
        if not blob:
            stats["skipped_empty"] += 1
            continue
        if is_swept_recycle_index(path.name, blob):
            stats["skipped_recycle_bin_index_or_data"] += 1
            continue
        stats["files_scanned"] += 1
        content, mismatch_direction = head.content, head.mismatch_direction
        if not mismatch_direction:
            if expected_kinds is None:
                stats["skipped_extension_without_rule"] += 1
            continue
        stats["mismatch_count"] += 1
        by_extension[actual_extension] = by_extension.get(actual_extension, 0) + 1
        pending.append(_signature_mismatch_record(path, hashes, blob, content, expected_kinds, mismatch_direction))
        refusals += refused
    summary = {
        "scan_bytes_per_file": SIGNATURE_SCAN_LIMIT,
        "file_count_cap": None,
        **stats,
        "unreadable_files": len(unreadable),
        "mismatch_count_by_extension": dict(sorted(by_extension.items())),
        "checked_extensions": sorted(SIGNATURE_EXPECTED_KINDS_BY_EXTENSION),
        "note": (
            "모든 증거 파일의 앞부분을 검사했습니다(파일 수 상한 없음). 확장자 없는 파일은 비교 기준이 없어 제외하고 "
            "개수만 공개합니다. 코어 files 단계의 불일치 수는 분류 대상 파일 중 인식된 서명이 다른 경우만 셉니다."
        ),
    }
    for record in pending:
        record.details["signature_scan_summary"] = summary
        yield record
    yield from refusals
    if unreadable:
        # WHY: evidence completeness: a running Windows locks many files, so they are one row and not one each.
        shown = ", ".join(str(path.relative_to(root)) for path in unreadable[:SHOWN_UNREADABLE])
        more = f" 외 {len(unreadable) - SHOWN_UNREADABLE:,}개" if len(unreadable) > SHOWN_UNREADABLE else ""
        yield failed_source_record(
            PROVIDER_NAME, root, f"열 수 없어 확장자와 내용이 맞는지 검사하지 못한 파일 {len(unreadable):,}개가 있습니다: {shown}{more}"
        )


def _expected_kinds(path: Path) -> frozenset[str] | None:
    return None if path.name.lower() in WINDOWS_MEMORY_FILE_NAMES else SIGNATURE_EXPECTED_KINDS_BY_EXTENSION.get(path.suffix.lower())


class _Head(NamedTuple):
    source: HashedPrefix
    content: Mapping[str, object]
    mismatch_direction: str


def _scanned_head(path: Path) -> _Head | None:
    """The start of a file to check and what it is, with the hashes of a mismatch from the same open; ``None`` when it cannot be opened."""
    extension = path.suffix.lower()
    content: Mapping[str, object] = {}
    direction = ""
    if _signature_skip_counter(path.name, extension):
        return _Head(HashedPrefix(b"", {}, []), content, direction)

    def mismatched(blob: bytes) -> bool:
        nonlocal content, direction
        if blob:
            content = sniff_content_kind(blob)
            direction = _signature_mismatch_direction(extension, _expected_kinds(path), content)
        return bool(direction)

    try:
        source = read_hashed_prefix(path, SIGNATURE_SCAN_LIMIT, wanted=mismatched)
    except OSError:
        return None
    return _Head(source, content, direction)


def _signature_skip_counter(name: str, actual_extension: str) -> str:
    """The scan counter of a file that has no extension expectation to check, else ``""``."""
    if RECYCLE_BIN_NAME.match(name):
        return "skipped_recycle_bin_index_or_data"
    if not actual_extension:
        return "skipped_extensionless"
    if name.startswith("~$"):
        # Office owner/lock files reuse the document extension but hold the
        # editing user's name, never the document format.
        return "skipped_office_owner_lock_files"
    if name.startswith("._"):
        # macOS AppleDouble resource-fork companions (``._name.pdf``).
        return "skipped_appledouble_resource_forks"
    return ""


def _signature_mismatch_direction(
    actual_extension: str, expected_kinds: frozenset[str] | None, content: Mapping[str, object]
) -> str:
    detected_kind = str(content["kind"])
    if expected_kinds is not None:
        if detected_kind in expected_kinds:
            return ""
        return (
            "magic-not-expected-for-extension"
            if content["basis"] == "magic"
            else "extension-expected-signature-missing"
        )
    if content["basis"] == "magic" and strong_magic_contradicts(detected_kind, actual_extension):
        return "magic-not-expected-for-extension"
    return ""


def strong_magic_contradicts(detected_kind: str, extension: str) -> bool | None:
    """Whether a magic is out of place behind an extension that has no rule; None when it says nothing.

    A PE, image, PDF or shortcut is out of place unless tolerated. Containers such as SQLite, OLE and
    ZIP live behind countless application extensions, so they are out of place only behind an extension
    of plain text, sound, video, pictures or OneNote, whose formats never are such a container.
    """
    if detected_kind in SIGNATURE_STRICT_MAGIC_KINDS:
        return extension not in SIGNATURE_TOLERATED_EXTENSIONS.get(detected_kind, frozenset())
    if detected_kind in SIGNATURE_CONTAINER_KINDS and extension in SIGNATURE_NEVER_CONTAINER_EXTENSIONS:
        return extension not in SIGNATURE_TOLERATED_EXTENSIONS.get(detected_kind, frozenset())
    return None


def _signature_mismatch_record(
    path: Path,
    source_hashes: Mapping[str, str],
    blob: bytes,
    content: Mapping[str, object],
    expected_kinds: frozenset[str] | None,
    mismatch_direction: str,
) -> ArtifactRecord:
    detected_kind = str(content["kind"])
    # WHY: a catalog-only file (RAPIDTRIAGE_E01_SELECTIVE) has no real NTFS path a bare
    # path.stat() could stat; collection_index.indexed_stat answers it from the catalog row
    # instead, so a catalog-only mismatch no longer aborts the whole scan.
    stat_result = collection_index.indexed_stat(path)
    expected_sorted = sorted(expected_kinds) if expected_kinds is not None else []
    # WHY: a deleted file recovered from a cluster that another file took since starts with the bytes of that file.
    reuse_flag, reuse_note = mismatch_reuse(path, detected_kind)
    mismatch_class = signature_mismatch_class(detected_kind, expected_kinds, path.suffix.lower())
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="file-signature-mismatch",
        path=str(path.resolve()),
        supported=True,
        details={
            "parser": "windows-file-signature-mismatch",
            "parser_version": PARSER_VERSION,
            "coverage_status": "full-scan-magic-header-check",
            "reportability": "triage",
            "source_path": str(path.resolve()),
            "source_format": "filesystem-file",
            "source_hashes": source_hashes,
            "source_size": stat_result.st_size,
            "source_file_mtime": dt.datetime.fromtimestamp(stat_result.st_mtime, dt.timezone.utc).isoformat(),
            "actual_extension": path.suffix.lower(),
            "detected_signature_kind": detected_kind,
            "detected_content_basis": content["basis"],
            "detected_content_label": CONTENT_KIND_LABELS_KO.get(detected_kind, detected_kind),
            "signature_hex": content["signature_hex"],
            "header_hex": blob[:16].hex(),
            "content_entropy": content["entropy"],
            "content_zero_ratio": content["zero_ratio"],
            "expected_extensions": sorted(SIGNATURE_EXTENSIONS_BY_KIND.get(detected_kind, ())),
            "expected_signature_kinds": expected_sorted,
            "mismatch_direction": mismatch_direction,
            "mismatch_class": mismatch_class,
            "mismatch_class_label": SIGNATURE_MISMATCH_CLASS_LABELS_KO[mismatch_class],
            "detected_content_category": CONTENT_CATEGORY_LABELS_KO.get(
                CONTENT_KIND_CATEGORIES.get(detected_kind, "unidentified"), "미식별"
            ),
            "risk_flags": [
                "signature-extension-mismatch",
                f"signature-mismatch:{mismatch_direction}",
                f"signature-mismatch-class:{mismatch_class}",
                # 갈래를 건너뛴 불일치만 사람이 먼저 봐야 한다.
                *(["signature-mismatch-disguise-candidate"] if mismatch_class == "cross-category" else []),
                *([reuse_flag] if reuse_flag else []),
            ],
            **({"deleted_storage_note": reuse_note} if reuse_note else {}),
            "validation_required": True,
            "validation_guidance": (
                "확장자와 파일 내용(매직 헤더/구조)이 일치하지 않습니다. 재할당된 클러스터에 덮어쓴 잔존물, "
                "의도적 위장, 손상 중 무엇인지 전체 파서와 MFT/USN 타임라인으로 확인한 뒤 보고서에 사용하십시오."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "full-file-type-parser-validation-required",
                "false-positive-extension-policy-required",
            ],
        },
    )


CONTENT_KIND_LABELS_KO = {
    "windows-prefetch-scca": "Prefetch(SCCA)",
    "windows-prefetch-mam": "압축 Prefetch(MAM)",
    "windows-shell-link": "바로가기(LNK)",
    "jpeg": "JPEG 이미지",
    "png": "PNG 이미지",
    "gif": "GIF 이미지",
    "webp": "WebP 이미지",
    "pdf": "PDF 문서",
    "windows-pe": "실행 파일(PE)",
    "ole-cfb": "OLE 복합 문서",
    "hwp-v3": "한글 3.0 문서",
    "zip-ooxml": "ZIP/OOXML 컨테이너",
    "rar": "RAR 압축",
    "7zip": "7z 압축",
    "gzip": "gzip 압축",
    "sqlite": "SQLite 데이터베이스",
    "windows-registry-hive": "레지스트리 하이브",
    "windows-evtx": "이벤트 로그(EVTX)",
    "windows-minidump": "미니덤프(MDMP)",
    "zero-filled": "0으로 채워진 내용",
    "mostly-zero": "대부분 0인 내용",
    "text": "텍스트",
    "high-entropy-binary": "고엔트로피(무작위/암호화/압축) 데이터",
    "binary-unknown": "식별되지 않은 바이너리",
    "empty": "빈 파일",
}
#: 내용 종류가 속한 큰 갈래. 같은 갈래 안의 불일치(.png 인데 JPEG)는 앱이 저장할 때
#: 흔히 생기는 잡음이고, 갈래를 건너뛰는 불일치(.pyc 인데 PDF, .jpg 인데 PE)가 위장 후보다.
#: 실제 사건 수집에서 불일치 119건 중 74건이 이미지끼리의 혼동이었다 — 그대로 섞어 보여주면
#: 분석관이 볼 것이 묻힌다. 숨기지는 않고 갈래를 적어 가려낼 수 있게 한다.
CONTENT_KIND_CATEGORIES: dict[str, str] = {
    "jpeg": "image",
    "png": "image",
    "gif": "image",
    "webp": "image",
    "pdf": "document",
    "ole-cfb": "document",
    "hwp-v3": "document",
    "zip-ooxml": "archive",
    "rar": "archive",
    "7zip": "archive",
    "gzip": "archive",
    "windows-pe": "executable",
    "windows-prefetch-scca": "windows-artifact",
    "windows-prefetch-mam": "windows-artifact",
    "windows-shell-link": "windows-artifact",
    "windows-registry-hive": "windows-artifact",
    "windows-evtx": "windows-artifact",
    "windows-minidump": "windows-artifact",
    "sqlite": "database",
    "text": "text",
    # 아래는 "무엇인지 모른다" 는 뜻이라 갈래로 판정하지 않는다.
    "binary-unknown": "unidentified",
    "high-entropy-binary": "unidentified",
    "zero-filled": "unidentified",
    "mostly-zero": "unidentified",
    "empty": "unidentified",
}
CONTENT_CATEGORY_LABELS_KO = {
    "image": "이미지",
    "document": "문서",
    "archive": "압축",
    "executable": "실행 파일",
    "windows-artifact": "윈도우 아티팩트",
    "database": "데이터베이스",
    "text": "텍스트",
    "unidentified": "미식별",
}
SIGNATURE_MISMATCH_CLASS_LABELS_KO = {
    "cross-category": "갈래 다름(위장 후보)",
    "same-category": "같은 갈래(흔한 혼동)",
    "unidentified-content": "내용 미식별",
    "extension-without-expected-signature": "확장자 기준 없음",
}


def signature_mismatch_class(detected_kind: str, expected_kinds: frozenset[str] | None, extension: str = "") -> str:
    """불일치가 어느 갈래인지 — 위장 후보인지 흔한 잡음인지.

    ``cross-category`` 만 사람이 먼저 봐야 한다. ``same-category`` 는 앱이 JPEG 를 ``.png``
    로 저장하는 식의 흔한 일이고, ``unidentified-content`` 는 내용을 알아내지 못했다는 뜻이라
    불일치라고 말할 근거가 약하다. **어느 쪽도 행에서 빼지 않는다** — 가려낼 수만 있게 한다.
    """
    detected_category = CONTENT_KIND_CATEGORIES.get(detected_kind, "unidentified")
    if detected_category == "unidentified":
        return "unidentified-content"
    if extension in SIGNATURE_NEVER_CONTAINER_EXTENSIONS:
        both_images = detected_category == "image" and extension in _PICTURE_EXTENSIONS
        return "same-category" if both_images else "cross-category"
    expected_categories = {
        CONTENT_KIND_CATEGORIES.get(kind, "unidentified") for kind in (expected_kinds or ())
    }
    if not expected_categories:
        # 확장자에 기대 서명이 없다: 내용이 무엇인지만 말할 수 있다.
        return "extension-without-expected-signature"
    return "same-category" if detected_category in expected_categories else "cross-category"


SIGNATURE_EXPECTED_KINDS_BY_EXTENSION: dict[str, frozenset[str]] = {
    ".pf": frozenset({"windows-prefetch-scca", "windows-prefetch-mam"}),
    ".lnk": frozenset({"windows-shell-link"}),
    ".jpg": frozenset({"jpeg"}),
    ".jpeg": frozenset({"jpeg"}),
    ".jpe": frozenset({"jpeg"}),
    ".png": frozenset({"png"}),
    ".gif": frozenset({"gif"}),
    ".pdf": frozenset({"pdf"}),
    ".exe": frozenset({"windows-pe"}),
    ".dll": frozenset({"windows-pe"}),
    ".sys": frozenset({"windows-pe"}),
    ".scr": frozenset({"windows-pe"}),
    ".cpl": frozenset({"windows-pe"}),
    ".ocx": frozenset({"windows-pe"}),
    ".docx": frozenset({"zip-ooxml", "ole-cfb"}),  # OLE = encrypted OOXML package
    ".xlsx": frozenset({"zip-ooxml", "ole-cfb"}),  # OLE = encrypted OOXML package
    ".pptx": frozenset({"zip-ooxml", "ole-cfb"}),  # OLE = encrypted OOXML package
    ".zip": frozenset({"zip-ooxml"}),
    ".hwpx": frozenset({"zip-ooxml"}),
    ".doc": frozenset({"ole-cfb"}),
    ".xls": frozenset({"ole-cfb"}),
    ".ppt": frozenset({"ole-cfb"}),
    ".msg": frozenset({"ole-cfb"}),
    ".oft": frozenset({"ole-cfb"}),
    ".msi": frozenset({"ole-cfb"}),
    ".hwp": frozenset({"ole-cfb", "hwp-v3"}),
    ".rar": frozenset({"rar"}),
    ".7z": frozenset({"7zip"}),
    ".evtx": frozenset({"windows-evtx"}),
    ".sqlite": frozenset({"sqlite"}),
    ".sqlite3": frozenset({"sqlite"}),
}
SIGNATURE_EXTENSIONS_BY_KIND: dict[str, tuple[str, ...]] = {}
for _extension, _kinds in SIGNATURE_EXPECTED_KINDS_BY_EXTENSION.items():
    for _kind in _kinds:
        SIGNATURE_EXTENSIONS_BY_KIND[_kind] = (*SIGNATURE_EXTENSIONS_BY_KIND.get(_kind, ()), _extension)
# Magic kinds strong enough to flag behind an extension that has no rule.
SIGNATURE_STRICT_MAGIC_KINDS = frozenset({"windows-pe", "jpeg", "png", "gif", "pdf", "windows-shell-link"})
# WHY: a renamed Office file or archive is evidence of a disguise ("report.docx" kept as "diary.txt").
SIGNATURE_CONTAINER_KINDS = frozenset(
    {"ole-cfb", "zip-ooxml", "rar", "7zip", "gzip", "sqlite", "hwp-v3", "windows-registry-hive", "windows-evtx", "windows-minidump"}
)
_PICTURE_EXTENSIONS = frozenset({".svg", ".bmp", ".tif", ".tiff"})
SIGNATURE_NEVER_CONTAINER_EXTENSIONS = _PICTURE_EXTENSIONS | frozenset(
    {
        ".txt", ".csv", ".log", ".mp3", ".wav", ".wma", ".flac", ".aac", ".m4a", ".amr",
        ".ogg", ".mp4", ".avi", ".wmv", ".mov", ".mkv", ".mpg", ".mpeg", ".flv", ".3gp", ".one",
    }
)
SIGNATURE_TOLERATED_EXTENSIONS: dict[str, frozenset[str]] = {
    # PE images routinely carry these extensions (drivers, MUI, setup stubs, caches).
    "windows-pe": frozenset(
        {
            ".mui", ".efi", ".drv", ".tlb", ".ax", ".acm", ".tsp", ".com", ".winmd", ".node", ".pyd", ".bin",
            ".dat", ".tmp", ".old", ".bak", ".mun", ".ime", ".fon", ".rll", ".flt", ".ds", ".api", ".x3d",
        }
    ),
    "jpeg": frozenset({".jfif", ".thm", ".tmp", ".bin", ".dat", ".cache"}),
    "png": frozenset({".ico", ".tmp", ".bin", ".dat", ".cache", ".apng"}),
    "gif": frozenset({".tmp", ".bin", ".dat", ".cache"}),
    "pdf": frozenset({".ai", ".tmp", ".bin", ".dat"}),
    "windows-shell-link": frozenset({".tmp", ".bin", ".dat"}),
    # WHY: format: servers keep rotated logs and compressed SVG under the plain name; a hive's transaction log starts as the hive does.
    "gzip": frozenset({".log", ".svg"}),
    "windows-registry-hive": frozenset({".log"}),
}
