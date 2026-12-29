from __future__ import annotations

import fnmatch
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .files import iter_evidence_files

# WHY: evidence copies are named "$LogFile", or "%24LogFile" by Velociraptor; a plain "LogFile" can be any program's log.
LOGFILE_NAMES = ("*$logfile", "*%24logfile", "$logfile.bin", "logfile.bin")

# WHY: evidence size: a Windows 10 disk has 154,495 files and no event log, browser store or shortcut among its first 20,000.
MAX_TARGET_SCAN_FILES = 2_000_000

from .report_run_record import mapping


@dataclass(frozen=True)
class ArtifactTargetRule:
    kind: str
    patterns: tuple[str, ...]
    description: str
    folders: tuple[str, ...] = ()


ARTIFACT_TARGET_RULES: tuple[ArtifactTargetRule, ...] = (
    ArtifactTargetRule(
        "eventlog",
        ("*.evtx", "*.evt", "*winevt/logs/*"),
        "이벤트 로그 파일이 있는데 읽은 기록이 없습니다.",
    ),
    ArtifactTargetRule(
        "windows-prefetch",
        ("*.pf", "*windows/prefetch/*"),
        "Prefetch 파일이 있는데 읽은 기록이 없습니다.",
    ),
    ArtifactTargetRule(
        "windows-filesystem",
        ("$mft", "$usnjrnl", "$j", "*.mft", "*$extend/$usnjrnl*", "$boot", "$boot.bin"),
        "NTFS 파일시스템 기록이 있는데 읽은 기록이 없습니다.",
    ),
    # WHY: no collector reads this evidence file, so its count stays 0 and a run always names the analysis that does.
    ArtifactTargetRule(
        "ntfs-logfile",
        LOGFILE_NAMES,
        "NTFS 변경 로그($LogFile)가 있지만 이 처리에서는 읽지 않았습니다. 최근의 파일 생성·삭제·이름 변경 흔적이 남아 있을 수 있으니 "
        "콘솔의 'NTFS 메타 분석'에서 이 파일을 지정하거나 `rapidtriage ntfs-meta`로 읽으세요.",
    ),
    ArtifactTargetRule(
        "ntfs-mft-copy",
        ("mft.bin", "$mft.bin", "?_$mft", "*%24mft"),
        "추출한 $MFT 파일이 있지만 이름이 $MFT가 아니어서 이 처리에서는 읽지 않았습니다. 콘솔의 'NTFS 메타 분석'에서 이 파일을 지정하세요.",
    ),
    ArtifactTargetRule(
        "windows-execution",
        ("amcache.hve", "ntuser.dat", "usrclass.dat", "system", "software", "sam", "*.reg", "srudb.dat", "pcaapplaunchdic.txt", "pcageneraldb?.txt"),
        "실행 흔적이 남는 레지스트리 파일, SRUM DB, 앱 실행 기록(PCA)이 있는데 읽은 기록이 없습니다.",
    ),
    ArtifactTargetRule(
        "windows-os-account",
        ("sam", "security", "system", "software", "*.reg"),
        "계정 정보가 있는 레지스트리 하이브가 있는데 읽은 기록이 없습니다.",
    ),
    ArtifactTargetRule(
        "windows-search-index",
        ("windows.edb", "windows.db"),
        "Windows 검색 색인이 있는데 읽은 기록이 없습니다.",
    ),
    ArtifactTargetRule(
        "browser",
        ("history", "places.sqlite", "cookies", "web data", "login data", "*firefox/profiles/*/logins.json", "*/sessionstore-backups/*"),
        "브라우저 저장소가 있는데 읽은 기록이 없습니다.",
        folders=("session storage", "local storage"),
    ),
    ArtifactTargetRule(
        "recent-files",
        ("*.lnk", "*.automaticdestinations-ms", "*.customdestinations-ms"),
        "최근 파일 흔적이 있는데 읽은 기록이 없습니다.",
    ),
    ArtifactTargetRule(
        "windows-system",
        ("setupapi.dev.log", "*filezilla/recentservers.xml", "*filezilla/sitemanager.xml"),
        "장치 설치 기록(setupapi.dev.log)이나 FileZilla 접속 정보가 있는데 읽은 기록이 없습니다.",
    ),
    ArtifactTargetRule(
        "linux-system",
        ("*var/log/auth.log*", "*var/log/secure*", "*var/log/audit/audit.log*", "*var/lib/dpkg/status", "*etc/shadow"),
        "Linux 로그인·감사 로그, 계정이나 패키지 기록이 있는데 읽은 기록이 없습니다.",
    ),
    ArtifactTargetRule(
        "macos-system",
        (),
        "macOS 파일 변경 기록(.fseventsd)이 있는데 읽은 기록이 없습니다.",
        folders=(".fseventsd",),
    ),
    ArtifactTargetRule(
        "mobile-export",
        ("*mobilesync/backup/*/manifest.db",),
        "iPhone 백업이 있는데 읽은 기록이 없습니다.",
    ),
)


_TARGET_PATTERNS = {pattern.lower() for rule in ARTIFACT_TARGET_RULES for pattern in rule.patterns}
_TARGET_FOLDERS = {folder for rule in ARTIFACT_TARGET_RULES for folder in rule.folders}
_TARGET_GLOB = re.compile("|".join(fnmatch.translate(pattern) for pattern in sorted(_TARGET_PATTERNS)))


def build_silent_failure_report(
    *,
    root: Path,
    docs_payload: Mapping[str, object],
    files_payload: Mapping[str, object],
    docs_extract_payload: Mapping[str, object],
    files_extract_payload: Mapping[str, object],
    artifact_payloads: Mapping[str, Mapping[str, object]],
    timeline_payload: Mapping[str, object],
    safety: Mapping[str, object],
    image_incomplete: bool = False,
) -> dict[str, object]:
    target_inventory = inventory_target_files(root)
    checks: list[dict[str, object]] = []
    if image_incomplete:
        checks.append(
            make_check("image-parts", "warning", "", "이미지나 그 조각이 온전하지 않거나, 온전한지 확정할 수 없습니다. 빠지거나 내용이 틀린 파일이 있을 수 있습니다.")
        )
    checks.extend(build_core_stage_checks(docs_payload, files_payload, timeline_payload))
    checks.extend(build_artifact_gap_checks(target_inventory, artifact_payloads))
    checks.extend(build_parser_error_checks(artifact_payloads))
    checks.extend(build_extract_gap_checks(docs_extract_payload, files_extract_payload, safety))
    if target_inventory["truncated"]:
        # The target inventory itself is capped: zero-yield checks above only
        # saw the first MAX_TARGET_SCAN_FILES files (parser-quality r1).
        checks.append(
            make_check(
                "target-inventory-truncated",
                "warning",
                f"scanned_file_count={target_inventory['scanned_file_count']}, max_files={MAX_TARGET_SCAN_FILES}",
                f"대상 파일 목록이 {MAX_TARGET_SCAN_FILES:,}개에서 잘렸습니다: 이후 파일의 산출물 누락은 점검되지 않았습니다.",
            )
        )

    risk_checks = [item for item in checks if item["level"] in {"warning", "failed"}]
    status = "pass"
    if any(item["level"] == "failed" for item in checks):
        status = "failed"
    elif any(item["level"] == "warning" for item in checks):
        status = "warning"
    elif any(item["level"] == "notice" for item in checks):
        status = "notice"

    return {
        "status": status,
        "silent_failure_risk": bool(risk_checks),
        "check_count": len(checks),
        "risk_check_count": len(risk_checks),
        "target_inventory": {
            "root": str(root),
            "scanned_file_count": target_inventory["scanned_file_count"],
            "truncated": target_inventory["truncated"],
            "max_files": MAX_TARGET_SCAN_FILES,
            "target_counts": target_inventory["target_counts"],
            "sample_paths": target_inventory["sample_paths"],
        },
        "checks": checks,
        "operator_guidance": build_operator_guidance(risk_checks),
    }


def inventory_target_files(root: Path) -> dict[str, object]:
    counts = {rule.kind: 0 for rule in ARTIFACT_TARGET_RULES}
    samples: dict[str, list[str]] = {rule.kind: [] for rule in ARTIFACT_TARGET_RULES}
    scanned = 0
    truncated = False
    try:
        for path in iter_evidence_files(root) if root.is_dir() else [root]:
            scanned += 1
            normalized = normalize_path(path)
            for rule in ARTIFACT_TARGET_RULES if _may_match(normalized) else ():
                if matches_any(normalized, rule.patterns, rule.folders):
                    counts[rule.kind] += 1
                    if len(samples[rule.kind]) < 5:
                        samples[rule.kind].append(str(path))
            if scanned >= MAX_TARGET_SCAN_FILES:
                truncated = True
                break
    except OSError:
        truncated = True
    return {
        "scanned_file_count": scanned,
        "truncated": truncated,
        "target_counts": counts,
        "sample_paths": samples,
    }


def build_core_stage_checks(
    docs_payload: Mapping[str, object],
    files_payload: Mapping[str, object],
    timeline_payload: Mapping[str, object],
) -> list[dict[str, object]]:
    file_summary = files_payload.get("summary", {})
    doc_summary = docs_payload.get("summary", {})
    timeline_summary = timeline_payload.get("summary", {})
    scanned_count = int_value(file_summary, "scanned_file_count")
    file_candidate_count = int_value(file_summary, "candidate_count")
    doc_candidate_count = int_value(doc_summary, "candidate_count")
    doc_match_count = int_value(doc_summary, "match_count")
    timeline_count = int_value(timeline_summary, "event_count")
    checks = [
        make_check(
            "files-scanned",
            "failed" if scanned_count == 0 else "pass",
            f"scanned_file_count={scanned_count}",
            "스캔한 파일이 없습니다. 증거 경로나 마운트가 잘못됐을 수 있습니다.",
        ),
        make_check(
            "documents-indexed",
            "notice" if scanned_count and doc_candidate_count == 0 else "pass",
            f"document_candidate_count={doc_candidate_count}, scanned_file_count={scanned_count}",
            "색인한 문서가 없습니다. 문서 형식과 필요한 도구를 확인하세요.",
        ),
        make_check(
            "keyword-search-yield",
            "notice" if doc_candidate_count and doc_match_count == 0 else "pass",
            f"document_match_count={doc_match_count}, document_candidate_count={doc_candidate_count}",
            "문서를 색인했지만 설정한 키워드가 나오지 않았습니다.",
        ),
    ]
    if file_candidate_count or doc_match_count:
        checks.append(
            make_check(
                "timeline-yield",
                "warning" if timeline_count == 0 else "pass",
                f"timeline_event_count={timeline_count}, file_candidate_count={file_candidate_count}, document_match_count={doc_match_count}",
                "후보 파일이나 문서가 있는데 타임라인 이벤트가 없습니다.",
            )
        )
    return checks


def build_artifact_gap_checks(
    target_inventory: Mapping[str, object],
    artifact_payloads: Mapping[str, Mapping[str, object]],
) -> list[dict[str, object]]:
    counts = target_inventory.get("target_counts", {})
    checks: list[dict[str, object]] = []
    for rule in ARTIFACT_TARGET_RULES:
        target_count = int(counts.get(rule.kind, 0)) if isinstance(counts, Mapping) else 0
        if rule.kind not in artifact_payloads and target_count == 0:
            continue
        artifact_count = int_value(artifact_payloads.get(rule.kind, {}), "artifact_count", parent_key="summary")
        if rule.kind == "browser":
            # WHY: evidence: the browsers of a Mac are read into the output of the Mac.
            by_type = mapping(mapping(artifact_payloads.get("macos-system", {}).get("summary")).get("artifact_type_counts"))
            artifact_count += sum(int(number) for name, number in by_type.items() if str(name).startswith("browser-") and name != "browser-parse-error")  # type: ignore[call-overload]
        level = "warning" if target_count > 0 and artifact_count == 0 else "pass"
        checks.append(
            make_check(
                f"artifact-yield-{rule.kind}",
                level,
                f"target_count={target_count}, artifact_count={artifact_count}",
                rule.description,
            )
        )
    return checks


def build_parser_error_checks(
    artifact_payloads: Mapping[str, Mapping[str, object]],
) -> list[dict[str, object]]:
    checks: list[dict[str, object]] = []
    for kind, payload in artifact_payloads.items():
        error_count = int_value(payload, "parser_error_count", parent_key="summary")
        if error_count:
            checks.append(
                make_check(
                    f"parser-errors-{kind}",
                    "failed",
                    f"parser_error_count={error_count}",
                    f"{kind}: 파서 오류가 있습니다. 보고하기 전에 오류 내용을 확인하세요.",
                )
            )
    return checks


def build_extract_gap_checks(
    docs_extract_payload: Mapping[str, object],
    files_extract_payload: Mapping[str, object],
    safety: Mapping[str, object],
) -> list[dict[str, object]]:
    if safety.get("read_only") or safety.get("dry_run"):
        return []
    checks = []
    for name, payload in (("docs-extract", docs_extract_payload), ("files-extract", files_extract_payload)):
        summary = payload.get("summary", {})
        selected = int_value(summary, "selected_count")
        extracted = int_value(summary, "extracted_count")
        skipped = int_value(summary, "skipped_count")
        if selected and not extracted:
            checks.append(
                make_check(
                    f"{name}-yield",
                    "warning",
                    f"selected_count={selected}, extracted_count={extracted}, skipped_count={skipped}",
                    f"{name}: 선택한 항목을 하나도 추출하지 못했습니다. 보고하기 전에 건너뛴 사유를 확인하세요.",
                )
            )
    return checks


def make_check(check_id: str, level: str, detail: str, message: str) -> dict[str, object]:
    return {
        "id": check_id,
        "level": level,
        "detail": detail,
        "message": message,
        "requires_review": level in {"notice", "warning", "failed"},
    }


def build_operator_guidance(risk_checks: Sequence[Mapping[str, object]]) -> list[str]:
    if not risk_checks:
        return ["누락이 의심되는 항목이 없습니다."]
    return [
        "경고와 실패 항목을 확인하기 전에는 처리가 끝났다고 보지 마세요.",
        "중요한 결과는 다른 도구와 비교한 뒤 결론을 내세요.",
        "원본 파일이 있는데 건수가 0이면 파서 오류, 원본 경로, 마운트 상태를 확인하세요.",
    ]


def int_value(payload: Mapping[str, object], key: str, *, parent_key: str | None = None) -> int:
    if parent_key:
        parent = payload.get(parent_key, {})
        if isinstance(parent, Mapping):
            return int_value(parent, key)
        return 0
    try:
        return int(payload.get(key, 0))
    except (TypeError, ValueError):
        return 0


def normalize_path(path: Path) -> str:
    return str(path).replace("\\", "/").lower()


def _may_match(value: str) -> bool:
    """Whether any rule can match, found with one expression for the many files that no rule names."""
    parts = value.split("/")
    return bool(_TARGET_GLOB.match(parts[-1]) or _TARGET_GLOB.match(value)) or not _TARGET_FOLDERS.isdisjoint(parts[:-1])


def matches_any(value: str, patterns: Sequence[str], folders: Sequence[str] = ()) -> bool:
    """Whether the file name or the whole path has one of ``patterns``, or a folder above the file one of the names in ``folders``."""
    parts = value.split("/")
    # WHY: a macOS disk keeps System/ and a Linux one etc/security/; as folder names they were taken for registry evidence.
    if not set(folders).isdisjoint(parts[:-1]):
        return True
    for pattern in patterns:
        normalized = pattern.lower()
        if fnmatch.fnmatch(parts[-1], normalized) or fnmatch.fnmatch(value, normalized):
            return True
    return False
