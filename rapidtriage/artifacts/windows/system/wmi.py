"""WMI repository files and event-subscription persistence candidates."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.models import ArtifactRecord
from ....core.wmi import WMI_COMMAND
from ..._shared import read_prefix
from ..._walk import sorted_evidence_files
from ..common import isoformat_from_timestamp
from ..execution import (
    iter_ascii_string_occurrences,
    iter_utf16le_string_occurrences,
    occurrence_window_lookup,
)
from .constants import (
    PROVIDER_NAME,
    SYSTEM_NATIVE_CAPABILITIES,
    SYSTEM_REPORT_GRADE_BLOCKERS,
    WMI_SCAN_LIMIT,
)
from .manifest import with_system_deep_parser_manifest
from .review import (
    system_commercial_uplift_evidence,
    system_core_accuracy_gates,
    system_forensic_review,
    system_report_grade_assessment,
    system_validation_matrix,
)
from .strings import URL_RE, WINDOWS_PATH_RE, regex_candidates, unique_strings
from .values import source_details, unique_preserve_order

WMI_REPOSITORY_ROOT = ("Windows", "System32", "wbem", "Repository")
WMI_REPOSITORY_NAMES = {"OBJECTS.DATA", "INDEX.BTR", "MAPPING.VER"}
WMI_REPOSITORY_SUFFIXES = {".MAP", ".BTR", ".DATA"}
WMI_PERSISTENCE_TERMS = (
    "__eventfilter",
    "commandlineeventconsumer",
    "activescripteventconsumer",
    "__filtertoconsumerbinding",
    "powershell",
    "wmic",
    "rundll32",
    "regsvr32",
    "mshta",
    "certutil",
)
# WMI 이벤트 구독 영속화 클래스. ``__EventFilter`` (WQL 트리거) + 소비자 +
# ``__FilterToConsumerBinding`` 세 쌍이 전형적인 파일리스 영속화이고, 타이머
# 지시 클래스는 필터를 주기/절대 시각으로 구동한다. CIM 리포지터리의 클래스·
# 속성 이름은 UTF-16LE 로 저장되지만 OBJECTS.DATA 안에는 ASCII 사본도 섞여
# 있어 두 인코딩을 모두 훑는다. 긴 이름을 먼저 둬서 ``CommandLineEventConsumer``
# 가 ``__EventConsumer`` 보다 먼저 잡히게 한다.
WMI_PERSISTENCE_CLASS_MARKERS = (
    ("__FilterToConsumerBinding", "filter-to-consumer-binding"),
    ("__IntervalTimerInstruction", "interval-timer-instruction"),
    ("__AbsoluteTimerInstruction", "absolute-timer-instruction"),
    ("CommandLineEventConsumer", "command-line-consumer"),
    ("ActiveScriptEventConsumer", "active-script-consumer"),
    ("__EventConsumer", "event-consumer-base"),
    ("__EventFilter", "event-filter"),
)
# 위 클래스들에만 나오는 속성 이름(MS WMI 클래스 문서). 클래스 표식 주변에
# 같이 있으면 신뢰도를 올리는 보강 증거로만 쓴다.
WMI_PERSISTENCE_PROPERTY_MARKERS = (
    "CommandLineTemplate",
    "ExecutablePath",
    "RunInteractively",
    "ScriptingEngine",
    "ScriptText",
    "ScriptFileName",
    "KillTimeout",
    "QueryLanguage",
    "EventNamespace",
    "MaintainSecurityContext",
    "IntervalBetweenEvents",
    "SkipIfPassed",
)
WMI_WQL_RE = re.compile(r"(?i)\bSELECT\b\s+.{0,400}?\bFROM\b\s+[A-Za-z_][A-Za-z0-9_]{2,80}")
# WSH/VBScript/JScript 본문에만 나오는 호출 이름(ActiveScriptEventConsumer.ScriptText 조각 추정용).
WMI_SCRIPT_TOKEN_RE = re.compile(
    r"(?i)\b(?:CreateObject|GetObject|ActiveXObject|WScript\.Shell|WScript\.Echo|Shell\.Application"
    r"|Scripting\.FileSystemObject|ExecQuery|ExecNotificationQuery|ExecMethod)\b"
)
WMI_SCRIPT_FILE_RE = re.compile(r'(?i)(?:[a-z]:)?[^:"<>|*?\r\n]+[.](?:vbs|vbe|js|jse|wsf)')
# 클래스 표식 오프셋 기준 앞뒤로 이만큼의 문자열만 같은 레코드 후보로 본다.
WMI_PERSISTENCE_WINDOW_BYTES = 4096
WMI_PERSISTENCE_CANDIDATE_LIMIT = 200
WMI_PERSISTENCE_NEARBY_LIMIT = 24
WMI_PERSISTENCE_PREVIEW_CHARS = 400


def collect_wmi_repository(root: Path) -> Iterable[ArtifactRecord]:
    repository = root.joinpath(*WMI_REPOSITORY_ROOT)
    if not repository.is_dir():
        return
    for path in sorted_evidence_files(repository):
        if path.name.upper() not in WMI_REPOSITORY_NAMES and path.suffix.upper() not in WMI_REPOSITORY_SUFFIXES:
            continue
        stat_result = path.stat()
        source_hashes = {"sha256": compute_sha256(path)}
        modified_at = isoformat_from_timestamp(stat_result.st_mtime)
        blob = read_prefix(path, WMI_SCAN_LIMIT)
        occurrences = wmi_repository_string_occurrences(blob)
        scan_truncated = len(blob) < stat_result.st_size
        # 클래스 이름이 평문으로 남는 것은 레코드 본문(OBJECTS.DATA)뿐이다.
        # INDEX.BTR 은 해시된 키, MAPPING*.MAP 은 페이지 번호만 담는다.
        candidates = (
            wmi_persistence_candidates(occurrences) if path.suffix.upper() == ".DATA" else []
        )
        pivots = wmi_repository_pivots(path, blob, occurrences, candidates)
        shown = candidates[:WMI_PERSISTENCE_CANDIDATE_LIMIT]
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="wmi-repository-file",
            path=str(path.resolve()),
            supported=True,
            details=with_system_deep_parser_manifest("wmi", {
                **source_details(path, "wmi-repository"),
                "entry_name": path.name,
                "relative_repository_path": str(path.relative_to(repository)),
                "size": stat_result.st_size,
                "modified_at": modified_at,
                "timestamp": modified_at,
                "timestamp_source": "wmi_repository_modified_at",
                "source_hashes": source_hashes,
                **pivots,
                "scan_truncated": scan_truncated,
                "unscanned_bytes": max(0, stat_result.st_size - len(blob)),
                "persistence_candidate_total": len(candidates),
                "persistence_candidate_shown": len(shown),
                "persistence_candidate_limit": WMI_PERSISTENCE_CANDIDATE_LIMIT,
                "persistence_candidate_truncated": len(candidates) > WMI_PERSISTENCE_CANDIDATE_LIMIT,
                "persistence_marker_kinds": unique_preserve_order([str(row["marker_kind"]) for row in candidates]),
                "note": "WMI repository file inventoried with bounded string pivots for persistence review; validate findings with a dedicated WMI repository parser.",
            }),
        )
        for index, candidate in enumerate(shown):
            yield ArtifactRecord(
                provider=PROVIDER_NAME,
                artifact_type="wmi-persistence-candidate",
                path=str(path.resolve()),
                supported=True,
                details=wmi_persistence_candidate_details(
                    path,
                    repository,
                    candidate,
                    index=index,
                    source_hashes=source_hashes,
                    modified_at=modified_at,
                    scan_bytes=len(blob),
                    scan_truncated=scan_truncated,
                    total=len(candidates),
                ),
            )


def wmi_persistence_candidate_details(
    path: Path,
    repository: Path,
    candidate: Mapping[str, object],
    *,
    index: int,
    source_hashes: Mapping[str, str],
    modified_at: str,
    scan_bytes: int,
    scan_truncated: bool,
    total: int,
) -> dict[str, object]:
    """``wmi-persistence-candidate`` 행 본문.

    ``timestamp`` 는 저장소 파일의 수정 시각이다. 구독이 만들어진 시각이
    아니다(CIM 레코드 안의 시각은 디코드하지 않았다).
    """
    validation_checks = {
        "class_marker_present": True,
        "wql_query_candidate_present": bool(candidate.get("wql_candidates")),
        "command_or_script_candidate_present": bool(
            candidate.get("command_candidates") or candidate.get("script_candidates")
        ),
        "subscription_property_names_present": bool(candidate.get("property_marker_hits")),
        "native_wmi_repository_decoded": False,
        "consumer_filter_binding_reconstructed": False,
    }
    return {
        **source_details(path, "wmi-repository"),
        "source_hashes": dict(source_hashes),
        "entry_name": path.name,
        "relative_repository_path": str(path.relative_to(repository)),
        "source_index": index,
        "evidence_class": "wmi-persistence-string-candidate",
        "label": "WMI 구독 영속화 후보 — 문자열 표식",
        "severity": "none",
        "recovery_method": "carved",
        "coverage_status": "bounded-string-pivot",
        "reportability": "triage",
        "timestamp": modified_at,
        "timestamp_source": "wmi_repository_modified_at",
        "modified_at": modified_at,
        **{key: value for key, value in candidate.items()},
        "scan_bytes": scan_bytes,
        "scan_window_bytes": WMI_PERSISTENCE_WINDOW_BYTES,
        "scan_truncated": scan_truncated,
        "string_candidate_total": total,
        "string_candidate_limit": WMI_PERSISTENCE_CANDIDATE_LIMIT,
        "string_candidate_truncated": total > WMI_PERSISTENCE_CANDIDATE_LIMIT,
        "binding_reconstructed": False,
        "validation_required": True,
        "validation_checks": validation_checks,
        "validation_guidance": (
            "문자열 스캔 결과입니다. source_offset 으로 원본 OBJECTS.DATA 를 직접 확인하고, "
            "필터·소비자·바인딩의 실제 연결은 WMI 리포지터리 파서(python-cim, PyWMIPersistenceFinder)나 "
            "Autoruns·WMI-Activity EVTX 로 교차 검증하십시오. 같은 창 안에 있다는 사실이 "
            "같은 레코드라는 뜻은 아닙니다."
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": [
            "native-wmi-repository-decoding-not-implemented",
            "wmi-filter-consumer-binding-reconstruction-not-implemented",
        ],
        "note": (
            "OBJECTS.DATA 본문에서 WMI 구독 클래스 이름을 찾고 그 앞뒤 "
            f"{WMI_PERSISTENCE_WINDOW_BYTES} 바이트 안의 문자열을 모은 후보입니다. "
            "레코드 구조는 디코드하지 않았습니다."
        ),
    }


def wmi_repository_string_occurrences(blob: bytes) -> list[dict[str, object]]:
    """``blob`` 안의 ASCII·UTF-16LE 문자열을 바이트 오프셋과 함께 돌려준다.

    UTF-16 은 짝수/홀수 정렬을 모두 훑는다(``extract_utf16_strings`` 도 같은
    두 정렬을 본다). CIM 레코드 본문이 항상 짝수 오프셋에서 시작한다는 보장이
    없기 때문이다. 목록 순서는 ASCII → UTF-16 으로, 기존 피벗이 쓰던
    ``[*extract_ascii_strings(blob), *extract_utf16_strings(blob)]`` 와 같다.
    """
    occurrences: list[dict[str, object]] = [dict(item) for item in iter_ascii_string_occurrences(blob)]
    for shift in (0, 1):
        for item in iter_utf16le_string_occurrences(blob[shift:] if shift else blob):
            occurrences.append({**item, "offset": int(item.get("offset") or 0) + shift})
    return occurrences


def wmi_persistence_candidates(occurrences: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    """``OBJECTS.DATA`` 안의 WMI 구독 영속화 클래스 표식과 그 주변 문자열.

    CIM 레코드 구조를 디코드한 것이 아니라 문자열 스캔이다. 한 행이 말하는
    것은 두 가지뿐이다: (1) 이 오프셋에 이 클래스 이름이 있다, (2) 앞뒤
    ``WMI_PERSISTENCE_WINDOW_BYTES`` 바이트 안에 이런 문자열이 같이 있다.
    필터와 소비자의 바인딩(``__FilterToConsumerBinding`` 의 Filter/Consumer
    참조)은 복원하지 않으며, 같은 창 안에 있다는 것 이상을 주장하지 않는다.

    ``source_offset`` 은 클래스 이름이 시작하는 바이트 위치다. UTF-16 문자열의
    앞뒤 공백이 추출 단계에서 잘린 경우에 한해 그만큼 어긋날 수 있으므로,
    확인은 ``string_offset`` 부터 읽는 것이 안전하다.
    """
    nearby = occurrence_window_lookup(occurrences, WMI_PERSISTENCE_WINDOW_BYTES)
    candidates: list[dict[str, object]] = []
    for occurrence in occurrences:
        text = str(occurrence.get("text") or "")
        lowered = text.lower()
        matched = [(name, kind) for name, kind in WMI_PERSISTENCE_CLASS_MARKERS if name.lower() in lowered]
        if not matched:
            continue
        string_offset = int(occurrence.get("offset") or 0)
        encoding = str(occurrence.get("encoding") or "")
        # 분석관이 헥스 뷰어에서 바로 찾아갈 지점: 포함 문자열의 시작이 아니라
        # 클래스 이름 자체의 시작 오프셋. UTF-16LE 는 문자당 2바이트다.
        char_bytes = 2 if encoding == "utf-16le" else 1
        marker_offset = string_offset + lowered.index(matched[0][0].lower()) * char_bytes
        window = unique_strings([str(item.get("text") or "") for item in nearby(string_offset)])
        marker_names = {name for name, _ in WMI_PERSISTENCE_CLASS_MARKERS}
        wql = [value for value in window if WMI_WQL_RE.search(value)][:10]
        script = []
        commands = []
        if matched[0][0] == "ActiveScriptEventConsumer":
            has_script_filename = any(value.casefold() == "scriptfilename" for value in window)
            script = [
                value for value in window
                if WMI_SCRIPT_TOKEN_RE.search(value)
                or (has_script_filename and WMI_SCRIPT_FILE_RE.fullmatch(value.strip('"')))
            ][:10]
        elif matched[0][0] == "CommandLineEventConsumer":
            commands = [value for value in window if WMI_COMMAND.match(value)][:10]
        urls = regex_candidates(window, URL_RE)[:10]
        properties = [name for name in WMI_PERSISTENCE_PROPERTY_MARKERS if any(name in value for value in window)]
        # 구조를 모르는 상태에서 "이름"으로 볼 수 있는 최대치: 창 안의 짧은
        # 식별자 문자열. 클래스/속성 이름, 경로, URL, 질의문은 뺀다.
        names = [
            value
            for value in window
            if 3 <= len(value) <= 64
            and " " not in value
            and not any(name.lower() in value.lower() for name in marker_names)
            and not any(name in value for name in WMI_PERSISTENCE_PROPERTY_MARKERS)
            and not WINDOWS_PATH_RE.search(value)
            and not URL_RE.search(value)
            and not WMI_WQL_RE.search(value)
        ][:10]
        risk_flags = [f"wmi-persistence:{kind}" for _, kind in matched]
        if wql:
            risk_flags.append("wmi-wql-filter-candidate")
        if commands:
            risk_flags.append("wmi-command-candidate")
        if script:
            risk_flags.append("wmi-script-candidate")
        if urls:
            risk_flags.append("wmi-url-candidate")
        candidates.append(
            {
                "source_offset": marker_offset,
                "string_offset": string_offset,
                "source_encoding": encoding,
                "marker_class": matched[0][0],
                "marker_kind": matched[0][1],
                "marker_classes": [name for name, _ in matched],
                "marker_text": text[:WMI_PERSISTENCE_PREVIEW_CHARS],
                "wql_candidates": wql,
                "command_candidates": commands,
                "script_candidates": script,
                "name_candidates": names,
                "url_candidates": urls,
                "property_marker_hits": properties,
                "nearby_strings": [value[:WMI_PERSISTENCE_PREVIEW_CHARS] for value in window[:WMI_PERSISTENCE_NEARBY_LIMIT]],
                "nearby_string_count": len(window),
                "risk_flags": unique_preserve_order(risk_flags),
                "parser_confidence": "high" if (wql or commands or script) else ("medium" if properties else "low"),
            }
        )
    return sorted(candidates, key=lambda row: (int(row["source_offset"]), str(row["marker_class"])))


def wmi_repository_pivots(
    path: Path,
    blob: bytes,
    occurrences: Sequence[Mapping[str, object]],
    candidates: Sequence[Mapping[str, object]] = (),
) -> dict[str, object]:
    strings = unique_strings([str(item.get("text") or "") for item in occurrences])
    interesting = [
        value
        for value in strings
        if any(term in value.lower() for term in WMI_PERSISTENCE_TERMS)
    ][:50]
    path_candidates = regex_candidates(strings, WINDOWS_PATH_RE)[:50]
    url_candidates = regex_candidates(strings, URL_RE)[:50]
    risk_flags = [f"wmi-string:{term}" for term in WMI_PERSISTENCE_TERMS if any(term in value.lower() for value in strings)]
    marker_kinds = unique_preserve_order([str(row.get("marker_kind") or "") for row in candidates])
    risk_flags.extend(f"wmi-persistence:{kind}" for kind in marker_kinds if kind)
    validation_checks = {
        "repository_file_readable": bool(blob),
        "bounded_strings_extracted": bool(strings),
        "persistence_terms_present": bool(interesting),
        "path_or_url_pivots_present": bool(path_candidates or url_candidates),
        "persistence_class_markers_present": bool(candidates),
        "native_wmi_repository_decoded": False,
        "consumer_filter_binding_reconstructed": False,
    }
    return {
        "coverage_status": "bounded-string-pivot",
        "scan_bytes": len(blob),
        "extracted_string_count": len(strings),
        "interesting_strings": interesting,
        "path_candidates": path_candidates,
        "url_candidates": url_candidates,
        "risk_flags": risk_flags,
        "risk_score": min(100, len(risk_flags) * 15),
        "reportability": "triage",
        "parser_confidence": "medium" if (interesting or candidates) else "low",
        "validation_required": True,
        "validation_checks": validation_checks,
        "core_accuracy_gates": system_core_accuracy_gates(
            "wmi",
            {
                "source_path": str(path.resolve()),
                "source_hashes": {"sha256": compute_sha256(path)},
                "validation_checks": validation_checks,
                "interesting_strings": interesting,
                "path_candidates": path_candidates,
                "url_candidates": url_candidates,
            },
        ),
        "system_validation_matrix": system_validation_matrix("wmi", validation_checks),
        "system_report_grade_assessment": system_report_grade_assessment("wmi", validation_checks),
        "system_native_capabilities": dict(SYSTEM_NATIVE_CAPABILITIES),
        "commercial_uplift_evidence": system_commercial_uplift_evidence(
            "wmi",
            {
                "source_path": str(path.resolve()),
                "source_hashes": {"sha256": compute_sha256(path)},
                "artifact_type": "wmi-repository-file",
                "scan_bytes": len(blob),
                "system_validation_matrix": system_validation_matrix("wmi", validation_checks),
                "system_report_grade_assessment": system_report_grade_assessment("wmi", validation_checks),
            },
        ),
        "forensic_review": system_forensic_review(
            "wmi",
            [
                f"interesting_strings={len(interesting)}",
                f"path_candidates={len(path_candidates)}",
                f"url_candidates={len(url_candidates)}",
            ],
            validation_checks,
        ),
        "commercial_grade_ready": False,
        "commercial_grade_blockers": SYSTEM_REPORT_GRADE_BLOCKERS,
        "recommended_parsers": ["PyWMIPersistenceFinder", "python-cim", "Velociraptor WMI artifacts"],
    }
