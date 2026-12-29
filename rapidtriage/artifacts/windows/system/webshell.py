"""Web shell source candidates correlated with IIS configuration and access logs."""

from __future__ import annotations

import datetime as dt
import hashlib
import os
import re
import xml.etree.ElementTree as ET
from collections.abc import Collection, Iterable, Mapping, Sequence
from functools import partial
from pathlib import Path

from ....core.audit import compute_sha256
from ....core.evidence_json import evidence_json
from ....core.evidence_volumes import EvidenceVolume, containing_volume, windows_volumes
from ....core.extraction_failures import has_unrestored_times
from ....core.files.candidates import TIME_ORIGIN_ACQUISITION_COPY
from ....core.files.recorded_times import FileTime, file_modified, from_image
from ....core.models import ArtifactRecord
from ....core.safe_xml import UnsafeXmlError, safe_xml_parse
from ..._coverage import failed_source_record, truncated_source_record
from ..._places import EvidencePlaces
from ..._shared import (
    JSON_READ_ERRORS,
    hashed_source_or_refusal,
    mapping_field,
    stable_json_sha256_lossy,
    unreadable_source_record,
)
from ..._walk import iter_evidence_paths, sorted_evidence_files
from ..common import isoformat_from_timestamp
from .constants import PARSER_VERSION, PROVIDER_NAME
from .values import decode_text_auto, source_details
from .web_logs import (
    WEB_LOG_FOLDERS,
    WEB_SOURCE_READ_LIMIT,
    WEB_SOURCE_SUFFIXES,
    build_web_server_log_record,
    extract_query_keys,
    is_web_server_log,
    normalize_web_log_time,
    request_targets,
    web_log_source_ip,
    web_request_risk_flags,
)

LINE_RE = re.compile(r"[^\r\n]*(?:\r\n|\r|\n)|[^\r\n]+")
WEB_ROOT_FOLDERS = frozenset({"wwwroot", "htdocs", "public_html", "webapps"})
REQUEST_VALUE = r"\s*\(?\s*request\b"
# WHY: a web page names ``System.Web`` or binds ``Eval("Title")`` without running anything, so the evidence
# for an execution primitive is the call, not the word.
EXECUTION_PRIMITIVES = {
    name: re.compile(pattern, re.IGNORECASE)
    for name, pattern in (
        ("eval", rf"(?<!databinder\.)\beval(?:\s*\((?!\s*([\"'])[\w.\[\] ]+\1\s*[,)])|{REQUEST_VALUE})"),
        ("execute", rf"(?<![\w.>])execute{REQUEST_VALUE}|\bexecuteglobal\b"),
        ("assert", r"(?<![\w.>])assert\s*\("),
        ("system", r"(?<![\w.>])system\s*\("),
        ("passthru", r"\bpassthru\s*\("),
        ("shell_exec", r"\bshell_exec\s*\("),
        ("exec", r"(?<![\w.>])(?:pcntl_)?exec\s*\("),
        ("cmd.exe", r"cmd\.exe"),
        ("powershell", r"powershell"),
        ("wscript.shell", r"wscript\.shell"),
        ("processstartinfo", r"\bprocessstartinfo\b"),
        ("process.start", r"\bprocess\s*\.\s*start\s*\(|\.startinfo\b"),
        ("runtime.getruntime", r"\bruntime\s*\.\s*getruntime\b"),
    )
}


def collect_webshell_and_server_log_artifacts(root: Path, notes: list[str] | None = None) -> Iterable[ArtifactRecord]:
    files = sorted_evidence_files(root)
    sources = [path for path in files if path.suffix.lower() in WEB_SOURCE_SUFFIXES]
    place = EvidencePlaces(root, WEB_LOG_FOLDERS, "웹 서버 로그로")
    logs = []
    for path in files:
        if is_web_server_log(place(path)):
            logs.append(path)
        else:
            place.leave_out(path, is_web_server_log)
    place.tell(notes)
    files_by_name: dict[str, list[Path]] = {}
    if logs:
        for path in files:
            files_by_name.setdefault(path.name.lower(), []).append(path)
    index = WebRequestIndex(path.name.lower() for path in sources)
    for path in logs:
        try:
            log_sha256 = compute_sha256(path)
            log = build_web_server_log_record(path, log_sha256, files_by_name, partial(index.add, path, log_sha256))
            yield log
            if error := log.details.get("compression_error"):
                yield failed_source_record(
                    PROVIDER_NAME, path, f"{path.name}의 압축을 끝까지 풀지 못해 온전한 줄만 읽었습니다({error}).",
                    reason="damaged-compression", source_hashes=log.details["source_hashes"],
                )
            elif log.details.get("scan_truncated"):
                limit = log.details["unpacked_byte_limit"]
                yield truncated_source_record(
                    PROVIDER_NAME, path, f"{path.name}의 압축을 풀어 처음 {limit:,}바이트 안의 온전한 줄만 읽었습니다.",
                    rows_read=log.details["line_count_sampled"], reason="unpacked-size-limit",
                    unpacked_byte_limit=limit, source_hashes=log.details["source_hashes"],
                )
        except OSError as exc:
            yield unreadable_source_record(PROVIDER_NAME, path, exc)
        else:
            index.log_count += 1
    iis_profiles = iis_application_host_profiles(root) if sources else []
    for path in sources:
        source = hashed_source_or_refusal(PROVIDER_NAME, path, algorithms=("sha256",), retain=WEB_SOURCE_READ_LIMIT)
        if isinstance(source, ArtifactRecord):
            yield source
            continue
        with source:
            yield build_webshell_candidate(path, source.read(), source.hashes["sha256"], iis_profiles, index)


def build_webshell_candidate(
    path: Path,
    content: bytes,
    source_hash: str,
    iis_profiles: Sequence[Mapping[str, object]],
    index: WebRequestIndex,
) -> ArtifactRecord:
    text = decode_text_auto(content)
    lowered = text.lower()
    semantic_profile = webshell_semantic_profile(path, text)
    primitives = list(semantic_profile.get("execution_primitives", []))
    suspicious_terms = sorted(
        {
            *primitives,
            *(f"{name}(" for name in ("eval", "system", "passthru") if name in primitives),
            *(term for term in ("base64_decode", "request[", "request.form", "request.querystring") if term in lowered),
        }
    )
    evidence_spans = webshell_evidence_spans(text, suspicious_terms)
    rule_sidecars = find_webshell_rule_sidecars(path)
    iis_site_correlation = correlate_webshell_to_iis_config(iis_profiles, path)
    web_log_correlation = correlate_webshell_to_web_logs(
        index, path, expected_uri_paths(path, iis_site_correlation["matches"])
    )
    stat_result = path.stat()
    modified = file_modified(path, stat_result)
    # WHY: Sleuth Kit leaves the extraction timestamp on the copy. Only a listed original can order the page and log.
    copy_only = modified.origin == TIME_ORIGIN_ACQUISITION_COPY and has_unrestored_times(path)
    page_time = FileTime("") if copy_only else modified
    timeline_correlation = webshell_timeline_correlation(path, stat_result, web_log_correlation, page_time, copy_only=copy_only)
    risk_score = webshell_risk_score(suspicious_terms, semantic_profile, rule_sidecars=rule_sidecars)
    citation_package = webshell_report_citation_package(
        path=path,
        source_hash=source_hash,
        size=stat_result.st_size,
        modified_at=page_time.text,
        semantic_profile=semantic_profile,
        evidence_spans=evidence_spans,
        rule_sidecars=rule_sidecars,
        iis_site_correlation=iis_site_correlation,
        web_log_correlation=web_log_correlation,
        timeline_correlation=timeline_correlation,
        risk_score=risk_score,
    )
    return ArtifactRecord(
        provider=PROVIDER_NAME,
        artifact_type="webshell-source-candidate",
        path=str(path.resolve()),
        supported=True,
        details={
            **source_details(path, "web-source"),
            "source_hashes": {"sha256": source_hash},
            "extension": path.suffix.lower(),
            "suspicious_terms": suspicious_terms,
            "webshell_semantic_profile": semantic_profile,
            "webshell_evidence_spans": evidence_spans,
            "webshell_evidence_span_count": len(evidence_spans),
            "webshell_rule_sidecars": rule_sidecars,
            "webshell_rule_sidecar_count": len(rule_sidecars),
            "webshell_rule_validation_status": "sidecar-linked" if rule_sidecars else "not-attached",
            "iis_site_correlation": iis_site_correlation,
            "webshell_log_correlation": web_log_correlation,
            "webshell_timeline_correlation": timeline_correlation,
            "webshell_report_citation_package": citation_package,
            "webshell_report_citation_package_hash": citation_package["manifest_sha256"],
            "risk_score": risk_score,
            "preview": text[:1000],
            "scan_truncated": stat_result.st_size > WEB_SOURCE_READ_LIMIT,
            **page_time.fields("modified_at", "timestamp"),
            **(modified.fields("source_file_mtime") if copy_only else {}),
            "coverage_status": "source-rule-triage",
            "reportability": "triage",
            "parser_confidence": "medium" if suspicious_terms else "low",
            "validation_required": True,
            "validation_guidance": (
                "Web source file is rule-scored only. Confirm with web logs, filesystem timeline, malware analysis, "
                "and trusted webshell rule packs before report-grade attribution."
            ),
            "commercial_grade_ready": False,
            "commercial_grade_blockers": [
                "webshell-rule-pack-validation-required",
                "web-server-log-correlation-required",
            ],
        },
    )


def webshell_report_citation_package(
    *,
    path: Path,
    source_hash: str,
    size: int,
    modified_at: str,
    semantic_profile: Mapping[str, object],
    evidence_spans: Sequence[Mapping[str, object]],
    rule_sidecars: Sequence[Mapping[str, object]],
    iis_site_correlation: Mapping[str, object],
    web_log_correlation: Mapping[str, object],
    timeline_correlation: Mapping[str, object],
    risk_score: int,
) -> dict[str, object]:
    evidence_refs = [
        *webshell_span_refs(path, source_hash, evidence_spans),
        *webshell_rule_sidecar_refs(rule_sidecars),
        *webshell_correlation_refs(iis_site_correlation, web_log_correlation, timeline_correlation),
    ]
    package: dict[str, object] = {
        "manifest_version": "webshell-report-citation-package-v1",
        "artifact_type": "webshell-source-candidate",
        "parser": PARSER_VERSION,
        "source": {
            "path": str(path.resolve()),
            "name": path.name,
            "sha256": source_hash,
            "size": size,
            "modified_at": modified_at,
        },
        "primary_findings": {
            "language_family": semantic_profile.get("language_family", "unknown"),
            "risk_score": risk_score,
            "review_priority": semantic_profile.get("review_priority", ""),
            "execution_primitives": semantic_profile.get("execution_primitives", []),
            "request_parameter_count": len(semantic_profile.get("request_parameters", []))
            if isinstance(semantic_profile.get("request_parameters"), list)
            else 0,
            "rule_sidecar_count": len(rule_sidecars),
            "matched_request_count": web_log_correlation.get("matched_request_count", 0),
        },
        "evidence_refs": evidence_refs,
        "evidence_ref_count": len(evidence_refs),
        "reportability": {
            "allowed_use": "webshell-triage-correlation-package",
            "ready_for_court_report": False,
            "validation_required": True,
            "blockers": [
                "trusted-webshell-rule-pack-diff-required",
                "full-web-server-log-corpus-required",
                "mft-usn-timeline-required",
                "manual-malware-review-required",
            ],
        },
    }
    package["manifest_sha256"] = stable_json_sha256_lossy(package)
    return package


def webshell_span_refs(
    path: Path, source_hash: str, evidence_spans: Sequence[Mapping[str, object]]
) -> list[dict[str, object]]:
    return [
        {
            "kind": "source-code-span",
            "ref_id": f"webshell-span-{index}",
            "source_sha256": source_hash,
            "term": str(span.get("term") or "")[:120],
            "line_number": span.get("line_number"),
            "column": span.get("column"),
            "text_offset": span.get("text_offset"),
            "line_sha256": span.get("line_sha256", ""),
            "source_viewer_locator": {
                "viewer": "text-line-offset",
                "line_number": span.get("line_number"),
                "column": span.get("column"),
                "text_offset": span.get("text_offset"),
            },
            "citation_text": (
                f"{path.name}:L{span.get('line_number')}:"
                f"C{span.get('column')} term={str(span.get('term') or '')[:80]}"
            ),
        }
        for index, span in enumerate(evidence_spans[:10], start=1)
    ]


def webshell_rule_sidecar_refs(rule_sidecars: Sequence[Mapping[str, object]]) -> list[dict[str, object]]:
    refs: list[dict[str, object]] = []
    for sidecar_index, sidecar in enumerate(rule_sidecars[:5], start=1):
        matches = sidecar.get("matches") if isinstance(sidecar.get("matches"), list) else []
        sidecar_hashes = mapping_field(sidecar, "sidecar_hashes")
        for match_index, match in enumerate(matches[:10], start=1):
            if not isinstance(match, Mapping):
                continue
            refs.append(
                {
                    "kind": "external-rule-sidecar",
                    "ref_id": f"webshell-rule-{sidecar_index}-{match_index}",
                    "rule": str(match.get("rule") or "")[:160],
                    "rule_sha256": str(match.get("rule_sha256") or ""),
                    "severity": str(match.get("severity") or "")[:80],
                    "tags": match.get("tags", []),
                    "sidecar_path": sidecar.get("path", ""),
                    "sidecar_sha256": sidecar_hashes.get("sha256", ""),
                    "validation_status": sidecar.get("validation_status", ""),
                    "source_viewer_locator": {
                        "viewer": "rule-sidecar-json",
                        "match_index": match_index - 1,
                    },
                }
            )
    return refs


def webshell_correlation_refs(
    iis_site_correlation: Mapping[str, object],
    web_log_correlation: Mapping[str, object],
    timeline_correlation: Mapping[str, object],
) -> list[dict[str, object]]:
    """References for the first matching IIS site, the matching requests and the file/log order."""
    refs: list[dict[str, object]] = []
    iis_matches = iis_site_correlation.get("matches") if isinstance(iis_site_correlation.get("matches"), list) else []
    if iis_matches:
        match = iis_matches[0]
        if isinstance(match, Mapping):
            refs.append(
                {
                    "kind": "iis-site-correlation",
                    "ref_id": "webshell-iis-site-1",
                    "site_name": match.get("site_name", ""),
                    "application_pool": match.get("application_pool", ""),
                    "relative_webshell_path": match.get("relative_webshell_path", ""),
                    "config_path": match.get("config_path", ""),
                    "config_sha256": match.get("config_sha256", ""),
                    "match_basis": match.get("match_basis", ""),
                    "source_viewer_locator": {
                        "viewer": "iis-applicationhost-config",
                        "site_name": match.get("site_name", ""),
                        "application_path": match.get("application_path", ""),
                    },
                }
            )
    if web_log_correlation.get("status") == "matched":
        refs.append(
            {
                "kind": "web-log-correlation",
                "ref_id": "webshell-web-log-summary",
                "matched_request_count": web_log_correlation.get("matched_request_count", 0),
                "suspicious_request_count": web_log_correlation.get("suspicious_request_count", 0),
                "first_seen": web_log_correlation.get("first_seen"),
                "last_seen": web_log_correlation.get("last_seen"),
                "source_ips": web_log_correlation.get("source_ips", []),
                "source_viewer_locator": {
                    "viewer": "web-log-correlation",
                    "match_count": web_log_correlation.get("matched_request_count", 0),
                },
            }
        )
    if timeline_correlation.get("seconds_from_modified_to_first_log") is not None:
        refs.append(
            {
                "kind": "filesystem-log-timeline",
                "ref_id": "webshell-timeline-1",
                "relation": timeline_correlation.get("relation"),
                **{key: value for key, value in timeline_correlation.items() if key.startswith("source_modified_at")},
                "first_log_seen": timeline_correlation.get("first_log_seen"),
                "seconds_from_modified_to_first_log": timeline_correlation.get("seconds_from_modified_to_first_log"),
                "source_viewer_locator": {
                    "viewer": "timeline",
                    "basis": "source-mtime-to-web-log-first-seen",
                },
            }
        )
    return refs


def find_webshell_rule_sidecars(path: Path) -> list[dict[str, object]]:
    candidates = [
        path.with_suffix(path.suffix + ".yara.json"),
        path.with_suffix(path.suffix + ".rulematch.json"),
        path.with_suffix(path.suffix + ".rules.json"),
        path.with_suffix(".yara.json"),
        path.with_suffix(".rulematch.json"),
    ]
    sidecars: list[dict[str, object]] = []
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        payload, status, error = load_webshell_rule_sidecar(candidate)
        sidecar: dict[str, object] = {
            "path": str(candidate.resolve()),
            "sidecar_hashes": {"sha256": compute_sha256(candidate)},
            "source_sha256": compute_sha256(path),
            "parse_status": status,
            "validation_status": "external-rule-sidecar-untrusted",
            "tool_hint": webshell_rule_tool_hint(candidate),
        }
        if error:
            sidecar["error"] = error
        if isinstance(payload, Mapping):
            sidecar["matches"] = normalize_webshell_rule_matches(payload)
            sidecar["match_count"] = len(sidecar["matches"]) if isinstance(sidecar["matches"], list) else 0
        sidecars.append(sidecar)
    return sidecars


def load_webshell_rule_sidecar(path: Path, *, max_bytes: int = 2 * 1024 * 1024) -> tuple[object | None, str, str]:
    try:
        if path.stat().st_size > max_bytes:
            return None, "too-large", f"sidecar exceeds {max_bytes} bytes"
        payload = evidence_json(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, *JSON_READ_ERRORS) as exc:
        return None, "parse-failed", str(exc)[:120]
    return payload, "parsed" if isinstance(payload, Mapping) else "unsupported-json-root", ""


def webshell_rule_tool_hint(path: Path) -> str:
    name = path.name.lower()
    if "yara" in name:
        return "yara-json"
    if "rule" in name:
        return "rulematch-json"
    return "generic-rule-json"


def normalize_webshell_rule_matches(payload: Mapping[str, object], *, limit: int = 50) -> list[dict[str, object]]:
    raw_matches = payload.get("matches")
    if raw_matches is None and payload.get("rule"):
        raw_matches = [payload]
    if not isinstance(raw_matches, Sequence) or isinstance(raw_matches, (str, bytes, bytearray)):
        return []
    matches: list[dict[str, object]] = []
    for raw_match in raw_matches[:limit]:
        if not isinstance(raw_match, Mapping):
            continue
        rule_name = str(raw_match.get("rule") or raw_match.get("rule_name") or raw_match.get("name") or "")[:160]
        tags = raw_match.get("tags") if isinstance(raw_match.get("tags"), Sequence) and not isinstance(raw_match.get("tags"), (str, bytes, bytearray)) else []
        meta = mapping_field(raw_match, "meta")
        matches.append(
            {
                "rule": rule_name,
                "rule_sha256": hashlib.sha256(rule_name.encode("utf-8", errors="replace")).hexdigest() if rule_name else "",
                "tags": [str(tag)[:80] for tag in tags[:20]],
                "meta_keys": sorted(str(key)[:80] for key in meta.keys())[:20],
                "severity": str(raw_match.get("severity") or meta.get("severity") or "")[:80],
                "namespace": str(raw_match.get("namespace") or "")[:120],
                "validation_required": True,
            }
        )
    return matches


def correlate_webshell_to_iis_config(
    config_profiles: Sequence[Mapping[str, object]], path: Path
) -> dict[str, object]:
    matches: list[dict[str, object]] = []
    resolved_path = path.resolve()
    for profile in config_profiles:
        for site in profile.get("sites", []):
            if not isinstance(site, Mapping):
                continue
            for application in site.get("applications", []):
                if not isinstance(application, Mapping):
                    continue
                physical_root = application.get("resolved_physical_path")
                if not isinstance(physical_root, str) or not physical_root:
                    continue
                try:
                    relative_path = resolved_path.relative_to(Path(physical_root).resolve())
                except (OSError, ValueError):
                    continue
                app_pool = str(application.get("application_pool") or "")
                matches.append(
                    {
                        "config_path": profile.get("config_path", ""),
                        "config_sha256": profile.get("config_sha256", ""),
                        "site_name": site.get("name", ""),
                        "site_id": site.get("id", ""),
                        "bindings": site.get("bindings", []),
                        "application_path": application.get("path", ""),
                        "virtual_path": application.get("virtual_path", ""),
                        "physical_path": application.get("physical_path", ""),
                        "resolved_physical_path": physical_root,
                        "relative_webshell_path": str(relative_path),
                        "application_pool": app_pool,
                        "application_pool_identity": profile.get("application_pools", {}).get(app_pool, {}),
                        "match_basis": "webshell-under-iis-virtual-directory-root",
                        "validation_required": True,
                    }
                )
    # WHY: IIS serves a file of a nested application from the deepest folder, and the first match is the evidence cited.
    matches.sort(key=lambda match: len(str(match["relative_webshell_path"])))
    return {
        "profile_version": "iis-webshell-site-correlation-v1",
        "status": "matched" if matches else ("no-match" if config_profiles else "applicationhost-config-not-found"),
        "config_count": len(config_profiles),
        "matched_site_count": len(matches),
        "matches": matches[:10],
        "validation_required": True,
        "commercial_grade_blockers": [
            "iis-config-parser-is-bounded-correlation-not-full-configuration-audit",
            "app-pool-runtime-identity-and-event-log-correlation-required",
        ],
    }


class _RequestGroup:
    """All logged requests for one URI path."""

    def __init__(self) -> None:
        self.count = 0
        self.suspicious_count = 0
        self.times: list[str] = []
        self.source_ips: set[str] = set()
        self.matches: list[dict[str, object]] = []


class WebRequestIndex:
    """Requests of the server logs for the scripts of the evidence, by script name and URI path."""

    def __init__(self, script_names: Iterable[str]) -> None:
        self.script_names = frozenset(script_names)
        self.log_count = 0
        self.groups: dict[str, dict[str, _RequestGroup]] = {}

    def add(self, log_path: Path, log_sha256: str, row: Mapping[str, str], uri: str, log_format: str) -> None:
        for path, decoded_uri in request_targets(uri, iis=log_format == "iis-w3c"):
            uri_path = path.lower()
            name = uri_path.rsplit("/", 1)[-1]
            if name in self.script_names:
                break
        else:
            return
        group = self.groups.setdefault(name, {}).setdefault(uri_path, _RequestGroup())
        time_profile = normalize_web_log_time(row)
        normalized_time = time_profile["iso8601"]
        risk_flags = web_request_risk_flags(row, uri)
        source_ip = web_log_source_ip(row)
        group.count += 1
        group.suspicious_count += bool(risk_flags)
        if source_ip:
            group.source_ips.add(source_ip)
        if normalized_time:
            group.times = [min([*group.times, str(normalized_time)]), max([*group.times, str(normalized_time)])]
        if len(group.matches) < 25:
            group.matches.append(
                {
                    "log_path": str(log_path.resolve()),
                    "log_sha256": log_sha256,
                    "log_format": log_format,
                    "method": row.get("cs-method") or row.get("method") or "",
                    "status": row.get("sc-status") or row.get("status") or "",
                    "source_ip": source_ip,
                    "uri": uri[:500],
                    "decoded_uri": decoded_uri[:500],
                    "url_decode_applied": decoded_uri != uri,
                    "normalized_time": normalized_time,
                    "time_parse_status": time_profile.get("parse_status"),
                    "risk_flags": risk_flags,
                    "query_keys": extract_query_keys(uri),
                    "validation_required": True,
                }
            )


def expected_uri_paths(path: Path, iis_matches: object) -> set[str]:
    """URI paths that reach ``path``: from the IIS applications it lies in and from a usual web root folder name."""
    expected: set[str] = set()
    for match in iis_matches if isinstance(iis_matches, list) else []:
        parts = [str(match[key]) for key in ("application_path", "virtual_path", "relative_webshell_path")]
        expected.add("/".join(["", *(part for part in "/".join(parts).replace("\\", "/").split("/") if part)]).lower())
    folders = [part.lower() for part in path.parts]
    for index, folder in enumerate(folders[:-1]):
        if folder in WEB_ROOT_FOLDERS:
            below = folders[index + 1 :]
            expected.add("/".join(["", *(below[1:] if below[0] == "root" and folder == "webapps" else below)]))
    return expected


def correlate_webshell_to_web_logs(
    index: WebRequestIndex, path: Path, expected_paths: Collection[str] = ()
) -> dict[str, object]:
    """Requests for ``path``; those for a script of the same name in another folder count apart when the URI is known."""
    by_uri = index.groups.get(path.name.lower(), {})
    exact = [group for uri_path, group in by_uri.items() if uri_path in expected_paths]
    groups = exact or list(by_uri.values())
    basis = "web-log-request-path" if exact else "web-log-request-basename"
    times = sorted(time for group in groups for time in group.times)
    source_ips = sorted(set().union(*(group.source_ips for group in groups)))
    matches = sorted(
        ({**match, "match_basis": basis} for group in groups for match in group.matches), key=lambda match: str(match["normalized_time"] or "~")
    )
    return {
        "profile_version": "webshell-log-correlation-v1",
        "status": "matched" if matches else "no-log-match",
        "scanned_log_count": index.log_count,
        "matched_request_count": sum(group.count for group in groups),
        "same_name_other_path_request_count": sum(group.count for group in by_uri.values())
        - sum(group.count for group in groups),
        "suspicious_request_count": sum(group.suspicious_count for group in groups),
        "source_ip_count": len(source_ips),
        "source_ips": source_ips[:50],
        "first_seen": times[0] if times else None,
        "last_seen": times[-1] if times else None,
        "matches": matches[:25],
        "validation_required": True,
        "commercial_grade_blockers": ["timezone-and-log-retention-validation-required"],
    }


def webshell_timeline_correlation(
    path: Path, stat_result: os.stat_result, web_log_correlation: Mapping[str, object], modified: FileTime, *, copy_only: bool
) -> dict[str, object]:
    """Times of the page against its log hits; a page out of an image keeps only its modification time."""
    copied = from_image(path)
    first_seen = web_log_correlation.get("first_seen")
    last_seen = web_log_correlation.get("last_seen")
    delta_seconds: float | None = None
    relation = "log-correlation-not-available"
    if first_seen and copy_only:
        relation = "not-compared-modification-time-of-the-copy"
    elif isinstance(first_seen, str) and first_seen and (modified.timezone or not modified.text):
        # WHY: evidence: without the zone of the file time its distance to a log timestamp is not known.
        relation = "file-time-zone-undetermined" if modified.timezone else "file-time-unknown"
    elif isinstance(first_seen, str) and first_seen:
        try:
            modified_dt = dt.datetime.fromisoformat(modified.text)
            first_seen_dt = dt.datetime.fromisoformat(first_seen.replace("Z", "+00:00"))
            if first_seen_dt.tzinfo is None:
                first_seen_dt = first_seen_dt.replace(tzinfo=dt.timezone.utc)
            delta_seconds = round((first_seen_dt.astimezone(dt.timezone.utc) - modified_dt).total_seconds(), 3)
            if delta_seconds > 0:
                relation = "file-modified-before-first-log-hit"
            elif delta_seconds < 0:
                relation = "file-modified-after-first-log-hit"
            else:
                relation = "file-modified-at-first-log-hit"
        except ValueError:
            relation = "first-log-time-unparseable"
    return {
        "profile_version": "webshell-filesystem-log-timeline-v1",
        **({"source_modified_at": ""} if copy_only else modified.fields("source_modified_at")),
        # WHY: a file extracted from an image got its access and creation time from this program, not from the evidence.
        "source_accessed_at": "" if copied else isoformat_from_timestamp(stat_result.st_atime),
        "source_metadata_changed_at": "" if copied else isoformat_from_timestamp(stat_result.st_ctime),
        "first_log_seen": first_seen,
        "last_log_seen": last_seen,
        "seconds_from_modified_to_first_log": delta_seconds,
        "relation": relation,
        "matched_request_count": web_log_correlation.get("matched_request_count", 0),
        "suspicious_request_count": web_log_correlation.get("suspicious_request_count", 0),
        "validation_required": True,
        "commercial_grade_blockers": [
            "filesystem-timestamps-need-timezone-and-acquisition-validation",
            "mft-usn-timeline-correlation-required",
        ],
    }


def iis_application_host_profiles(root: Path, *, max_configs: int = 20) -> list[dict[str, object]]:
    profiles: list[dict[str, object]] = []
    for candidate in sorted(iter_evidence_paths(root, "applicationHost.config"), key=lambda item: str(item).lower()):
        if len(profiles) >= max_configs:
            break
        if not candidate.is_file():
            continue
        profiles.append(parse_iis_application_host_config(root, candidate))
    return profiles


def parse_iis_application_host_config(root: Path, config_path: Path) -> dict[str, object]:
    profile: dict[str, object] = {
        "config_path": str(config_path.resolve()),
        "config_sha256": compute_sha256(config_path),
        "parse_status": "not-parsed",
        "sites": [],
        "application_pools": {},
    }
    try:
        tree = safe_xml_parse(config_path)
    except (OSError, ET.ParseError, UnsafeXmlError) as exc:
        profile["parse_status"] = "parse-failed"
        profile["error"] = str(exc)[:160]
        return profile
    root_element = tree.getroot()
    application_pools: dict[str, dict[str, object]] = {}
    for pool in root_element.findall(".//applicationPools/add"):
        name = str(pool.attrib.get("name", ""))
        process_model = pool.find("processModel")
        identity = str(process_model.attrib.get("identityType", "")) if process_model is not None else ""
        username = str(process_model.attrib.get("userName", "")) if process_model is not None else ""
        if name:
            application_pools[name] = {
                "identity_type": identity,
                "user_name_present": bool(username),
                "user_name_sha256": hashlib.sha256(username.encode("utf-8", errors="replace")).hexdigest() if username else "",
            }
    default_pool = iis_default_pool(root_element.find(".//sites"))
    volumes = windows_volumes(root)
    volume = containing_volume(config_path, volumes)
    drives = {item.drive: item.path for item in reversed(volumes) if item.drive and _same_collection(item, volume)}
    sites: list[dict[str, object]] = []
    for site in root_element.findall(".//sites/site"):
        site_profile: dict[str, object] = {
            "name": site.attrib.get("name", ""),
            "id": site.attrib.get("id", ""),
            "application_pool": "",
            "bindings": [
                {
                    "protocol": binding.attrib.get("protocol", ""),
                    "binding_information": binding.attrib.get("bindingInformation", ""),
                }
                for binding in site.findall("./bindings/binding")
            ],
            "applications": [],
        }
        applications: list[dict[str, object]] = []
        for application in site.findall("./application"):
            app_pool = application.attrib.get("applicationPool") or iis_default_pool(site) or default_pool
            if application.attrib.get("path") == "/":
                site_profile["application_pool"] = app_pool
            for virtual_directory in application.findall("./virtualDirectory"):
                physical_path = virtual_directory.attrib.get("physicalPath", "")
                applications.append(
                    {
                        "path": application.attrib.get("path", ""),
                        "application_pool": app_pool,
                        "virtual_path": virtual_directory.attrib.get("path", ""),
                        "physical_path": physical_path,
                        "resolved_physical_path": str(resolve_iis_physical_path(volume.path, physical_path, drives) or ""),
                    }
                )
        site_profile["applications"] = applications
        sites.append(site_profile)
    profile.update(
        {
            "parse_status": "parsed",
            "sites": sites,
            "site_count": len(sites),
            "application_pools": application_pools,
            "application_pool_count": len(application_pools),
        }
    )
    return profile


def iis_default_pool(parent: ET.Element | None) -> str:
    """``applicationPool`` that the ``applicationDefaults`` of a site (or of all sites) gives to its applications."""
    defaults = parent.find("./applicationDefaults") if parent is not None else None
    return defaults.attrib.get("applicationPool", "") if defaults is not None else ""


def _same_collection(item: EvidenceVolume, volume: EvidenceVolume) -> bool:
    return bool(volume.drive) and item.path.parent == volume.path.parent


def resolve_iis_physical_path(root: Path, physical_path: str, drives: Mapping[str, Path] | None = None) -> Path | None:
    """Folder below the volume folder ``root``, or ``None`` for a network share, whose files are not part of the evidence.

    ``drives`` maps the drive letters of a collection to their folders; a drive that was not collected gives ``None``.
    """
    value = physical_path.replace("/", "\\")
    lowered = value.lower()
    if lowered.startswith("\\\\"):
        return None
    if lowered.startswith("%systemdrive%\\"):
        return root / value.split("\\", 1)[1].replace("\\", "/")
    if lowered.startswith(("%systemroot%\\", "%windir%\\")):
        return root / "Windows" / value.split("\\", 1)[1].replace("\\", "/")
    drive_match = re.match(r"^(?P<drive>[A-Za-z]):\\(?P<rest>.*)", value)
    if drive_match:
        base = drives.get(drive_match["drive"].upper()) if drives else root
        if base is None:
            return None
        return base / drive_match.group("rest").replace("\\", "/")
    return root / value.lstrip("\\").replace("\\", "/")


def webshell_evidence_spans(text: str, terms: Sequence[str], *, limit: int = 50) -> list[dict[str, object]]:
    spans: list[dict[str, object]] = []
    patterns = [
        (term, EXECUTION_PRIMITIVES.get(term.rstrip("(")) or re.compile(re.escape(term), re.IGNORECASE))
        for term in sorted({term.lower() for term in terms if term}, key=len, reverse=True)
    ]
    offset = 0
    for line_number, raw_line in enumerate(LINE_RE.findall(text), start=1):
        line = raw_line.rstrip("\r\n")
        for term, pattern in patterns:
            match = pattern.search(line)
            if match is None:
                continue
            column = match.start()
            preview = line.strip()[:500]
            spans.append(
                {
                    "term": term,
                    "line_number": line_number,
                    "column": column + 1,
                    "text_offset": offset + column,
                    "line_preview": preview,
                    "line_sha256": hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest(),
                    "source_quote_status": "bounded-line-preview",
                    "validation_required": True,
                }
            )
            if len(spans) >= limit:
                return spans
        offset += len(raw_line)
    return spans


def webshell_semantic_profile(path: Path, text: str) -> dict[str, object]:
    lowered = text.lower()
    execution_primitives = sorted(name for name, pattern in EXECUTION_PRIMITIVES.items() if pattern.search(text))
    request_parameters = extract_webshell_request_parameters(text)
    obfuscation_indicators = sorted(
        token
        for token in (
            "base64_decode",
            "frombase64string",
            "chr(",
            "charcode",
            "xor",
            "gzip",
            "deflate",
            "rot13",
        )
        if token in lowered
    )
    file_operation_indicators = sorted(
        token
        for token in (
            "upload",
            "saveas",
            "writeallbytes",
            "file_put_contents",
            "move_uploaded_file",
            "deletefile",
            "unlink(",
        )
        if token in lowered
    )
    return {
        "profile_version": "webshell-semantic-profile-v1",
        "language_family": webshell_language_family(path),
        "execution_primitives": execution_primitives,
        "request_parameters": request_parameters,
        "request_parameter_count": len(request_parameters),
        "obfuscation_indicators": obfuscation_indicators,
        "file_operation_indicators": file_operation_indicators,
        "review_priority": "high" if execution_primitives and request_parameters else ("medium" if execution_primitives or request_parameters else "low"),
        "source_code_semantics_status": "rule-profile-triage",
        "validation_required": True,
        "commercial_grade_blockers": [
            "yara-signature-pack-validation-required",
            "manual-malware-review-required",
            "server-log-and-filesystem-timeline-correlation-required",
        ],
    }


def webshell_language_family(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in {".asp", ".aspx", ".ashx", ".asmx", ".cshtml"}:
        return "asp-dotnet"
    if suffix == ".php":
        return "php"
    if suffix in {".jsp", ".jspx"}:
        return "java-jsp"
    return "unknown-web-source"


def extract_webshell_request_parameters(text: str, *, limit: int = 25) -> list[dict[str, object]]:
    patterns = [
        ("asp-request-indexer", r"(?i)\bRequest\s*[(\[]\s*['\"](?P<name>[A-Za-z0-9_.:-]{1,80})['\"]\s*[)\]]"),
        ("asp-request-querystring", r"(?i)\bRequest\.(?:QueryString|Form|Item|Params|Cookies|Headers)\s*[(\[]\s*['\"](?P<name>[A-Za-z0-9_.:-]{1,80})['\"]\s*[)\]]"),
        ("php-request-array", r"(?i)\$_(?:REQUEST|GET|POST|COOKIE)\s*\[\s*['\"](?P<name>[A-Za-z0-9_.:-]{1,80})['\"]\s*\]"),
        ("jsp-get-parameter", r"(?i)\brequest\.getParameter\s*\(\s*['\"](?P<name>[A-Za-z0-9_.:-]{1,80})['\"]\s*\)"),
    ]
    seen: set[tuple[str, str]] = set()
    parameters: list[dict[str, object]] = []
    for basis, pattern in patterns:
        for match in re.finditer(pattern, text):
            name = match.group("name")
            key = (basis, name.lower())
            if key in seen:
                continue
            seen.add(key)
            parameters.append(
                {
                    "name": name,
                    "name_sha256": hashlib.sha256(name.encode("utf-8", errors="replace")).hexdigest(),
                    "match_basis": basis,
                    "text_offset": match.start("name"),
                    "validation_required": True,
                }
            )
            if len(parameters) >= limit:
                return parameters
    return parameters


def webshell_risk_score(
    suspicious_terms: Sequence[str],
    semantic_profile: Mapping[str, object],
    *,
    rule_sidecars: Sequence[Mapping[str, object]] | None = None,
) -> int:
    score = len(suspicious_terms) * 12
    if semantic_profile.get("execution_primitives"):
        score += 25
    if semantic_profile.get("request_parameters"):
        score += 25
    if semantic_profile.get("obfuscation_indicators"):
        score += 15
    if semantic_profile.get("file_operation_indicators"):
        score += 10
    if rule_sidecars:
        match_count = sum(int(sidecar.get("match_count", 0)) for sidecar in rule_sidecars if isinstance(sidecar.get("match_count", 0), int))
        score += min(25, match_count * 10)
    return min(100, score)
