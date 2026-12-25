"""Scan matchers, one per searchable run output."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path

from ..doc_text.decoding import decode_text_bytes
from ..docs import build_preview, extract_text
from ..docs.mail_text import document_hit
from ..files import CATEGORY_RULES
from ..files.categories import OTHER_CATEGORY
from ..image_io import imread_unicode_safe
from ..search_budget import SourceScan
from ..textnorm import json_search_text
from .matching import (
    build_keyword_match_plan,
    build_search_match_metadata,
    match_keywords,
)
from .outputs import (
    compact_json_preview,
    iter_artifact_rows_safe,
    iter_output_array,
    iter_path_array,
)

IMAGE_EXTS = set(CATEGORY_RULES["images"]["extensions"])


class MatchLimit:
    """Collects a scan's matches until ``limit`` of them would be shown (0: never full).

    ``accepts`` is the request's row filter; a match ``hidden`` holds for is kept but not counted.
    """

    def __init__(
        self,
        limit: int,
        *,
        accepts: Callable[[Mapping[str, object]], bool] | None = None,
        hidden: Callable[[Mapping[str, object]], bool] | None = None,
    ) -> None:
        self.limit = limit
        self.accepts = accepts
        self.hidden = hidden
        self.count = 0

    @property
    def reached(self) -> bool:
        return bool(self.limit) and self.count >= self.limit

    def add(self, matches: list[dict[str, object]], match: dict[str, object]) -> bool:
        """Append an accepted ``match``; whether the limit is reached now."""
        if self.accepts is None or self.accepts(match):
            matches.append(match)
            if self.hidden is None or not self.hidden(match):
                self.count += 1
        return self.reached


def _match_limit(limit: int | MatchLimit) -> MatchLimit:
    return limit if isinstance(limit, MatchLimit) else MatchLimit(limit)


def search_docs(
    outputs: Mapping[str, object],
    keywords: Sequence[str],
    *,
    limit: int | MatchLimit,
    search_options: Mapping[str, object] | None = None,
    scan: SourceScan | None = None,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    raw_docs_path = outputs.get("docs")
    if not raw_docs_path:
        return [], []
    docs_path = Path(str(raw_docs_path))
    matches = []
    errors: list[dict[str, object]] = []
    plan = build_keyword_match_plan(keywords, search_options=search_options)
    bound = _match_limit(limit)
    for item in iter_path_array(docs_path, "extraction_errors", scan=scan):
        normalized_error = normalize_document_extraction_error(item)
        if normalized_error:
            errors.append(normalized_error)
    skipped_paths = {str(error.get("path", "")) for error in errors if error.get("path")}
    result_index_by_path = {
        str(item.get("path")): index
        for index, item in enumerate(iter_path_array(docs_path, "results", scan=scan))
        if isinstance(item, Mapping) and item.get("path")
    }
    for index, candidate in enumerate(iter_path_array(docs_path, "candidates", scan=scan)):
        if not isinstance(candidate, Mapping):
            continue
        if scan is not None and not scan.tick():
            break
        path = Path(str(candidate.get("path", "")))
        if str(path) in skipped_paths:
            continue
        kind = str(candidate.get("kind", ""))
        try:
            text = extract_text(path, kind)
        except Exception as exc:
            if scan is not None:
                scan.unread_documents += 1
            errors.append(
                {
                    "path": str(path),
                    "kind": kind,
                    "error": f"{type(exc).__name__}: {exc}",
                    "reason": "text-extraction-failed",
                    "error_type": type(exc).__name__,
                    "message": str(exc),
                    "recoverable": True,
                    "effect": "document-skipped-search-continues",
                }
            )
            text = ""
        matched = match_keywords(text, keywords, search_options=search_options, plan=plan, scan=scan)
        if not matched:
            continue
        reached = bound.add(
            matches,
            {
                "source": "documents",
                "kind": kind,
                "path": str(path),
                **document_hit(candidate, text, matched[0]),
                "matched_keywords": matched,
                "preview": build_preview(text, matched[0]),
                "search_match": build_search_match_metadata(text, keywords, search_options=search_options),
                # WHY: A document outside the run's keyword hits (docs.json ``results``) is still a docs.json
                # candidate; its candidates ordinal names the source record the case DB resolves for a verdict.
                "pointer": f"/results/{result_index_by_path[str(path)]}" if str(path) in result_index_by_path else f"/candidates/{index}",
            },
        )
        if reached:
            break
    return matches, errors


def normalize_document_extraction_error(item: object) -> dict[str, object] | None:
    if not isinstance(item, Mapping):
        return None
    error_type = str(item.get("error_type") or item.get("type") or "DocumentExtractionError")
    message = str(item.get("message") or item.get("error") or "document extraction skipped")
    normalized: dict[str, object] = {
        "path": str(item.get("path", "")),
        "kind": str(item.get("kind", "")),
        "error": f"{error_type}: {message}",
        "reason": str(item.get("reason", "document-extraction-skipped")),
        "error_type": error_type,
        "message": message,
        "recoverable": bool(item.get("recoverable", True)),
        "effect": str(item.get("effect", "document-skipped-search-continues")),
    }
    if "size" in item:
        normalized["size"] = item.get("size")
    return normalized


def search_files(
    outputs: Mapping[str, object],
    keywords: Sequence[str],
    *,
    limit: int | MatchLimit,
    search_options: Mapping[str, object] | None = None,
    scan: SourceScan | None = None,
) -> list[dict[str, object]]:
    matches = []
    plan = build_keyword_match_plan(keywords, search_options=search_options)
    bound = _match_limit(limit)
    for index, candidate in enumerate(iter_output_array(outputs, "files", "candidates", scan=scan)):
        if not isinstance(candidate, Mapping):
            continue
        if scan is not None and not scan.tick():
            break
        haystack = json_search_text(json.dumps(candidate, ensure_ascii=False))
        matched = match_keywords(haystack, keywords, search_options=search_options, plan=plan, scan=scan)
        if not matched:
            continue
        path = str(candidate.get("path", ""))
        reached = bound.add(
            matches,
            {
                "source": "files",
                "kind": ",".join(str(item) for item in candidate.get("categories", [])),
                "path": path,
                "title": str(candidate.get("name") or Path(path).name),
                "matched_keywords": matched,
                "preview": path,
                "search_match": build_search_match_metadata(haystack, keywords, search_options=search_options),
                "pointer": f"/candidates/{index}",
                "metadata": dict(candidate),
            },
        )
        if reached:
            return matches
    for index, row in enumerate(iter_output_array(outputs, "files", "inventory", scan=scan)):
        if not isinstance(row, Mapping):
            continue
        if scan is not None and not scan.tick():
            break
        match = inventory_match(row, index, keywords, search_options=search_options, plan=plan, scan=scan)
        if match is not None and bound.add(matches, match):
            break
    return matches


def inventory_match(
    row: Mapping[str, object],
    index: int,
    keywords: Sequence[str],
    *,
    search_options: Mapping[str, object] | None,
    plan: Sequence[Mapping[str, object]],
    scan: SourceScan | None,
) -> dict[str, object] | None:
    """The match of a file outside the selected categories: only its path is searched, which is what the case DB indexes of it."""
    path = str(row.get("path", ""))
    haystack = json_search_text(json.dumps(path, ensure_ascii=False))
    matched = match_keywords(haystack, keywords, search_options=search_options, plan=plan, scan=scan)
    if not matched:
        return None
    return {
        "source": "files",
        "kind": ",".join(str(item) for item in row.get("categories") or []) or OTHER_CATEGORY,
        "path": path,
        "title": str(row.get("name") or Path(path).name),
        "matched_keywords": matched,
        "preview": path,
        "search_match": build_search_match_metadata(haystack, keywords, search_options=search_options),
        "pointer": f"/inventory/{index}",
        "metadata": dict(row),
    }


def search_artifacts(
    outputs: Mapping[str, object],
    keywords: Sequence[str],
    *,
    limit: int | MatchLimit,
    search_options: Mapping[str, object] | None = None,
    scan: SourceScan | None = None,
    include_web: bool = True,
    include_other: bool = True,
) -> list[dict[str, object]]:
    matches = []
    plan = build_keyword_match_plan(keywords, search_options=search_options)
    bound = _match_limit(limit)
    for output_name, raw_path in sorted(outputs.items()):
        name = str(output_name)
        if not name.startswith("artifacts_"):
            continue
        artifact_kind = name.removeprefix("artifacts_")
        source = "web" if artifact_kind == "browser" else "artifacts"
        if not (include_web if source == "web" else include_other):
            continue
        for index, artifact in enumerate(iter_artifact_rows_safe(Path(str(raw_path)), scan=scan)):
            if not isinstance(artifact, Mapping):
                continue
            if scan is not None and not scan.tick():
                return matches
            haystack = json_search_text(json.dumps(artifact, ensure_ascii=False))
            matched = match_keywords(haystack, keywords, search_options=search_options, plan=plan, scan=scan)
            if not matched:
                continue
            path = str(artifact.get("path", ""))
            title = str(artifact.get("artifact_type") or artifact_kind)
            reached = bound.add(
                matches,
                {
                    "source": source,
                    "kind": artifact_kind,
                    "path": path,
                    "title": title,
                    "matched_keywords": matched,
                    "preview": compact_json_preview(artifact),
                    "search_match": build_search_match_metadata(haystack, keywords, search_options=search_options),
                    "pointer": f"/artifacts/{index}",
                    "metadata": dict(artifact),
                },
            )
            if reached:
                return matches
    return matches


def search_timeline(
    outputs: Mapping[str, object],
    keywords: Sequence[str],
    *,
    limit: int | MatchLimit,
    search_options: Mapping[str, object] | None = None,
    scan: SourceScan | None = None,
) -> list[dict[str, object]]:
    matches = []
    plan = build_keyword_match_plan(keywords, search_options=search_options)
    bound = _match_limit(limit)
    for index, event in enumerate(iter_output_array(outputs, "timeline", "events", scan=scan)):
        if not isinstance(event, Mapping):
            continue
        if scan is not None and not scan.tick():
            break
        haystack = json_search_text(json.dumps(event, ensure_ascii=False))
        matched = match_keywords(haystack, keywords, search_options=search_options, plan=plan, scan=scan)
        if not matched:
            continue
        reached = bound.add(
            matches,
            {
                "source": "timeline",
                "kind": str(event.get("event_type", "")),
                "path": str(event.get("path", "")),
                "title": str(event.get("summary", "timeline event")),
                "matched_keywords": matched,
                "preview": compact_json_preview(event),
                "search_match": build_search_match_metadata(haystack, keywords, search_options=search_options),
                "pointer": f"/events/{index}",
                "metadata": dict(event),
            },
        )
        if reached:
            break
    return matches


def search_indicators(
    outputs: Mapping[str, object],
    keywords: Sequence[str],
    *,
    limit: int | MatchLimit,
    search_options: Mapping[str, object] | None = None,
    scan: SourceScan | None = None,
) -> list[dict[str, object]]:
    raw_indicators_path = outputs.get("indicators")
    if not raw_indicators_path:
        return []
    indicators_path = Path(str(raw_indicators_path))
    matches = []
    plan = build_keyword_match_plan(keywords, search_options=search_options)
    bound = _match_limit(limit)
    for index, indicator in enumerate(iter_path_array(indicators_path, "indicators", scan=scan)):
        if not isinstance(indicator, Mapping):
            continue
        if scan is not None and not scan.tick():
            return matches
        haystack = json_search_text(json.dumps(indicator, ensure_ascii=False))
        matched = match_keywords(haystack, keywords, search_options=search_options, plan=plan, scan=scan)
        if not matched:
            continue
        sources = indicator.get("sources")
        first_source = sources[0] if isinstance(sources, list) and sources and isinstance(sources[0], Mapping) else {}
        path = str(first_source.get("path") or first_source.get("source_path") or "")
        indicator_type = str(indicator.get("type") or "indicator")
        indicator_value = str(indicator.get("value") or "")
        reached = bound.add(
            matches,
            {
                "source": "indicators",
                "kind": indicator_type,
                "path": path,
                "title": f"{indicator_type}: {indicator_value}" if indicator_value else indicator_type,
                "matched_keywords": matched,
                "preview": compact_json_preview(indicator),
                "search_match": build_search_match_metadata(haystack, keywords, search_options=search_options),
                "pointer": f"/indicators/{index}",
                "metadata": dict(indicator),
            },
        )
        if reached:
            break
    if not bound.reached:
        matches.extend(
            search_ioc_scanner_hits(
                indicators_path,
                keywords,
                limit=bound,
                search_options=search_options,
                scan=scan,
            )
        )
    return matches


def search_ioc_scanner_hits(
    payload: Mapping[str, object] | Path,
    keywords: Sequence[str],
    *,
    limit: int | MatchLimit,
    search_options: Mapping[str, object] | None = None,
    scan: SourceScan | None = None,
) -> list[dict[str, object]]:
    matches = []
    if isinstance(payload, Mapping):
        hits: Iterable = (
            item for item in payload.get("ioc_scanner_hits", []) if isinstance(item, Mapping)
        )
    else:
        hits = iter_path_array(Path(str(payload)), "ioc_scanner_hits", scan=scan)
    plan = build_keyword_match_plan(keywords, search_options=search_options)
    bound = _match_limit(limit)
    for index, hit in enumerate(hits):
        if not isinstance(hit, Mapping):
            continue
        if scan is not None and not scan.tick():
            break
        haystack = json_search_text(json.dumps(hit, ensure_ascii=False))
        matched = match_keywords(haystack, keywords, search_options=search_options, plan=plan, scan=scan)
        if not matched:
            continue
        sources = hit.get("sources")
        first_source = sources[0] if isinstance(sources, list) and sources and isinstance(sources[0], Mapping) else {}
        path = str(first_source.get("path") or first_source.get("source_path") or "")
        hit_type = str(hit.get("type") or "ioc")
        hit_value = str(hit.get("value") or "")
        rule_id = str(hit.get("rule_id") or "")
        title = f"IOC scanner: {rule_id} {hit_type}:{hit_value}".strip()
        reached = bound.add(
            matches,
            {
                "source": "indicators",
                "kind": "ioc-scanner-hit",
                "path": path,
                "title": title,
                "matched_keywords": matched,
                "preview": compact_json_preview(hit),
                "search_match": build_search_match_metadata(haystack, keywords, search_options=search_options),
                "pointer": f"/ioc_scanner_hits/{index}",
                "metadata": dict(hit),
            },
        )
        if reached:
            break
    return matches


def _match_ocr_sidecars(
    outputs: Mapping[str, object],
    keywords: Sequence[str],
    matches: list[dict[str, object]],
    errors: list[dict[str, str]],
    *,
    limit: MatchLimit,
    search_options: Mapping[str, object] | None,
    scan: SourceScan | None,
    plan: Sequence[Mapping[str, object]],
) -> set[int] | None:
    """Append sidecar hits; candidate indices that hit, or ``None`` when the budget or ``limit`` ended the search."""
    matched_indices: set[int] = set()
    for index, candidate in enumerate(iter_output_array(outputs, "files", "candidates", scan=scan)):
        if not isinstance(candidate, Mapping):
            continue
        path = Path(str(candidate.get("path", "")))
        if path.suffix.lower() not in IMAGE_EXTS:
            continue
        if scan is not None and not scan.tick():
            return None
        for sidecar in find_ocr_sidecars(path):
            try:
                text = decode_text_bytes(sidecar.read_bytes())
            except OSError as exc:
                errors.append({"path": str(sidecar), "error": str(exc)})
                continue
            matched = match_keywords(text, keywords, search_options=search_options, plan=plan, scan=scan)
            if not matched:
                continue
            reached = limit.add(
                matches,
                {
                    "source": "ocr",
                    "kind": f"{path.suffix.lower().lstrip('.')}-sidecar",
                    "path": str(path),
                    "title": f"{path.name} OCR sidecar",
                    "matched_keywords": matched,
                    "preview": build_preview(text, matched[0]),
                    "search_match": build_search_match_metadata(text, keywords, search_options=search_options),
                    "pointer": f"/candidates/{index}",
                    "metadata": {
                        **dict(candidate),
                        "ocr_source": "sidecar",
                        "ocr_sidecar_path": str(sidecar),
                    },
                },
            )
            matched_indices.add(index)
            if reached:
                return None
    return matched_indices


def search_ocr(
    outputs: Mapping[str, object],
    keywords: Sequence[str],
    *,
    limit: int | MatchLimit,
    search_options: Mapping[str, object] | None = None,
    scan: SourceScan | None = None,
    live_ocr: bool = True,
) -> tuple[list[dict[str, object]], list[dict[str, str]]]:
    """OCR sidecar text first, then (``live_ocr``) Tesseract on each image."""
    matches: list[dict[str, object]] = []
    errors: list[dict[str, str]] = []
    plan = build_keyword_match_plan(keywords, search_options=search_options)
    bound = _match_limit(limit)
    sidecar_matched_candidate_indices = _match_ocr_sidecars(
        outputs, keywords, matches, errors, limit=bound, search_options=search_options, scan=scan, plan=plan
    )
    if sidecar_matched_candidate_indices is None or not live_ocr:
        return matches, errors
    try:
        import cv2
        import pytesseract

        # Fail once when the tesseract binary is missing instead of decoding
        # every image only to fail per image.
        pytesseract.get_tesseract_version()
    except Exception as exc:
        if matches:
            errors.append({"path": "", "error": f"OCR engine dependencies unavailable after sidecar search: {exc}"})
            return matches, errors
        return [], [{"path": "", "error": f"OCR dependencies unavailable: {exc}"}]

    from ...artifacts.media import opencv_decode_refusal

    for index, candidate in enumerate(iter_output_array(outputs, "files", "candidates", scan=scan)):
        if not isinstance(candidate, Mapping):
            continue
        if index in sidecar_matched_candidate_indices:
            continue
        path = Path(str(candidate.get("path", "")))
        if path.suffix.lower() not in IMAGE_EXTS:
            continue
        if scan is not None and not scan.tick():
            break
        try:
            # WHY: OpenCV picks its decoder from content bytes, and a few-KB evidence file can claim a canvas it
            # allocates in full: only a sized DECODABLE_IMAGE_FORMATS image within media's decode ceiling is decoded.
            if reason := opencv_decode_refusal(path):
                errors.append({"path": str(path), "error": reason})
                continue
            image = imread_unicode_safe(cv2, path)
            if image is None:
                raise OSError("image could not be decoded")
            text = pytesseract.image_to_string(image)
        except Exception as exc:
            errors.append({"path": str(path), "error": str(exc)})
            continue
        matched = match_keywords(text, keywords, search_options=search_options, plan=plan, scan=scan)
        if not matched:
            continue
        reached = bound.add(
            matches,
            {
                "source": "ocr",
                "kind": path.suffix.lower().lstrip("."),
                "path": str(path),
                "title": path.name,
                "matched_keywords": matched,
                "preview": build_preview(text, matched[0]),
                "search_match": build_search_match_metadata(text, keywords, search_options=search_options),
                "pointer": f"/candidates/{index}",
                "metadata": dict(candidate),
            },
        )
        if reached:
            break
    return matches, errors


def find_ocr_sidecars(path: Path) -> list[Path]:
    candidates = [
        path.with_suffix(path.suffix + ".ocr.txt"),
        path.with_suffix(path.suffix + ".txt"),
        path.with_suffix(".ocr.txt"),
        path.with_suffix(".txt"),
        path.with_suffix(".srt"),
        path.with_suffix(".vtt"),
    ]
    output = []
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen or not candidate.is_file():
            continue
        seen.add(candidate)
        output.append(candidate)
    return output
