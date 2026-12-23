"""Keyword, IOC and YARA-lite rules that annotate run payloads."""

from __future__ import annotations

from .annotate import (
    StreamingArtifactAnnotator,
    StreamingTimelineAnnotator,
    annotate_artifacts_payload,
    annotate_docs_payload,
    annotate_files_payload,
)
from .loading import YARA_RULE_EXTS, load_rule_set, parse_rule_set
from .matching import _RuleEvaluator, build_context, match_substrings
from .model import Rule, RuleConfigError, RuleSet
from .summaries import summarize_payload_annotations
from .text_extract import _extract_pdf_literal_strings

__all__ = [
    "YARA_RULE_EXTS",
    "Rule",
    "RuleConfigError",
    "RuleSet",
    "StreamingArtifactAnnotator",
    "StreamingTimelineAnnotator",
    "_RuleEvaluator",
    "_extract_pdf_literal_strings",
    "annotate_artifacts_payload",
    "annotate_docs_payload",
    "annotate_files_payload",
    "build_context",
    "load_rule_set",
    "match_substrings",
    "parse_rule_set",
    "summarize_payload_annotations",
]
