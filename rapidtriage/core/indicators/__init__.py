"""Indicator extraction from run outputs with rule hits and local threat-intelligence enrichment."""

from __future__ import annotations

from .extraction import NATIVE_FIELD_POLICY, collect_indicators_from_stream
from .field_policy import PROVENANCE_LEAF_RE
from .row_walk import MAX_SCALAR_LENGTH
from .summary import build_indicator_summary
from .ti_package import build_indicator_ti_enrichment_package
from .ti_policy import IndicatorSummaryError
from .ti_validation import build_ioc_ti_trusted_diff, ioc_ti_core_accuracy_gates
from .tokens import HASH_RE, IP_RE, URL_RE, url_indicator_status

__all__ = [
    "HASH_RE",
    "IP_RE",
    "MAX_SCALAR_LENGTH",
    "NATIVE_FIELD_POLICY",
    "PROVENANCE_LEAF_RE",
    "URL_RE",
    "IndicatorSummaryError",
    "build_indicator_summary",
    "build_indicator_ti_enrichment_package",
    "build_ioc_ti_trusted_diff",
    "collect_indicators_from_stream",
    "ioc_ti_core_accuracy_gates",
    "url_indicator_status",
]
