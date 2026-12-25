"""The source limit and error type of the indicator summary."""

from __future__ import annotations

DEFAULT_MAX_SOURCES_PER_INDICATOR = 10


class IndicatorSummaryError(ValueError):
    """Raised when indicator summary input cannot be loaded."""
