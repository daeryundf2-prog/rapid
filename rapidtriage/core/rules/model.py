"""Rule, rule set and record context value types."""

from __future__ import annotations

from dataclasses import dataclass


class RuleConfigError(ValueError):
    """Raised when a rapidtriage rule file is invalid."""


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    ext: tuple[str, ...] = ()
    path_terms: tuple[str, ...] = ()
    artifact_types: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    hashes: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    urls: tuple[str, ...] = ()
    date_after: str | None = None
    date_before: str | None = None
    date_on: str | None = None
    match_all: bool = False
    """Every term must match, not one of each kind."""


@dataclass(frozen=True)
class SkippedRule:
    """A rule of the file that was not applied, and the construct that is not supported."""

    rule: str
    reason: str


@dataclass(frozen=True)
class RuleSet:
    path: str
    format: str
    rules: tuple[Rule, ...]
    source_record: dict[str, object] | None = None
    skipped_rules: tuple[SkippedRule, ...] = ()

    @property
    def rule_count(self) -> int:
        return len(self.rules)


@dataclass
class RecordContext:
    path: str = ""
    extension: str = ""
    artifact_type: str = ""
    timestamp: str | None = None
    timestamp_zone_unknown: bool = False
    text_values: tuple[str, ...] = ()
    url_values: tuple[str, ...] = ()
    domain_values: tuple[str, ...] = ()
    hash_path: str | None = None
