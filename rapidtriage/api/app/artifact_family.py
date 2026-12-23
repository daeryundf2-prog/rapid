"""``catalog_family`` condition of the artifact grid: rows by parser-type family."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache

from fastapi import HTTPException

from ...core.triage_rules import load_catalog
from ...core.triage_rules.catalog import Catalog

# Catalog IDs start with a letter. This bucket also holds rows with no parser type.
UNCLASSIFIED = "__unclassified__"


def parser_type(row: Mapping[str, object]) -> str:
    value = row.get("artifact_type")
    return value if isinstance(value, str) else ""


def classifier(catalog: Catalog) -> Callable[[str], str]:
    # Most runs contain many records of each type; resolve a type once per request.
    @lru_cache(maxsize=2048)
    def family_id(artifact_type: str) -> str:
        return catalog.family_for(artifact_type) or UNCLASSIFIED

    return family_id


@dataclass(frozen=True)
class FamilySelection:
    ids: frozenset[str]
    version: str
    classify: Callable[[str], str]

    def matches(self, row: Mapping[str, object]) -> bool:
        return self.classify(parser_type(row)) in self.ids

    @classmethod
    def parse(cls, values: Sequence[str]) -> FamilySelection:
        catalog = load_catalog()
        ids = frozenset(value.strip() for value in values)
        supported = {family["id"] for family in catalog.families} | {UNCLASSIFIED}
        if not ids <= supported:
            raise HTTPException(status_code=422, detail="지원하지 않는 아티팩트 계열입니다")
        return cls(ids, catalog.version, classifier(catalog))
