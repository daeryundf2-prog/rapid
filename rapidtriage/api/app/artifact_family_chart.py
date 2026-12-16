"""Artifact-family chart counts and its grid drilldown use one parser-type classifier."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache

from fastapi import HTTPException

from ...core.jobs import RunJobStore
from ...core.triage_rules import load_catalog
from ...core.triage_rules.catalog import Catalog
from .helpers import get_named_output, get_output_path
from .jsonl_records import iter_artifact_records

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


def count_artifact_families(
    store: RunJobStore,
    run_id: str,
    outputs: Mapping[str, object],
    matches: Callable[[Mapping[str, object]], bool] | None,
) -> dict[str, object]:
    catalog = load_catalog()
    classify = classifier(catalog)
    counts: Counter[str] = Counter()
    unknown: Counter[str] = Counter()
    for name in sorted(outputs):
        if not name.startswith("artifacts_"):
            continue
        payload = get_named_output(store, run_id, name)
        path = get_output_path(store, run_id, name)
        try:
            for _, row in iter_artifact_records(payload, payload_path=path):
                if matches is not None and not matches(row):
                    continue
                artifact_type = parser_type(row)
                family = classify(artifact_type)
                counts[family] += 1
                if family == UNCLASSIFIED:
                    unknown[artifact_type] += 1
        except (FileNotFoundError, PermissionError) as exc:
            raise HTTPException(
                status_code=404 if isinstance(exc, FileNotFoundError) else 403,
                detail="계열 집계에 필요한 아티팩트 행을 읽을 수 없습니다",
            ) from exc

    labels = {family["id"]: family["label"] for family in catalog.families}
    labels[UNCLASSIFIED] = "미분류"
    return {
        "total_rows": sum(counts.values()),
        "families": [
            {"id": family, "label": labels[family], "count": count}
            for family, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
        ],
        "unclassified_types": [
            {"artifact_type": artifact_type or None, "count": count}
            for artifact_type, count in sorted(unknown.items(), key=lambda item: (-item[1], item[0]))
        ],
    }
