"""Request bodies of the search index routes."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ....core.search_index.engine import PAGE_MAX, SearchOptions


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SearchOptionsBody(_Body):
    tz: str | None = Field(default=None, max_length=16)
    reference_ts: str | None = Field(default=None, max_length=64)
    case_sensitive: bool = False
    whole_word: bool = False
    hide_hashsets: list[str] = Field(default_factory=list, max_length=32)

    def to_options(self) -> SearchOptions:
        return SearchOptions(
            tz=self.tz,
            reference_ts=self.reference_ts,
            case_sensitive=self.case_sensitive,
            whole_word=self.whole_word,
            hide_hashsets=list(self.hide_hashsets),
        )


class PageBody(_Body):
    cursor: str | None = Field(default=None, max_length=4096)
    limit: int = Field(default=100, ge=1, le=PAGE_MAX)


class HistogramBody(_Body):
    bucket: str = Field(default="auto", max_length=8)


class IndexBuildBody(_Body):
    mode: Literal["full", "incremental"] = "full"
    analysis_ids: list[str] = Field(default_factory=list, max_length=200)


class SearchQueryBody(_Body):
    # The parser enforces the 4,000-character limit with a Korean 400.
    q: str = Field(..., max_length=100_000)
    options: SearchOptionsBody = Field(default_factory=SearchOptionsBody)
    page: PageBody = Field(default_factory=PageBody)
    sort: Literal["relevance", "ts", "-ts", "path"] = "relevance"
    collapse: bool = True
    facets: bool = True
    histogram: HistogramBody | None = Field(default=None, description="null(기본): 히스토그램 없음. 요청하면 집계 패스에서 함께 만든다")
    highlight: bool = True
    view: Literal["rows", "timeline"] = "rows"
    aggregates: bool = Field(default=True, description="false: 첫 페이지만 빠르게(total·facets·histogram은 null)")
    saved_id: int | None = Field(default=None, ge=1, description="저장 검색에서 실행했을 때 그 id (건수 배지를 갱신)")


class CountTerm(_Body):
    label: str = Field(default="", max_length=500)
    q: str = Field(..., max_length=100_000)


class SearchCountBody(_Body):
    terms: list[CountTerm] = Field(..., min_length=1)
    options: SearchOptionsBody = Field(default_factory=SearchOptionsBody)
    offset: int = Field(default=0, ge=0)


class HashesBody(_Body):
    hashes: list[str] | None = None
    hashset_id: str | None = Field(default=None, max_length=64)
    algorithms: list[Literal["md5", "sha1", "sha256"]] = Field(default_factory=list)
    docs_per_hash: int = Field(default=50, ge=1, le=50)


class SavedBody(_Body):
    name: str = Field(..., min_length=1, max_length=200)
    q: str = Field(..., min_length=1, max_length=4000)
    options: dict[str, Any] = Field(default_factory=dict)
    sort: Literal["relevance", "ts", "-ts", "path"] = "relevance"
    view: Literal["rows", "timeline"] = "rows"


class SavedUpdateBody(_Body):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    q: str | None = Field(default=None, min_length=1, max_length=4000)
    options: dict[str, Any] | None = None
    sort: Literal["relevance", "ts", "-ts", "path"] | None = None
    view: Literal["rows", "timeline"] | None = None


class HashSetJsonBody(_Body):
    name: str = Field(..., min_length=1, max_length=200)
    label: Literal["known-good", "known-bad", "custom"] = "custom"
    lines: str = Field(..., min_length=1)
    filename: str = Field(default="", max_length=200)
