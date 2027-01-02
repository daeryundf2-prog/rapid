from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ...core.case_report import DEFAULT_TEMPLATE, checked_template
from ...core.files import DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES
from ...core.sample_case import (
    DEFAULT_SAMPLE_MODE,
)
from ...core.submission import REPORT_MAX_ITEMS
from .evidence_response import EvidencePath


class RunCreateRequest(BaseModel):
    root: EvidencePath = Field(..., min_length=1)
    mode: str = Field(..., min_length=1)
    output_dir: str | None = None
    input_kind: str | None = None
    rules: str | None = None
    dry_run: bool = False
    read_only: bool = False
    max_extract_size_bytes: int = 0
    max_file_count: int = 0
    memory_cap_bytes: int = 0
    e01_partition_start_sector: int | None = None
    overwrite: bool = False
    resume: bool = False
    extract: bool = False
    known_good_hash_feeds: list[str] = Field(default_factory=list)
    media_hash_profile: Literal["evidence", "full"] | None = None
    hide_known_good: bool = False
    known_good_max_hash_bytes: int = Field(DEFAULT_KNOWN_GOOD_MAX_HASH_BYTES, ge=0)
    wait: bool = False
    #: Run plan groups/tasks left out before the run starts (``GET /api/run-plan/preview`` ids).
    skip_groups: list[str] = Field(default_factory=list, max_length=64)
    skip_tasks: list[str] = Field(default_factory=list, max_length=256)
    keywords: list[str] | None = Field(None, max_length=1_000, description="Words to look for in documents instead of those of the mode.")
    memory_residue: bool | None = None
    read_image_on_demand: bool = Field(False, description="Leave the files of an E01 or raw image in it and read them when they are needed, instead of copying every file out.")
    allow_output_in_evidence: bool = Field(
        False, description="Accept an output folder inside the evidence folder; ignored with read_only."
    )


class RunOutputCheckRequest(BaseModel):
    """``output_dir`` empty = the default folder; its name ends in ``-<mode>-<run id>`` once a run starts."""

    model_config = ConfigDict(extra="forbid")

    root: str = Field(..., min_length=1, max_length=4096)
    output_dir: str | None = Field(None, max_length=4096)
    read_only: bool = False
    mode: str | None = Field(None, max_length=64)
    allow_output_in_evidence: bool = False
    overwrite: bool = False
    read_image_on_demand: bool = False


class RunRetryRequest(BaseModel):
    #: ``true`` = "이어서 실행": same output directory, completed tasks reused.
    resume: bool = False


class RunPlanControlTarget(BaseModel):
    model_config = ConfigDict(extra="forbid")

    group: str | None = Field(None, min_length=1, max_length=64)
    task: str | None = Field(None, min_length=1, max_length=64)


class RunPlanControlRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["cancel", "skip", "cancel_all", "finish"]
    targets: list[RunPlanControlTarget] = Field(default_factory=list, max_length=128)


class RequestedRecord(BaseModel):
    """UI selection provenance only; these labels never authorize an evidence path."""
    item_id: str = Field(min_length=1, max_length=512)
    source: str = Field(max_length=128)
    locator: str = Field(max_length=1024)


class RunExtractRow(BaseModel):
    path: EvidencePath = Field(..., min_length=1)
    locator: str | None = None
    requested_records: list[RequestedRecord] = Field(default_factory=list, max_length=10000)


class RunExtractRequest(BaseModel):
    rows: list[RunExtractRow] = Field(..., min_length=1, max_length=500)
    output_name: str | None = Field(default=None, max_length=64)


MAX_SELECTED_ROWS = 50_000


class SelectionExportRow(BaseModel):
    """Where a selected row is in the results; the server reads the row and its file itself."""

    collection: str = Field(..., max_length=32)
    kind: str = Field("", max_length=128)
    locator: str = Field(..., max_length=128)


class SelectionExportRequest(BaseModel):
    rows: list[SelectionExportRow] = Field(..., min_length=1, max_length=MAX_SELECTED_ROWS)
    format: Literal["xlsx", "csv", "html", "json"] = "xlsx"
    include_files: bool = False


class RunImportRequest(BaseModel):
    output_dir: str = Field(..., min_length=1)


class SampleCaseRunRequest(BaseModel):
    output_dir: str | None = None
    mode: str = DEFAULT_SAMPLE_MODE
    overwrite: bool = True
    read_only: bool = True


class BookmarkCreateRequest(BaseModel):
    source: str = Field(..., min_length=1)
    pointer: str = Field(..., min_length=1)
    bookmark_id: str | None = None
    tag: str | None = None
    tags: list[str] | None = None
    remove_tags: list[str] | None = None
    note: str | None = None
    case_id: str | None = None
    title: str | None = None
    review_status: str | None = None
    include_in_report: bool | None = None


class CaseReportCreateRequest(BaseModel):
    template: str = DEFAULT_TEMPLATE
    _check_template = field_validator("template")(checked_template)
    title: str | None = None
    case_number: str | None = None
    investigator: str | None = None
    organization: str | None = None
    requester: str | None = None
    scope: str | None = None
    conclusion: str | None = None
    include_all: bool = False
    max_items: int = Field(REPORT_MAX_ITEMS, ge=1, le=REPORT_MAX_ITEMS)
    # WHY: appendix "분석 메모(참고)" of the run's case memory is off by default (docs/ai-action-api.md).
    include_case_memory: bool = False


class ReviewerBundleCreateRequest(BaseModel):
    title: str | None = None
    include_all: bool = False
    max_items: int = Field(REPORT_MAX_ITEMS, ge=1, le=REPORT_MAX_ITEMS)


class RunCaseDbEnsureRequest(BaseModel):
    database: str | None = None
    case_id: str | None = None
    name: str | None = None


class CaseDbReviewBatchRequest(BaseModel):
    database: str = Field(..., min_length=1)
    case_id: str = Field(..., min_length=1)
    # WHY: a verdict is written only over the mark the examiner saw. Each target is ``{target_type, target_id}`` (case-DB
    # row) or a run-output locator ``{collection, kind?, locator}`` resolved against ``run_id``; either may carry
    # ``expected_version`` (int) or the older ``expected_updated_at``: any changed mark -> 409, nothing written. A Z write
    # also carries ``undo_of_version``, the history version of the verdict in force (else 422), and its history row
    # names the verdict it puts back.
    targets: list[dict[str, str | int]] = Field(..., min_length=1)
    run_id: str | None = None
    # WHY: provenance: a locator is a position in an output file. ``outputs_id`` (review map, ensure answer) says which
    # files the caller read the rows from; other files now -> 409, nothing written.
    outputs_id: str | None = None
    # Merged into each target's existing tags (``tags`` replaces them).
    add_tags: list[str] | None = None
    status: str | None = None
    verification_status: str | None = None
    tags: list[str] | None = None
    note: str | None = None
    reviewer: str | None = None
    assignee: str | None = None
    priority: str | None = None
    due_at: str | None = None
    include_in_report: bool | None = None
    # Review tags by case_tag id (AXIOM E3). With ``propagate_by_hash`` the tags also go on
    # every file row of the same run whose MD5/SHA-1/SHA-256 equals a target's (max 10,000 rows).
    tag_ids: list[int] | None = None
    remove_tag_ids: list[int] | None = None
    propagate_by_hash: bool = False


class CaseDbReportExportRequest(BaseModel):
    database: str = Field(..., min_length=1)
    case_id: str = Field(..., min_length=1)
    include_all: bool = False
    max_items: int = Field(REPORT_MAX_ITEMS, ge=1, le=REPORT_MAX_ITEMS)
    include_case_memory: bool = False


class CaseDbSavedSearchRequest(BaseModel):
    database: str = Field(..., min_length=1)
    case_id: str = Field(..., min_length=1)
    name: str = Field(..., min_length=1)
    keywords: list[str] = Field(..., min_length=1)
    limit: int = Field(100, ge=1, le=1000)
    sources: list[str] | None = None
    metadata_filters: list[str] | None = None
    review_status: str | None = None
    verification_status: str | None = None
    created_by: str = ""


class CaseDbSavedSearchListRequest(BaseModel):
    database: str = Field(..., min_length=1)
    case_id: str = Field(..., min_length=1)


class RunCaseNotesRequest(BaseModel):
    examiner: str = Field("", max_length=200)
    summary: str = Field("", max_length=20000)


# --- case intake (AXIOM adoption E1) -----------------------------------------


class CaseCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_number: str = Field(..., min_length=1, max_length=100)
    name: str = Field("", max_length=200)
    case_type: str = Field("", max_length=100)
    examiner: str = Field("", max_length=200)
    requester: str = Field("", max_length=200)
    organization: str = Field("", max_length=200)
    description: str = Field("", max_length=4000)
    case_root: str = Field("", max_length=1024)


class CasePatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_number: str | None = Field(None, min_length=1, max_length=100)
    name: str | None = Field(None, max_length=200)
    case_type: str | None = Field(None, max_length=100)
    examiner: str | None = Field(None, max_length=200)
    requester: str | None = Field(None, max_length=200)
    organization: str | None = Field(None, max_length=200)
    description: str | None = Field(None, max_length=4000)
    status: Literal["open", "closed"] | None = None
    actor: str = Field("", max_length=200)


#: Evidence kinds of case intake (core/case_db/intake.EVIDENCE_TYPES); ``raw`` = the raw-image adapter's
#: ``detected_format`` (.dd/.raw/.img/.001…), so a path the support check accepts registers as it is.
EvidenceSourceType = Literal["e01", "raw", "folder", "export", "mobile"]


class CaseEvidenceCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_number: str = Field(..., min_length=1, max_length=50)
    display_name: str = Field("", max_length=200)
    source_type: EvidenceSourceType
    path: EvidencePath = Field(..., min_length=1, max_length=4096)
    verify_hash: bool = False
    expected_hash: str = Field("", max_length=128)
    actor: str = Field("", max_length=200)


class CaseEvidenceCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: EvidencePath = Field(..., min_length=1, max_length=4096)
    source_type: EvidenceSourceType | None = None


class CaseRunCreateRequest(RunCreateRequest):
    """``POST /api/runs`` body + the case evidence the run processes (root defaults to its path)."""

    root: str = ""
    evidence_citation_id: str = Field(..., min_length=1, max_length=120)
    actor: str = Field("", max_length=200)


class CaseRunLinkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str = Field(..., min_length=1, max_length=64)
    evidence_citation_id: str | None = Field(None, max_length=120)
    evidence_number: str | None = Field(None, max_length=50)
    actor: str = Field("", max_length=200)
    #: Link to an evidence item whose path differs from the run root (recorded in the audit).
    force: bool = False
    force_reason: str = Field("", max_length=500)


class CaseFileExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, max_length=4096)
    extracted: bool = True
    images: bool = False
    actor: str = Field("", max_length=200)


class CaseFileInspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, max_length=4096)


class CaseFileImportRequest(CaseFileInspectRequest):
    folder: str = Field("", max_length=4096)
    expected_sha256: str = Field("", max_length=200)
    actor: str = Field("", max_length=200)


class EvidenceLocateRequest(CaseFileInspectRequest):
    actor: str = Field("", max_length=200)
    confirmed: bool = False
    """The examiner saw that the size is another one than the case file records."""


class CaseNoteCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(..., min_length=1, max_length=10000)
    author: str = Field("", max_length=200)
