from __future__ import annotations

import copy
from dataclasses import asdict, dataclass, field, is_dataclass

from .evidence_text import flagged


def _clone_value(value: object) -> object:
    """Deep copy with ``dataclasses.asdict`` results for JSON-like data.

    ``asdict`` walks every nested value through its generic dataclass
    machinery; artifact details are plain dict/list/scalar trees, so this
    specialized copy produces the same value several times faster.
    """
    value_type = type(value)
    if value_type is dict:
        return {key: _clone_value(item) for key, item in value.items()}  # type: ignore[union-attr]
    if value_type is list:
        return [_clone_value(item) for item in value]  # type: ignore[union-attr]
    if value_type in (str, int, float, bool, type(None)):
        return value
    if value_type is tuple:
        return tuple(_clone_value(item) for item in value)  # type: ignore[union-attr]
    if is_dataclass(value) and not isinstance(value, type):
        return asdict(value)
    return copy.deepcopy(value)


@dataclass
class ArtifactRecord:
    provider: str
    artifact_type: str
    path: str
    supported: bool
    details: dict[str, object]

    def to_dict(self) -> dict[str, object]:
        payload = {
            "provider": self.provider,
            "artifact_type": self.artifact_type,
            "path": self.path,
            "supported": self.supported,
            "details": _clone_value(self.details),
        }
        return flagged(payload, self.path)


@dataclass
class DocumentCandidate:
    path: str
    kind: str
    size: int
    modified_at: str
    # Parser-quality r1: extraction outcome per candidate (docs collection
    # lists every candidate; ``matched`` filters the keyword hits).
    text_status: str = ""
    extraction_method: str = ""
    text_length: int = 0
    encrypted: bool = False
    text_reason: str = ""
    matched: bool = False
    matched_keywords: list[str] = field(default_factory=list)
    modified_at_origin: str = ""
    attachments: list[dict[str, object]] = field(default_factory=list)
    """Mail only: ``{name, kind, size, status, reason}``; ``ok`` ones are part of the mail's text, under a heading when ``has_text``."""
    title: str = ""
    item_kind: str = ""
    """Mail and Outlook items only, as in ``DocumentText``."""

    def to_dict(self) -> dict[str, object]:
        attachments = {
            "attachment_count": len(self.attachments),
            "attachments_not_indexed": [
                {key: value for key, value in item.items() if key != "has_text"} for item in self.attachments if item["status"] != "ok"
            ],
            "attachments_indexed": [item["name"] for item in self.attachments if item.get("has_text")],
        }
        payload = {
            "path": self.path,
            "kind": self.kind,
            "size": self.size,
            "modified_at": self.modified_at,
            "text_status": self.text_status,
            "extraction_method": self.extraction_method,
            "text_length": self.text_length,
            "encrypted": self.encrypted,
            "text_reason": self.text_reason,
            "matched": self.matched,
            "matched_keywords": self.matched_keywords.copy(),
            "modified_at_origin": self.modified_at_origin,
            **(attachments if self.attachments else {}),
            **({"title": self.title, "item_kind": self.item_kind} if self.item_kind else {}),
        }
        return flagged(payload, self.path)


@dataclass
class FileCandidate:
    path: str
    name: str
    extension: str
    size: int
    modified_at: str
    modified_epoch: float
    categories: list[str]
    reasons: dict[str, list[str]]
    recovery: dict[str, object] = field(default_factory=dict)
    # Parser-quality r1 (time provenance): ``modified_at`` is the filesystem
    # time when one is known (``fs_*``), else the host time of the scanned
    # object with ``modified_at_origin`` saying which. Host times of an
    # extracted copy are kept as ``source_file_*`` (``time_origin``
    # "acquisition-copy") and are never timeline events.
    relative_path: str = ""
    time_origin: str = ""
    modified_at_origin: str = ""
    source_file_mtime: str | None = None
    source_file_ctime: str | None = None
    source_file_atime: str | None = None
    fs_modified_at: str | None = None
    fs_created_at: str | None = None
    fs_accessed_at: str | None = None
    fs_changed_at: str | None = None
    # WHY: evidence times: zone label of ``fs_*`` texts without an offset (``filetime.LOCAL_TIMEZONE_LABELS``); "" when all are UTC.
    fs_timezone: str = ""
    attributes: list[str] = field(default_factory=list)
    attributes_origin: str = ""
    is_deleted: bool | None = None
    # WHY: Record format: NTFS keeps four more times beside the name. ``fs_*`` are those of $STANDARD_INFORMATION; empty when
    # the evidence has no $MFT or its record has no $STANDARD_INFORMATION.
    file_name_times: dict[str, str | None] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        row = asdict(self)
        row.update(row.pop("file_name_times"))
        if not self.fs_timezone:
            del row["fs_timezone"]
        return flagged(row, self.path)


@dataclass
class DocumentMatch:
    path: str
    kind: str
    matched_keywords: list[str]
    preview: str
    size: int
    # Set when every keyword occurrence sits in a known noise token
    # (``desktop.ini`` ``[.ShellClassInfo]``/``shell32.dll`` for "shell"):
    # a legitimate substring hit the report groups apart.
    noise_hint: str = ""
    title: str = ""
    item_kind: str = ""

    def to_dict(self) -> dict[str, object]:
        payload = asdict(self)
        if not self.noise_hint:
            payload.pop("noise_hint")
        if not self.item_kind:
            del payload["title"], payload["item_kind"]
        return flagged(payload, self.path)
