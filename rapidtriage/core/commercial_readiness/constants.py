"""Item ranges, gate order, priorities and output names of the commercial-readiness report."""

from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
COMMERCIAL_READINESS_JSON_NAME = "rapidtriage-commercial-readiness.json"
COMMERCIAL_READINESS_MARKDOWN_NAME = "rapidtriage-commercial-readiness.md"
KNOWN_ANSWER_TEMPLATE_MARKDOWN_SUFFIX = ".md"

BACKLOG_ITEM_RE = re.compile(
    r"^(?P<number>\d+)\.\s+(?P<title>.+?)\.\s+Status:\s+(?P<status>[^.]+)\.\s*(?P<body>.*)$"
)
MATURITY_GATE_ORDER = ("implemented", "usable", "validated", "commercial_grade")
COMMERCIAL_UPLIFT_DEFAULT_TARGET_COUNT = 70
COMMERCIAL_UPLIFT_DEFAULT_BATCH_SIZE = 5
FUNCTIONAL_DEFENSIBILITY_BATCH_ID = "commercial-uplift-041-045"
FUNCTIONAL_DEFENSIBILITY_PROGRESS_START = 42
FUNCTIONAL_DEFENSIBILITY_PROGRESS_END = 70
FUNCTIONAL_DEFENSIBILITY_PROGRESS_BATCH_ID = "commercial-uplift-042-070"
REVIEW_SCALE_PROGRESS_START = 76
REVIEW_SCALE_PROGRESS_END = 80
REVIEW_SCALE_PROGRESS_BATCH_ID = "commercial-uplift-076-080"
VALIDATION_SPINE_PROGRESS_START = 81
VALIDATION_SPINE_PROGRESS_END = 85
VALIDATION_SPINE_PROGRESS_BATCH_ID = "commercial-uplift-081-085"
FORENSIC_INTEGRITY_PROGRESS_START = 86
FORENSIC_INTEGRITY_PROGRESS_END = 90
FORENSIC_INTEGRITY_PROGRESS_BATCH_ID = "commercial-uplift-086-090"
REPORT_QUALITY_PROGRESS_START = 91
REPORT_QUALITY_PROGRESS_END = 95
REPORT_QUALITY_PROGRESS_BATCH_ID = "commercial-uplift-091-095"
ACQUISITION_QUALITY_PROGRESS_START = 96
ACQUISITION_QUALITY_PROGRESS_END = 100
ACQUISITION_QUALITY_PROGRESS_BATCH_ID = "commercial-uplift-096-100"
RELEASE_OPERATIONS_PROGRESS_START = 101
RELEASE_OPERATIONS_PROGRESS_END = 105
RELEASE_OPERATIONS_PROGRESS_BATCH_ID = "commercial-uplift-101-105"
ENTERPRISE_GOVERNANCE_PROGRESS_START = 106
ENTERPRISE_GOVERNANCE_PROGRESS_END = 110
ENTERPRISE_GOVERNANCE_PROGRESS_BATCH_ID = "commercial-uplift-106-110"
OPERATIONS_CONTINUITY_PROGRESS_START = 111
OPERATIONS_CONTINUITY_PROGRESS_END = 115
OPERATIONS_CONTINUITY_PROGRESS_BATCH_ID = "commercial-uplift-111-115"
FINAL_DELIVERY_PROGRESS_START = 116
FINAL_DELIVERY_PROGRESS_END = 120
FINAL_DELIVERY_PROGRESS_BATCH_ID = "commercial-uplift-116-120"
MATURITY_GATE_DEFINITIONS = {
    "implemented": "Code, workflow, import path, or release artifact evidence exists.",
    "usable": "An analyst can reach the feature through CLI/API/UI/docs without custom patching.",
    "validated": "A passing comparison with an independent reference (another tool's name, version and reference file SHA-256) is attached.",
    "commercial_grade": "No remaining blocker prevents AXIOM/WISDOM-class parity wording for this item.",
}
SEVERITY_PRIORITY = {"critical": 0, "high": 1, "medium": 2, "low": 3}
CATEGORY_PRIORITY = {
    "core-forensics": 0,
    "mobile-cloud-apps": 1,
    "validation-legal": 2,
    "performance-large-scale": 3,
    "search-analysis-ux": 4,
    "deployment-operations": 5,
    "unknown": 9,
}


class CommercialReadinessError(ValueError):
    """Raised when commercial-readiness inputs are invalid."""
