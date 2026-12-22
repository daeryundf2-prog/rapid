"""Profile versions, default item ranges and the plan hash."""

from __future__ import annotations

import hashlib
import json

FORENSIC_VALIDATION_PLAN_VERSION = "forensic-validation-plan-v1"
FORENSIC_VALIDATION_PACK_VERSION = "forensic-validation-pack-v1"
FORENSIC_VALIDATION_BATCHES_VERSION = "forensic-validation-batches-v1"
DEFAULT_FORENSIC_VALIDATION_ITEMS = "1-120"
DEFAULT_FORENSIC_VALIDATION_PACK_ITEMS = "1-5"


def stable_plan_hash(payload: object) -> str:
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")).hexdigest()
