"""Error, clock and content hash shared by the validation package sections."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Mapping


class ValidationError(ValueError):
    """Raised when validation package options are invalid."""


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def hashlib_json(payload: Mapping[str, object]) -> str:
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")).hexdigest()
