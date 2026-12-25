"""Compare error type and the payload hash."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence


class CompareError(ValueError):
    """Raised when a compare request cannot be completed."""


def stable_payload_sha256(payload: Mapping[str, object] | Sequence[Mapping[str, object]]) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8", "backslashreplace")
    return hashlib.sha256(encoded).hexdigest()
