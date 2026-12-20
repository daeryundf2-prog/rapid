"""Review vocabulary shared with the console (``review_vocabulary.json``, also imported by
``frontend/src/contracts/reviewVocabulary.ts``).

``VERDICT_SHOWN_AS`` maps each stored status that is a verdict to the verdict the console shows
(``not-relevant`` reads as ``excluded``); ``UNNAMED_REVIEWERS`` are stored reviewer names that name nobody.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from types import MappingProxyType

REVIEW_VOCABULARY_PATH = Path(__file__).with_name("review_vocabulary.json")

_CONTRACT = json.loads(REVIEW_VOCABULARY_PATH.read_text(encoding="utf-8"))

VERDICT_SHOWN_AS: Mapping[str, str] = MappingProxyType(dict(_CONTRACT["verdict_statuses"]))
VERDICT_STATUSES = frozenset(VERDICT_SHOWN_AS)
UNNAMED_REVIEWERS = frozenset(_CONTRACT["unnamed_reviewers"])
