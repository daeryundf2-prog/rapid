"""Where in the evidence a file lies, for collectors that know a product by a name in the path."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable
from pathlib import Path

from ..core.collection_scope import IMAGE_COPY_INPUT_KINDS, evidence_kind
from ..core.extraction_failures import (
    E01_EXTRACT_DIR_NAME,
    E01_LEGACY_EXTRACT_DIR_NAMES,
)
from ..core.unread_evidence import adopt

PLACE_RULE_VERSION = "place-in-evidence-v2"
"""Part of the reuse key of every collector that imports this module. WHY: provenance: a rule on places adds or drops whole rows and changes no
value in a row, so the parser versions stay and earlier decisions find the rows that are still there."""

_SYSTEM_FOLDERS = frozenset({
    "appdata", "application data", "application support", "containers", "etc", "group containers", "inetpub", "program files",
    "program files (x86)", "programdata", "system32", "var", ".backend-ai-go", ".config", ".jan", ".lmstudio", ".local", ".ollama",
})  # fmt: skip
_EXTRACT_FOLDERS = frozenset({E01_EXTRACT_DIR_NAME, *E01_LEGACY_EXTRACT_DIR_NAMES})
_WORK_FOLDERS = _EXTRACT_FOLDERS | {"temp", "tmp", "rapidtriage"}
_MAC_TEMP_FOLDERS = (["/", "private", "var", "folders"], ["/", "var", "folders"])
"""Where the Mac that runs RapidTriage keeps temporary files, and the other name of that folder. Below another folder it is that of an examined Mac."""


def _word(term: str) -> str:
    return term.strip("/").split("/")[0].replace("_", " ")


class EvidencePlaces:
    """What a name rule may see of a path below ``root``: ``/<name of root>/<path in it>``, in lower case with forward slashes.

    WHY: provenance: folders above the chosen one are named by the examiner (a case called "AnyDesk"), not by the evidence. They count only
    from a system folder on, as when ``AppData\\Roaming`` was chosen, and never where RapidTriage or a temporary folder holds a copy.
    What a rule would have taken for something (``taken_for_ko``: "SRUM 기록으로") by one of its ``terms`` in the other folders is counted for :meth:`tell`."""

    def __init__(self, root: Path, terms: Iterable[str], taken_for_ko: str) -> None:
        parts = [part.lower() for part in root.parts[:-1]]
        own = next((len(folder) for folder in _MAC_TEMP_FOLDERS if parts[: len(folder)] == folder), 0)
        starts = (index for index in range(own, len(parts)) if parts[index] in _SYSTEM_FOLDERS and _WORK_FOLDERS.isdisjoint(parts[index:]))
        start = next(starts, len(parts))
        name = root.name.lower()
        self._base, self._taken_for_ko = str(root), taken_for_ko
        self._top, self._whole = "/".join([*parts[start:], name]), "/".join([*parts, name])
        self._above = root.parts[:start]
        # WHY: provenance: the folders above a copy that RapidTriage took out of an image are never evidence. The kind alone does not tell:
        # an examiner can state it for any folder.
        extracted = evidence_kind.get() in {"", *IMAGE_COPY_INPUT_KINDS} and not {name, *parts}.isdisjoint(_EXTRACT_FOLDERS)
        self._terms = [] if extracted else [term for term in terms if self._folder_of(term)]
        self._left_out: Counter[str] = Counter()

    def __call__(self, path: Path) -> str:
        return self._text(self._top, path)

    def _text(self, top: str, path: Path) -> str:
        inside = str(path).removeprefix(self._base).lower()
        return "/" + f"{top}/{inside}".replace("\\", "/").replace("//", "/").lstrip("/")

    def _folder_of(self, term: str) -> str:
        """The lowest folder above the evidence that has the first name of ``term`` in its own."""
        return next((part for part in reversed(self._above) if _word(term) in part.lower().replace("_", " ")), "")

    def leave_out(self, path: Path, rule: Callable[[str], object]) -> None:
        """Count ``path``, which ``rule`` does not take by its place, when it would take it with the folders above."""
        if not self._terms:
            return
        whole = self._text(self._whole, path)
        try:
            # WHY: evidence: a file that is only looked at for the count is no source of this step, so a damaged one is no gap in it.
            with adopt(None):
                taken = rule(whole)
        except OSError:
            # WHY: evidence: the rule may look into the file, and a file that cannot be read gives no row either way.
            return
        if not taken:
            return
        place, whole = (text.replace("_", " ") for text in (self(path), whole))
        term = next((term for term in self._terms if (word := term.replace("_", " ")) in whole and word not in place), self._terms[0])
        self._left_out[term] += 1

    def tell(self, notes: list[str] | None) -> None:
        """Add one Korean sentence to ``notes`` for each term that only a folder above the evidence has."""
        if notes is None:
            return
        notes.extend(
            f"고른 폴더의 위쪽 폴더 이름 ‘{folder}’에 ‘{_word(term)}’라는 말이 있지만 사건 폴더의 이름일 수 있어, 파일 {count:,}개를 {self._taken_for_ko} "
            f"분류하지 않았습니다. 그 폴더가 증거에 원래 있던 것이라면 ‘{folder}’ 폴더를 증거로 골라 다시 처리하세요."
            for term, count in self._left_out.items()
            if (folder := self._folder_of(term))
        )
