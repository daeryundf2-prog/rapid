"""Secret masking applied to every extracted document text."""

from __future__ import annotations

from collections.abc import Iterator
from functools import cached_property
from pathlib import Path

from ...artifacts.windows.antiforensics import (
    RECOVERY_PASSWORD_LOOSE,
    recovery_password_candidate_valid,
    redact_recovery_key_text,
)
from ...artifacts.windows.system_extras import redact_secret_store_text
from ...artifacts.windows.system_extras.secret_policy import PRIVATE_KEY_BLOCK

MASKED_HIT_SNIPPET = "(가린 비밀 값과 겹치는 일치입니다. 내용은 이 위치의 헥스에서 확인하세요)"
"""The snippet of a search hit that a masked secret covers or crosses: its text would show the secret."""
MASKED_CELL_SNIPPET = "(가린 비밀 값과 겹치는 일치입니다. 내용은 이 표의 해당 행에서 확인하세요)"
"""The same for a hit in a value of a SQLite table, which has no place in the hex view."""


def redact_document_text(path: Path, text: str) -> str:
    """``text`` read from ``path`` with its secrets masked, as every document text is before it is
    shown or stored: BitLocker recovery passwords by content (checksum-validated), whatever the
    file name, before the text reaches the docs output, the case DB or the console;
    R5 L2: wallet/credential stores and private keys withheld, saved-password lines masked."""
    return redact_secret_store_text(path, redact_recovery_key_text(path.name, text))


def redact_json_value(path: Path, value: object) -> object:
    """Parsed JSON with every string, keys included, masked by :func:`redact_document_text`."""
    if isinstance(value, str):
        return redact_document_text(path, value)
    if isinstance(value, list):
        return [redact_json_value(path, item) for item in value]
    if isinstance(value, dict):
        return {redact_document_text(path, key): redact_json_value(path, item) for key, item in value.items()}
    return value


class MaskedText:
    """``text`` of the file ``path`` beside ``shown``, its masked form, for hits that were found in ``text``."""

    def __init__(self, path: Path, text: str) -> None:
        self.path = path
        self.text = text
        self._aligned = (0, 0)

    @cached_property
    def shown(self) -> str:
        """``text`` with its secrets masked; ``text`` itself when it holds none."""
        shown = redact_document_text(self.path, self.text)
        return self.text if shown == self.text else shown

    def place(self, begin: int, end: int) -> int | None:
        """Where ``text[begin:end]`` starts in ``shown``; ``None`` when a secret covers or crosses it.

        Hits asked for in rising order cost the text between them: what follows the last one placed is either the
        same in both texts or has a secret in it. Only then is the text up to the hit masked on its own: when the
        result is how ``shown`` starts, the hit sits at its end."""
        if self.shown is self.text:
            return begin
        known, known_shown = self._aligned if self._aligned[0] <= begin else (0, 0)
        place = known_shown + begin - known
        if self.shown[known_shown : place + end - begin] != self.text[known:end]:
            before = redact_document_text(self.path, self.text[:end])
            place = len(before) - (end - begin)
            if place < 0 or before[place:] != self.text[begin:end] or not self.shown.startswith(before):
                return None
        self._aligned = (begin, place)
        return place


def secret_spans(text: str) -> Iterator[tuple[int, int]]:
    """Places of the recovery passwords and whole private key blocks in text read from bytes of any kind.

    A program holds the first line of a key block as a constant, so a block without its last line is not one here."""
    for match in RECOVERY_PASSWORD_LOOSE.finditer(text):
        if recovery_password_candidate_valid(match.group(0)):
            yield match.span()
    for match in PRIVATE_KEY_BLOCK.finditer(text):
        if match.group(0).endswith(f"-----END {match.group('kind')}-----"):
            yield match.span()
