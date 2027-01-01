"""Secret masking applied to every extracted document text."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from functools import cached_property
from pathlib import Path

from ...artifacts.windows.antiforensics import (
    recovery_key_stages,
    recovery_password_spans,
)
from ...artifacts.windows.system_extras.secret_policy import (
    private_key_places,
    secret_store_stages,
)
from ..text_edits import EditedText, Stage

MASKED_HIT_SNIPPET = "(가린 비밀 값과 겹치는 일치입니다. 내용은 이 위치의 헥스에서 확인하세요)"
"""The snippet of a search hit in the console that a masked secret covers or crosses: its text would show the secret."""
MASKED_FILE_SNIPPET = "(가린 비밀 값과 겹치는 일치입니다. 내용은 원본 파일의 이 위치에서 확인하세요)"
"""The same on the command line, which has no hex view of a text file."""
MASKED_CELL_SNIPPET = "(가린 비밀 값과 겹치는 일치입니다. 내용은 이 표의 해당 행에서 확인하세요)"
"""The same for a hit in a value of a SQLite table, which has no place in the hex view."""
MASKED_IMAGE_SNIPPET = "(가린 비밀 값과 겹치는 일치입니다. 내용은 원본 이미지에서 확인하세요)"
"""The same for a hit in the text read from an image."""
MASKED_ROW_SNIPPET = "(가린 비밀 값과 겹치는 일치입니다. 내용은 이 행의 원본에서 확인하세요)"
"""The same for a hit in a row of the search index."""


_NOT_ZERO = re.compile(r"[^\W\D0]")


def _with_digits(stage: Stage) -> Stage:
    """``stage`` without the edits of zeros alone."""
    # WHY: evidence: 48 zeros pass the checksum of a recovery password, but they are the fill of a hex dump and no key.
    return lambda text: [edit for edit in stage(text) if _NOT_ZERO.search(text, edit[0], edit[1])]


def _shown_stages(path: Path) -> tuple[Stage, ...]:
    return (*map(_with_digits, recovery_key_stages(path.name)), *secret_store_stages(path, only_shown=True))


def mask_shown_text(path: Path, text: str) -> str:
    """``text`` read from ``path`` with its secrets masked, for a result that shows it and does not store it.

    As :func:`redact_document_text`, but evidence behind the first line of a private key without a last line stays."""
    return EditedText(text, _shown_stages(path)).shown


def redact_document_text(path: Path, text: str) -> str:
    """``text`` read from ``path`` with its secrets masked, as every document text is before it is
    shown or stored: BitLocker recovery passwords by content (checksum-validated), whatever the
    file name, before the text reaches the docs output, the case DB or the console;
    R5 L2: wallet/credential stores and private keys withheld, saved-password lines masked."""
    return EditedText(text, (*recovery_key_stages(path.name), *secret_store_stages(path))).shown


def redact_json_value(path: Path, value: object, *, mask: Callable[[Path, str], str] = redact_document_text) -> object:
    """Parsed JSON with every string, keys included, masked by ``mask``."""
    if isinstance(value, str):
        return mask(path, value)
    if isinstance(value, list):
        return [redact_json_value(path, item, mask=mask) for item in value]
    if isinstance(value, dict):
        return {mask(path, key): redact_json_value(path, item, mask=mask) for key, item in value.items()}
    return value


def mask_shown_value(value: object) -> object:
    """A value of a result row with its strings masked by :func:`mask_shown_text`."""
    return redact_json_value(Path(), value, mask=mask_shown_text)


class MaskedText:
    """``text`` of the file ``path`` beside its masked form (:func:`mask_shown_text`), made once when it is first needed."""

    def __init__(self, path: Path, text: str) -> None:
        self.path = path
        self.text = text

    @cached_property
    def _edited(self) -> EditedText:
        return EditedText(self.text, _shown_stages(self.path))

    @property
    def shown(self) -> str:
        return self._edited.shown

    @property
    def changed(self) -> bool:
        return self._edited.changed

    def snippet(self, begin: int, end: int, *, before: int, after: int, hidden: str) -> str:
        """``text[begin:end]`` with ``before`` and ``after`` characters around it, masked; ``hidden`` when a secret covers or crosses it."""
        return hidden if self._edited.hides(begin, end) else self._edited.window(begin - before, end + after)


def secret_spans(text: str) -> Iterator[tuple[int, int]]:
    """Places of the recovery passwords and private keys in text read from bytes of any kind."""
    yield from (span for span in recovery_password_spans(text) if _NOT_ZERO.search(text, *span))
    yield from ((start, end) for start, end, _kind in private_key_places(text, only_with_body=True))
