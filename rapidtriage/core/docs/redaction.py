"""Secret masking applied to every extracted document text."""

from __future__ import annotations

from pathlib import Path

from ...artifacts.windows.antiforensics import redact_recovery_key_text
from ...artifacts.windows.system_extras import redact_secret_store_text

MASKED_HIT_SNIPPET = "(가린 비밀 값과 겹치는 일치입니다. 내용은 이 위치의 헥스에서 확인하세요)"
"""The snippet of a search hit that a masked secret covers or crosses: its text would show the secret."""


def redact_document_text(path: Path, text: str) -> str:
    """``text`` read from ``path`` with its secrets masked, as every document text is before it is
    shown or stored: BitLocker recovery passwords by content (checksum-validated), whatever the
    file name, before the text reaches the docs output, the docs index, the case DB or the console;
    R5 L2: wallet/credential stores and private keys withheld, saved-password lines masked."""
    return redact_secret_store_text(path, redact_recovery_key_text(path.name, text))
