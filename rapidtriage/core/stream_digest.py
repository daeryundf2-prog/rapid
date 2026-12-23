"""Digests of whole streams."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, BinaryIO

# WHY: measured over 3,000 evidence files of a Windows 7 image: ``read(8 MiB)`` allocates its whole buffer for every
# file, however small, and costs 6 ms of CPU per file; ``read(1 MiB)`` 1.3 ms; one reused 256 KiB buffer 0.4 ms.
BUFFER_BYTES = 256 * 1024


def update_digests(stream: BinaryIO, *digests: Any, before_update: Callable[[], None] | None = None) -> int:
    """Feed ``stream`` from its position to the end into ``digests`` (``hashlib`` objects); returns the byte count.

    ``before_update`` runs for every piece read; it may raise to stop."""
    buffer = memoryview(bytearray(BUFFER_BYTES))
    total = 0
    while count := stream.readinto(buffer):  # type: ignore[attr-defined]
        if before_update is not None:
            before_update()
        piece = buffer[:count]
        for digest in digests:
            digest.update(piece)
        total += count
    return total
