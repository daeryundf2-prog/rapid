"""A file that exists only as bytes: a ZIP member or a mail attachment."""

from __future__ import annotations

import io
import os
import stat
from pathlib import Path


class MemoryFile(type(Path())):  # type: ignore[misc]
    """The path a member is shown under (``archive.zip::mail.eml``) with its bytes.

    Document extractors and the mail viewer take a ``Path`` and read it through ``open``/``stat``
    or :func:`~rapidtriage.core.collection_index.open_content`; both give these bytes, so nothing is unpacked to disk.
    """

    data: bytes

    @classmethod
    def holding(cls, path: str | Path, data: bytes) -> MemoryFile:
        held = cls(path)
        held.data = data
        return held

    def open(self, *_args: object, **_kwargs: object) -> io.BytesIO:
        return io.BytesIO(self.data)

    def resolve(self, strict: bool = False) -> MemoryFile:
        return self

    def stat(self, **_kwargs: object) -> os.stat_result:
        return os.stat_result((stat.S_IFREG | stat.S_IRUSR, 0, 0, 1, 0, 0, len(self.data), 0, 0, 0))
