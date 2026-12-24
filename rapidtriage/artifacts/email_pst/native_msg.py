"""Rows of .msg and .oft files: one Outlook item each, in the shapes of the mailbox rows."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import BinaryIO

from ...core.models import ArtifactRecord
from ...core.pst.errors import ProblemLog, PstError
from ...core.pst.msg import MsgFile
from .constants import MSG_PARSER_VERSION
from .native import ItemRows
from .records import base_details


def msg_records(
    path: Path, source_sha256: str, source: bytes | BinaryIO, *, extra_details: Mapping[str, object] | None = None
) -> list[ArtifactRecord]:
    """The item of a .msg file, its attachments and the attachments of its embedded messages.

    The first row says what of the file is damaged. Raises :class:`PstError` for a file that holds no readable item.
    """
    base = {
        **base_details(
            source_path=path,
            source_sha256=source_sha256,
            source_format=path.suffix.lower().lstrip("."),
            recovery_method="native-msg-reader",
            parser_version=MSG_PARSER_VERSION,
        ),
        **(extra_details or {}),
    }
    problems = ProblemLog()
    with problems.item() as notes:
        records = ItemRows(base).item_records(MsgFile(source, problems=problems).item)
    if notes:
        records[0].details.update(read_problems=list(notes), damage_counts=dict(sorted(problems.counts.items())))
    return records


def enclosed_msg(name: str, data: bytes) -> dict[str, object]:
    """``enclosed_message`` of a .msg file attached to an EML or mbox mail, or why it could not be read."""
    entry: dict[str, object] = {"filename": name}
    problems = ProblemLog()
    try:
        with problems.item() as notes:
            ItemRows({}).add_embedded(MsgFile(data, problems=problems).item, entry, [], "", 0)
    except PstError as exc:
        return {"enclosed_message_error": str(exc)}
    return {
        **{key: entry[key] for key in ("embedded_class", "enclosed_message")},
        **({"enclosed_message_problems": list(notes)} if notes else {}),
    }
