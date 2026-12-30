"""The last session of a disc that was burned several times with UDF structures.

UDF 2.01 section 6.10.3 gives each session structures of its own: an anchor 256 blocks behind its start and, on a bridge disc, ISO 9660
descriptors 16 blocks behind it. The reader starts at block 256, which is the first session, so later ones have to be looked for.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, TypeGuard

from .disc_volume import DiscVolume, Session
from .iso_volume import PRIMARY_DESCRIPTOR, IsoVolume
from .media import NativeImageError
from .udf_volume import UdfVolume

_BLOCK = 2048


def open_udf_disc(handle: Any, base: int, size: int) -> DiscVolume:
    """The disc as its last session shows it, with what only the others show as its older states.

    WHY: evidence: a rewritable disc can keep sessions of an earlier use behind those of its last one. So a session follows another one
    only when it lists content of that at the same place. Where nothing can be proven the first session is read as before, and the result
    says that there is more."""
    first = UdfVolume(handle, base, size)
    end = first.partition_end
    if end is None or first.cluster_size != _BLOCK:
        return first
    anchors, marks, described = _records_behind(first, end)
    if not anchors and not marks:
        return first
    found = _last_session(handle, base, size, first, end, anchors, described=described)
    volume, start = (first, 0) if found is None else found
    # WHY: File format: a session is recognized by marks within the first 32 blocks behind its start.
    volume.later_records = found is None or any(mark >= start + 32 and not volume.in_a_file(mark) for mark in marks)
    return volume


def _records_behind(first: UdfVolume, end: int) -> tuple[dict[int, int], list[int], bool]:
    """What is behind block ``end``: the first anchor of each volume by the block of its descriptors, each mark of ISO 9660 or UDF, and whether one is of ISO 9660."""
    anchors: dict[int, int] = {}
    marks = []
    described = False
    for offset, data in first.readable_blocks(end * _BLOCK):
        for position in range(0, len(data) - _BLOCK + 1, _BLOCK):
            number = (offset + position) // _BLOCK
            if data[position] == 2 and not data[position + 1]:
                sequence = first.anchored_sequence(data[position : position + 512], number)
                if sequence is not None and sequence >= end:
                    anchors.setdefault(sequence, number)
            elif data[position : position + len(PRIMARY_DESCRIPTOR)] == PRIMARY_DESCRIPTOR:
                described = True
                marks.append(number)
            elif data[position + 1 : position + 5] == b"NSR0":
                marks.append(number)
    return anchors, marks, described


def _last_session(
    handle: Any, base: int, size: int, first: UdfVolume, end: int, anchors: dict[int, int], *, described: bool
) -> tuple[DiscVolume, int] | None:
    """The volume that shows the last session, with ``older`` set, and the first block of the session; None when it cannot be told."""
    try:
        iso = IsoVolume(handle, base, size) if described else None
        described_sessions = [] if iso is None else _without_stored_ones(iso.sessions())
        volumes = []
        for sequence, number in sorted(anchors.items()):
            # WHY: File format: a session has an anchor 256 blocks behind its start and others at its end; the first can be damaged.
            before = [session.start for session in described_sessions if end <= session.start <= sequence]
            volumes.append(UdfVolume(handle, base, size, anchor=number, start=max(before, default=number - 256)))
    except NativeImageError:
        return None
    if not volumes and iso is None:
        return None
    listed = {} if iso is None else iso.files_by_session()
    udf = []
    for number, volume in enumerate(volumes):
        session = volume.sessions()[0]
        volume.fill_from((*reversed(volumes[:number]), first), listed.get(session.start, {}))
        udf.append(volume.sessions()[0])
    if not all(volume.fill_is_certain for volume in volumes):
        return None
    later = [session for session in described_sessions if session.start >= end]
    if described and not later:
        return None
    content_of = {session.start: session.content for session in udf}
    whole = [session._replace(content=session.content | content_of.get(session.start, frozenset())) for session in later]
    if not _last_follows(first.sessions() + [session for session in described_sessions if session.start < end], whole or udf):
        return None
    if udf and (not later or udf[-1].start >= later[-1].start and udf[-1].content >= later[-1].content):
        volumes[-1].older = (*reversed(volumes[:-1]), first, *([] if iso is None else [iso]))
        return volumes[-1], udf[-1].start
    # WHY: File format: ISO 9660 folders state 32 bits of a size, and without Joliet no name as it was.
    if iso is None or udf or not iso.has_full_names or first.has_large_files():
        return None
    iso.older = (first,)
    return iso, later[-1].start


def _without_stored_ones(sessions: list[Session]) -> list[Session]:
    """``sessions`` without those of a disc image that lies in a file of another one. It can look like a session of this disc when both
    begin with the same files."""

    def stored(session: Session) -> bool:
        content = (place for other in sessions if other.start < session.start for place in other.content)
        return any(first <= session.start < first + -(-size // _BLOCK) for first, size in content)

    return [session for session in sessions if not stored(session)]


def _last_follows(first: list[Session], later: list[Session]) -> bool:
    """Whether the last session was added to the ``first`` one (as its UDF and its ISO 9660 folders show it), directly or through others.

    WHY: evidence: burned again with the same files, a disc can have some of them where the sessions of its earlier use look for them. So all
    that a session lists from before its start has to be there, and it cannot be older than the first one."""
    known = {place for session in first for place in session.content}
    proven, linked = set(known), False
    written = min((session.written for session in first if _is_clock(session.written)), default=None)
    for session in later:
        former = {place for place in session.content if place[0] < session.start}
        # WHY: File format: UDF states parts of a second that an ISO 9660 descriptor can leave out.
        older = written is not None and _is_clock(session.written) and written - session.written > dt.timedelta(seconds=1)
        linked = bool(former & proven) and former <= known and not older
        known |= session.content
        if linked:
            proven |= session.content
    return linked


def _is_clock(written: dt.datetime | None) -> TypeGuard[dt.datetime]:
    """WHY: File format: no disc is older than ISO 9660 of 1988; another year is no time that says something of the order."""
    return written is not None and 1988 <= written.year < 9999
