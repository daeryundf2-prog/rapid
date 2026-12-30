"""The last session of a disc that was burned several times with UDF structures.

UDF 2.01 section 6.10.3 gives each session structures of its own: an anchor 256 blocks behind its start and, on a bridge disc, ISO 9660
descriptors 16 blocks behind it. The reader starts at block 256, which is the first session, so later ones have to be looked for.
"""

from __future__ import annotations

import datetime as dt
from typing import Any

from .disc_volume import DiscVolume, Session
from .iso_volume import PRIMARY_DESCRIPTOR, IsoVolume
from .media import NativeImageError
from .udf_volume import UdfVolume

_BLOCK = 2048


def open_udf_disc(handle: Any, base: int, size: int) -> DiscVolume:
    """The disc as its last session shows it, with what only the others show as its older states.

    WHY: evidence: a rewritable disc can keep sessions of an earlier use behind those of its last one, and a burner can leave the files of
    earlier sessions empty in its later UDF folders (mkisofs does). So a session follows another one only when it lists content of that at
    the same place, and its UDF folders are read only when they hold all that its ISO 9660 folders do. Where nothing can be proven the
    first session is read as before, and the result says that there is more."""
    first = UdfVolume(handle, base, size)
    end = first.partition_end
    if end is None or first.cluster_size != _BLOCK:
        return first
    anchors, described, recognized = _records_behind(first, end)
    if not anchors and not described and not recognized:
        return first
    last = _last_session(handle, base, size, first, end, anchors, described=described)
    if last is None:
        first.later_records = True
        return first
    return last


def _records_behind(first: UdfVolume, end: int) -> tuple[list[int], bool, bool]:
    """The first anchor of each volume behind block ``end``, and whether an ISO 9660 descriptor and a mark of UDF are there."""
    anchors: dict[int, int] = {}
    described = recognized = False
    for offset, data in first.readable_blocks(end * _BLOCK):
        for position in range(0, len(data) - _BLOCK + 1, _BLOCK):
            if data[position] == 2 and not data[position + 1]:
                number = (offset + position) // _BLOCK
                sequence = first.anchored_sequence(data[position : position + 512], number)
                if sequence is not None and sequence >= end:
                    anchors.setdefault(sequence, number)
            elif data[position : position + len(PRIMARY_DESCRIPTOR)] == PRIMARY_DESCRIPTOR:
                described = True
            elif data[position + 1 : position + 5] == b"NSR0":
                recognized = True
    return list(anchors.values()), described, recognized


def _last_session(
    handle: Any, base: int, size: int, first: UdfVolume, end: int, anchors: list[int], *, described: bool
) -> DiscVolume | None:
    """The volume that shows the last session with ``older`` set, or None when it cannot be told."""
    try:
        volumes = [UdfVolume(handle, base, size, anchor=number) for number in anchors]
        iso = IsoVolume(handle, base, size) if described else None
    except NativeImageError:
        return None
    udf = [volume.sessions()[0] for volume in volumes]
    if not udf and iso is None:
        return None
    described_sessions = [] if iso is None else iso.sessions()
    later = [session for session in described_sessions if session.start >= end]
    if described and not later:
        return None
    if not _last_follows(first.sessions() + [session for session in described_sessions if session.start < end], later or udf):
        return None
    if udf and (not later or udf[-1].content >= later[-1].content):
        volumes[-1].older = (*reversed(volumes[:-1]), first, *([] if iso is None else [iso]))
        return volumes[-1]
    listed = {place for session in described_sessions for place in session.content}
    if iso is None or any(not session.content <= listed for session in udf):
        return None
    iso.older = (first,)
    return iso


def _last_follows(first: list[Session], later: list[Session]) -> bool:
    """Whether the last session was added to the ``first`` one (as its UDF and its ISO 9660 folders show it), directly or through others.

    WHY: evidence: burned again with the same files, a disc can have some of them where the sessions of its earlier use look for them. So all
    that a session lists from before its start has to be there, and it cannot be older than the first one."""
    known = {place for session in first for place in session.content}
    proven, linked = set(known), False
    # WHY: File format: UDF states parts of a second that an ISO 9660 descriptor can leave out.
    written = min((session.written for session in first if session.written), default=None)
    earliest = None if written is None else written - dt.timedelta(seconds=1)
    for session in later:
        former = {place for place in session.content if place[0] < session.start}
        linked = bool(former & proven) and former <= known and not (earliest and session.written and session.written < earliest)
        known |= session.content
        if linked:
            proven |= session.content
    return linked
