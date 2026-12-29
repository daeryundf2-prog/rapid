"""Mobile export indicators: iOS backup / Android (catalogue: apps §8)."""

from __future__ import annotations

import datetime as dt
import math
import re
import statistics
from collections import Counter, defaultdict
from collections.abc import Iterator

from .base import (
    FlagContext,
    RowRef,
    RowView,
    Rule,
    RuleResult,
    as_bool,
    evidence,
    register,
    select,
    window_groups,
)
from .cloud import distance_km

CALLS_MESSAGES = select(types={"mobile-call", "mobile-message"})
DELETED_STATES = frozenset({"deleted", "recovered", "freelist", "free-page", "journal", "wal", "unallocated", "carved"})
# WHY: words of the export formats (Cellebrite "Incoming"/"Outgoing", Android "inbox"/"sent", iOS "is_from_me"); a draft is
# the owner's.
INCOMING_WORDS = frozenset({"in", "incoming", "inbound", "inbox", "received", "receive", "수신", "받은"})
OUTGOING_WORDS = frozenset({"out", "outgoing", "outbound", "outbox", "sent", "send", "draft", "발신", "보낸"})
_DIRECTION_WORD = re.compile(r"[a-z]+|수신|발신|받은|보낸")
# WHY: in the export formats "Not deleted", "Non-deleted", "No" deny the state they name ("Intact" names none).
_NEGATIONS = frozenset({"not", "non", "no", "never"})
_WORD = re.compile(r"[a-z]+")


def phone_key(value: str) -> tuple[str, str]:
    """``(last 10 digits, the whole number when it is written with "+<country>")``; empty for less than 7 digits.

    WHY: format: a contact list and a call log of one phone write a number with or without its country code, so only two
    numbers that both state one are known to differ by it."""
    from ..shared_contacts import phone_value

    written = value.replace("(0)", "")
    digits = re.sub(r"\D", "", written)
    if digits.startswith("82") and len(digits) > 9:
        digits = "0" + digits[2:]
    if len(digits) < 7:
        return "", ""
    stated = re.match(r"\s*(?:(?:tel|sms|smsto):)?\s*\+", written, re.IGNORECASE)
    return digits[-10:], (phone_value(written, as_written=True) or "") if stated else ""


def export_of(row: RowView) -> str:
    """The acquisition a row belongs to: two exports are two devices (or two times) and never share a list or a timeline."""
    return f"{row.kind}|{row.text('mobile_acquisition_root', 'cloud_export_root')}"


def outgoing_direction(direction: str) -> bool | None:
    words = set(_DIRECTION_WORD.findall(direction.lower()))
    outgoing, incoming = bool(words & OUTGOING_WORDS), bool(words & INCOMING_WORDS)
    return outgoing if outgoing != incoming else None


def counterpart(row: RowView) -> str:
    """The other side of a call or message: the sender of an incoming one, the recipient of an outgoing one.

    WHY: a message export names the phone's owner on one side; without a direction either side may be the owner, so
    neither is taken for the other side.
    """
    stated = row.text("phone_number", "counterpart", "address")
    sender, recipient = row.text("sender"), row.text("recipient")
    if stated or not (sender and recipient):
        return stated or sender or recipient
    outgoing = as_bool(row.get("from_me", "is_from_me", "key_from_me"))
    if outgoing is None:
        outgoing = outgoing_direction(row.text("direction"))
    if outgoing is None:
        return ""
    return recipient if outgoing else sender


@register("mobile.backup_encrypted_partial")
class BackupUnencrypted(Rule):
    """Unencrypted iOS backup: Health/Keychain/Safari data are absent by design (collection limit, not absence of evidence)."""

    selector = select(types={"ios-backup-source", "ios-backup-metadata", "ios-backup"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        value = row.get("is_encrypted", "encrypted", "backup_encrypted", "encrypted_backup_hint")
        if as_bool(value) is not False:
            return None
        return RuleResult(evidence(backup=row.text("device_name", "source_path"), encrypted=False), note="비암호화 백업은 건강·키체인·Safari 일부를 담지 않음")


def deletion_flag(row: RowView) -> bool:
    return any(row.flag(key) is True for key in ("deleted", "is_deleted"))


def state_says_deleted(state: str) -> bool:
    """A deletion state or flag of an export: ``deleted``, ``freelist`` …, or a yes flag (``Yes``, ``true``, ``1``) in
    the Deleted column; ``Not deleted``, ``Undeleted`` and ``Intact`` are not deleted."""
    flag = as_bool(state)
    if flag is not None:
        return flag
    words = _WORD.findall(state)
    if _NEGATIONS.intersection(words):
        return False
    return bool(DELETED_STATES.intersection(words) or "freepage" in words or "free" in words and "page" in words
                or any("deleted" in word and not word.startswith("un") for word in words))


@register("mobile.deleted_calls_sms")
class DeletedCallsSms(Rule):
    """Call/SMS row recovered from free pages/journal or marked deleted."""

    selector = CALLS_MESSAGES

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        state = row.text("deleted_state", "recovery_source", "record_state", "deletion_state").lower()
        if not (state_says_deleted(state) or deletion_flag(row)):
            return None
        return RuleResult(evidence(state=state or "deleted", counterpart=counterpart(row), timestamp=row.text("timestamp")))


@register("mobile.call_to_unsaved_number")
class CallToUnsavedNumber(Rule):
    """A number called/texted ≥ ``min_calls`` times that is not in the contacts of the same export."""

    selector = select(types={"mobile-call", "mobile-message", "mobile-contact"})

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.contacts: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        self.calls: dict[tuple[str, str], dict[str, list[RowRef]]] = defaultdict(lambda: defaultdict(list))

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        number, stated = phone_key(counterpart(row))
        if not number:
            return None
        if row.type == "mobile-contact":
            self.contacts[export_of(row)][number].add(stated)
        else:
            self.calls[export_of(row), number][stated].append(row.ref)
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        minimum = int(self.param("min_calls", 5))
        for (export, number), calls in self.calls.items():
            contacts = self.contacts.get(export)
            # WHY: evidence without a contact list cannot tell a saved number from an unsaved one.
            if not contacts:
                continue
            saved = contacts.get(number, set())
            countries = {stated for stated in calls if stated}
            groups = [[ref for refs in calls.values() for ref in refs]] if not saved and len(countries) < 2 else [
                refs for stated, refs in calls.items() if not saved or stated and "" not in saved and stated not in saved
            ]
            for refs in groups:
                if len(refs) >= minimum:
                    for ref in refs:
                        yield ref, RuleResult(evidence(number_suffix=number[-4:], occurrences=len(refs)))


@register("mobile.call_burst_event")
class CallBurst(Rule):
    """≥ ``min_count`` calls/messages within ``window_minutes`` (inside the incident window when one is set)."""

    selector = CALLS_MESSAGES

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.items: dict[str, list[tuple[dt.datetime, RowRef]]] = defaultdict(list)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        moment = row.time("timestamp")
        if moment is not None and (not ctx.has_incident_window or ctx.in_incident(moment, row.ref)):
            self.items[export_of(row)].append((moment, row.ref))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        window = dt.timedelta(minutes=float(self.param("window_minutes", 30)))
        for items in self.items.values():
            for group in window_groups(items, window, int(self.param("min_count", 20))):
                for _moment, ref in group:
                    yield ref, RuleResult(evidence(burst_count=len(group), burst_start=group[0][0], burst_end=group[-1][0]))


@register("mobile.app_installed_recent")
class AppInstalledRecent(Rule):
    """Messenger/VPN/cleaner app (``app_keywords``) installed; restricted to the incident window when one is set."""

    selector = select(types={"mobile-app", "android-app-data", "android-apk"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        name = f"{row.text('app_name', 'name')} {row.text('package', 'bundle_id', 'package_name')}".lower()
        # A keyword must end a word ("nordvpn", "org.telegram.x" match; "wireless" does not match "wire").
        keyword = next(
            (str(item) for item in self.param("app_keywords", []) if str(item) and re.search(rf"{re.escape(str(item).lower())}(?![a-z])", name)),
            "",
        )
        if not keyword:
            return None
        installed = row.time("installed_at", "first_install_time", "timestamp")
        if ctx.has_incident_window and not ctx.in_incident(installed, row.ref):
            return None
        return RuleResult(evidence(app=name.strip(), keyword=keyword, installed_at=installed))


@register("mobile.location_outlier")
class LocationOutlier(Rule):
    """Location more than ``radius_km`` from the median position of ≥ ``min_points`` points of one export."""

    selector = select(types={"mobile-location", "cloud-location"})

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.points: dict[str, list[tuple[float, float, RowRef]]] = defaultdict(list)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        lat, lon = row.number("latitude"), row.number("longitude")
        if lat is not None and lon is not None and not (lat == 0 and lon == 0) and math.isfinite(lat) and math.isfinite(lon):
            self.points[export_of(row)].append((lat, lon, row.ref))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        radius = float(self.param("radius_km", 50))
        for points in self.points.values():
            if len(points) < int(self.param("min_points", 20)):
                continue
            center = (statistics.median(point[0] for point in points), statistics.median(point[1] for point in points))
            for lat, lon, ref in points:
                distance = distance_km(center, (lat, lon))
                if distance > radius:
                    yield ref, RuleResult(evidence(latitude=lat, longitude=lon, distance_from_median_km=round(distance, 1)))


@register("mobile.time_epoch_mismatch")
class TimeEpochMismatch(Rule):
    """Raw timestamp whose digit count differs from the majority of its database (seconds vs nanoseconds mixed)."""

    selector = select(kinds={"mobile-export"})

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.digits: dict[str, list[tuple[int, RowRef, str]]] = defaultdict(list)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        raw = row.text("timestamp_raw", "raw_timestamp")
        if not raw:
            value = row.raw("date", "timestamp", "time")
            raw = str(value) if value is not None else ""
        text = raw.strip().split(".")[0]
        if text.isdigit() and len(text) >= 9:
            self.digits[row.text("source_path") or row.path()].append((len(text), row.ref, raw))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        for source, items in self.digits.items():
            majority, _count = Counter(length for length, _ref, _raw in items).most_common(1)[0]
            for length, ref, raw in items:
                if abs(length - majority) >= 3:
                    yield ref, RuleResult(evidence(raw_timestamp=raw, digits=length, majority_digits=majority, source=source))


@register("mobile.factory_reset_gap")
class FactoryResetGap(Rule):
    """Data of one export only after a gap longer than ``gap_days`` (reset/migration point)."""

    selector = select(kinds={"mobile-export"})

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.times: dict[str, list[tuple[dt.datetime, RowRef]]] = defaultdict(list)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        moment = row.time("timestamp")
        if moment is not None:
            self.times[export_of(row)].append((moment, row.ref))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        gap = dt.timedelta(days=float(self.param("gap_days", 180)))
        for times in self.times.values():
            times.sort(key=lambda item: item[0])
            for (previous, _), (moment, ref) in zip(times, times[1:]):
                if moment - previous > gap:
                    yield ref, RuleResult(evidence(previous_record_at=previous, record_at=moment, gap_days=(moment - previous).days))
