"""Cloud export / sync-client indicators: Google / iCloud / Microsoft 365 exports and desktop sync clients (catalogue: apps §4, R2 M4)."""

from __future__ import annotations

import datetime as dt
import math
import re
from collections import defaultdict, deque
from collections.abc import Iterator, Mapping

from ..evidence_json import decimal_number
from .base import (
    FlagContext,
    RowRef,
    RowView,
    Rule,
    RuleResult,
    as_list,
    as_number,
    comparable,
    count_not_compared,
    email_domain,
    evidence,
    is_day_only,
    is_wall_clock,
    org_domain,
    parse_time,
    register,
    select,
    window_groups,
)

ACTIVITY = select(types={"cloud-audit", "cloud-activity", "cloud-iaas-audit", "cloud-file"})
PHOTOS = select(types={"cloud-file", "cloud-location", "cloud-photo", "cloud-media"})
DOWNLOAD_OPERATIONS = ("filedownloaded", "filesyncdownloadedfull", "filesyncdownloadedpartial", "download")
SHARE_OPERATIONS = ("anonymouslinkcreated", "sharinginvitationcreated", "sharingset", "addedtosecurelink", "companylinkcreated", "share")
DELETE_OPERATIONS = ("filedeleted", "filerecycled", "filedeletedfirststagerecyclebin", "delete", "trash")
LOGIN_OPERATIONS = ("userloggedin", "login", "signin", "sign-in")
# M365 audit FileUploaded / FileSyncUploaded* and sync-client ``upload`` events (R2 M4).
UPLOAD_OPERATIONS = ("fileuploaded", "filesyncuploadedfull", "filesyncuploadedpartial", "upload")
UPLOADS = select(types={"cloud-sync-event", "cloud-audit", "cloud-activity"})
# A user profile folder: X:\Users\<name> (not Public / Default / All Users) or the legacy
# X:\Documents and Settings\<name>; macOS /Users/<name>, Linux /home/<name>. Input is
# casefolded with "/" turned into "\" for drive-letter paths.
_WINDOWS_PROFILE = re.compile(
    r"^[a-z]:\\(?:users|documents and settings)\\(?!(?:public|default|default user|all users)(?:\\|$))[^\\]+(?:\\|$)"
)
_POSIX_PROFILE = re.compile(r"^/(?:users/(?!shared(?:/|$))[^/]+|home/[^/]+)(?:/|$)")
# Win32 / NT path prefixes in front of a drive letter (``\\?\C:``, ``\\.\C:``, ``\??\C:``).
_DEVICE_PREFIXES = ("\\\\?\\", "\\\\.\\", "\\??\\")
_UNC_DEVICE_PREFIXES = ("\\\\?\\unc\\", "\\\\.\\unc\\")
_PROFILE_SEGMENT = re.compile(r"(?:^|\\)((?:users|documents and settings)\\)")
# Rows whose upload evidence is carved from a client log (no structured record): a burst made only
# of these is reported, but at most as grade B (see ``cloud.bulk_upload``).
LOG_ONLY_METHODS = frozenset({"log-record-carved"})
LOG_ONLY_NOTE = (
    "업로드 근거가 모두 동기화 클라이언트 로그에서 카빙된 레코드(낮은 신뢰도)뿐임: 등급 B 상당으로 취급하고 "
    "SQLite·감사 로그 등 구조화된 근거로 확인하십시오"
)


def operation(row: RowView) -> str:
    return row.text("operation", "activity", "action", "event_name", "event_type").lower().replace(" ", "")


def actor(row: RowView) -> str:
    return row.text("actor", "account", "user", "user_id", "account_email").lower()


UNKNOWN_ACCOUNT_NOTE = "기록에 계정이 없어 같은 폴더의 기록을 함께 셌습니다. 한 계정의 활동인지 확인해야 합니다."


def account_scope(row: RowView, ctx: FlagContext, rule_id: str) -> tuple[str, str]:
    """The account of a row; without one, the client folder or export folder that the row came from.

    WHY: evidence: sync-client logs often record no account. Their rows stay in the count, but two folders may be two people."""
    if account := actor(row):
        return account, ""
    count_not_compared(ctx, rule_id, key="unknown_account_rows")
    return "", row.text("client_instance_root") or re.split(r"[\\/](?=[^\\/]*$)", row.path())[0]


def item_names(row: RowView) -> dict[str, str]:
    """What the row calls the item, strongest first: its ``id`` (letter case kept), ``path`` or URL, and ``name``."""
    identifier = row.text("object_id")
    located = re.match(r"[\\/]|[A-Za-z]:[\\/]|[A-Za-z][A-Za-z0-9+.-]*://", identifier)
    names = {
        "id": row.text("file_id") if located else identifier or row.text("file_id"),
        "path": (identifier if located else row.text("item_path", "file_path")).lower(),
        "name": row.text("file_name").lower(),
    }
    return {basis: name for basis, name in names.items() if name}


def _matches(op: str, names: tuple[str, ...]) -> bool:
    """One of the names occurs in the operation, not as its reversal (``untrash``, ``unshare``)."""
    return any(name in op.replace(f"un{name}", "") for name in names)


def _sign_in_failed(row: RowView, op: str) -> bool:
    # WHY: a refused sign-in is recorded as evidence of an attempt: M365 UserLoginFailed, AWS ConsoleLogin
    # with responseElements.ConsoleLogin = "Failure", Google login_failure.
    return "fail" in op or str(row.raw("responseElements.ConsoleLogin") or "").lower() == "failure"


def _coordinates(value: object) -> tuple[float, float] | None:
    if not isinstance(value, Mapping):
        return None
    lat = as_number(value.get("latitude"))
    lon = as_number(value.get("longitude"))
    if lat is None or lon is None or (lat == 0 and lon == 0):
        return None
    return lat, lon


def distance_km(left: tuple[float, float], right: tuple[float, float]) -> float:
    lat1, lon1, lat2, lon2 = map(math.radians, (*left, *right))
    hav = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 6371.0 * 2 * math.asin(min(1.0, math.sqrt(hav)))


def takeout_time(row: RowView, name: str) -> dt.datetime | None:
    value = row.raw(f"{name}.timestamp", name)
    seconds = decimal_number(value) if isinstance(value, str) else None
    return parse_time(value if seconds is None else seconds)


@register("cloud.bulk_download")
class BulkDownload(Rule):
    """≥ ``min_count`` download/sync-download operations by one account within ``window_minutes``."""

    selector = ACTIVITY

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.items: dict[tuple[str, str], list[tuple[dt.datetime, RowRef]]] = defaultdict(list)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if _matches(operation(row), DOWNLOAD_OPERATIONS):
            moment = row.time("timestamp", "event_time")
            if moment is not None:
                self.items[account_scope(row, ctx, self.rule_id)].append((moment, row.ref))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        window = dt.timedelta(minutes=float(self.param("window_minutes", 10)))
        for (account, _folder), items in self.items.items():
            for group in window_groups(items, window, int(self.param("min_count", 100))):
                result = RuleResult(
                    evidence(account=account, burst_count=len(group), burst_start=group[0][0], burst_end=group[-1][0]),
                    note=None if account else UNKNOWN_ACCOUNT_NOTE,
                )
                for _moment, ref in group:
                    yield ref, result


def _internal_share(row: RowView, op: str, shared: str) -> bool:
    """Organisation-only sharing: an org-wide (company) link, an M365 ``Member`` target, or a target in the actor's own domain."""
    if "companylink" in op:
        return True
    target = shared or str(row.raw("TargetUserOrGroupName") or "").lower()
    if "#ext#" in target:
        return False
    if str(row.raw("TargetUserOrGroupType") or "").strip().lower() == "member":
        return True
    target_domain, actor_domain = email_domain(target), email_domain(actor(row))
    return bool(target_domain and actor_domain and org_domain(target_domain) == org_domain(actor_domain))


@register("cloud.external_share")
class ExternalShare(Rule):
    """Anonymous / external sharing link or invitation created."""

    selector = ACTIVITY

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        op = operation(row)
        shared = row.text("shared_with", "target_user", "recipient").lower()
        if "removed" in op or "revoked" in op:
            return None  # WHY: evidence of the opposite: the link or invitation was taken back.
        anyone = "anyone" in shared or "anonymous" in op
        if not _matches(op, SHARE_OPERATIONS) and not anyone and not row.number("sharing_link_count"):
            return None
        if not anyone and _internal_share(row, op, shared):
            return None
        return RuleResult(evidence(operation=op, item=row.text("object_id", "file_id", "item_id", "item_path", "file_path", "file_name"), shared_with=shared, account=actor(row)))


@register("cloud.new_device_login")
class NewDeviceLogin(Rule):
    """Sign-in from an IP/device first seen after the account's first ``baseline_logins`` sign-ins."""

    selector = ACTIVITY

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.logins: dict[tuple[str, str], list[tuple[dt.datetime, RowRef, str]]] = defaultdict(list)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        op = operation(row)
        if not _matches(op, LOGIN_OPERATIONS) or _sign_in_failed(row, op):
            return None
        moment = row.time("timestamp", "event_time")
        origin = row.text("ip_address", "client_ip", "device", "user_agent")
        if moment is not None and origin:
            self.logins[account_scope(row, ctx, self.rule_id)].append((moment, row.ref, origin))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        baseline = int(self.param("baseline_logins", 5))
        for (account, _folder), items in self.logins.items():
            items.sort(key=lambda item: item[0])
            known = {origin for _moment, _ref, origin in items[:baseline]}
            for moment, ref, origin in items[baseline:]:
                if origin not in known:
                    known.add(origin)
                    yield ref, RuleResult(
                        evidence(account=account, origin=origin, first_seen=moment), note=None if account else UNKNOWN_ACCOUNT_NOTE
                    )


@register("cloud.delete_after_share")
class DeleteAfterShare(Rule):
    """Delete of an item within ``window_minutes`` after it was shared or downloaded.

    Two rows name one item when the strongest name that both record (id, then path, then file name) is the same."""

    selector = ACTIVITY

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.touched: dict[tuple[str, str], list[tuple[dt.datetime, frozenset[str]]]] = defaultdict(list)
        self.deletes: list[tuple[dt.datetime, RowRef, dict[str, str]]] = []

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        op, moment = operation(row), row.time("timestamp", "event_time")
        if moment is None:
            return None
        if _matches(op, SHARE_OPERATIONS) or _matches(op, DOWNLOAD_OPERATIONS):
            names = item_names(row)
            for name in names.items():
                self.touched[name].append((moment, frozenset(names)))
        elif _matches(op, DELETE_OPERATIONS):
            self.deletes.append((moment, row.ref, item_names(row)))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        window = dt.timedelta(minutes=float(self.param("window_minutes", 60)))
        for moment, ref, names in self.deletes:
            stronger: set[str] = set()
            for basis, item in names.items():
                before = [
                    at for at, recorded in self.touched.get((basis, item), ())
                    if stronger.isdisjoint(recorded) and comparable(at, moment) and moment - window <= at <= moment
                ]
                if before:
                    yield ref, RuleResult(
                        evidence(item=item, item_basis=basis, shared_or_downloaded_at=max(before), deleted_at=moment),
                        note="파일명만 일치하므로 같은 파일인지 확인해야 합니다." if basis == "name" else None,
                    )
                    break
                stronger.add(basis)


@register("cloud.taken_vs_creation_gap")
class TakenVsCreation(Rule):
    """Takeout photoTakenTime and creationTime more than ``max_gap_days`` apart (old photo uploaded later)."""

    selector = PHOTOS

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        taken = takeout_time(row, "photoTakenTime") or row.time("photo_taken_time", "taken_time")
        created = takeout_time(row, "creationTime") or row.time("creation_time")
        if taken is None or created is None:
            return None
        gap = abs(created - taken)
        if gap <= dt.timedelta(days=float(self.param("max_gap_days", 30))):
            return None
        return RuleResult(evidence(photo_taken=taken, creation=created, gap_days=gap.days))


@register("cloud.json_exif_gps_mismatch")
class JsonExifGpsMismatch(Rule):
    """Takeout geoData and geoDataExif more than ``max_distance_km`` apart (location edited)."""

    selector = PHOTOS

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        json_point = _coordinates(row.raw("geoData") or row.get("geo_data"))
        exif_point = _coordinates(row.raw("geoDataExif") or row.get("geo_data_exif"))
        if json_point is None or exif_point is None:
            return None
        distance = distance_km(json_point, exif_point)
        if distance <= float(self.param("max_distance_km", 1.0)):
            return None
        return RuleResult(evidence(geo_data=list(json_point), geo_data_exif=list(exif_point), distance_km=round(distance, 2)))


@register("cloud.audit_retention_gap")
class AuditRetentionGap(Rule):
    """Earliest audit record per service: activity older than the retention period (``retention_days``) cannot appear."""

    selector = select(types={"cloud-audit", "cloud-iaas-audit"})

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.earliest: dict[str, tuple[dt.datetime, RowRef]] = {}

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        moment = row.time("timestamp", "event_time")
        service = row.text("service") or row.type
        if moment is not None and (service not in self.earliest or moment < self.earliest[service][0]):
            self.earliest[service] = (moment, row.ref)
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        days = int(self.param("retention_days", 180))
        for service, (moment, ref) in self.earliest.items():
            yield ref, RuleResult(
                evidence(service=service, earliest_record=moment, retention_days=days),
                note=f"이 시각 이전 활동은 감사 보존기간(기본 {days}일) 밖일 수 있음: 부재 ≠ 미발생",
            )


def _log_only(row: RowView) -> bool:
    """Upload evidence carved from a client log (low confidence), not a structured database / audit record."""
    return row.text("recovery_method").lower() in LOG_ONLY_METHODS or row.text("parser_confidence").lower() == "low"


@register("cloud.bulk_upload")
class BulkUpload(Rule):
    """One account's uploads within ``window_minutes``: ≥ ``min_count`` distinct items, or ≥ ``min_bytes``
    bytes over at least two distinct items. Rows without an account are counted per source folder, with a note.

    Items are counted once per window (a client log restating one transfer, a retried upload) and
    each item's size is summed once. Sync-client rows the parser marks ``bulk_rule_eligible = false``
    (log keyword hits without an item path, folders) are not counted. A burst whose rows are all
    log-carved (``recovery_method = log-record-carved`` / low parser confidence) is still flagged,
    with a note and ``grade_cap = B`` in the evidence; SQLite / audit rows keep the catalogue grade.
    """

    selector = UPLOADS

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.items: dict[tuple[str, str, str, bool], list[tuple[dt.datetime, RowRef, float, tuple[str, str], bool]]] = defaultdict(list)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if not _matches(operation(row), UPLOAD_OPERATIONS) or row.flag("bulk_rule_eligible") is False:
            return None
        moment = row.time("timestamp", "event_time")
        if moment is None or is_day_only(moment):
            return None
        size = row.number("size", "size_bytes") or 0.0
        size = size if math.isfinite(size) and size > 0 else 0.0
        item = next(iter(item_names(row).items()), ("row", f"{row.ref[0]}#{row.ref[1]}"))
        if item[0] == "name":
            count_not_compared(ctx, self.rule_id, key="name_only_rows")
        key = (row.text("client", "service").lower(), *account_scope(row, ctx, self.rule_id), is_wall_clock(moment))
        self.items[key].append((moment, row.ref, size, item, _log_only(row)))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        window = dt.timedelta(minutes=float(self.param("window_minutes", 60)))
        min_count = max(int(self.param("min_count", 50)), 2)
        min_bytes = float(self.param("min_bytes", 500_000_000))
        for (client, account, _folder, _wall_clock), raw in self.items.items():
            items = sorted(raw, key=lambda item: (item[0], item[1]))
            # WHY: Only the largest artifact sizes contribute to the sum.
            in_window: dict[tuple[str, str], deque[int]] = defaultdict(deque)
            left, total, structured, flagged_upto = 0, 0.0, 0, -1
            for right, (moment, _ref, size, item, log_only) in enumerate(items):
                sizes = in_window[item]
                previous = items[sizes[0]][2] if sizes else 0
                while sizes and items[sizes[-1]][2] <= size:
                    sizes.pop()
                sizes.append(right)
                total += items[sizes[0]][2] - previous
                structured += 0 if log_only else 1
                while moment - items[left][0] > window:
                    gone = in_window[items[left][3]]
                    if gone[0] == left:
                        gone.popleft()
                        total -= items[left][2]
                        if gone:
                            total += items[gone[0]][2]
                        else:
                            del in_window[items[left][3]]
                    structured -= 0 if items[left][4] else 1
                    left += 1
                count = len(in_window)
                if count < 2 or (count < min_count and total < min_bytes):
                    continue
                values = evidence(
                    client=client,
                    account=account,
                    upload_count=count,
                    upload_rows=right - left + 1,
                    upload_bytes=int(total),
                    window_start=items[left][0],
                    window_end=moment,
                    **({"evidence_basis": "log-record-carved", "grade_cap": "B"} if not structured else {}),
                )
                notes = [note for note, holds in ((LOG_ONLY_NOTE, not structured), (UNKNOWN_ACCOUNT_NOTE, not account)) if holds]
                result = RuleResult(values, note=". ".join(notes) or None, grade=None if structured else "B")
                for index in range(max(left, flagged_upto + 1), right + 1):
                    yield items[index][1], result
                flagged_upto = right


def within_user_profile(path: str) -> bool | None:
    """``True`` under a user profile folder, ``False`` outside, ``None`` when unknown (not absolute, or
    evidence-relative without a ``Users`` segment)."""
    text = path.strip().strip('"')
    if text.lower().startswith(_UNC_DEVICE_PREFIXES):
        return False  # \\?\UNC\server\share: a network share
    for prefix in _DEVICE_PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix) :]
            break
    if re.match(r"^[A-Za-z]:[\\/]", text):
        return bool(_WINDOWS_PROFILE.match(text.lower().replace("/", "\\")))
    if text.startswith("\\\\"):
        return False  # UNC share
    if text.startswith("\\"):
        # Volume/evidence-relative (a sync root found by path signature in an evidence copy): judged
        # from its Users\<name> segment; without one the machine location is unknown.
        lowered = text.lower()
        anchor = _PROFILE_SEGMENT.search(lowered)
        if anchor is None:
            return None
        return bool(_WINDOWS_PROFILE.match("c:\\" + lowered[anchor.start(1) :]))
    if text.startswith("/"):
        return bool(_POSIX_PROFILE.match(text.lower()))
    return None


@register("cloud.sync_folder_outside_user_profile")
class SyncFolderOutsideProfile(Rule):
    """A sync client's sync root outside every user profile folder (other drive, removable disk, Public)."""

    selector = select(types={"cloud-sync-account"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        roots = [item for item in as_list(row.get("sync_roots")) if isinstance(item, str)] or [row.text("sync_root")]
        outside = [root for root in roots if root and within_user_profile(root) is False]
        if not outside:
            return None
        return RuleResult(evidence(client=row.text("client"), account=actor(row), sync_root=outside[0], other_roots=outside[1:]))
