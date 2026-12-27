"""Event log indicators (catalogue: Windows §1)."""

from __future__ import annotations

import datetime as dt
import re
from collections import Counter, defaultdict
from collections.abc import Iterator, Mapping

from ..command_terms import ENCODED_COMMAND
from .base import (
    ENCODED_POWERSHELL,
    EVENTLOG,
    FlagContext,
    RowRef,
    RowView,
    Rule,
    RuleResult,
    base_name,
    clean_ip,
    evidence,
    host_matches,
    hour_of,
    is_public_ip,
    register,
    select,
    split_windows_path,
    suspicious_command,
    under_system_dir,
    url_host,
    window_groups,
)

SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"
POWERSHELL_OPERATIONAL = "microsoft-windows-powershell/operational"
LOCAL_SERVICE_SID = "S-1-5-19"
INTERACTIVE_LOGON_TYPES = frozenset({"2", "10", "11"})


def logon_type(row: RowView) -> str:
    return row.text("logon_type") or row.ev_text("LogonType")


def logon_ip(row: RowView) -> str:
    return clean_ip(row.text("source_ip", "ip_address") or row.ev_text("IpAddress", "SourceAddress", "ClientAddress"))


def target_user(row: RowView) -> str:
    return (row.text("target_user_name") or row.ev_text("TargetUserName")).strip()


def is_security(row: RowView) -> bool:
    return row.channel() == "security" or "security-auditing" in row.provider()


def is_sysmon(row: RowView) -> bool:
    return row.channel() == SYSMON_CHANNEL or "sysmon" in row.provider()


def is_service_account(name: str) -> bool:
    lowered = name.lower()
    return (
        not lowered
        or lowered.endswith("$")
        or lowered in {"system", "local service", "network service", "anonymous logon", "-"}
        or lowered.startswith(("dwm-", "umfd-", "font driver host"))
    )


@register("eventlog.rdp_external_ip")
class RdpExternalLogon(Rule):
    """4624 LogonType 10 from a public (non-RFC1918/loopback/link-local) address."""

    selector = EVENTLOG

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.event_id() != "4624" or logon_type(row) != "10":
            return None
        ip = logon_ip(row)
        if not is_public_ip(ip):
            return None
        return RuleResult(evidence(event_id="4624", logon_type="10", source_ip=ip, target_user_name=target_user(row)))


class CountedEvents:
    """Event records a rule has already counted, so a second copy of the same log file adds nothing.

    An EventRecordID restarts when a log is cleared, so the identity holds the record's time too.
    """

    def __init__(self) -> None:
        self.seen: set[tuple[str, str, str, dt.datetime]] = set()

    def is_repeat(self, row: RowView, moment: dt.datetime) -> bool:
        record_id = row.text("record_id", "event_record_id")
        if not record_id:
            return False
        identity = (row.text("computer").lower(), row.channel(), record_id, moment)
        if identity in self.seen:
            return True
        self.seen.add(identity)
        return False


LogonBucket = tuple[str, str]


def logon_buckets(row: RowView) -> list[LogonBucket]:
    """``(bucket, computer)`` of a logon: its source IP on any computer, and its account on its own computer."""
    ip, user = logon_ip(row), target_user(row).lower()
    buckets = [(f"ip:{ip}", "")] if ip else []
    if user:
        # WHY: a logon artifact without a source address happened at that computer: the same name elsewhere is another account.
        buckets.append((f"user:{user}", row.text("computer").lower()))
    return buckets


def _failed_logons(rows: list[tuple[dt.datetime, RowRef, LogonBucket]], window: dt.timedelta, minimum: int):
    """Bursts of 4625 per source IP (or per account of one computer when the IP is empty): ``[(bucket, group)]``."""
    buckets: dict[LogonBucket, list[tuple[dt.datetime, RowRef]]] = defaultdict(list)
    for moment, ref, key in rows:
        buckets[key].append((moment, ref))
    for key, items in buckets.items():
        for group in window_groups(items, window, minimum):
            yield key, group


@register("eventlog.failed_logon_burst")
class FailedLogonBurst(Rule):
    """≥ ``min_count`` 4625 from one source IP (or for one account of one computer) within ``window_minutes``."""

    selector = EVENTLOG

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.rows: list[tuple[dt.datetime, RowRef, LogonBucket]] = []
        self.counted = CountedEvents()

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.event_id() == "4625" and not row.is_duplicate():
            moment = row.time("timestamp", "time_created", "event_created_at")
            buckets = logon_buckets(row)
            if moment is not None and buckets and not self.counted.is_repeat(row, moment):
                self.rows.append((moment, row.ref, buckets[0]))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        window = dt.timedelta(minutes=float(self.param("window_minutes", 5)))
        for (key, computer), group in _failed_logons(self.rows, window, int(self.param("min_count", 10))):
            first, last = group[0][0], group[-1][0]
            for _moment, ref in group:
                yield ref, RuleResult(
                    evidence(bucket=key, computer=computer, burst_count=len(group), burst_start=first, burst_end=last),
                    note=f"{len(group)}건 실패가 {int((last - first).total_seconds())}초 안에 발생",
                )


@register("eventlog.burst_then_success")
class BurstThenSuccess(Rule):
    """A 4624 from the source IP (or account) of a 4625 burst within ``success_within_minutes`` after it."""

    selector = EVENTLOG

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.failed: list[tuple[dt.datetime, RowRef, LogonBucket]] = []
        self.success: list[tuple[dt.datetime, RowRef, list[LogonBucket], str]] = []
        self.counted = CountedEvents()

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        event_id = row.event_id()
        if event_id not in {"4624", "4625"} or row.is_duplicate():
            return None
        moment = row.time("timestamp", "time_created", "event_created_at")
        buckets = logon_buckets(row)
        if moment is None or not buckets or (event_id == "4625" and self.counted.is_repeat(row, moment)):
            return None
        if event_id == "4625":
            self.failed.append((moment, row.ref, buckets[0]))
        else:
            self.success.append((moment, row.ref, buckets, logon_type(row)))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        window = dt.timedelta(minutes=float(self.param("window_minutes", 5)))
        after = dt.timedelta(minutes=float(self.param("success_within_minutes", 60)))
        bursts: dict[LogonBucket, list[tuple[dt.datetime, dt.datetime, int]]] = defaultdict(list)
        for key, group in _failed_logons(self.failed, window, int(self.param("min_count", 10))):
            bursts[key].append((group[0][0], group[-1][0], len(group)))
        if not bursts:
            return
        for moment, ref, keys, kind in self.success:
            for key in keys:
                for start, end, count in bursts.get(key, ()):
                    if start <= moment <= end + after:
                        yield ref, RuleResult(
                            evidence(bucket=key[0], computer=key[1], logon_type=kind, burst_count=count, burst_start=start, burst_end=end),
                            note="실패 폭주 뒤(또는 도중) 같은 출처의 로그온 성공",
                        )
                        break
                else:
                    continue
                break


@register("eventlog.log_cleared")
class LogCleared(Rule):
    """Security 1102 / System 104 (Eventlog provider): an event log was cleared."""

    selector = EVENTLOG

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        event_id = row.event_id()
        provider = row.provider()
        if event_id == "1102":
            cleared = is_security(row) or "eventlog" in provider
        elif event_id == "104":
            cleared = "eventlog" in provider or (not provider and row.channel() == "system")
        else:
            cleared = False
        if not cleared:
            return None
        return RuleResult(
            evidence(
                event_id=event_id,
                channel=row.text("channel"),
                subject_user_name=row.text("subject_user_name") or row.ev_text("SubjectUserName"),
                cleared_channel=row.ev_text("Channel"),
                backup_path=row.ev_text("BackupPath"),
                timestamp=row.text("timestamp"),
            )
        )


@register("eventlog.record_id_gap")
class RecordIdGap(Rule):
    """A jump of more than ``min_gap`` EventRecordIDs between consecutive live records of one .evtx file."""

    selector = EVENTLOG

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.records: dict[str, list[tuple[int, RowRef]]] = defaultdict(list)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.text("evtx_record_state") != "live":
            return None  # WHY: recovered record, or an export format whose query leaves numbers out by itself.
        record_id = row.number("record_id", "event_record_id")
        if record_id is None:
            return None
        self.records[row.text("source_path") or row.path()].append((int(record_id), row.ref))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        min_gap = int(self.param("min_gap", 10))
        for source, items in self.records.items():
            items.sort()
            for (previous, _), (current, ref) in zip(items, items[1:]):
                missing = current - previous - 1
                if missing >= min_gap:
                    yield ref, RuleResult(
                        evidence(source=base_name(source), previous_record_id=previous, record_id=current, missing=missing),
                        note=f"앞 레코드와 {missing:,}개 번호 차이",
                    )


@register("eventlog.new_service")
class NewService(Rule):
    """7045/4697 service install whose ImagePath is user-writable, UNC, cmd or PowerShell."""

    selector = EVENTLOG

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.event_id() not in {"7045", "4697"}:
            return None
        image = row.text("service_file_name", "service_image_path", "image_path") or row.ev_text("ImagePath", "ServiceFileName")
        if not image:
            return None
        reasons = suspicious_command(image)
        _drive, rest = split_windows_path(image)
        allowed = tuple(str(prefix).casefold().replace("/", "\\") for prefix in self.param("allowed_path_prefixes", []))
        if allowed and rest.startswith(allowed):
            # A vetted vendor folder (Defender platform / definition updates): only its location is excused.
            reasons = [reason for reason in reasons if not reason.startswith("사용자 쓰기 경로")]
        lowered = image.lower()
        if "powershell" in lowered and "인코딩/다운로드 PowerShell" not in reasons:
            reasons.append("PowerShell")
        if "%comspec%" in lowered:
            reasons.append("%COMSPEC%")
        if not reasons:
            return None
        return RuleResult(
            evidence(
                event_id=row.event_id(),
                service_name=row.text("service_name") or row.ev_text("ServiceName"),
                image_path=image,
                reasons=reasons,
                account=row.text("service_account_name") or row.ev_text("AccountName", "ServiceAccount"),
            )
        )


_CHAR_OBFUSCATION = re.compile(r"\[char\]\s*\d+", re.IGNORECASE)


@register("eventlog.encoded_powershell")
class EncodedPowerShell(Rule):
    """4688/Sysmon 1 command line or 4104 script block with -enc/IEX/FromBase64String/[char] obfuscation."""

    selector = EVENTLOG

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        event_id = row.event_id()
        if event_id == "4104":
            text = row.text("script_block_text") or row.ev_text("ScriptBlockText")
        elif event_id == "4688" or (event_id == "1" and is_sysmon(row)):
            text = row.text("command_line") or row.ev_text("CommandLine", "ProcessCommandLine")
        else:
            return None
        if not text:
            return None
        match = ENCODED_POWERSHELL.search(text)
        obfuscation = len(_CHAR_OBFUSCATION.findall(text)) >= int(self.param("min_char_casts", 10))
        if match is None and not obfuscation:
            return None
        return RuleResult(
            evidence(
                event_id=event_id,
                matched=match.group(0).strip() if match else "[char] 난독화",
                command=text,
                process=row.text("process_name", "new_process_name") or row.ev_text("NewProcessName", "Image"),
            )
        )


_TASK_COMMAND = re.compile(r"<Command>(.*?)</Command>(?:\s*<Arguments>(.*?)</Arguments>)?", re.IGNORECASE | re.DOTALL)


@register("eventlog.task_created")
class TaskCreated(Rule):
    """4698/4702 scheduled task whose action runs from a user-writable path or a LOLBin/encoded PowerShell."""

    selector = EVENTLOG

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        event_id = row.event_id()
        if event_id not in {"4698", "4702"}:
            return None
        content = row.ev_text("TaskContent", "TaskContentNew") or row.text("task_content")
        commands = [" ".join(part for part in match if part).strip() for match in _TASK_COMMAND.findall(content)]
        if not commands and row.text("command_line"):
            commands = [row.text("command_line")]
        for command in commands:
            reasons = suspicious_command(command)
            if reasons:
                return RuleResult(
                    evidence(
                        event_id=event_id,
                        task_name=row.text("task_name") or row.ev_text("TaskName"),
                        command=command,
                        reasons=reasons,
                        subject_user_name=row.text("subject_user_name") or row.ev_text("SubjectUserName"),
                    )
                )
        return None


@register("eventlog.account_manipulation")
class AccountManipulation(Rule):
    """4720 followed by a 4732 for the same SID within ``window_minutes``; 4724 reset by another account."""

    selector = EVENTLOG

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.created: list[tuple[dt.datetime, RowRef, str, str]] = []
        self.added: list[tuple[dt.datetime, RowRef, str, str]] = []

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        event_id = row.event_id()
        if event_id not in {"4720", "4732", "4724"} or row.is_duplicate():
            return None
        if event_id == "4724":
            subject = (row.text("subject_user_name") or row.ev_text("SubjectUserName")).lower()
            target = target_user(row).lower()
            if subject and target and subject != target and not subject.endswith("$"):
                return RuleResult(evidence(event_id="4724", subject_user_name=subject, target_user_name=target), note="다른 계정이 암호를 재설정")
            return None
        moment = row.time("timestamp", "time_created")
        if moment is None:
            return None
        if event_id == "4720":
            sid = row.ev_text("TargetSid") or row.text("user_sid")
            self.created.append((moment, row.ref, sid.upper(), target_user(row)))
        else:
            member = (row.ev_text("MemberSid") or "").upper()
            group = row.ev_text("TargetUserName", "TargetSid") or target_user(row)
            self.added.append((moment, row.ref, member, group))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        window = dt.timedelta(minutes=float(self.param("window_minutes", 60)))
        added_by_sid: dict[str, list[tuple[dt.datetime, RowRef, str]]] = defaultdict(list)
        for moment, ref, member, group in self.added:
            if member:
                added_by_sid[member].append((moment, ref, group))
        for moment, ref, sid, name in self.created:
            for added_at, added_ref, group in added_by_sid.get(sid, ()):
                if moment <= added_at <= moment + window:
                    details = evidence(account=name, sid=sid, created_at=moment, added_at=added_at, group=group)
                    yield ref, RuleResult(details, note="계정 생성 직후 로컬 그룹에 추가")
                    yield added_ref, RuleResult(details, note="생성 직후 계정을 그룹에 추가")
                    break


@register("eventlog.explicit_credentials")
class ExplicitCredentials(Rule):
    """4648 to a remote target server by a process outside ``allowed_processes``."""

    selector = EVENTLOG

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.event_id() != "4648":
            return None
        server = row.ev_text("TargetServerName").lower()
        computer = row.text("computer").lower()
        local = {"", "-", "localhost", "127.0.0.1", "::1", computer, computer.split(".")[0]}
        if server in local or server.split(".")[0] in local:
            return None
        process = row.text("process_name") or row.ev_text("ProcessName")
        allowed = {str(name).lower() for name in self.param("allowed_processes", [])}
        if base_name(process) in allowed:
            return None
        return RuleResult(
            evidence(
                target_server=server,
                process=process,
                subject_user_name=row.text("subject_user_name") or row.ev_text("SubjectUserName"),
                target_user_name=target_user(row),
            )
        )


@register("eventlog.off_hours_logon")
class OffHoursLogon(Rule):
    """Interactive/remote 4624 at an hour that is rare for that account (share < ``rare_share``)."""

    selector = EVENTLOG

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.logons: dict[str, list[tuple[int, RowRef, dt.datetime]]] = defaultdict(list)
        self.counted = CountedEvents()

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.event_id() != "4624" or logon_type(row) not in INTERACTIVE_LOGON_TYPES or row.is_duplicate():
            return None
        user = target_user(row)
        if is_service_account(user):
            return None
        moment = row.time("timestamp", "time_created")
        if moment is None or self.counted.is_repeat(row, moment):
            return None
        hour = hour_of(moment, float(self.param("tz_offset_hours", 9)))
        if hour is not None:
            self.logons[user.lower()].append((hour, row.ref, moment))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        min_events = int(self.param("min_events", 20))
        rare = float(self.param("rare_share", 0.03))
        for user, items in self.logons.items():
            if len(items) < min_events:
                continue
            counts = Counter(hour for hour, _ref, _moment in items)
            for hour, ref, _moment in items:
                share = counts[hour] / len(items)
                if share < rare:
                    yield ref, RuleResult(
                        evidence(account=user, local_hour=hour, hour_share=round(share, 4), account_logons=len(items)),
                        note=f"이 계정 로그온 {len(items)}건 중 {hour}시대 비율 {share:.1%}",
                    )


@register("eventlog.sysmon_injection")
class SysmonInjection(Rule):
    """Sysmon 8 (CreateRemoteThread) / 10 (ProcessAccess to lsass) from an image outside Windows/Program Files."""

    selector = EVENTLOG

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        event_id = row.event_id()
        if event_id not in {"8", "10"} or not is_sysmon(row):
            return None
        source = row.ev_text("SourceImage")
        target = row.ev_text("TargetImage")
        if not source or under_system_dir(source):
            return None
        allowed = {str(name).lower() for name in self.param("allowed_sources", [])}
        if base_name(source) in allowed:
            return None
        if event_id == "10":
            if base_name(target) != "lsass.exe":
                return None
            access = row.ev_text("GrantedAccess").lower()
            masks = {str(mask).lower() for mask in self.param("lsass_access_masks", [])}
            if masks and access not in masks:
                return None
        return RuleResult(
            evidence(event_id=event_id, source_image=source, target_image=target, granted_access=row.ev_text("GrantedAccess"))
        )


@register("eventlog.audit_gap")
class AuditGap(Rule):
    """Security log without any 4688 / PowerShell Operational log without 4104: auditing likely off (absence ≠ non-occurrence)."""

    selector = EVENTLOG

    def __init__(self, params=None) -> None:
        super().__init__(params)
        self.first: dict[str, RowRef] = {}
        self.counts: Counter[str] = Counter()
        self.seen: set[tuple[str, str]] = set()

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        channel = "security" if is_security(row) else row.channel()
        if channel not in {"security", POWERSHELL_OPERATIONAL} or row.is_duplicate():
            return None
        self.first.setdefault(channel, row.ref)
        self.counts[channel] += 1
        self.seen.add((channel, row.event_id()))
        return None

    def finalize(self, ctx: FlagContext) -> Iterator[tuple[RowRef, RuleResult]]:
        minimum = int(self.param("min_channel_events", 100))
        for channel, expected in (("security", "4688"), (POWERSHELL_OPERATIONAL, "4104")):
            if self.counts[channel] >= minimum and (channel, expected) not in self.seen:
                yield self.first[channel], RuleResult(
                    evidence(channel=channel, channel_events=self.counts[channel], missing_event_id=expected),
                    note=f"{channel} 이벤트 {self.counts[channel]:,}건 중 {expected} 없음: 감사 정책 미설정 가능(부재 ≠ 미발생)",
                )


def is_defender(row: RowView) -> bool:
    return "defender" in row.provider()


# WHY: path marker for a Defender exclusion add/change; matched against 5007 NewValue and
# registry-key evidence, giving both sources one shared definition of "exclusion path".
_DEFENDER_EXCLUSION_MARKER = "\\exclusions\\"
_DEFENDER_EXCLUSION_KEY_MARKER = "windows defender\\exclusions"


@register("eventlog.defender_exclusion_added")
class DefenderExclusionAdded(Rule):
    """Defender 5007 config change whose NewValue is an Exclusions path, or a registry row under
    ``...\\Windows Defender\\Exclusions``: an exclusion was added so malware there goes unscanned."""

    selector = select(types={"eventlog-event", "eventlog-detection", "registry-key"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.type == "registry-key":
            key_path = row.text("key_path", "key")
            if _DEFENDER_EXCLUSION_KEY_MARKER not in key_path.lower():
                return None
            values = row.get("values")
            excluded = sorted(name for name in values if name != "(default)") if isinstance(values, Mapping) else []
            value_name = row.text("value_name", "name")
            if not excluded and not value_name:
                return None  # WHY: Windows creates the Exclusions keys itself: an empty key is no evidence of an exclusion.
            return RuleResult(evidence(key_path=key_path, value_name=value_name, value=row.text("value_data", "data"), excluded=excluded))
        if row.event_id() != "5007" or not is_defender(row):
            return None
        new_value = row.ev_text("NewValue") or row.ev_text("SettingName")
        if _DEFENDER_EXCLUSION_MARKER not in new_value.lower():
            return None
        return RuleResult(
            evidence(event_id="5007", new_value=new_value, old_value=row.ev_text("OldValue"), user=row.ev_text("User", "SubjectUserName"))
        )


@register("eventlog.system_time_changed")
class SystemTimeChanged(Rule):
    """4616 system time changed, except by the Windows Time service: svchost.exe running as LOCAL SERVICE.
    A 4616 without a process name is flagged with a note that its origin could not be told."""

    selector = EVENTLOG

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.event_id() != "4616" or row.is_duplicate():
            return None
        process = row.ev_text("ProcessName") or row.text("process_name")
        if base_name(process) == "svchost.exe" and row.ev_text("SubjectUserSid").upper() == LOCAL_SERVICE_SID:
            return None
        note = None if process else "시간 변경 프로세스 필드 없음: 시간 동기화 서비스(w32time) 변경인지 확인 불가, 전체 집계"
        return RuleResult(
            evidence(
                event_id="4616",
                process_name=process,
                subject_user_name=row.text("subject_user_name") or row.ev_text("SubjectUserName"),
                previous_time=row.ev_text("PreviousTime"),
                new_time=row.ev_text("NewTime"),
            ),
            note=note,
        )


# WHY: a small, explicit allow-list keeps the host evidence auditable instead of guessing at CDN domains.
MICROSOFT_BITS_HOST_ALLOWLIST = (
    "microsoft.com",
    "windowsupdate.com",
    "windows.net",
    "update.microsoft.com",
    "msedge.net",
)


@register("eventlog.bits_non_microsoft_transfer")
class BitsNonMicrosoftTransfer(Rule):
    """Microsoft-Windows-Bits-Client/Operational transfer whose URL host isn't a Microsoft/Windows
    Update domain: BITS is a common LOLBin for pulling payloads from attacker infrastructure."""

    selector = select(kinds={"eventlog"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if "bits-client" not in row.provider() and "bits-client" not in row.channel():
            return None
        url = row.text("url") or row.ev_text("Url", "URL", "RemoteName")
        if not url:
            return None
        host = url_host(url)
        if not host or host_matches(host, MICROSOFT_BITS_HOST_ALLOWLIST):
            return None
        return RuleResult(
            evidence(event_id=row.event_id(), url=url, host=host, job_owner=row.ev_text("Owner") or row.text("job_owner"))
        )


_HOST_APPLICATION = re.compile(r"^\s*HostApplication=(.*)$", re.MULTILINE)
_IEX_URL = re.compile(r"(?:\biex\b|invoke-expression|downloadstring|invoke-webrequest).{0,200}https?://", re.IGNORECASE | re.DOTALL)
_NONINTERACTIVE_HIDDEN = re.compile(
    r"-noninteractive\b.{0,200}-w(?:indowstyle)?\s+hidden|-w(?:indowstyle)?\s+hidden\b.{0,200}-noninteractive\b",
    re.IGNORECASE | re.DOTALL,
)


@register("eventlog.suspicious_powershell")
class SuspiciousPowerShell(Rule):
    """4103/400/800 PowerShell engine/module logging (plus 4104 cases eventlog.encoded_powershell
    doesn't already cover) with -EncodedCommand/-enc, NonInteractive + a hidden window, or
    IEX/Invoke-Expression/DownloadString/Invoke-WebRequest fetching a URL."""

    selector = EVENTLOG

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        event_id = row.event_id()
        if event_id not in {"4103", "4104", "400", "800"}:
            return None
        if event_id in {"400", "800"}:
            # WHY: the classic log format has no field names: the command line is a "HostApplication=" line inside a value.
            if "powershell" not in row.provider() and row.channel() != "windows powershell":
                return None
            text = "\n".join(value for value in row.event_fields().values() if isinstance(value, str))
        else:
            text = row.text("script_block_text", "command_line", "payload") or row.ev_text("ScriptBlockText", "CommandLine", "Payload")
        if not text:
            return None
        reasons = []
        if ENCODED_COMMAND.search(text):
            reasons.append("-EncodedCommand/-enc")
        if _NONINTERACTIVE_HIDDEN.search(text):
            reasons.append("NonInteractive + 숨김 창(-w hidden)")
        if _IEX_URL.search(text):
            reasons.append("IEX/DownloadString/Invoke-WebRequest + URL")
        if not reasons:
            return None
        if event_id == "4104" and reasons == ["-EncodedCommand/-enc"]:
            # WHY: eventlog.encoded_powershell already flags this evidence from the same 4104 row; skip to avoid double-counting.
            return None
        host = _HOST_APPLICATION.search(text)
        return RuleResult(evidence(event_id=event_id, reasons=reasons, host_application=host and host.group(1).strip(), command=text))


@register("eventlog.account_deleted")
class AccountDeleted(Rule):
    """4726: a local account was deleted (who deleted it, and which account)."""

    selector = EVENTLOG

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.event_id() != "4726":
            return None
        return RuleResult(
            evidence(
                event_id="4726",
                target_user_name=target_user(row),
                target_sid=row.ev_text("TargetSid"),
                subject_user_name=row.text("subject_user_name") or row.ev_text("SubjectUserName"),
            )
        )
