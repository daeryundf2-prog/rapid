"""Anti-forensics indicators: wipers, cleaners, timestomping and disk-encryption tools (plan r3-os-depth §3.1 O1).

The signature list is the rule params (``catalog/antiforensics.yaml``, one entry per tool
with its source URL): ``products`` are regexes over a program's display name (word
boundaries, so an unrelated "… Cleaner" app never matches ``\\bccleaner\\b``),
``executables`` exact file names, ``services`` exact service names and ``commands``
regexes over command lines. ``builtin`` tools (cipher.exe, the BitLocker wizard) ship with
Windows: their file names alone are not flagged, only execution traces and command lines.

Command regexes are matched at the *start of each command segment*
(:func:`command_segments`): the line is split at ``&``, ``;``, ``|`` and newlines, a
leading ``&``/``call``/``start``/``cmd /c``/``powershell -command`` wrapper is dropped,
and the executable token (quoted or not) is reduced to its file name, so
``"C:\\Windows\\system32\\cipher.exe" /w:C:\\`` is matched as ``cipher.exe /w:C:\\``
and a mere mention (``Write-Host "do not run sdelete"``) is not a match.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from ..wmi import wmi_command_candidates
from .base import (
    PERSISTENCE_MARKERS,
    FlagContext,
    RowView,
    Rule,
    RuleResult,
    as_list,
    base_name,
    evidence,
    is_public_ip,
    parse_time,
    register,
    select,
    suspicious_command,
)

INSTALL_TYPES = frozenset({"windows-installed-program", "registry-install-state", "uwp-package"})
SERVICE_TYPES = frozenset({"windows-service-config"})
TRACE_TYPES = frozenset(
    {
        "prefetch-file",
        "amcache-entry",
        "amcache-schema-row",
        "bam-entry",
        "bam-schema-entry",
        "userassist-schema-entry",
        "shimcache-schema-entry",
        "execution-pca",
        "execution-feature-usage",
    }
)
COMMAND_TYPES = frozenset({"powershell-history-command"})
FILE_TYPES = frozenset({"file"})
PROCESS_EVENT_IDS = frozenset({"4688", "1"})
SOURCE_LABELS = {
    "windows-installed-program": "설치 프로그램",
    "registry-install-state": "설치 상태(App Paths·MSI)",
    "uwp-package": "UWP 패키지",
    "windows-service-config": "서비스",
    "prefetch-file": "Prefetch",
    "amcache-entry": "Amcache",
    "amcache-schema-row": "Amcache",
    "bam-entry": "BAM",
    "bam-schema-entry": "BAM",
    "userassist-schema-entry": "UserAssist",
    "shimcache-schema-entry": "ShimCache",
    "execution-pca": "PCA",
    "execution-feature-usage": "FeatureUsage",
    "powershell-history-command": "PowerShell 히스토리",
    "eventlog-event": "이벤트 로그(프로세스 생성)",
    "file": "파일 이름",
}


@dataclass(frozen=True)
class Signature:
    id: str
    name: str
    category: str
    builtin: bool
    products: tuple[re.Pattern[str], ...]
    executables: frozenset[str]
    services: frozenset[str]
    commands: tuple[re.Pattern[str], ...]
    source: str


def load_signatures(raw: object) -> list[Signature]:
    signatures: list[Signature] = []
    for item in as_list(raw):
        if not isinstance(item, Mapping) or not item.get("id"):
            continue
        signatures.append(
            Signature(
                id=str(item["id"]),
                name=str(item.get("name") or item["id"]),
                category=str(item.get("category") or ""),
                builtin=bool(item.get("builtin")),
                products=tuple(re.compile(str(pattern), re.IGNORECASE) for pattern in as_list(item.get("products"))),
                executables=frozenset(str(name).casefold() for name in as_list(item.get("executables"))),
                services=frozenset(str(name).casefold() for name in as_list(item.get("services"))),
                commands=tuple(re.compile(str(pattern), re.IGNORECASE) for pattern in as_list(item.get("commands"))),
                source=str(item.get("source") or ""),
            )
        )
    return signatures


_SEGMENT_SPLIT = re.compile(r"&&|\|\||[&;|\r\n]")
_WRAPPER = re.compile(
    r"""^(?:call\s+|start\s+(?:"[^"]*"\s+)?(?:/\w+\s+)*|cmd(?:\.exe)?"?\s+(?:/[a-z]\s+)*/[ck]\s+"?|"""
    r"""(?:powershell|pwsh)(?:\.exe)?"?\s+(?:-\w+\s+)*?-(?:c|command)\s+["']?)""",
    re.IGNORECASE,
)


def command_segments(command: str) -> list[str]:
    """Each command of a command line, starting at its executable's file name (see module doc)."""
    segments: list[str] = []
    for part in _SEGMENT_SPLIT.split(command):
        text = part.strip().lstrip("&").strip()
        for _ in range(3):  # nested wrappers: cmd /c "powershell -c ..."
            stripped = _WRAPPER.sub("", text, count=1).strip()
            if stripped == text:
                break
            text = stripped
        if not text:
            continue
        if text[0] in "\"'":
            quote = text[0]
            end = text.find(quote, 1)
            token, rest = (text[1:end], text[end + 1 :]) if end > 0 else (text[1:], "")
        else:
            token, _space, rest = text.partition(" ")
            rest = " " + rest if _space else ""
        name = token.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1]
        if name:
            segments.append(name + rest)
    return segments


def row_candidates(row: RowView) -> tuple[list[str], list[str], list[str], list[str]]:
    """``(product names, executable names, service names, command lines)`` a row offers for matching."""
    products: list[str] = []
    executables: list[str] = []
    services: list[str] = []
    commands: list[str] = []
    kind = row.type
    if kind in INSTALL_TYPES:
        products.extend(text for text in (row.text("display_name"), row.text("application_name"), row.text("package_name")) if text)
        executables.append(base_name(row.text("executable_path")))
        if kind == "registry-install-state" and row.text("state_source") == "app-paths":
            executables.append(row.text("application_name").casefold())
    elif kind in SERVICE_TYPES:
        services.append(row.text("service_name").casefold())
        products.append(row.text("display_name"))
        executables.append(base_name(row.text("image_path")))
    elif kind == "prefetch-file":
        executables.append(row.text("executable_hint", "header_executable_name", "filename_executable_hint").casefold())
    elif kind in TRACE_TYPES:
        executables.append(base_name(row.text("executable_path", "decoded_name", "display_path", "full_path", "application")))
    elif kind in COMMAND_TYPES:
        commands.append(row.text("command", "command_line", "activity_value"))
    elif kind == "eventlog-event":
        if row.event_id() in PROCESS_EVENT_IDS:
            commands.append(row.ev_text("CommandLine", "ProcessCommandLine"))
            executables.append(base_name(row.ev_text("NewProcessName", "Image")))
    elif kind in FILE_TYPES:
        executables.append(base_name(row.text("name") or row.path()))
    return [text for text in products if text], [name for name in executables if name], [name for name in services if name], [
        text for text in commands if text
    ]


def match_signature(row: RowView, signatures: Iterable[Signature]) -> tuple[Signature, str, str] | None:
    """The first signature the row matches: ``(signature, matched field, matched value)``."""
    products, executables, services, commands = row_candidates(row)
    file_row = row.type in FILE_TYPES
    if file_row:
        # File listings are large: one set lookup first. A tool under Program Files or Windows
        # is still a tool on the system (only built-in signatures are skipped for file rows).
        if not any(name in signature.executables for signature in signatures for name in executables):
            return None
    segments = [(segment, text) for text in commands for segment in command_segments(text)]
    for signature in signatures:
        if file_row and signature.builtin:
            continue
        for name in executables:
            if name in signature.executables:
                return signature, "executable", name
        for name in services:
            if name in signature.services:
                return signature, "service", name
        for text in products:
            if any(pattern.search(text) for pattern in signature.products):
                return signature, "product", text
        for segment, text in segments:
            if any(pattern.match(segment) for pattern in signature.commands):
                return signature, "command", text
    return None


TOOL_ROWS = select(
    collections={"artifacts", "files"},
    types=INSTALL_TYPES | SERVICE_TYPES | TRACE_TYPES | COMMAND_TYPES | FILE_TYPES | {"eventlog-event"},
)


@register("antiforensics.tool_present")
class ToolPresent(Rule):
    """A row of an anti-forensics / disk-encryption tool from the catalogue signature list."""

    selector = TOOL_ROWS

    def prepare(self, ctx: FlagContext) -> None:
        self.signatures = load_signatures(self.param("signatures", []))

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        hit = match_signature(row, self.signatures)
        if hit is None:
            return None
        signature, field, value = hit
        return RuleResult(
            evidence(
                tool=signature.name,
                category=signature.category,
                source=SOURCE_LABELS.get(row.type, row.type),
                matched_field=field,
                matched_value=value,
                signature_source=signature.source,
            ),
            note=f"{signature.name} 흔적({SOURCE_LABELS.get(row.type, row.type)})",
        )


def run_times(row: RowView) -> list[dt.datetime]:
    """Execution times a trace row records (install/inventory rows have none)."""
    if row.type == "prefetch-file":
        values = [
            value
            for value in (*as_list(row.get("last_run_times")), *(row.get(f"run_time_{index}") for index in range(1, 9)))
            if value not in (None, "")
        ]
        if not values:  # rows without the run-time list keep the newest run only
            values = [row.get("last_run_at")]
    elif row.type in {"bam-entry", "bam-schema-entry", "userassist-schema-entry"}:
        values = [row.get("timestamp", "last_run_at", "last_executed_at")]
    elif row.type == "execution-pca":
        values = [row.get("last_run_at", "event_at")]
    elif row.type == "eventlog-event":
        # PowerShell history has only the file's modified time: never a per-command run time.
        values = [row.get("timestamp", "time_created", "TimeCreated")]
    else:
        values = []
    moments = {moment for moment in (parse_time(value) for value in values) if moment is not None}
    return sorted(moments)


@register("antiforensics.wiper_run_after_incident")
class WiperRunAfterIncident(Rule):
    """A wiper / cleaner / timestomping tool executed after the incident start (window from the run or params)."""

    selector = select(
        collections={"artifacts"},
        types={"prefetch-file", "bam-entry", "bam-schema-entry", "userassist-schema-entry", "execution-pca", "eventlog-event"},
    )

    def prepare(self, ctx: FlagContext) -> None:
        categories = {str(item) for item in as_list(self.param("categories", ["wiper", "cleaner", "timestomp"]))}
        self.signatures = [item for item in load_signatures(self.param("signatures", [])) if item.category in categories]
        self.start = ctx.incident_start or parse_time(self.param("incident_start"))
        end = ctx.incident_end or parse_time(self.param("incident_end"))
        self.until = end + dt.timedelta(days=float(self.param("grace_days", 30))) if end is not None else None

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if self.start is None:
            return None
        hit = match_signature(row, self.signatures)
        if hit is None:
            return None
        after = [moment for moment in run_times(row) if moment >= self.start and (self.until is None or moment <= self.until)]
        if not after:
            return None
        signature, _field, value = hit
        return RuleResult(
            evidence(
                tool=signature.name,
                category=signature.category,
                source=SOURCE_LABELS.get(row.type, row.type),
                matched_value=value,
                run_after_incident=after,
                incident_start=self.start,
            ),
            note=f"사건 시작 이후 {signature.name} 실행 {len(after)}회",
        )


# --- R5 L2: presence of crypto wallets and virtual machines (grade C leads) -----------------------


@register("antiforensics.crypto_wallet_present")
class CryptoWalletPresent(Rule):
    """A crypto wallet (desktop app, wallet file or browser-extension store) with data in it."""

    selector = select(types={"crypto-wallet-presence"}, kinds={"windows-system"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.text("parse_status") == "error":
            return None
        files = row.number("file_count") or 0
        size = row.number("total_size") or 0
        if files <= 0 and size <= 0:
            return None  # empty leftover folder (extension installed, never set up)
        return RuleResult(
            evidence(
                wallet=row.text("wallet_product_label", "wallet_product"),
                kind=row.text("wallet_kind_label", "wallet_kind"),
                path=row.text("wallet_path", "source_path"),
                public_address_count=row.number("public_address_count"),
                encrypted=row.flag("encrypted"),
            )
        )


@register("antiforensics.vm_present")
class VirtualMachinePresent(Rule):
    """A virtual machine definition (VMware/VirtualBox/Hyper-V), except utility VMs named in params."""

    selector = select(types={"vm-config"}, kinds={"windows-system"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.text("parse_status") == "error":
            return None
        name = row.text("vm_name")
        config = row.text("vm_config_path", "source_path")
        probe = f"{name} {config}".lower()
        if any(str(marker).lower() in probe for marker in as_list(self.param("ignore_name_markers", []))):
            return None
        return RuleResult(
            evidence(
                product=row.text("vm_product_label", "vm_product"),
                vm_name=name,
                guest_os=row.text("guest_os"),
                config=config,
                source=row.text("config_source_label", "config_source"),
            )
        )


#: hosts 로 눌러 막으면 백신이 갱신도 신고도 못 한다. 도메인이 아니라 **상표 토큰**으로
#: 본다 — 벤더마다 도메인이 여러 개고(``*.avast.com``, ``*.avcdn.net``) 새 것이 계속 생긴다.
#: 출처: MITRE ATT&CK T1562.001 Impair Defenses: Disable or Modify Tools 의 hosts 차단 기법.
SECURITY_VENDOR_TOKENS = (
    "avast",
    "avg",
    "avira",
    "bitdefender",
    "clamav",
    "comodo",
    "drweb",
    "eset",
    "fsecure",
    "kaspersky",
    "mcafee",
    "malwarebytes",
    "nod32",
    "norton",
    "panda",
    "sophos",
    "symantec",
    "trendmicro",
    "virustotal",
    "ahnlab",
    "alyac",
    "estsecurity",
    "hauri",
    "v3lite",
)
#: 윈도우 자신의 보안·갱신 경로. 이쪽이 막히면 패치와 Defender 정의가 멈춘다.
MICROSOFT_SECURITY_TOKENS = (
    "windowsupdate",
    "update.microsoft",
    "msftncsi",
    "msftconnecttest",
    "wdcp.microsoft",
    "wdcpalt.microsoft",
    "smartscreen",
    "definitionupdates",
)


def security_token_hit(host: str) -> tuple[str, str] | None:
    """호스트 이름에 보안 벤더·윈도우 갱신 토큰이 들어 있으면 (토큰, 갈래)."""
    lowered = host.lower()
    for token in SECURITY_VENDOR_TOKENS:
        if token in lowered:
            return token, "security-vendor"
    for token in MICROSOFT_SECURITY_TOKENS:
        if token in lowered:
            return token, "windows-update"
    return None


@register("antiforensics.hosts_security_block")
class HostsSecurityBlock(Rule):
    """보안 제품·윈도우 갱신 도메인을 hosts 로 눌러 막은 항목.

    ``0.0.0.0`` / ``127.0.0.1`` 로 보내면 그 도메인은 끊긴다. 백신이 정의를 못 받고
    윈도우가 패치를 못 받는다. 광고 차단 목록도 같은 방법을 쓰지만 **보안 벤더를**
    막지는 않는다 — 그래서 대상 도메인으로 가른다.
    """

    selector = select(types={"hosts-entry"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        # 널 라우팅이 아니면 리디렉션이고, 그건 다른 이야기다(아래 규칙).
        if row.text("redirect_kind") != "loopback-or-null":
            return None
        for host in as_list(row.get("host_names")) or [row.text("host_name")]:
            hit = security_token_hit(str(host))
            if hit is None:
                continue
            token, category = hit
            return RuleResult(
                evidence(
                    host_name=str(host),
                    address=row.text("address"),
                    matched_token=token,
                    category=category,
                    line=row.text("raw_line"),
                ),
                note=f"{host} 를 {row.text('address')} 로 눌러 막음",
            )
        return None


#: ``hosts_redirect_kind`` (artifacts/windows/system.py:441-450) 가 내는 값 그대로.
#: 널 라우팅이 아닌 두 가지는 모두 "다른 서버로 보낸다" 는 뜻이다.
HOSTS_REDIRECT_KINDS = ("routable-address", "private-address")


@register("antiforensics.hosts_redirect")
class HostsRedirect(Rule):
    """hosts 가 도메인을 다른 주소로 **돌려보내는** 항목.

    널 라우팅(막기)과 달리 다른 서버로 보내는 것은 가로채기다. 기본 윈도우 hosts 에는
    이런 줄이 없다. 사설 주소도 포함한다 — 같은 망 안의 가짜 서버로 보내는 것이
    바깥 주소로 보내는 것보다 덜 위험하지 않다.
    """

    selector = select(types={"hosts-entry"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        kind = row.text("redirect_kind")
        if kind not in HOSTS_REDIRECT_KINDS:
            return None
        return RuleResult(
            evidence(
                host_name=row.text("host_name"),
                address=row.text("address"),
                redirect_kind=kind,
                line=row.text("raw_line"),
            ),
            note=f"{row.text('host_name')} 를 {row.text('address')} 로 돌려보냄",
        )


#: 확장자가 이것들인데 내용이 실행 파일이면 위장이다. 사람이 두 번 누르는 것들.
LURE_EXTENSIONS = frozenset(
    {
        ".pdf",
        ".doc",
        ".docx",
        ".xls",
        ".xlsx",
        ".ppt",
        ".pptx",
        ".hwp",
        ".hwpx",
        ".txt",
        ".jpg",
        ".jpeg",
        ".png",
        ".gif",
        ".mp4",
        ".mp3",
        ".zip",
    }
)


@register("antiforensics.executable_wearing_a_document_extension")
class ExecutableWearingADocumentExtension(Rule):
    """내용은 윈도우 실행 파일인데 확장자는 문서·그림인 파일.

    확장자-내용 불일치 전체가 아니라 **실행 파일이 미끼 확장자를 쓴 경우**만 본다.
    앱이 JPEG 를 ``.png`` 로 저장하는 식의 불일치는 흔하고 위험하지 않다
    (수집기가 ``same-category`` 로 이미 갈라 놓았다).
    """

    selector = select(types={"file-signature-mismatch"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if row.text("detected_signature_kind") != "windows-pe":
            return None
        suffix = row.text("actual_extension").lower()
        if suffix not in LURE_EXTENSIONS:
            return None
        return RuleResult(
            evidence(
                extension=suffix,
                detected=row.text("detected_content_label", "detected_signature_kind"),
                mismatch_class=row.text("mismatch_class"),
                signature=row.text("signature_hex"),
                path=row.text("source_path", "path"),
            ),
            note=f"{suffix} 인데 내용은 실행 파일",
        )


#: WMI 저장소의 "명령 후보" 중 실제로는 **등록 정보**인 것들. 윈도우 자신이 수없이
#: 넣어 둔다. 형님 PC 실제 저장소(44MB)에서 명령 후보가 붙은 37개 중 37개 전부가
#: 이 모양이었다 — 걸러내지 않으면 규칙이 아니라 소음이다.
#:
#: - ``C:\WINDOWS\System32\Drivers\portcls.SYS[PortclsMof]`` — MOF 를 담은 파일
#: - ``\\.\root\default:__Win32Provider.Name="LogFileEventConsumer"`` — 제공자 참조
WMI_REGISTRATION_VALUE_RE = re.compile(
    r"""(?ix)
    ^ \s* (?:
        .+ \. (?: sys | mof | dll | exe | mui ) \[ [^\]]+ \] |   # 파일[리소스이름]
        \\\\ [^:]+ : __ \w+ \. \w+ = .*                          # \\.\root\...:__Class.Prop=
    ) \s* $
    """
)


def wmi_executable_values(items: Iterable[object]) -> list[str]:
    """등록 정보를 걷어낸, 실제로 실행될 수 있는 값만."""
    return [
        text
        for text in (str(item).strip() for item in items)
        if text and not WMI_REGISTRATION_VALUE_RE.match(text)
    ]


@register("antiforensics.wmi_persistence_runs_a_command")
class WmiPersistenceRunsACommand(Rule):
    """Surface command or script strings near the corresponding consumer marker."""

    selector = select(types={"wmi-persistence-candidate"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        marker = row.text("marker_class", "entry_name").casefold()
        commands = []
        scripts = []
        if marker == "commandlineeventconsumer":
            commands = wmi_command_candidates(
                wmi_executable_values(as_list(row.get("command_candidates"))),
                as_list(row.get("property_marker_hits")),
            )
        elif marker == "activescripteventconsumer":
            scripts = wmi_executable_values(as_list(row.get("script_candidates")))
        if not commands and not scripts:
            return None
        reasons = suspicious_command(" ".join([*commands, *scripts]), PERSISTENCE_MARKERS)
        return RuleResult(
            evidence(
                marker=row.text("marker_class", "entry_name"),
                marker_kind=row.text("marker_kind"),
                commands=commands[:5],
                scripts=scripts[:5],
                reasons=reasons,
                source_offset=row.text("source_offset"),
            ),
            note="WMI 소비자 표식 주변의 명령·스크립트 문자열 후보",
        )


@register("antiforensics.webshell_takes_a_request_and_runs_it")
class WebshellTakesARequestAndRunsIt(Rule):
    """웹 소스 파일이 **요청 값을 받아 실행에 넘기는** 것.

    웹셸의 정의 그대로다: 바깥에서 들어온 값(``$_GET`` · ``Request``)이 실행
    원시연산(``eval`` · ``system`` · ``Process.Start``)에 닿는다. 둘 중 하나만
    있는 소스는 흔하다 — 폼을 읽기만 하는 페이지, 내부 값으로만 명령을 부르는
    배치 스크립트. **둘이 같은 파일에 있을 때만** 사람이 먼저 봐야 한다.

    수집기가 이미 점수를 매겨 두었지만(``risk_score``) 점수는 항목 수에 비례할
    뿐이라 임계값으로 쓰면 긴 정상 파일이 올라온다. 두 성질의 **동시 존재**로 본다.
    """

    selector = select(types={"webshell-source-candidate"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        profile = row.get("webshell_semantic_profile")
        if not isinstance(profile, Mapping):
            return None
        primitives = as_list(profile.get("execution_primitives"))
        parameters = as_list(profile.get("request_parameters"))
        if not primitives or not parameters:
            return None
        return RuleResult(
            evidence(
                extension=row.text("extension"),
                execution_primitives=[str(item) for item in primitives[:8]],
                request_parameter_count=len(parameters),
                obfuscation=[str(item) for item in as_list(profile.get("obfuscation_indicators"))[:5]],
                risk_score=row.text("risk_score"),
                rule_validation=row.text("webshell_rule_validation_status"),
                path=row.text("source_path", "path"),
            ),
            note="요청 값이 실행 원시연산에 닿음",
        )


@register("antiforensics.high_risk_privilege_assigned")
class HighRiskPrivilegeAssigned(Rule):
    """LSA 정책이 **다른 프로세스를 장악할 수 있는 권한**을 누군가에게 준 것.

    SeDebugPrivilege(다른 프로세스 메모리 읽기·쓰기) · SeImpersonatePrivilege
    (다른 사용자로 가장) · SeLoadDriverPrivilege(커널 드라이버 적재) ·
    SeTcbPrivilege(운영체제의 일부로 동작). 권한 상승의 마지막 한 칸이다.

    수집기가 이미 ``high-risk-privilege`` 로 갈라 두었다. 그 판정을 그대로 쓴다 —
    여기서 목록을 다시 적으면 두 곳이 어긋난다.
    """

    selector = select(types={"windows-privilege-assignment"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if "high-risk-privilege" not in [str(flag) for flag in as_list(row.get("risk_flags"))]:
            return None
        return RuleResult(
            evidence(
                privilege=row.text("privilege"),
                principals=[str(item) for item in as_list(row.get("assigned_principal_hints"))[:8]],
                sids=[str(item) for item in as_list(row.get("assigned_sids"))[:8]],
                key=row.text("key"),
            ),
            note=f"{row.text('privilege')} 부여됨",
        )


@register("antiforensics.remote_session_moved_files")
class RemoteSessionMovedFiles(Rule):
    """원격 제어 도구의 기록에 **파일 전송 흔적**이 있는 것.

    AnyDesk·TeamViewer 가 깔려 있는 것 자체는 흔하다(원격 지원). 세션 기록에
    전송 표시가 함께 있을 때가 자료 유출 후보다(T1219 + T1041).

    수집기의 ``remote-control-file-transfer-candidate`` 플래그를 그대로 쓴다.
    """

    selector = select(types={"third-party-remote-control-artifact"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        flags = [str(flag) for flag in as_list(row.get("risk_flags"))]
        if "remote-control-file-transfer-candidate" not in flags:
            return None
        return RuleResult(
            evidence(
                product=row.text("product"),
                role=row.text("artifact_role"),
                transfers=[str(item) for item in as_list(row.get("file_transfer_indicators"))[:8]],
                peer_ids=[str(item) for item in as_list(row.get("remote_id_candidates"))[:8]],
                path=row.text("source_path", "path"),
            ),
            note=f"{row.text('product')} 세션 기록에 파일 전송 흔적",
        )


@register("antiforensics.scriptable_client_holds_a_privacy_permission")
class ScriptableClientHoldsAPrivacyPermission(Rule):
    """macOS 개인정보 권한(TCC)을 **스크립트로 돌릴 수 있는 것**이 허가받은 상태.

    화면 녹화·입력 감시·접근성·전체 디스크 접근은 한 번 허가되면 그 프로그램이
    사용자를 그대로 들여다본다. 정식 앱이 받는 것은 흔하다. 문제는 받은 쪽이
    ``osascript`` · ``python`` · ``sh`` 처럼 **내용을 바꿔 쓸 수 있는 것**이거나
    사용자가 쓸 수 있는 경로에 있을 때다 — 권한은 그대로 두고 알맹이만 바꾼다.

    수집기가 이미 네 가지로 갈라 두었다(``macos.py`` ``tcc_risk_flags``).
    허가됨 + 고위험 서비스 + (스크립트 가능 or 사용자 경로)일 때만 본다.
    """

    selector = select(types={"macos-tcc-permission"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        flags = {str(flag) for flag in as_list(row.get("risk_flags"))}
        if not {"permission-allowed", "high-value-privacy-permission"} <= flags:
            return None
        changeable = flags & {"scriptable-client", "user-writable-client-path"}
        if not changeable:
            return None
        return RuleResult(
            evidence(
                service=row.text("service"),
                client=row.text("client"),
                reasons=sorted(changeable),
                scope=row.text("scope"),
                owner=row.text("owner"),
                risk_score=row.text("risk_score"),
            ),
            note=f"{row.text('service')} 가 바꿔 쓸 수 있는 대상에 허가됨",
        )


def host_is_inside(host: str) -> bool:
    """사설 대역·루프백·링크 로컬이면 참. 이름만 적힌 호스트는 **거짓**(어디인지 모른다).

    대역 판정은 :func:`is_public_ip` 하나가 한다 — 사설 대역 목록을 여기 또 적으면
    172.16-31 이나 CGNAT 같은 자리에서 두 곳의 답이 갈린다.
    """
    import ipaddress

    text = host.strip().strip("[]")
    if is_public_ip(text):
        return False
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False  # 주소가 아니라 이름이다: 어디인지 모르니 바깥으로 본다
    return True


@register("antiforensics.saved_password_for_an_outside_host")
class SavedPasswordForAnOutsideHost(Rule):
    """PuTTY·WinSCP 세션이 **바깥 호스트의 비밀번호를 저장해 둔** 것.

    저장된 비밀번호는 사람이 없어도 접속이 된다는 뜻이다. 자료를 밖으로 옮기는 데
    아무 확인이 필요 없고, 그 PC 를 쓸 수 있는 누구나 같은 곳에 들어간다.

    사내 서버는 흔하다. 바깥 주소일 때만 본다 — 사설 대역(10/172.16-31/192.168/
    169.254)과 루프백은 제외한다. 이름만 적힌 호스트는 어디인지 알 수 없으므로
    **바깥으로 보고** 사람이 판단하게 둔다(사내 호스트 이름이면 오탐이지만,
    바깥 호스트를 놓치는 것보다 낫다 — 행에 호스트를 그대로 적는다).

    비밀번호 값 자체는 수집기가 애초에 복사하지 않는다(``registry_depth.py:32``).
    """

    selector = select(types={"ssh-client-session"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if "ssh-password-saved" not in {str(flag) for flag in as_list(row.get("risk_flags"))}:
            return None
        host = row.text("host_name")
        if not host or host_is_inside(host):
            return None
        return RuleResult(
            evidence(
                host_name=host,
                port=row.text("port"),
                user_name=row.text("user_name"),
                protocol=row.text("protocol"),
                client=row.text("client_label"),
                session_name=row.text("session_name"),
            ),
            note=f"{row.text('client_label')} 가 {host} 의 비밀번호를 저장해 둠",
        )


#: 리눅스에서 "알아서 도는 것" 들. 예약 작업과 서비스는 영속화의 두 기둥이다.
LINUX_AUTORUN_TYPES = frozenset({"linux-cron-entry", "linux-systemd-service"})


@register("antiforensics.linux_autorun_runs_something_changeable")
class LinuxAutorunRunsSomethingChangeable(Rule):
    """리눅스 예약 작업·서비스가 **바꿔 쓸 수 있는 것**을 돌린다.

    cron 과 systemd 는 리눅스 영속화의 두 기둥이다. 둘 다 정상 항목이 수십 개씩
    있으므로 "있다" 만으로는 못 쓴다.

    수집기가 다섯으로 갈라 둔다(``linux.py`` ``command_risk_flags`` ·
    ``systemd_risk_flags``). 그중 둘만 본다.

    * ``user-writable-exec-path`` — ``/tmp`` · ``/dev/shm`` · ``/var/tmp`` · ``/home``
      의 파일을 돌린다. 그 자리는 누구나 쓸 수 있어 내용이 언제든 바뀐다.
    * ``suspicious-command-token`` — ``curl`` · ``/dev/tcp/`` · ``base64 -d`` 처럼
      내려받아 실행하거나 역방향 셸을 여는 토막.

    ``runs-as-root`` 와 ``local-systemd-unit`` 만으로는 보지 않는다 — 정상 서비스
    대부분이 그 둘이다. 다만 위 둘 중 하나와 겹치면 증거에 함께 적는다.
    """

    selector = select(types=LINUX_AUTORUN_TYPES)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        flags = {str(flag) for flag in as_list(row.get("risk_flags"))}
        reasons = flags & {"user-writable-exec-path", "suspicious-command-token"}
        if not reasons:
            return None
        # WHY: a systemd unit may hold several ExecStart/ExecStartPre lines, so its artifact row holds lists.
        command = row.text("command") or "; ".join(
            str(item) for item in [*as_list(row.get("exec_start_pre")), *as_list(row.get("exec_start"))]
        )
        return RuleResult(
            evidence(
                command=command,
                reasons=sorted(reasons),
                also=sorted(flags - reasons),
                schedule=row.text("schedule") or ", ".join(str(item) for item in as_list(row.get("wanted_by"))),
                runs_as=row.text("user", "run_as"),
                unit=row.text("unit_name", "source_path", "path"),
                risk_score=row.text("risk_score"),
            ),
            note=f"{'/'.join(sorted(reasons))}: {command[:60]}",
        )


#: macOS 에서 누구나 쓸 수 있어 내용이 언제든 바뀌는 자리.
#: ``/Users/`` 를 넣는 이유: LaunchAgent 는 홈에서 도는 것이 정상이지만, **그 플리스트가
#: 시스템 폴더에 있으면서** 홈의 파일을 돌리는 것은 다른 이야기다. 그래서 아래 규칙은
#: 플리스트가 어디 있는지와 함께 본다.
MACOS_CHANGEABLE_DIRS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/")


def suspicious_shell_tokens() -> tuple[str, ...]:
    """내려받아 실행하거나 역방향 셸을 여는 토막.

    리눅스 수집기의 목록을 그대로 쓴다(``linux.py`` ``SUSPICIOUS_COMMAND_TOKENS``).
    두 벌을 두면 한쪽만 늘어나 플랫폼마다 보는 것이 달라진다. 수집기 모듈은 늦게
    부른다 — 규칙 모듈을 읽는 것만으로 아티팩트 패키지를 끌고 오지 않는다.
    """
    from ...artifacts.linux import SUSPICIOUS_COMMAND_TOKENS

    return tuple(SUSPICIOUS_COMMAND_TOKENS)


@register("antiforensics.launch_agent_runs_something_changeable")
class LaunchAgentRunsSomethingChangeable(Rule):
    """macOS 자동 실행(LaunchAgent/LaunchDaemon)이 **바꿔 쓸 수 있는 것**을 돌린다.

    플리스트는 그대로 두고 그것이 가리키는 파일만 갈아 끼우면, 로그인할 때마다 새
    내용이 돈다. ``/tmp`` · ``/private/tmp`` · ``/var/tmp`` · ``/Users/Shared`` 는
    누구나 쓸 수 있는 자리다.

    셸을 거쳐 내려받아 실행하는 형태(``curl … | sh``, ``base64 -d``, ``/dev/tcp/``)도
    같이 본다 — :func:`suspicious_shell_tokens`.

    수집기는 이 계열에 위험 표시를 매기지 않는다(``macos.py:513-521`` 은 사실만
    낸다). 판정은 여기서 한다.
    """

    selector = select(types={"macos-launch-agent"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        parts = [row.text("program"), *(str(item) for item in as_list(row.get("program_arguments")))]
        command = " ".join(part for part in parts if part)
        if not command:
            return None
        changeable = sorted({item for item in MACOS_CHANGEABLE_DIRS if item in command})
        lowered = command.lower()
        shell_tokens = sorted({token.strip() for token in suspicious_shell_tokens() if token in lowered})
        if not changeable and not shell_tokens:
            return None
        return RuleResult(
            evidence(
                label=row.text("label"),
                command=command[:300],
                changeable_dirs=changeable,
                shell_tokens=shell_tokens,
                run_at_load=row.text("run_at_load"),
                plist=row.text("source_path", "path"),
                owner=row.text("owner"),
            ),
            note=f"{row.text('label')} 가 바꿔 쓸 수 있는 것을 돌림",
        )


@register("antiforensics.shell_history_fetched_and_ran_something")
class ShellHistoryFetchedAndRanSomething(Rule):
    """셸 명령 이력에 **내려받아 실행하거나 바꿔 쓸 수 있는 것을 돌린** 줄.

    이력은 사람이 직접 친 것이다. 자동 실행과 달리 "누가 무엇을 했나" 가 바로 나온다.

    수집기가 같은 함수로 판정한다(``linux.py`` ``command_risk_flags``) — 예약 작업·
    서비스와 셸 이력이 한 눈으로 본다. 한쪽만 고치면 같은 명령이 cron 에서는 잡히고
    이력에서는 안 잡힌다.

    이력 한 줄은 시각이 없을 수 있다(``HISTTIMEFORMAT`` 이 꺼져 있으면). 행이 가진
    것만 증거에 적는다.
    """

    selector = select(types={"linux-shell-history"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        flags = {str(flag) for flag in as_list(row.get("risk_flags"))}
        reasons = flags & {"user-writable-exec-path", "suspicious-command-token"}
        if not reasons:
            return None
        return RuleResult(
            evidence(
                command=row.text("command")[:300],
                reasons=sorted(reasons),
                user_name=row.text("user"),
                at=row.text("timestamp"),
                history_file=row.text("shell_history", "source_path", "path"),
            ),
            note=f"{row.text('user')} 가 친 명령: {row.text('command')[:60]}",
        )


@register("antiforensics.privileged_run_of_something_changeable")
class PrivilegedRunOfSomethingChangeable(Rule):
    """시스템 로그에 남은 **권한 올린 실행**이 바꿔 쓸 수 있는 것을 돌렸다.

    ``auth.log`` 의 ``sudo`` · ``CRON`` 줄이다. 셸 이력과 다른 점 둘:

    * 사용자가 지울 수 있는 ``.bash_history`` 와 달리 **시스템이 적는 로그**다.
    * ``sudo`` 는 권한을 올린 실행이다 — 같은 명령이라도 무게가 다르다.

    판정은 수집기가 한다(``linux.py`` ``auth_log_risk_flags`` 가 ``command_risk_flags``
    를 부른다). 예약 작업·서비스·셸 이력과 같은 눈이다.
    """

    selector = select(types={"linux-auth-log-event"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        flags = {str(flag) for flag in as_list(row.get("risk_flags"))}
        reasons = flags & {"user-writable-exec-path", "suspicious-command-token"}
        if not reasons:
            return None
        return RuleResult(
            evidence(
                command=row.text("command")[:300],
                reasons=sorted(reasons),
                event_type=row.text("event_type"),
                user_name=row.text("user"),
                at=row.text("timestamp_hint"),
                log=row.text("source_path", "path"),
            ),
            note=f"{row.text('event_type')}: {row.text('command')[:60]}",
        )


#: ``suspicious-command:<용어>`` 중 **그것만으로 설명이 안 되는** 것들.
#: ``wmic`` · ``schtasks`` · ``rundll32`` 는 관리 업무에서도 매일 쓰이므로 여기 없다.
#: 남긴 다섯은 "왜 그렇게 했는가" 에 평범한 답이 없다: 명령을 숨기거나, 받아서 바로 돌리거나,
#: 복원 지점을 지운다.
TELLING_POWERSHELL_TERMS = frozenset(
    {"powershell -enc", "frombase64string", "invoke-expression", "downloadstring", "vssadmin delete shadows"}
)


@register("antiforensics.powershell_hid_or_fetched_what_it_ran")
class PowershellHidOrFetchedWhatItRan(Rule):
    """PowerShell 이력에 **숨긴 명령·받아서 돌린 명령·그림자 복사본 삭제**.

    수집기는 열한 가지 용어에 ``suspicious-command:<용어>`` 를 붙인다
    (``execution.py`` ``SUSPICIOUS_COMMAND_TERMS``). 그 전부를 보면 쓸모가 없다 —
    ``wmic`` · ``schtasks`` · ``rundll32`` 는 관리 업무에서도 매일 쓰인다.

    :data:`TELLING_POWERSHELL_TERMS` 다섯만 본다. 인코딩된 명령과 ``FromBase64String`` 은
    **무엇을 돌렸는지 감추고**, ``Invoke-Expression`` 과 ``DownloadString`` 은 **받은 것을
    그대로 돌리며**, ``vssadmin delete shadows`` 는 **되돌릴 방법을 없앤다**.

    이력은 사람이 친 것이고 ``ConsoleHost_history.txt`` 는 지우기 쉽다 — 남아 있다는 것
    자체가 증거다.
    """

    selector = select(types={"powershell-history-command"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        terms = {
            str(flag).split(":", 1)[1]
            for flag in as_list(row.get("risk_flags"))
            if str(flag).startswith("suspicious-command:")
        }
        telling = sorted(terms & TELLING_POWERSHELL_TERMS)
        if not telling:
            return None
        return RuleResult(
            evidence(
                command_line=row.text("command_line")[:300],
                terms=telling,
                also=sorted(terms - set(telling)),
                user_name=row.text("user"),
                at=row.text("timestamp"),
                history_file=row.text("source_path", "path"),
                line_range=row.text("source_line_start"),
            ),
            note=f"{'/'.join(telling)}: {row.text('command_line')[:60]}",
        )


@register("antiforensics.admin_session_from_outside")
class AdminSessionFromOutside(Rule):
    """**관리자 권한으로 바깥에서 들어온** 로그온 세션.

    ``eventlog.rdp_external_ip`` 와 겹치지 않는다. 그쪽은 **낱개 4624 이벤트** 의
    LogonType 10 만 본다. 여기는 수집기가 시작·끝·권한을 하나로 묶은 **세션 행** 이고,
    둘을 더 본다.

    * **권한.** 4672(특권 할당)가 같은 세션에 있었는지. 바깥에서 들어온 것만으로는
      원격 근무와 구별되지 않지만, 관리자 권한까지 받았다면 이야기가 다르다.
    * **RDP 아닌 것.** LogonType 3(네트워크: SMB · WinRM)도 본다 — 낱개 이벤트 규칙은
      여기를 아예 보지 않는다.

    세션이 얼마나 열려 있었는지(``duration_seconds``)를 증거에 적는다. 수 초짜리 조회와
    몇 시간짜리 작업은 같은 일이 아니다.
    """

    selector = select(types={"eventlog-logon-session"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        flags = {str(flag) for flag in as_list(row.get("risk_flags"))}
        if "privileged-logon-session" not in flags:
            return None
        source_ip = row.text("source_ip")
        if not is_public_ip(source_ip):
            return None
        return RuleResult(
            evidence(
                user_name=row.text("user_name"),
                source_ip=source_ip,
                logon_type=row.text("logon_type"),
                started_at=row.text("started_at"),
                duration_seconds=row.text("duration_seconds"),
                workstation_name=row.text("workstation_name"),
                computer=row.text("computer"),
                session_flags=sorted(flags),
            ),
            note=f"{row.text('user_name')} 가 {source_ip} 에서 관리자 권한으로 접속",
        )


@register("antiforensics.a_second_root_account")
class ASecondRootAccount(Rule):
    """``root`` 말고 **uid 0 을 가진 계정**이 또 있다.

    uid 가 권한을 정한다. 이름이 무엇이든 uid 0 이면 root 와 똑같이 할 수 있고,
    ``root`` 로그인을 막아 두어도 이 계정은 들어온다. 이름이 평범할수록(``backup``,
    ``support``) 목록에서 눈에 띄지 않는다.

    정상적으로 이런 계정을 두는 일은 사실상 없다. 권한이 필요하면 ``sudo`` 를 준다.

    ``root`` 자신은 당연히 uid 0 이므로 뺀다 — 그것까지 올리면 모든 리눅스 증거에서
    한 건씩 뜨고 아무도 보지 않게 된다.
    """

    selector = select(types={"linux-user-profile"})

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        if "uid-zero-account" not in {str(flag) for flag in as_list(row.get("risk_flags"))}:
            return None
        name = row.text("user").strip()
        if name.lower() == "root":
            return None
        return RuleResult(
            evidence(
                user_name=name,
                uid=row.text("uid"),
                gid=row.text("gid"),
                shell=row.text("shell"),
                home=row.text("home"),
                gecos=row.text("gecos"),
                source=row.text("source_path", "path"),
            ),
            note=f"{name} 이 uid 0 이다 (root 와 같은 권한)",
        )
