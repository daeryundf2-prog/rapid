"""Rules on Windows rows: lures, WMI, web shells, privileges, remote sessions and saved passwords."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

from ...wmi import WMI_COMMAND
from ..base import (
    PERSISTENCE_MARKERS,
    FlagContext,
    RowView,
    Rule,
    RuleResult,
    as_list,
    evidence,
    evidence_file_time,
    is_public_ip,
    register,
    select,
    suspicious_command,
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
        if row.text("detected_signature_kind") != "windows-pe" or row.text("mismatch_class") == "storage-reused":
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
            commands = [value for value in wmi_executable_values(as_list(row.get("command_candidates"))) if WMI_COMMAND.match(value)]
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
                history_file_modified=evidence_file_time(row, ctx),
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
