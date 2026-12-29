"""Rules on Linux and macOS autoruns, shell history, sudo and accounts."""

from __future__ import annotations

from ..base import (
    FlagContext,
    RowView,
    Rule,
    RuleResult,
    as_list,
    evidence,
    register,
    select,
)

# WHY: 리눅스·macOS 에서 "알아서 도는 것" 들. 예약 작업과 서비스는 영속화의 두 기둥이다. macOS 의 cron 아티팩트는 리눅스
# 수집기와 같은 함수로 판정한다(``macos_history.py`` ``collect_crontabs``). 바꿔 쓸 수 있는 자리만 macOS
# 것(``MACOS_CHANGEABLE_DIRS``)을 쓴다.
UNIX_AUTORUN_TYPES = frozenset({"linux-cron-entry", "linux-systemd-service", "macos-cron-entry"})


def _joined(row: RowView, *keys: str) -> str:
    """값 하나 또는 여러 줄짜리 값(systemd 유닛의 ExecStart=, WantedBy=)을 한 줄로."""
    return " ; ".join(str(item) for key in keys for item in as_list(row.get(key)) if str(item))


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

    selector = select(types=UNIX_AUTORUN_TYPES)

    def apply(self, row: RowView, ctx: FlagContext) -> RuleResult | None:
        flags = {str(flag) for flag in as_list(row.get("risk_flags"))}
        reasons = flags & {"user-writable-exec-path", "suspicious-command-token"}
        if not reasons:
            return None
        command = _joined(row, "command", "exec_start_pre", "exec_start")
        return RuleResult(
            evidence(
                command=command,
                reasons=sorted(reasons),
                also=sorted(flags - reasons),
                schedule=_joined(row, "schedule", "wanted_by"),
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


def suspicious_shell_tokens(command: str) -> list[str]:
    """명령 안에서 내려받아 실행하거나 역방향 셸을 여는 토막.

    리눅스 수집기의 판정을 그대로 쓴다(``linux.py`` ``suspicious_command_tokens``).
    두 벌을 두면 한쪽만 늘어나 플랫폼마다 보는 것이 달라진다. 수집기 모듈은 늦게
    부른다 — 규칙 모듈을 읽는 것만으로 아티팩트 패키지를 끌고 오지 않는다.
    """
    from ....artifacts.linux import suspicious_command_tokens

    return suspicious_command_tokens(command)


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
        shell_tokens = sorted(set(suspicious_shell_tokens(command)))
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

    selector = select(types={"linux-shell-history", "macos-shell-history"})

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
