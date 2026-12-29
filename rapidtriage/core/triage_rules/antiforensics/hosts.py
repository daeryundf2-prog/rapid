"""Rules on hosts-file entries that block or redirect names."""

from __future__ import annotations

import re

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
    # WHY: evidence of real hosts lines: F-Secure / WithSecure update domains are hyphenated (update.f-secure.com).
    "f-secure",
    "withsecure",
    "kaspersky",
    "mcafee",
    "malwarebytes",
    "nod32",
    "esetnod32",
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


def _names_product(token: str, host: str) -> bool:
    """Whether a label of ``host`` starts with ``token``; vendors run update hosts such as symantecliveupdate.com.

    WHY: a short name also begins or ends ordinary words (reset, avgeek), so it needs a label of its own."""
    end = "" if len(token) >= 5 else r"(?:[.-]|\d|$)"
    return re.search(r"(?:^|[.-])" + re.escape(token) + end, host) is not None


def security_token_hit(host: str) -> tuple[str, str] | None:
    """호스트 이름에 보안 벤더·윈도우 갱신 토큰이 들어 있으면 (토큰, 갈래)."""
    lowered = host.lower()
    for tokens, family in ((SECURITY_VENDOR_TOKENS, "security-vendor"), (MICROSOFT_SECURITY_TOKENS, "windows-update")):
        for token in tokens:
            if _names_product(token, lowered):
                return token, family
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
