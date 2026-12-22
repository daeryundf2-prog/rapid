"""Risk flags and labels for account, group, service and privilege rows."""

from __future__ import annotations

from .keys import is_privileged_group_name


def sam_account_risk_flags(user_name: str, rid_hex: str, candidate: dict[str, object]) -> list[str]:
    flags: list[str] = []
    lowered = user_name.lower()
    if lowered in {"administrator", "admin"} or rid_hex.upper() == "000001F4":
        flags.append("built-in-administrator-candidate")
    if lowered == "guest" or rid_hex.upper() == "000001F5":
        flags.append("guest-account-candidate")
    if user_name.endswith("$"):
        flags.append("machine-account-candidate")
    if candidate.get("allocation_status") == "free-or-deleted-candidate":
        flags.append("deleted-or-free-sam-key-candidate")
    return sorted(set(flags))


def account_lifecycle_risk_flags(account: dict[str, object], group_rows: list[dict[str, object]]) -> list[str]:
    flags: list[str] = ["account-lifecycle-hint"]
    if account.get("admin_hint"):
        flags.append("admin-account-hint")
    if account.get("account_disabled_hint"):
        flags.append("disabled-account-hint")
    for group in group_rows:
        if group.get("privileged_group"):
            flags.append("privileged-group-membership-hint")
    return sorted(set(flags))


def group_membership_risk_flags(group: dict[str, object]) -> list[str]:
    flags = ["group-membership-hint"]
    if group.get("privileged_group"):
        flags.append("privileged-group-membership-hint")
    if group.get("member_sids"):
        flags.append("sid-membership-hint")
    if group.get("member_names"):
        flags.append("name-membership-hint")
    return sorted(set(flags))


def sam_group_risk_flags(group_name: str, alias_rid_hex: str, candidate: dict[str, object]) -> list[str]:
    flags = ["sam-group-key-candidate"]
    if is_privileged_group_name(group_name) or alias_rid_hex.upper() == "00000220":
        flags.append("privileged-group-candidate")
    if candidate.get("allocation_status") == "free-or-deleted-candidate":
        flags.append("deleted-or-free-sam-group-key-candidate")
    return sorted(set(flags))


def service_risk_flags(service: dict[str, object]) -> list[str]:
    image = str(service.get("image_path") or "").lower()
    flags: list[str] = []
    if any(term in image for term in ("appdata", "\\temp\\", "powershell", "cmd.exe", "rundll32", "regsvr32", "mshta")):
        flags.append("suspicious-service-image-path")
    if str(service.get("start_type") or "") in {"2", "0x2"}:
        flags.append("service-auto-start")
    return sorted(set(flags))


def service_start_type_label(value: object) -> str:
    labels = {"0": "boot", "1": "system", "2": "automatic", "3": "manual", "4": "disabled"}
    text = str(value or "").strip().lower()
    if text.startswith("0x"):
        try:
            text = str(int(text, 16))
        except ValueError:
            pass
    return labels.get(text, "")


#: 다른 프로세스를 장악하거나 커널 코드를 올릴 수 있는 권한. 상수 이름은 윈도우가 정한
#: 그대로다 — ``SeLoadDriverPrivilege`` 는 d 가 둘이다(전에 하나로 적혀 있어 이 권한만
#: 한 번도 표시되지 않았다).
#: https://learn.microsoft.com/en-us/windows/win32/secauthz/privilege-constants
HIGH_RISK_PRIVILEGES = frozenset(
    {
        "sedebugprivilege",
        "setcbprivilege",
        "seimpersonateprivilege",
        "seloaddriverprivilege",
        # 토큰을 만들거나 다른 계정으로 바꿔 다는 것도 같은 무게다.
        "secreatetokenprivilege",
        "seassignprimarytokenprivilege",
        "setakeownershipprivilege",
        "serestoreprivilege",
        "sebackupprivilege",
    }
)


def privilege_risk_flags(item: dict[str, object]) -> list[str]:
    privilege = str(item.get("privilege") or "").lower()
    flags = ["privilege-assignment"]
    if privilege in HIGH_RISK_PRIVILEGES:
        flags.append("high-risk-privilege")
    return flags
