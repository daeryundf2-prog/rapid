"""Constants of the Windows account collector: SAM layout, group RIDs/SIDs, diff fields."""

from __future__ import annotations

import re

PROVIDER_NAME = "windows-os-account"
PARSER_VERSION = "windows-os-account-v12"
USER_PROFILE_ROOT = "Users"
REGISTRY_EXPORT_EXT = ".reg"
PROFILE_LIST_KEY = re.compile(
    r"\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\(.*)\Z",
    re.IGNORECASE,
)
SAM_HIVE_NAME = "SAM"
SAM_V_DATA_BASE_OFFSET = 0xCC
SAM_V_STRING_LAYOUT = (
    ("user_name", 0x0C),
    ("full_name", 0x18),
    ("comment", 0x24),
    ("user_comment", 0x30),
    ("home_directory", 0x48),
    ("home_drive", 0x54),
    ("logon_script", 0x60),
    ("profile_path", 0x6C),
    ("workstations", 0x78),
)
SAM_BUILTIN_KEY_NAMES = {"SAM", "Domains", "Account", "Users", "Names", "Builtin", "Aliases", "Groups"}
HKLM = r"(?:HKEY_LOCAL_MACHINE|HKLM)"
SAM_DOMAINS = HKLM + r"\\SAM\\SAM\\Domains"
SAM_GROUP_KEY = re.compile(
    SAM_DOMAINS + r"\\(Builtin\\Aliases|Account\\(?:Aliases|Groups))\\Names\\[^\\]+", re.IGNORECASE
)
SERVICE_KEY = re.compile(
    HKLM + r"\\SYSTEM\\(?:CurrentControlSet|ControlSet[0-9]{3})\\Services\\[^\\]+", re.IGNORECASE
)
SAM_COMMON_GROUP_NAMES = {
    "account operators",
    "administrators",
    "backup operators",
    "domain admins",
    "enterprise admins",
    "event log readers",
    "guests",
    "power users",
    "remote desktop users",
    "users",
}
SAM_BUILTIN_GROUP_RIDS = {
    "00000220": "Administrators",
    "00000221": "Users",
    "00000222": "Guests",
    "00000223": "Power Users",
    "00000227": "Backup Operators",
    "0000022B": "Remote Desktop Users",
    "0000023D": "Event Log Readers",
}
SAM_BUILTIN_GROUP_SIDS = {
    "Administrators": "S-1-5-32-544",
    "Users": "S-1-5-32-545",
    "Guests": "S-1-5-32-546",
    "Power Users": "S-1-5-32-547",
    "Backup Operators": "S-1-5-32-551",
    "Remote Desktop Users": "S-1-5-32-555",
    "Event Log Readers": "S-1-5-32-573",
}
BUILTIN_SID_NAMES = {sid: name for name, sid in SAM_BUILTIN_GROUP_SIDS.items()}
ADMINISTRATORS_SID = "S-1-5-32-544"
# WHY: evidence: Administrators, Account Operators and Backup Operators, whose names Windows translates.
PRIVILEGED_BUILTIN_SIDS = frozenset({ADMINISTRATORS_SID, "S-1-5-32-548", "S-1-5-32-551"})
ACCOUNT_HINT_KEYS = (
    "Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
    "Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
    "SYSTEM\\Select",
    "ControlSet001\\Control\\ComputerName",
    "ControlSet001\\Control\\TimeZoneInformation",
    "ControlSet001\\Control\\Windows",
    "CurrentControlSet\\Services",
    "CurrentControlSet\\Enum\\USBSTOR",
    "CurrentControlSet\\MountedDevices",
    "Policy\\Secrets",
    "Privilege Rights",
    "SAM\\Domains\\Builtin\\Aliases",
    "SAM\\Domains\\Builtin\\Aliases\\Names",
    "SAM\\Domains\\Account\\Groups\\Names",
    "LastBootUpTime",
    "ShutdownTime",
    "SAM\\Domains\\Account\\Users",
)
OS_ACCOUNT_NATIVE_CAPABILITIES = {
    "profile_inventory": True,
    "sam_key_candidate_scan": True,
    "sam_fv_export_field_decode": True,
    "account_lifecycle_export_mapping": True,
    "group_membership_export_mapping": True,
    "lsa_policy_location_inventory": True,
    "privilege_assignment_export_mapping": True,
    "security_secret_decryption": False,
    "native_sam_alias_member_binary_decode": False,
    "full_os_version_sam_fv_layout_validation": False,
    "domain_controller_context_resolution": False,
    "transaction_log_replay": False,
}
OS_ACCOUNT_REPORT_GRADE_BLOCKERS = [
    "sam-security-system-trusted-diff-required",
    "full-native-sam-fv-layout-validation-required",
    "native-sam-alias-member-binary-decoding-required",
    "security-secret-decryption-not-implemented",
    "domain-context-and-transaction-log-validation-required",
]
OS_ACCOUNT_TRUSTED_TOOL_HINTS = ("recmd", "registryexplorer", "regripper", "windowsapi", "samparser", "secretsdump")
QC_PREP_SAM_SECURITY_SYSTEM_ITEM = 21
OS_ACCOUNT_DIFF_COMPARE_FIELDS = (
    "row_type",
    "user_name",
    "sid",
    "rid",
    "uac_flags",
    "group_names",
    "assigned_privileges",
    "group_name",
    "member_sids",
    "member_names",
    "privilege",
    "assigned_sids",
    "secret_name",
    "secret_values_redacted",
    "admin_hint",
    "account_disabled_hint",
)
OS_ACCOUNT_DIFF_REQUIRED_FIELDS = {
    "account": ("row_type", "user_name", "rid"),
    "group": ("row_type", "group_name", "member_sids"),
    "privilege": ("row_type", "privilege", "assigned_sids"),
    "secret": ("row_type", "secret_name", "secret_values_redacted"),
}
