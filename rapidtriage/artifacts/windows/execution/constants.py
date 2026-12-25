"""Execution artifact constants: versions, limits and key names."""

from __future__ import annotations

PARSER_VERSION = "windows-execution-v18"
PROVIDER_NAME = "windows-execution"
STRING_CANDIDATE_LIMIT = 100
REGISTRY_EXPORT_EXT = ".reg"
SRUM_IMPORT_SUFFIXES = {".csv", ".json", ".jsonl", ".ndjson"}
AMCACHE_HIVE_NAME = "AMCACHE.HVE"
SYSTEM_HIVE_NAME = "SYSTEM"
MAX_HIVE_STRING_SCAN_BYTES = 64 * 1024 * 1024
MAX_NATIVE_SRUM_SCHEMA_ROWS = 1_000_000
AMCACHE_INVENTORY_SECTIONS = ("InventoryApplicationFile", "File", "InventoryApplication", "Programs")
# Further Amcache inventories (Windows 10+), emitted as their own row types. Value = (artifact_type, Korean label).
AMCACHE_EXTENDED_SECTIONS: dict[str, tuple[str, str]] = {
    "InventoryDriverBinary": ("amcache-driver-binary", "Amcache 드라이버 바이너리"),
    "InventoryDriverPackage": ("amcache-driver-package", "Amcache 드라이버 패키지"),
    "InventoryDevicePnp": ("amcache-device-pnp", "Amcache PnP 장치"),
    "InventoryDeviceContainer": ("amcache-device-container", "Amcache 장치 컨테이너"),
    "InventoryApplicationShortcut": ("amcache-application-shortcut", "Amcache 응용 프로그램 바로 가기"),
    "DeviceCensus": ("amcache-device-census", "Amcache DeviceCensus 시스템 정보"),
}
# Values that are license secrets: shown masked (last group only).
AMCACHE_MASKED_VALUE_NAMES = {"oa3xoriginalproductkey"}
AMCACHE_ROW_CLUSTER_WINDOW_BYTES = 4096
SHIMCACHE_ROW_CLUSTER_WINDOW_BYTES = 4096
SHIMCACHE_WIN8_STATS_SIZE = 0x80
SHIMCACHE_WIN10_STATS_SIZE = 0x30
SHIMCACHE_ENTRY_META_LEN = 12
SHIMCACHE_MAX_ENTRIES = 8192
NTUSER_HIVE_NAME = "NTUSER.DAT"
USERASSIST_GUID_PATH_MAPPINGS = {
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": r"%SYSTEM32%",
    "{6D809377-6AF0-444B-8957-A3773F02200E}": r"%PROGRAMFILES%",
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": r"%PROGRAMFILES(X86)%",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": r"%WINDIR%",
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs",
    "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": r"%AppData%\Microsoft\Internet Explorer\Quick Launch\User Pinned",
    "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": r"%AppData%\Microsoft\Windows\Start Menu\Programs",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": r"%WINDIR%\SysWOW64",
}
USERASSIST_METADATA_NAMES = {"UEME_CTLSESSION", "UEME_CTLCUACOUNT:CTOR"}
BAM_DAM_ROW_CLUSTER_WINDOW_BYTES = 4096
USERASSIST_EXECUTION_CAVEAT = (
    "UserAssist records GUI launches through Explorer, not other ways a program starts; confirm its run and focus counters "
    "and its time with a second tool, and correlate with another artifact before stating an execution."
)
POWERSHELL_HISTORY = ("AppData", "Roaming", "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt")

EXECUTION_KEYWORDS = {
    "amcache": ("Amcache", "InventoryApplicationFile", "InventoryApplication", "Root\\File"),
    "shimcache": ("AppCompatCache", "AppCompatFlags\\Compatibility Assistant\\Store"),
    "userassist": ("UserAssist",),
    "bam": ("Services\\bam\\State\\UserSettings", "Services\\dam\\State\\UserSettings"),
}
SUSPICIOUS_COMMAND_TERMS = (
    "powershell -enc",
    "frombase64string",
    "invoke-expression",
    "downloadstring",
    "rundll32",
    "regsvr32",
    "wmic",
    "certutil",
    "bitsadmin",
    "schtasks",
    "vssadmin delete shadows",
)
