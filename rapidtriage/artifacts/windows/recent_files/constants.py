"""Limits, layouts, name tables and capability blocks shared by the LNK and Jump List parsers."""

from __future__ import annotations

from collections.abc import Sequence

RECENT_ROOT = ("AppData", "Roaming", "Microsoft", "Windows", "Recent")
PARSER_VERSION = "windows-recent-files-v10"
MAX_JUMPLIST_INLINE_DESTINATIONS = 256
MAX_OLE_STREAMS = 128
MAX_OLE_STREAM_BYTES = 8 * 1024 * 1024
# DestList entries are parsed from the whole stream (the container is already
# in memory); 64 MiB covers far more entries than Windows keeps. A DestList
# beyond this cap is reported as a partial parse with its unparsed entries.
MAX_DESTLIST_STREAM_BYTES = 64 * 1024 * 1024
MAX_LNK_EXTRA_DATA_BLOCKS = 64
MAX_LNK_SHELL_ITEMS = 128
MAX_LNK_PROPERTY_STORE_STRING_CANDIDATES = 12
MAX_LNK_PROPERTY_STORE_GUID_CANDIDATES = 12
MAX_DESTLIST_ENTRIES = 128
MAX_DESTLIST_CANDIDATE_TIMES = 8
MAX_DESTLIST_NUMERIC_CANDIDATES = 12
DESTLIST_HEADER_SIZE = 32
JUMPLIST_COMMERCIAL_BLOCKERS = [
    "destlist-os-version-specific-field-validation-required",
    "destlist-deleted-entry-recovery-not-implemented",
    "destlist-account-metadata-not-fully-decoded",
    "application-id-hash-to-application-name-map-not-bundled",
    "jumplist-destlist-trusted-diff-required",
]
JUMPLIST_TRUSTED_TOOLS = {"jlecmd", "lnkecmd", "lecmd", "jumplistexplorer", "velociraptor"}
LNK_TRUSTED_TOOLS = {"lecmd", "lnkecmd", "windows shell", "shell properties", "velociraptor"}
QC_PREP_JUMPLIST_ITEM = 29
QC_PREP_LNK_ITEM = 32
QC_PREP_LNK_GOAL = (
    "Deepen LNK ShellLinkHeader, LinkInfo, StringData, ExtraData, "
    "TrackerDataBlock, and target/source citation."
)
QC_PREP_LNK_CONTRACT = {
    "item_number": QC_PREP_LNK_ITEM,
    "goal": QC_PREP_LNK_GOAL,
    "implemented_outputs": [
        "ShellLinkHeader flags, attributes, timestamps, size, show command, and hotkey fields",
        "LinkInfo local/common path candidates and StringData target context",
        "ExtraData block inventory with TrackerDataBlock and property-store candidate preservation",
        "target context citation profile with source field offsets, block bounds, and stable identity hash",
        "depth manifest with source hash, target identity hash, citation refs, and report blockers",
    ],
    "commercial_blockers": [
        "complete shell item semantic decoding",
        "full property-store schema validation",
        "LinkInfo/network-provider OS-version validation",
        "LECmd/known-answer trusted diff evidence for critical shortcuts",
    ],
}
JUMPLIST_CAPABILITIES = {
    "lnk_header_decode": True,
    "lnk_linkinfo_decode": True,
    "lnk_tracker_block_candidate_decode": True,
    "lnk_property_store_block_candidate_decode": True,
    "ole_stream_inventory": True,
    "embedded_lnk_destination_extraction": True,
    "destlist_header_candidate_decode": True,
    "destlist_entry_candidate_decode": True,
    "full_shell_item_property_store_decode": False,
    "destlist_deleted_entry_recovery": False,
    "destlist_account_metadata_decode": False,
    # 증거 속 실행 파일 경로를 CRC-64 로 해싱해 AppID 를 역매칭한다(core/appid.py).
    # 그 경로를 증거에서 보지 못한 AppID 는 이름이 비고, 행이 그 사실을 적는다.
    "appid_hash_mapping": True,
}
# WHY: evidence from Office has names like "report.docx.LNK", and a glob tells upper from lower case on every system but Windows.
SHORTCUT_PATTERN = "*.[lL][nN][kK]"
RECENT_PATTERNS: tuple[tuple[str, str, Sequence[str]], ...] = (
    ("recent-shortcut", SHORTCUT_PATTERN, ()),
    ("jumplist-automatic", "*.automaticDestinations-ms", ("AutomaticDestinations",)),
    ("jumplist-custom", "*.customDestinations-ms", ("CustomDestinations",)),
)
LNK_HEADER_SIZE = 0x4C
LNK_CLSID = bytes.fromhex("0114020000000000c000000000000046")
LNK_FLAG_NAMES = {
    0x00000001: "HasLinkTargetIDList",
    0x00000002: "HasLinkInfo",
    0x00000004: "HasName",
    0x00000008: "HasRelativePath",
    0x00000010: "HasWorkingDir",
    0x00000020: "HasArguments",
    0x00000040: "HasIconLocation",
    0x00000080: "IsUnicode",
    0x00000100: "ForceNoLinkInfo",
    0x00000200: "HasExpString",
    0x00000400: "RunInSeparateProcess",
    0x00001000: "HasDarwinID",
    0x00002000: "RunAsUser",
    0x00004000: "HasExpIcon",
    0x00008000: "NoPidlAlias",
    0x00020000: "RunWithShimLayer",
    0x00040000: "ForceNoLinkTrack",
    0x00080000: "EnableTargetMetadata",
    0x00100000: "DisableLinkPathTracking",
    0x00200000: "DisableKnownFolderTracking",
    0x00400000: "DisableKnownFolderAlias",
    0x00800000: "AllowLinkToLink",
    0x01000000: "UnaliasOnSave",
    0x02000000: "PreferEnvironmentPath",
    0x04000000: "KeepLocalIDListForUNCTarget",
}
LNK_FILE_ATTRIBUTE_NAMES = {
    0x00000001: "READONLY",
    0x00000002: "HIDDEN",
    0x00000004: "SYSTEM",
    0x00000010: "DIRECTORY",
    0x00000020: "ARCHIVE",
    0x00000040: "DEVICE",
    0x00000080: "NORMAL",
    0x00000100: "TEMPORARY",
    0x00000200: "SPARSE_FILE",
    0x00000400: "REPARSE_POINT",
    0x00000800: "COMPRESSED",
    0x00001000: "OFFLINE",
    0x00002000: "NOT_CONTENT_INDEXED",
    0x00004000: "ENCRYPTED",
}
LNK_EXTRA_DATA_SIGNATURES = {
    0xA0000001: "EnvironmentVariableDataBlock",
    0xA0000002: "ConsoleDataBlock",
    0xA0000003: "TrackerDataBlock",
    0xA0000004: "ConsoleFEDataBlock",
    0xA0000005: "SpecialFolderDataBlock",
    0xA0000006: "DarwinDataBlock",
    0xA0000007: "IconEnvironmentDataBlock",
    0xA0000008: "ShimDataBlock",
    0xA0000009: "PropertyStoreDataBlock",
    0xA000000B: "KnownFolderDataBlock",
    0xA000000C: "VistaAndAboveIDListDataBlock",
}
STRING_DATA_FIELDS = (
    (0x00000004, "description"),
    (0x00000008, "relative_path"),
    (0x00000010, "working_dir"),
    (0x00000020, "command_line_arguments"),
    (0x00000040, "icon_location"),
)


TEMPLATE_PROFILE_NAMES = {"default", "default user", "all users"}
