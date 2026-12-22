"""Parser identity, row and size limits, artifact types and shared key paths."""

from __future__ import annotations

DEPTH_PARSER = "windows-registry-depth"
DEPTH_PARSER_VERSION = "registry-depth-v1"
MAX_DEPTH_ROWS_PER_TYPE = 50_000
MAX_EXPORT_BYTES = 256 * 1024 * 1024
# One ``.reg`` value (after joining ``\`` continuation lines); a larger value is dropped and disclosed.
MAX_EXPORT_VALUE_CHARS = 16 * 1024 * 1024
MAX_SUBKEYS_PER_LIST = 20_000
# Keys one decoder may expand per source: a hostile subkey list (every entry pointing at the
# same cell, or at an ancestor) cannot turn the nested Office/WLAN walks into an N**4 blow-up.
MAX_DEPTH_KEYS_PER_DECODER = 200_000
DEPTH_ARTIFACT_TYPES = (
    "registry-network-profile",
    "registry-network-share",
    "registry-wlan-profile",
    "registry-office-mru",
    "registry-known-dll",
    "registry-default-browser",
    "execution-pca",
    "execution-feature-usage",
    "registry-install-state",
)
# R5 L2 row types (kept apart from DEPTH_ARTIFACT_TYPES, the R3 contract of its tests).
R5_DEPTH_ARTIFACT_TYPES = (
    "startup-item",
    "registry-logon-banner",
    "ssh-known-host",
    "ssh-client-session",
    "office-identity",
    "desktop-wallpaper",
)
# RecentApps row types (kept apart from the R3/R5 contracts above).
RECENT_APPS_ARTIFACT_TYPES = (
    "recent-apps-entry",
    "recent-apps-item",
)

NETWORKLIST = r"Microsoft\Windows NT\CurrentVersion\NetworkList"
EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Explorer"
