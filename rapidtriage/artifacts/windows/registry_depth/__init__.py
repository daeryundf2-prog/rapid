"""Registry depth plugins (plan r3-os-depth §3.1 O1): typed rows from hives *and* ``.reg`` exports.

One set of decoders runs over a small key-source interface, so a native hive
(``NativeRegistryHive``) and a ``.reg`` export produce the same row contract:

* ``registry-network-profile`` -- ``NetworkList\\Profiles`` joined with
  ``Signatures\\{Managed,Unmanaged}`` (profile name, first/last connected
  SYSTEMTIME, gateway MAC, DNS suffix, category, connection type).
* ``registry-network-share`` -- ``MountPoints2``, ``Map Network Drive MRU`` and
  ``Network\\<drive>`` (mapped drives).
* ``registry-wlan-profile`` -- ``WlanSvc\\Interfaces\\<if>\\Profiles\\<p>`` (SSID
  from ``MetaData\\Channel Hints``) and wireless (NameType 71) NetworkList profiles.
* ``registry-office-mru`` -- Office ``File MRU`` / ``Place MRU`` (also under
  ``User MRU\\<account>``), ``[F…][T<FILETIME>][O…]*path`` items.
* ``registry-known-dll`` -- ``Session Manager\\KnownDLLs`` against a baseline.
* ``registry-default-browser`` -- ``UrlAssociations\\http(s)\\UserChoice``.
* ``execution-pca`` -- ``AppCompatFlags\\Compatibility Assistant\\Store|Persisted``
  (the ``PcaAppLaunchDic.txt``/``PcaGeneralDb*.txt`` files: :mod:`.pca`).
* ``execution-feature-usage`` -- ``Explorer\\FeatureUsage\\{AppSwitched,…}`` counts.
* ``registry-install-state`` -- ``App Paths`` and MSI ``Installer\\UserData\\<SID>\\Products``
  (``Uninstall`` stays ``windows-installed-program``: no duplicate rows).

R5 L2 (:data:`R5_DEPTH_ARTIFACT_TYPES`, plan r5-residual §3 L2):

* ``startup-item`` -- ``Explorer\\StartupApproved\\{Run,Run32,StartupFolder}`` (12-byte value:
  byte 0 ``02``/``06`` enabled, ``03``/``07`` disabled, bytes 4-12 FILETIME of the disabling),
  joined with the ``Run`` value of the same name (command).
* ``registry-logon-banner`` -- ``legalnoticecaption``/``legalnoticetext`` of ``Policies\\System``
  and ``Winlogon``.
* ``ssh-known-host`` / ``ssh-client-session`` -- PuTTY ``SshHostKeys``/``Sessions`` and WinSCP
  ``SshHostKeys``/``Sessions``. Password values (WinSCP ``Password``, PuTTY/WinSCP
  ``ProxyPassword``) are never copied: rows only say ``password_saved``.
* ``office-identity`` -- ``Office\\<ver>\\Common\\Identity\\Identities\\<id>``.
* ``desktop-wallpaper`` -- ``Control Panel\\Desktop`` ``WallPaper``/``TranscodedImageCache`` and
  ``Explorer\\Wallpapers`` ``BackgroundHistoryPath<N>``.

Windows XP and older:

* ``registry-network-card`` -- ``NetworkCards\\<n>``: card description and interface GUID.
* ``email-client-account`` -- Outlook Express accounts (``Internet Account Manager\\Accounts``): servers, user name and
  address; a saved password is only said to exist.

RecentApps (``Search\\RecentApps``, Windows 10 1607-1709 only):

* ``recent-apps-entry`` -- one GUID subkey per executed program (``AppId``, ``AppPath``,
  ``LaunchCount``, ``LastAccessedTime`` FILETIME).
* ``recent-apps-item`` -- ``RecentItems\\<GUID>`` under a program (``Path``, ``DisplayName``,
  ``LastAccessedTime``): a file opened with that program.

NetworkList dates are SYSTEMTIME in *local* wall-clock time: they are kept
without an offset (``timestamp_timezone = local-unknown``). Each decoder is
isolated (one corrupt key never stops the others) and every type is capped at
:data:`MAX_DEPTH_ROWS_PER_TYPE` rows per source.
"""

from __future__ import annotations

from .constants import (
    DEPTH_ARTIFACT_TYPES,
    EXPLORER,
    MAX_DEPTH_KEYS_PER_DECODER,
    MAX_DEPTH_ROWS_PER_TYPE,
    MAX_EXPORT_VALUE_CHARS,
    NETWORKLIST,
    R5_DEPTH_ARTIFACT_TYPES,
    RECENT_APPS_ARTIFACT_TYPES,
)
from .decoders import DECODERS_BY_HIVE, iter_depth_rows
from .programs import install_state_rows
from .records import export_depth_records, hive_depth_records
from .reg_export import (
    decode_export_bytes,
    decode_export_value,
    export_sources,
    is_ansi_export,
    is_cut_string,
    iter_export_keys,
    iter_logical_lines,
    read_export_lines,
    read_export_snapshot,
    unescape_reg_string,
)
from .rows import TIMESTAMP_KINDS, DepthRow, DepthStats
from .sources import ExportKeySource, HiveKeySource, KeyView, RegistryValueMap
from .ssh_clients import (
    SECRET_PLACEHOLDER,
    SECRET_VALUE_NAMES,
    hive_secret_strings,
    is_secret_value,
    ssh_client_rows,
)
from .startup import startup_approved_rows, startup_approved_state
from .values import systemtime_text

__all__ = [
    "DECODERS_BY_HIVE",
    "DEPTH_ARTIFACT_TYPES",
    "EXPLORER",
    "MAX_DEPTH_KEYS_PER_DECODER",
    "MAX_DEPTH_ROWS_PER_TYPE",
    "MAX_EXPORT_VALUE_CHARS",
    "NETWORKLIST",
    "R5_DEPTH_ARTIFACT_TYPES",
    "RECENT_APPS_ARTIFACT_TYPES",
    "SECRET_PLACEHOLDER",
    "SECRET_VALUE_NAMES",
    "TIMESTAMP_KINDS",
    "DepthRow",
    "DepthStats",
    "ExportKeySource",
    "HiveKeySource",
    "KeyView",
    "RegistryValueMap",
    "decode_export_bytes",
    "decode_export_value",
    "export_depth_records",
    "export_sources",
    "hive_depth_records",
    "hive_secret_strings",
    "install_state_rows",
    "is_ansi_export",
    "is_cut_string",
    "is_secret_value",
    "iter_depth_rows",
    "iter_export_keys",
    "iter_logical_lines",
    "read_export_lines",
    "read_export_snapshot",
    "ssh_client_rows",
    "startup_approved_rows",
    "startup_approved_state",
    "systemtime_text",
    "unescape_reg_string",
]
