"""R5 L2 file-based system rows (plan r5-residual-2026-10-18 §3 L2; re-audit §3 items 5-8, 17, 19, 22, 25, §5).

Rows of the ``windows-system`` kind (``collect_system_extras``) and, for
``ntfs-volume-information``, the ``windows-filesystem`` kind
(``collect_ntfs_volume_information``):

* ``startup-item`` -- files of the user / all-users Startup folders (LNK through the
  existing Shell Link parser; the StartupApproved state is a registry row).
* ``ssh-known-host`` / ``ssh-authorized-key`` / ``ssh-client-session`` / ``ssh-key-file`` /
  ``ssh-server-config`` -- OpenSSH ``.ssh`` files, ``ProgramData\\ssh``, ``WinSCP.ini`` and
  PuTTY ``.ppk`` files. Private keys: presence, format, encryption flag and the *public*
  fingerprint only; the private key body is never copied, hashed or previewed.
* ``office-backstage-item`` -- ``BackstageInAppNavCache`` JSON (folders / files / URLs).
* ``vm-config`` -- VMware ``.vmx``/``preferences.ini``/``inventory.vmls``, VirtualBox
  ``VirtualBox.xml``/``*.vbox``, Hyper-V ``.vmcx`` (presence).
* ``crypto-wallet-presence`` -- desktop wallets and browser-extension wallets: presence,
  location, size, format, encryption flag, and public addresses of plain Electrum JSON.
  Keys, seeds, xprv and keystore contents are never read into a row.
* ``credential-store-presence`` -- ``Microsoft\\Credentials``, ``Vault`` and ``Protect``
  files: presence, size, GUID, SID. No blob contents, no DPAPI.
* ``av-detection-log`` -- McAfee Endpoint Security / VirusScan detection log lines.
* ``desktop-wallpaper`` -- ``Themes\\TranscodedWallpaper`` and ``Themes\\CachedFiles``.
* ``ntfs-volume-information`` -- ``$Boot`` (VBR: OEM, geometry, MFT LCN, 8-byte VSN) and the
  ``$Volume`` record (#3) of a ``$MFT`` (``$VOLUME_NAME``, ``$VOLUME_INFORMATION`` version
  and dirty flag). ``volume_serial_number`` uses the LNK/Prefetch spelling (``%08X``).

Every collector is bounded (bytes, lines, rows per type) and isolated: one corrupt file
yields a row with ``parse_status=error`` (or nothing) and the run continues.
"""

from __future__ import annotations

from ....core.ntfs_volume import parse_ntfs_vbr, parse_volume_record
from ..._shared import read_prefix
from .collector import (
    MAX_ROWS_PER_TYPE,
    R5_SYSTEM_EXTRAS_TYPES,
    collect_system_extras,
    collect_walk_dispatched,
)
from .mcafee import (
    AV_NEGATIVE,
    AV_THREAT_PATTERNS,
    MAX_LOG_BYTES,
    MAX_LOG_LINES,
    TEXT_PATH,
    WINDOWS_PATH,
    av_account,
    without_paths,
)
from .ntfs_volume import analysis_ntfs_folders, collect_ntfs_volume_information
from .secret_policy import (
    SECRET_STORE_SEQUENCES,
    WITHHELD_TEXT,
    file_holds_store_secret,
    is_secret_store_path,
    redact_secret_store_text,
)
from .ssh import (
    _openssh_private_public_half,
    classify_private_key,
    parse_public_key_line,
    parse_winscp_ini,
)
from .startup import collect_startup_folder_items
from .values import (
    base_details,
    decode_text,
    file_mtime,
    iter_lines,
    make_record,
    sha256_of,
)
from .wallets import electrum_wallet_record

__all__ = [
    "AV_NEGATIVE",
    "AV_THREAT_PATTERNS",
    "MAX_LOG_BYTES",
    "MAX_LOG_LINES",
    "MAX_ROWS_PER_TYPE",
    "R5_SYSTEM_EXTRAS_TYPES",
    "SECRET_STORE_SEQUENCES",
    "TEXT_PATH",
    "WINDOWS_PATH",
    "WITHHELD_TEXT",
    "_openssh_private_public_half",
    "analysis_ntfs_folders",
    "av_account",
    "base_details",
    "classify_private_key",
    "collect_ntfs_volume_information",
    "collect_startup_folder_items",
    "collect_system_extras",
    "collect_walk_dispatched",
    "decode_text",
    "electrum_wallet_record",
    "file_holds_store_secret",
    "file_mtime",
    "is_secret_store_path",
    "iter_lines",
    "make_record",
    "parse_ntfs_vbr",
    "parse_public_key_line",
    "parse_volume_record",
    "parse_winscp_ini",
    "read_prefix",
    "redact_secret_store_text",
    "sha256_of",
    "without_paths",
]
