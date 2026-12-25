"""Desktop mail clients (plan r5-residual L1; re-audit §3 item 11): ``email-clients`` provider.

Per user profile (``iter_windows_user_homes``):

* **Thunderbird** — ``AppData\\Roaming\\Thunderbird\\Profiles\\<profile>``:
  ``Mail`` / ``ImapMail`` folders are extensionless mbox files paired with a
  ``<name>.msf`` summary (a file without the pair counts only when it starts
  with ``From ``); ``.sbd`` directories nest sub-folders. ``X-Mozilla-Status``
  gives the read and expunged (deleted, not yet compacted) flags.
  ``global-messages-db.sqlite`` (Gloda search index) adds messages that are in
  the index but not in any parsed mbox (``deleted_state: index-only``) and the
  people seen in mail; ``abook.sqlite`` / ``history.sqlite`` give contacts,
  ``calendar-data\\local.sqlite`` calendar events, and ``prefs.js`` the
  accounts, identities, servers and SMTP servers.
  ``logins.json`` / ``key4.db`` / ``key3.db`` / ``signons.sqlite`` are listed
  by name, size and time only — never opened (R5 policy: no credential reading).
* **Windows Mail** (Mail and Calendar app, support ended 2024-12) —
  ``AppData\\Local\\Packages\\microsoft.windowscommunicationsapps_8wekyb3d8bbwe\\LocalState\\Indexed\\LiveComm\\<account>\\<ver>\\Mail\\*.eml``
  and ``Att``; ``store.vol`` (ESE) is read only through ``ese_native`` as a
  bounded table inventory plus e-mail address candidates.
* **Windows Live Mail** — ``AppData\\Local\\Microsoft\\Windows Live Mail\\<account>\\<folder>\\*.eml``,
  ``*.oeaccount`` account XML (server / address / user name tags only; any
  tag containing ``Password`` is skipped) and ``Mail.MSMessageStore`` (ESE,
  same bounded inventory).
* **Outlook Express** — every folder with ``.dbx`` stores: names and sizes only (mail folders and newsgroups); the
  bodies are not read and a collection note says so.

Messages reuse the normalised ``email-message`` / ``email-attachment`` /
``contact`` / ``calendar-event`` rows of :mod:`.email_pst`, attributed with
``mail_client``, ``account`` and ``folder``. ``email-client-account`` (one per
account/identity), ``email-client-profile`` (one per client root: version,
folders, counts, credential-store presence, caps), ``email-client-store`` (ESE
stores) and ``email-client-parse-error`` (one unreadable source; the collect
continues) are the client-specific rows.

The generic ``email`` provider skips ``.eml`` files under the Windows Mail and
Live Mail roots and extensionless mbox files under Thunderbird profiles
(:func:`client_mail_path_filter`), so each message appears once.
"""

from __future__ import annotations

from .constants import (
    LIVECOMM_PARTS,
    MAX_MESSAGES_PER_ROOT,
    THUNDERBIRD,
    WINDOWS_LIVE_MAIL,
    WINDOWS_MAIL,
)
from .mail_stores import (
    client_consumed_eml_paths,
    client_mail_path_filter,
    iter_mbox_messages,
    mozilla_status,
    parse_prefs_js,
    prtime_iso,
)
from .provider import EmailClientsProvider
from .readers import is_extensionless_mbox

__all__ = [
    "LIVECOMM_PARTS",
    "MAX_MESSAGES_PER_ROOT",
    "THUNDERBIRD",
    "WINDOWS_LIVE_MAIL",
    "WINDOWS_MAIL",
    "EmailClientsProvider",
    "client_consumed_eml_paths",
    "client_mail_path_filter",
    "is_extensionless_mbox",
    "iter_mbox_messages",
    "mozilla_status",
    "parse_prefs_js",
    "prtime_iso",
]
