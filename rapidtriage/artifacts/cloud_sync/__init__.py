"""Desktop cloud sync clients (R2 M4): OneDrive, Dropbox, Google Drive (DriveFS), Naver MYBOX, iCloud for Windows.

Plan ``docs/plans/r2-communication-2026-10-17.md`` §3.4. One provider, kind
``cloud-sync``, four row types:

``cloud-sync-account``   client, account (e-mail / CID / account id), tenant, sync root(s)
``cloud-sync-file``      item path, state, size, cloud modified time, shared flag, item id
``cloud-sync-event``     upload / download / delete / rename / share, time, path, size, actor
``cloud-sync-inventory`` per client instance: files, SQLite tables, encrypted stores, reasons

Sources (all read-only, bounded, each source isolated -- a corrupt file becomes a
``source_errors`` entry of its client's inventory row and the run continues):

* OneDrive ``AppData\\Local\\Microsoft\\OneDrive\\settings\\<Personal|BusinessN>``:
  ``*.ini`` (UTF-16 ``library`` lines, ``cid``, e-mail, tenant), ``SyncEngineDatabase.db``
  (``od_ClientFile_Records`` / ``od_ClientFolder_Records`` / ``od_ScopeInfo_Records``; any
  ``*.db``/``*.dat`` with a SQLite header is read the same way), legacy binary ``<cid>.dat``
  (inventory only). ``logs\\<account>\\*.odl|odlgz|odlsent|aodl``: gzip bodies are
  inflated (bounded), records are located by the ``CC DD EE FF 00 00 00 00`` block
  signature and only their length-prefixed strings are read (``recovery_method``
  ``log-record-carved``). ``ObfuscationStringMap.txt`` is applied when present; newer
  clients encrypt parameters with ``general.keystore`` -- not decrypted (policy).
* Dropbox ``AppData\\Local\\Dropbox\\info.json`` (account sections, sync root),
  ``host.db`` (base64 root path), ``AppData\\Roaming\\Dropbox\\instanceN\\*.dbx``
  (encrypted SQLite: inventory only), ``sync_history.db`` when it is plain SQLite.
* Google Drive for desktop ``AppData\\Local\\Google\\DriveFS\\<account id>``:
  ``metadata_sqlite_db`` (``items`` + ``stable_parents``), ``mirror_sqlite_db``
  (``mirror_item``), ``content_cache`` (count / bytes), ``root_preference_sqlite.db``
  (sync roots); legacy Backup and Sync ``Google\\Drive\\user_default``
  (``sync_config.db`` key/value, ``snapshot.db`` ``cloud_entry``) and its text log
  ``sync_log.log`` with the rotated files (``drive_log``: local changes, finished and
  unfinished transfers, share requests, account sign-in and sign-out).
* Naver MYBOX (``Naver\\MYBOX``, ``NaverMYBOX``, legacy ``NDrive``): path signature and
  SQLite table inventory only.
* iCloud for Windows (``AppleInc.iCloud_*`` package, ``Apple Inc``/``Apple Computer``
  iCloud folders, ``Users\\<u>\\iCloudDrive``): path signature inventory; an
  ``iCloudDrive`` folder is reported as the sync root.
* Google Docs stubs (R5 L3): ``.gdoc`` / ``.gsheet`` / ``.gslides`` / ``.gdraw`` / ``.gform`` …
  JSON files (Backup and Sync ``url`` / ``doc_id`` / ``email`` / ``resource_id``; Drive for
  desktop ``doc_id`` / ``email``) anywhere in the input -> ``cloud-sync-file`` rows with
  ``google_doc_type`` and the document URL (``resource_key`` is never copied); DriveFS items
  whose mime type is ``application/vnd.google-apps.*`` get the same ``google_doc_type`` / URL.
* ``Windows\\Prefetch\\<CLIENT>.EXE-*.pf`` without any client data: one inventory row
  ``executable-trace-only`` (the client ran, its data is not in the input).

Every row carries ``recovery_method``, ``parser_version``, ``source_path``,
``source_offset`` (byte offset for logs, ``None`` for SQLite rows) and
``source_locator`` (``table=… rowid=…`` / ``offset=…``). Schema semantics of the
sync databases are not vendor-documented: state values stay raw
(``sync_state_semantics = unvalidated``) and every row is ``validation_required``.
"""

from __future__ import annotations

from .clients import classify_client_path
from .collector import CloudSyncCollector
from .constants import (
    CLIENT_LABELS,
    MAX_LOG_RECORD_BYTES,
    NO_CLIENT_NOTICE,
    ODL_RECORD_SIGNATURE,
    PARSER_VERSION,
)
from .google_drive import google_account_hints, google_doc_fields, parse_google_stub
from .odl import (
    LogKeywordScan,
    bounded_gunzip,
    classify_operation,
    load_odl_body,
    odl_record_spans,
    parse_odl_record,
)
from .provider import CloudSyncClientsProvider
from .sqlite_schema import chain_from_parent, sqlite_tables
from .values import CloudSyncParseError, as_int, epoch_to_iso

__all__ = [
    "CLIENT_LABELS",
    "MAX_LOG_RECORD_BYTES",
    "NO_CLIENT_NOTICE",
    "ODL_RECORD_SIGNATURE",
    "PARSER_VERSION",
    "CloudSyncClientsProvider",
    "CloudSyncCollector",
    "CloudSyncParseError",
    "LogKeywordScan",
    "as_int",
    "bounded_gunzip",
    "chain_from_parent",
    "classify_client_path",
    "classify_operation",
    "epoch_to_iso",
    "google_account_hints",
    "google_doc_fields",
    "load_odl_body",
    "odl_record_spans",
    "parse_google_stub",
    "parse_odl_record",
    "sqlite_tables",
]
