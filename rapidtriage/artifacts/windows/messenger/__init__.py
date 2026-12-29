"""Windows desktop messengers (plan r2-communication §3.1 M1): ``windows-messenger`` provider.

Path signatures under each user profile (``AppData\\Roaming|Local``, ``Packages``,
``Documents``, ``Downloads``) for Microsoft Teams (classic and the new
WebView2 client), Slack, Discord, Telegram Desktop, WhatsApp Desktop, Skype,
LINE PC, WeChat PC and Zoom; R5 L1 adds Viber (``ViberPC\\<number>\\viber.db``),
Facebook Messenger desktop (``msys_*.db``, best effort) and the inventory-only
Signal and QQ/NTQQ roots. Rows:

* ``chat-message`` — app, conversation, sender, recipient, time, body,
  direction, deleted state.
* ``chat-attachment`` — file name, size, path/URL, hash, transfer direction.
* ``chat-contact`` — display name, account id, e-mail/phone.
* ``chat-app-inventory`` — one row per app root: presence, version, file
  count/bytes, store list, encryption state and (Korean) why the app is
  inventory-only when its stores are encrypted.
* ``chat-unlinked-row`` — a Viber event or message row whose id names no single
  row of the other table: its own values only, without a conversation.
* ``chat-parse-error`` — a store that could not be read (``parser_error``);
  the provider continues with the next store.

Recovery methods (``recovery_method``):

* ``sqlite-table`` — plaintext SQLite rows (Skype ``main.db``, Zoom, any
  plaintext LINE/WhatsApp DB), mapped through the shared column aliases and
  the mobile chat profiles (``artifacts/mobile`` ``CHAT_APP_PROFILES``).
* ``carved`` — LevelDB (IndexedDB / Local Storage) values read by the bounded
  pure-Python reader in ``leveldb.py`` (``.log`` batches, ``.ldb`` blocks with
  Snappy) and Chromium cache bodies, from which V8-serialized key/value runs
  and JSON fragments are recovered as message/contact/file candidates. These
  are *candidates*: the record structure (object store, schema version) is
  not decoded, so values are attributed by field names only.
* ``app-file-store`` — files the app saved (WeChat ``FileStorage``, Telegram
  ``Downloads``), hashed within a byte cap.
* ``text-log`` — Zoom ``meeting_saved_chat.txt`` lines.
* ``filesystem-inventory`` — presence/size/count only (encrypted stores).

Nothing is decrypted: Telegram ``tdata``, WeChat SQLCipher DBs, LINE and the
new WhatsApp client's encrypted DBs, Zoom ``*.enc.db``, Signal Desktop
``sql\\db.sqlite`` (SQLCipher) and QQ ``Msg3.0.db`` / NTQQ ``nt_db`` are
inventoried with the reason; no key material or token values are emitted
(secret-named fields are never copied). Key files such as Signal
``config.json`` are listed by name, size and time only, never opened.
"""

from __future__ import annotations

from .app_run import PARSER_VERSION
from .apps import APPS, MessengerLimits
from .carving import decode_v8_value, json_fragments, localstorage_text, v8_key_objects
from .classify import classify_object, parse_chat_time
from .provider import WindowsMessengerProvider
from .zoom import parse_zoom_chat_log

__all__ = [
    "APPS",
    "PARSER_VERSION",
    "MessengerLimits",
    "WindowsMessengerProvider",
    "classify_object",
    "decode_v8_value",
    "json_fragments",
    "localstorage_text",
    "parse_chat_time",
    "parse_zoom_chat_log",
    "v8_key_objects",
]
