"""Artifact fields that are timeline events, and the types that never are."""

from __future__ import annotations

from collections.abc import Mapping
from typing import NamedTuple


class TimelineField(NamedTuple):
    """One artifact field that is a timeline event.

    ``label`` is the semantic kind (created/modified/accessed/event/run/
    last-written/visited/...); ``event_type`` overrides the default
    ``artifact-<type>-<label>``; ``timezone`` declares the zone of the source
    value: ``UTC`` (the default; registry/NTFS/EVTX/SRUM/USN times are UTC by
    their format), ``local-unknown``/``exif-local`` for local wall clocks, and
    ``""`` when the producer cannot say (an offset-free value is then a wall
    clock of undetermined zone).
    ``scope="key"`` marks a registry key time shared by every entry of the
    key (ShimCache/UserAssist/BAM value lists): one event per key.
    ``scope="inventory"`` marks per-subkey LastWrite times that an inventory
    rewrite sets in bulk (Amcache InventoryDriverBinary/DevicePnp/...): one
    event per (hive, section) at the dominant rewrite time; the per-key time
    distribution stays in the event details.
    ``timezone_key`` names a row detail that carries the value's own time-zone label
    (``timestamp_timezone``); a non-empty value there replaces ``timezone``.
    """

    path: str
    label: str
    event_type: str | None = None
    timezone: str = "UTC"
    scope: str = "row"
    timezone_key: str | None = None


def field_timezone(field: TimelineField, details: Mapping[str, object]) -> str:
    """The time-zone label of ``field`` in ``details``: ``<field>_timezone`` (or ``timezone_key``)
    of the row when it has one, else the declared zone."""
    for key in (f"{field.path}_timezone", field.timezone_key):
        value = details.get(key) if key else None
        if isinstance(value, str) and value.strip():
            return value.strip()
    return field.timezone


F = TimelineField
_BROWSER_FIELDS: tuple[TimelineField, ...] = (
    F("visited_at", "visited"),
    F("last_visited_at", "last-visited", timezone_key="timestamp_timezone"),
    F("history[].visited_at", "visited"),
    F("history[].last_visited_at", "last-visited"),
    F("downloads[].started_at", "download-started"),
    F("downloads[].ended_at", "download-ended"),
    F("started_at", "download-started"),
    F("ended_at", "download-ended"),
)

# artifact_type -> fields that are evidence timestamps. Types not listed emit
# no events (their unmapped timestamp-like fields are counted in the summary).
TIMELINE_FIELD_MAP: dict[str, tuple[TimelineField, ...]] = {
    # WHY: RFC 5322 3.6.1 lets the sender write Date; one without an offset (-0000) is a wall clock of unknown zone.
    "email-message": (F("sent_at", "sent", timezone=""), F("received_at", "received", timezone="")),
    "cloud-mail": (F("timestamp", "sent", timezone=""),),
    "cloud-audit": (F("timestamp", "event", timezone=""),),
    "cloud-iaas-audit": (F("timestamp", "event", timezone=""),),
    "macos-knowledgec-event": (F("start_at", "started"), F("end_at", "ended")),
    "linux-journald-entry": (F("timestamp", "logged"),),
    # WHY: evidence time: auth.log rows carry one only when syslog wrote RFC 3339; a BSD syslog time has no year.
    "linux-auth-log-event": (F("timestamp", "event"),),
    "linux-auditd-event": (F("timestamp", "event"),),
    "linux-shell-history": (F("timestamp", "run"),),
    "linux-package-event": (F("timestamp", "event", timezone="local-unknown", timezone_key="timestamp_timezone"),),
    "linux-container-config": (F("created", "created"),),
    "linux-user-profile": (F("password_last_changed_on", "password-last-set"), F("account_expires_on", "account-expires")),
    "macos-shell-history": (F("timestamp", "run"),),
    "macos-install-history": (F("installed_at", "installed"),),
    "macos-login-item": (
        F("item_modified_at", "item-modified"),
        F("target_created_at", "target-created"),
        F("executable_modified_at", "target-modified"),
    ),
    "macos-tcc-permission": (F("last_modified_at", "last-modified"),),
    "agent-message": (F("timestamp_utc", "message"),),
    "agent-tool-call": (F("timestamp_utc", "tool-call"),),
    "agent-tool-result": (F("timestamp_utc", "tool-result"),),
    # Not "agent-logged": canonical_label drops the type's own nouns and would merge it into journald "logged".
    "agent-log": (F("timestamp_utc", "written"),),
    "macos-unified-log-event": (F("timestamp", "logged"),),
    # Cataly hub store and event log (artifacts/ai_agent_cataly.py), dori harness store and dori-mode skill state
    # (artifacts/ai_agent_dori.py).
    "agent-lane": (F("timestamp_utc", "opened"), F("closed_utc", "closed")),
    "agent-request": (F("timestamp_utc", "opened"), F("closed_utc", "closed")),
    "agent-hub-event": (F("timestamp_utc", "event"),),
    "agent-lane-history": (F("timestamp_utc", "status-changed"),),
    "agent-lane-report": (F("timestamp_utc", "reported"),),
    "agent-lane-checkpoint": (F("timestamp_utc", "checkpoint"),),
    "agent-lane-usage": (F("timestamp_utc", "cost-recorded"),),
    "agent-worklog": (F("timestamp_utc", "worklog"),),
    "agent-lesson": (F("timestamp_utc", "lesson"),),
    "agent-queued-message": (F("timestamp_utc", "queued"), F("delivery_utc", "delivery-attempted")),
    "agent-messenger-thread": (F("timestamp_utc", "root-posted"), F("seen_utc", "reply-seen")),
    "agent-review-receipt": (F("timestamp_utc", "reviewed"),),
    "agent-backlog-item": (F("timestamp_utc", "opened"), F("closed_utc", "closed")),
    "agent-loop-run": (F("timestamp_utc", "run"),),
    "agent-pause": (F("timestamp_utc", "paused"),),
    # ``at`` is when the move began (dori sets it once, when the journal is created); the journal is removed when the
    # move completes, so a journal is never a completed move whatever its ``phase``.
    "agent-migration": (F("timestamp_utc", "started"),),
    # herdr layouts, logs, plugins and detection-rule checks (artifacts/ai_agent_herdr.py).
    "agent-terminal-pane": (F("timestamp_utc", "layout-preserved"),),
    "agent-pane-spawned": (F("timestamp_utc", "started"),),
    "agent-pane-exited": (F("timestamp_utc", "ended"),),
    "agent-terminal-event": (F("timestamp_utc", "event"),),
    "agent-terminal-plugin": (F("timestamp_utc", "installed"),),
    "agent-terminal-update-check": (F("timestamp_utc", "detection-checked"),),
    # Orca Bots records (artifacts/ai_agent_orca.py).
    "agent-bot": (F("timestamp_utc", "created"), F("updated_utc", "last-updated")),
    "agent-bot-work": (F("timestamp_utc", "started"), F("closed_utc", "ended")),
    "agent-bot-item": (F("timestamp_utc", "created"), F("updated_utc", "last-updated"), F("closed_utc", "completed")),
    "agent-bot-item-event": (F("timestamp_utc", "event"),),
    "agent-bot-request": (F("timestamp_utc", "sent"), F("outcome_utc", "completed")),
    "agent-bot-dispatch": (F("timestamp_utc", "started"), F("updated_utc", "last-updated")),
    "agent-bot-memory-change": (F("timestamp_utc", "modified"),),
    "agent-bot-run": (F("timestamp_utc", "started"), F("ended_utc", "ended")),
    "agent-bot-suggestion": (F("timestamp_utc", "created"),),
    "agent-cloud-profile": (F("timestamp_utc", "created"), F("last_opened_utc", "last-opened"),
                            F("linked_utc", "linked")),
    "agent-secret-file": (F("saved_utc", "session-saved"),),
    # --- execution -------------------------------------------------------
    "prefetch-file": (
        F("last_run_times[*]", "run"),
        *(F(f"run_time_{index}", f"run-{index}") for index in range(1, 9)),
        F("volume_created_at", "volume-created"),
        F("volumes[].volume_created_at", "volume-created"),
    ),
    "prefetch-invalid-content": (),
    # link_date/compile_time (PE TimeDateStamp) are build stamps (often
    # reproducible-build hashes), not events: see TIMELINE_BUILD_STAMP_FIELDS.
    "amcache-schema-row": (
        F("key_last_written_at", "last-written"),
        F("decoded_values.InstallDate", "installed", timezone="local-unknown"),
    ),
    "amcache-entry": (F("key_last_written_at", "last-written"),),
    # Amcache extended inventory (R2-A/R3): the subkey LastWrite is rewritten
    # in bulk by the inventory task, so it is one event per (hive, section)
    # (``scope="inventory"``); link/install/driver dates
    # (``secondary_timestamps``) stay row fields.
    **{name: (F("key_last_written_at", "last-written", scope="inventory"),) for name in (
        "amcache-driver-binary",
        "amcache-driver-package",
        "amcache-device-pnp",
        "amcache-device-container",
        "amcache-application-shortcut",
        "amcache-device-census",
        "amcache-inventory-row",
    )},
    "shimcache-schema-entry": (F("timestamp", "file-modified"), F("key_last_written_at", "last-written", scope="key")),
    "shimcache-entry": (F("key_last_written_at", "last-written", scope="key"),),
    "bam-schema-entry": (F("timestamp", "run"), F("key_last_written_at", "last-written", scope="key")),
    "userassist-schema-entry": (F("timestamp", "run"), F("key_last_written_at", "last-written", scope="key")),
    # WHY: candidate SQLite timestamp text keeps an offset-free value as written with "timezone": "unknown" (system.py).
    "srum-row-candidate": (F("normalized_time", "event", timezone=""),),
    "srum-network-usage": (F("timestamp", "srum-record"),),
    "srum-app-resource-usage": (F("timestamp", "srum-record"),),
    "bam-entry": (F("timestamp", "run"),),
    # --- filesystem ------------------------------------------------------
    "mft-record": (
        F("attributes[].standard_information.timestamps.created_at", "si-created"),
        F("attributes[].standard_information.timestamps.modified_at", "si-modified"),
        F("attributes[].standard_information.timestamps.mft_modified_at", "si-mft-modified"),
        F("attributes[].standard_information.timestamps.accessed_at", "si-accessed"),
        F("attributes[].file_name.timestamps.created_at", "fn-created"),
        F("attributes[].file_name.timestamps.modified_at", "fn-modified"),
        # WHY: Rows imported from a parser's export have the same timestamps as flat fields; native rows have none of these.
        F("si_created_at", "si-created"),
        F("si_modified_at", "si-modified"),
        F("si_mft_modified_at", "si-mft-modified"),
        F("si_accessed_at", "si-accessed"),
        F("fn_created_at", "fn-created"),
        F("fn_modified_at", "fn-modified"),
    ),
    "usn-record": (F("timestamp", "usn-change"),),
    # $I30 index entries carry only the $FILE_NAME copy of the four times (allocated and slack
    # alike); a slack row is the name of a file whose entry was removed from the directory node.
    **{
        name: (
            F("fn_created_at", "fn-created"),
            F("fn_modified_at", "fn-modified"),
            F("fn_mft_modified_at", "fn-mft-modified"),
            F("fn_accessed_at", "fn-accessed"),
        )
        for name in ("indx-slack-entry", "indx-allocated-entry")
    },
    # --- registry --------------------------------------------------------
    "registry-deleted-cell-candidate": (F("last_written_at", "last-written-recovered"),),
    "registry-key-recovery-candidate": (F("last_written_at", "last-written-recovered"),),
    "registry-user-activity": (F("last_written_at", "last-written"),),
    "shellbag-native-candidate": (F("key_last_written_at", "last-written"),),
    "shellbag-entry": (
        F("key_last_written_at", "last-written"),
        F("item_created_at", "item-created"),
        F("item_modified_at", "item-modified"),
        F("item_accessed_at", "item-accessed"),
    ),
    "registry-hive": (F("native_header.last_written_at", "hive-last-written"),),
    "windows-sam-group-candidate": (F("last_written_at", "last-written"),),
    "windows-sam-account-candidate": (
        F("last_written_at", "last-written"),
        F("last_logon_at", "last-logon"),
        F("password_last_set_at", "password-set"),
        F("last_failed_logon_at", "last-failed-logon"),
        F("created_at", "account-created"),
    ),
    "windows-sam-account": (),
    "windows-sam-group": (F("last_written_at", "last-written"),),
    "registry-persistence-entry": (F("key_last_written_at", "last-written"),),
    "windows-installed-program": (F("install_date", "installed", timezone="local-unknown"), F("key_last_written_at", "last-written")),
    "windows-profile-list-entry": (F("key_last_written_at", "last-written"),),
    "windows-os-version": (F("install_time", "os-installed"),),
    "windows-account-lifecycle": (
        F("last_logon_at", "last-logon"),
        F("password_last_set_at", "password-set"),
        F("created_at", "account-created"),
    ),
    "windows-usb-device": (
        F("first_install_at", "first-install"),
        F("last_arrival_at", "last-arrival"),
        F("last_removal_at", "last-removal"),
        F("key_last_written_at", "last-written"),
    ),
    "windows-backup-exclusion": (F("key_last_written_at", "last-written"),),
    "windows-mounted-device": (F("key_last_written_at", "last-written"),),
    # SetupAPI section start is local wall-clock text without a UTC offset: it keeps the raw
    # value with zone undetermined (local-unknown), never a guessed KST/UTC offset.
    "usb-setupapi-device-install-candidate": (
        F("install_entries[].section_start", "install-section-start", timezone="local-unknown"),
    ),
    # 장치별로 묶은 SetupAPI 행(system.py:1541). 설치 맥락이지 연결이 아니므로 첫 설치와
    # 마지막 설치만 사건으로 올린다. 역시 오프셋 없는 현지 시각이라 zone 을 단정하지 않는다.
    "usb-setupapi-device": (
        F("first_install_at", "first-install", timezone="local-unknown"),
        F("install_at", "install-section-start", timezone="local-unknown"),
    ),
    "windows-service-config": (F("key_last_written_at", "last-written"),),
    # R3 O1 registry depth. NetworkList dates are SYSTEMTIME in local wall-clock time; key-level
    # LastWrite times (MRU lists, FeatureUsage, PCA Store, KnownDLLs) are one event per key.
    "registry-network-profile": (
        F("first_connected_at", "first-connected", timezone="local-unknown"),
        F("last_connected_at", "last-connected", timezone="local-unknown"),
    ),
    "registry-wlan-profile": (
        F("first_connected_at", "first-connected", timezone="local-unknown"),
        F("last_connected_at", "last-connected", timezone="local-unknown"),
        F("key_last_written_at", "last-written"),
    ),
    "registry-network-share": (F("key_last_written_at", "last-written", scope="key"),),
    "registry-office-mru": (F("last_opened_at", "last-opened"),),
    "registry-known-dll": (F("key_last_written_at", "last-written", scope="key"),),
    "registry-default-browser": (F("key_last_written_at", "last-written"),),
    "registry-install-state": (F("install_date", "installed", timezone="local-unknown"), F("key_last_written_at", "last-written")),
    "execution-pca": (F("last_run_at", "run"), F("event_at", "pca-event"), F("key_last_written_at", "last-written", scope="key")),
    "execution-feature-usage": (F("key_last_written_at", "last-written", scope="key"),),
    "registry-taskband-pin": (F("key_last_written_at", "last-written", scope="key"),),
    "recent-apps-entry": (F("last_run_at", "run"), F("key_last_written_at", "last-written", scope="key")),
    "recent-apps-item": (F("last_accessed_at", "last-accessed"), F("key_last_written_at", "last-written", scope="key")),
    "linux-utmp": (F("timestamp", "session-record"),),
    "linux-wtmp": (F("timestamp", "session-record"),),
    "linux-btmp": (F("timestamp", "failed-logon"),),
    "linux-lastlog": (F("timestamp", "last-logon"),),
    "bitlocker-recovery-key-file": (F("key_created_at", "created"),),
    # --- R5 L2: OS / system rows (registry_depth.py, system_extras.py) ---------------------
    "startup-item": (
        F("disabled_at", "disabled"),
        F("key_last_written_at", "last-written", scope="key"),
        F("target_created_at", "target-created"),
        F("target_modified_at", "target-modified"),
    ),
    "registry-logon-banner": (F("key_last_written_at", "last-written"),),
    "ssh-known-host": (F("key_last_written_at", "last-written", scope="key"),),
    "ssh-client-session": (F("key_last_written_at", "last-written"),),
    "office-identity": (F("key_last_written_at", "last-written"),),
    "office-backstage-item": (F("modified_at", "modified"),),
    "desktop-wallpaper": (F("key_last_written_at", "last-written", scope="key"),),
    "vm-config": (F("last_state_change_at", "last-updated"),),
    # McAfee text logs are local wall-clock time; AhnLab SQLite epoch cells are UTC: the row's
    # ``timestamp_timezone`` says which (R6 S2 console review).
    "av-detection-log": (F("detected_at", "event", timezone="local-unknown", timezone_key="timestamp_timezone"),),
    # --- file usage ------------------------------------------------------
    "shell-shortcut": (
        F("target_created_at", "target-created"),
        F("target_modified_at", "target-modified"),
        F("target_accessed_at", "target-accessed"),
    ),
    "recent-shortcut-invalid-content": (),
    "shell-shortcut-invalid-content": (),
    "recent-shortcut": (
        F("target_created_at", "target-created"),
        F("target_modified_at", "target-modified"),
        F("target_accessed_at", "target-accessed"),
    ),
    "jumplist-automatic": (
        F("destinations[].target_created_at", "target-created"),
        F("destinations[].target_modified_at", "target-modified"),
        F("destinations[].target_accessed_at", "target-accessed"),
        F("destinations[].destlist_last_modified_at", "destlist-last-modified"),
        F("destlist_entries[].last_modified_at", "destlist-last-modified"),
    ),
    "jumplist-entry": (
        F("timestamp", "destlist-last-modified"),
        F("target_created_at", "target-created"),
        F("target_modified_at", "target-modified"),
        F("target_accessed_at", "target-accessed"),
        F("destlist_last_modified_at", "destlist-last-modified"),
    ),
    "jumplist-custom": (
        F("destinations[].target_created_at", "target-created"),
        F("destinations[].target_modified_at", "target-modified"),
        F("destinations[].target_accessed_at", "target-accessed"),
    ),
    "recycle-bin-entry": (F("deleted_at", "deleted"),),
    # --- event logs ------------------------------------------------------
    # eventlog-event / eventlog-detection use eventlog_detail_event (below).
    "eventlog-logon-session": (F("started_at", "logon"), F("ended_at", "logoff")),
    # --- system ----------------------------------------------------------
    # WHY: WER report text timestamps carry no documented zone; an offset-free value stays undetermined.
    "wer-report": (F("event_time", "event", timezone=""),),
    # Minidump header times only; module TimeDateStamps are build hashes, not events.
    "crash-dump-indicators": (F("dump_time", "crash"), F("process_create_time", "process-created")),
    "memory-minidump": (F("dump_time", "crash"), F("process_create_time", "process-created")),
    # WHY: Volatility prints these times in UTC or with an offset; one that names a zone without an offset stays a wall
    # clock, and the row's ``<field>_timezone`` then says local-unknown.
    "memory-process": (F("created_at", "process-created"), F("exited_at", "process-ended")),
    "memory-network": (F("created_at", "created"),),
    "notification-row-candidate": (F("normalized_time", "notification", timezone=""),),
    "webshell-source-candidate": (F("normalized_time", "event", timezone=""),),
    "task-scheduler-task": (F("task_temporal_profile.registration_date", "registered", timezone="local-unknown"),),
    "windows-search-index-entry": (
        F("created_at", "indexed-created"),
        F("modified_at", "indexed-modified"),
        F("accessed_at", "indexed-accessed"),
    ),
    # WHY: the evidence dates a file it still holds and browser history dates its visits, so of the decoded
    # index items only files that are gone add events.
    "windows-search-missing-file": (F("created_at", "indexed-created"), F("modified_at", "indexed-modified")),
    "windows-search-indexed-file": (),
    "windows-search-indexed-page": (),
    "windows-search-indexed-note": (),
    "windows-filesystem-usn": (),
    # 오늘 추가한 유형 중 자체 사건 시각이 없는 것들. 행의 timestamp/timestamp_kind 가 있는
    # 유형(hosts-entry, vss-shadow-copy, browser-session-tab 등)은 그 계약으로 이미 타임라인에
    # 오르므로 여기 적지 않는다. 여기 빈 튜플로 적는 것은 "시각이 없는 것이 맞다" 는 선언이고,
    # 보고서의 '타임라인 미반영' 집계에서 '매핑 없음' 이 아니라 '설계상 제외' 로 세어진다.
    "vss-store-catalog": (),
    # 썸네일 캐시 항목에는 자체 시각이 없다(thumbcache-entry-has-no-embedded-timestamp).
    # 캐시 파일 mtime 을 항목 시각처럼 올리면 거짓 사건이 된다.
    "thumbcache-entry": (),
    # WMI 영속화 후보는 저장소 파일에서 찾은 문자열이다. 파일 수정 시각은 있지만 그것이
    # 그 구독이 만들어진 때는 아니다.
    "wmi-persistence-candidate": (),
    "usn-journal-inventory": (
        F(
            "timeline_review_candidates[].timestamp",
            "observed",
            event_type="artifact-usn-journal-inventory-timeline-review-candidate-observed",
        ),
        F(
            "usn_replay_inventory_profile.bounded_state_replay_preview.transitions[].timestamp",
            "observed",
            event_type="artifact-usn-journal-inventory-usn-state-transition-observed",
        ),
    ),
    # --- browser / web ---------------------------------------------------
    "browser-history": _BROWSER_FIELDS,
    "browser-history-downloads": _BROWSER_FIELDS,
    "browser-history-visit": _BROWSER_FIELDS,
    "browser-visit": (F("timestamp", "visited"), *_BROWSER_FIELDS),
    # Rows without evidence time (browser rows otherwise use the row-level
    # timestamp/timestamp_kind contract).
    "browser-top-site": (),
    "browser-acquisition-anomaly": (),
    "browser-parse-error": (),
    # 오늘 추가한 브라우저 유형 중 자체 사건 시각이 없는 것들. 탭 복원(browser-session-tab)과
    # 아이콘 매핑(browser-favicon-mapping)은 행의 timestamp 로 이미 오른다.
    "browser-omnibox-shortcut": (),
    "browser-profile-account": (),
    "browser-web-storage-origin": (),
    "browser-ai-usage": (F("ai_usage[].last_visited_at", "ai-usage-visited"),),
    "browser-download": _BROWSER_FIELDS,
    "browser-cookie": (F("created_at", "cookie-created"), F("last_accessed_at", "cookie-accessed")),
    "browser-login": (F("date_created", "login-created"), F("date_last_used", "last-used")),
    "browser-bookmark": (F("created_at", "bookmark-added"),),
    "browser-extension": (F("install_time", "installed"),),
    # WHY: macOS browsers have no per-visit rows, so the profile summary row is the only evidence of these visits.
    "macos-browser-history-downloads": _BROWSER_FIELDS,
    "macos-quarantine-event": (F("timestamp", "quarantine-added"),),
    # --- apps / media ----------------------------------------------------
    "cloud-export-archive": (
        F("cloud_archive_manifest.entry_manifest[].modified_at", "archive-entry-modified", timezone="local-unknown"),
    ),
    "mobile-call": (F("timestamp", "call", timezone=""),),
    "mobile-location": (F("timestamp", "located", timezone=""),),
    "mobile-mail": (F("received_at", "received", timezone=""),),
    "mobile-calendar": (F("timestamp", "scheduled", timezone=""), F("end_time", "scheduled-end", timezone="")),
    "mobile-bank": (F("timestamp", "transaction", timezone=""),),
    "mobile-message": (F("message_timestamp", "message"), F("sent_at", "message"), F("received_at", "received", timezone=""), F("edited_at", "edited")),
    "cloud-message": (F("timestamp", "message", timezone=""),),
    # Cloud sync clients (R2 M4): events/files use the row-level contract
    # (``timestamp`` + ``timestamp_kind`` cloud-upload/cloud-modified/...);
    # account and inventory rows carry no evidence time.
    "cloud-sync-event": (),
    # OneDrive SyncEngineDatabase diskCreationTime / diskLastAccessTime: the local copy's times.
    "cloud-sync-file": (
        F("viewed_at", "cloud-viewed"),
        F("shared_with_me_at", "cloud-shared-with-me"),
        F("disk_created_at", "sync-local-created"),
        F("disk_accessed_at", "sync-local-accessed"),
    ),
    "cloud-sync-account": (),
    "cloud-sync-inventory": (),
    # r2 M2: decrypted KakaoTalk PC messages (sendAt, UTC) and saved pictures whose
    # KakaoTalk_<yyyymmdd>_<hhmmssSSS> file name is a local wall-clock save time.
    "kakaotalk-message": (F("timestamp", "message"),),
    "kakaotalk-shared-picture": (F("download_time", "saved", timezone="local-unknown"),),
    # Memory analyses (kakaotalk_memory.py): message JSON residue sendAt (UTC) and minidump header times.
    "kakaotalk-memory-message-residue": (F("timestamp", "message-residue"),),
    "kakaotalk-memory-dump": (F("dump_time", "memory-dump-written"), F("process_create_time", "process-created")),
    "kakaotalk-memory-dump-skipped": (),
    "kakaotalk-memory-key-residue": (),
    "kakaotalk-memory-sqlite-carve": (),
    "kakaotalk-memory-residue-source": (),
    # media-image/media-video evidence times come through the row-level
    # timestamp/timestamp_kind contract (EXIF DateTimeOriginal, mp4 mvhd).
    "media-image": (F("exif_gps_profile.gps_datetime_utc_candidate", "gps-fix"),),
    "media-image-unreadable": (F("exif_gps_profile.gps_datetime_utc_candidate", "gps-fix"),),
    "media-video": (),
    "sticky-note": (F("created_at", "note-created"), F("updated_at", "last-updated")),
    # --- R5 L3: P2P, GA cookies, Phone Link photos -----------------------------------------
    # The row ``timestamp`` carries one of these times (transfer-completed > transfer-added,
    # last-shared > file-date, ga-current-visit > ga-campaign-set > ga-first-visit, photo-taken >
    # photo-synced); the others were row fields only. Same-instant fields merge with the row time.
    "p2p-transfer": (
        F("added_at", "transfer-added"),
        F("completed_at", "transfer-completed"),
        F("last_seen_complete_at", "last-seen-complete"),
    ),
    "p2p-shared-file": (F("file_date", "file-date"),),
    "browser-analytics-cookie": (
        F("current_visit_at", "ga-current-visit"),
        F("previous_visit_at", "ga-previous-visit"),
        F("first_visit_at", "ga-first-visit"),
        F("campaign_set_at", "ga-campaign-set"),
    ),
    "phone-link-photo": (F("taken_at", "photo-taken"), F("updated_at", "photo-synced")),
}
# Rows that only aggregate other rows (their times duplicate the source rows)
# and per-reference rows of a parent artifact never emit events.
TIMELINE_EXCLUDED_TYPES: frozenset[str] = frozenset(
    {
        "prefetch-reference",
        "registry-hive-cell",
        # Bulk key inventory (hundreds of thousands of rows): key LastWrite
        # times surface through the semantic registry rows instead (W2).
        "registry-key-tree-node",
        "shellbag-hive-summary",
        "registry-summary",
        "linux-login-accounting-summary",
        "registry-taskband-summary",
        "eventlog-summary",
        "windows-execution-summary",
        "mobile-correlation-summary",
        "kakaotalk-windows-correlation-summary",
        "kakaotalk-memory-analysis-summary",
        "synthetic-media-scan-status",
        "synthetic-media-scan-summary",
        # Derived lead rows that re-copy the time of their source cache/history row.
        "web-upload-candidate",
        # R5 L3: map URLs of browser history rows (location_urls.py copies the visit's time).
        "location-url-candidate",
        # R6 S2: AhnLab product / log-candidate / quarantine inventory rows (the file mtime is a
        # row field, not an evidence time; detections are av-detection-log rows).
        "av-product-presence",
    }
)
# WHY: evidence: aggregate rows copy the times of per-row artifacts, so they are skipped when the payload also carries
# the per-row types (summary ``artifact_type_counts``) and emitted otherwise (older payloads). A type in
# TIMELINE_FILE_AGGREGATE_TYPES is skipped only when those rows come from its own file.
TIMELINE_AGGREGATE_TYPES: dict[str, tuple[str, ...]] = {
    "browser-history-downloads": ("browser-history", "browser-visit", "browser-download"),
    # Logon/logoff of a correlated session are the 4624/4634 eventlog-event rows.
    "eventlog-logon-session": ("eventlog-event",),
}
# WHY: evidence: one payload holds every browser profile; the rows of one profile do not carry the visits of another.
TIMELINE_FILE_AGGREGATE_TYPES = frozenset({"browser-history-downloads"})
# PE TimeDateStamp-like fields: kept as row fields, never events.
TIMELINE_BUILD_STAMP_FIELDS: dict[str, tuple[str, ...]] = {
    "amcache-schema-row": ("link_date_raw", "link_date", "compile_time"),
    "amcache-entry": ("link_date_raw", "link_date", "compile_time"),
    "prefetch-file": ("pe_timestamp",),
}
BUILD_STAMP_NOTE = (
    "PE 링크/컴파일 시각(TimeDateStamp)은 재현 가능 빌드에서 해시값이 들어가므로 이벤트로 쓰지 않고 행 필드로만 둡니다."
)
EVENTLOG_TYPES = frozenset({"eventlog-event", "eventlog-detection"})
