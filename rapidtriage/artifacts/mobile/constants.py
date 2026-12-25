from __future__ import annotations

PARSER_VERSION = "mobile-export-v6"


FUNCTIONAL_SOURCE_BATCH_ID = "commercial-uplift-046-050"


MOBILE_EXPORT_SUFFIXES = {".csv", ".json", ".jsonl", ".ndjson"}


MAX_ROWS_PER_SOURCE = 50_000
EXPORT_NOT_EXAMINED = (
    "The rows of the export are read as they are; deleted records, encrypted app stores and attachment recovery were not examined."
)


MAX_IOS_BACKUP_FILES = 50_000


MAX_SQLITE_TABLES = 100


MAX_CHAT_DB_SAMPLE_ROWS = 25


MAX_MOBILE_CORRELATION_TIMELINE_ROWS = 500


KAKAOTALK_BIGBANG_VERSION = "25.7.2"


KAKAOTALK_BIGBANG_RELEASE_DATE = "2025-08-13"


KAKAOTALK_BIGBANG_RELEASE_BUILD = "25.7.2.4641"


VENDOR_HINTS = {
    "cellebrite": ("cellebrite", "ufed", "ufdr", "ufdx", "physical analyzer"),
    "xry": ("xry", "msab"),
    "graykey": ("graykey", "grayshift"),
    "axiom": ("axiom", "magnet"),
}


VENDOR_SCHEMA_REGISTRY = {
    "cellebrite": {
        "family": "cellebrite-ufed-physical-analyzer",
        "version_keys": ("cellebrite_version", "physical_analyzer_version", "vendor_tool_version", "parser_version"),
        "expected_artifacts": ("messages", "contacts", "calls", "apps", "files", "accounts", "media", "browser"),
        "required_export_metadata": ("vendor_tool", "vendor_tool_version", "export_settings", "original_acquisition_sha256"),
    },
    "xry": {
        "family": "msab-xry",
        "version_keys": ("xry_version", "msab_version", "vendor_tool_version", "parser_version"),
        "expected_artifacts": ("messages", "contacts", "calls", "apps", "files", "accounts", "media", "browser"),
        "required_export_metadata": ("vendor_tool", "vendor_tool_version", "export_settings", "original_acquisition_sha256"),
    },
    "graykey": {
        "family": "grayshift-graykey",
        "version_keys": ("graykey_version", "grayshift_version", "vendor_tool_version", "parser_version"),
        "expected_artifacts": ("messages", "contacts", "calls", "apps", "files", "accounts", "media", "browser"),
        "required_export_metadata": ("vendor_tool", "vendor_tool_version", "export_settings", "original_acquisition_sha256"),
    },
    "axiom": {
        "family": "magnet-axiom",
        "version_keys": ("axiom_version", "magnet_axiom_version", "vendor_tool_version", "parser_version"),
        "expected_artifacts": ("messages", "contacts", "calls", "apps", "files", "accounts", "media", "browser"),
        "required_export_metadata": ("vendor_tool", "vendor_tool_version", "export_settings", "original_acquisition_sha256"),
    },
}


MESSAGE_KEYS = {
    "body",
    "content",
    "message",
    "messagebody",
    "messagetext",
    "text",
    "snippet",
    "chat",
}


CONTACT_KEYS = {"contact", "contactname", "displayname", "fullname", "name", "phone", "phonenumber", "email"}


CALL_KEYS = {"calltype", "duration", "durationseconds", "endtime", "answered", "missed"}


APP_KEYS = {"app", "appname", "application", "bundleid", "bundleidentifier", "package", "packagename", "version"}


FILE_KEYS = {"filepath", "filename", "path", "originalpath", "logicalpath", "sha1", "sha256", "md5", "mime", "size"}


ACCOUNT_KEYS = {
    "account",
    "accountid",
    "accountname",
    "appleid",
    "email",
    "handle",
    "profileid",
    "userid",
    "username",
}


MEDIA_KEYS = {
    "attachment",
    "attachmentname",
    "duration",
    "height",
    "media",
    "mediafilename",
    "mediapath",
    "mime",
    "mimetype",
    "thumbnail",
    "width",
}


BROWSER_KEYS = {"url", "uri", "title", "visitcount", "lastvisited", "browser", "domain", "downloadurl"}


LOCATION_KEYS = {
    "latitude",
    "longitude",
    "latitudee7",
    "longitudee7",
    "lat",
    "lon",
    "lng",
    "accuracy",
    "altitude",
    "location",
    "placename",
    "address",
}


HEALTH_KEYS = {
    "steps",
    "stepcount",
    "heartrate",
    "heartbeatsperminute",
    "sleep",
    "sleepstart",
    "sleepend",
    "calories",
    "distance",
    "workout",
    "activitytype",
}


SCREEN_TIME_KEYS = {
    "screentime",
    "digitalwellbeing",
    "appusage",
    "foregroundtime",
    "duration",
    "screenon",
    "screenoff",
    "unlockcount",
    "notificationcount",
}


CHAT_KEYS = {
    "chatid",
    "chatname",
    "chattitle",
    "conversationid",
    "conversationname",
    "groupid",
    "roomid",
    "threadid",
}


MESSAGE_TEXT_KEYS = ("messagetext", "messagebody", "body", "message", "content", "text", "snippet", "chat")


MESSAGE_ID_KEYS = {"guid", "id", "messageid", "msgid", "rowid", "serverid"}


REACTION_KEYS = {"reaction", "reactions", "emoji", "like", "likes"}


MEDIA_REFERENCE_KEYS = {
    "attachment",
    "attachmentname",
    "attachmentpath",
    "attachmenturl",
    "file",
    "filename",
    "media",
    "mediafilename",
    "mediapath",
    "mediaurl",
    "thumbnail",
}


CHAT_APP_PROFILES: tuple[dict[str, object], ...] = (
    {
        "service": "KakaoTalk",
        "aliases": ("kakaotalk", "kakao", "com.kakao.talk", "talk_user", "chat_logs"),
        "message_tables": ("chat_logs", "chatlog", "message", "messages"),
    },
    {
        "service": "WhatsApp",
        "aliases": ("whatsapp", "msgstore", "wa.db", "chatstorage", "com.whatsapp"),
        "message_tables": ("messages", "message", "chat_list", "jid", "wa_contacts"),
    },
    {
        "service": "Telegram",
        "aliases": ("telegram", "org.telegram", "tdesktop", "cache4.db", "telegram desktop"),
        "message_tables": ("messages", "chats", "users", "dialogs", "media_v2"),
    },
    {
        "service": "Signal",
        "aliases": ("signal", "org.thoughtcrime.securesms", "signal.sqlite", "signal.db"),
        "message_tables": ("message", "thread", "recipient", "sms", "mms"),
    },
    {
        "service": "WeChat",
        "aliases": ("wechat", "weixin", "com.tencent.mm", "wcdb", "message.db"),
        "message_tables": ("message", "rcontact", "chatroom", "appmessage"),
    },
    {
        "service": "LINE",
        "aliases": ("line", "jp.naver.line", "naver_line", "line.sqlite"),
        "message_tables": ("chat", "chat_history", "contacts", "groups"),
    },
    {
        "service": "Discord",
        "aliases": ("discord", "com.discord", "discord canary", "discordptb"),
        "message_tables": ("messages", "channels", "users"),
    },
    {
        "service": "Instagram",
        "aliases": ("instagram", "threads", "com.instagram", "direct.db", "direct messages"),
        "message_tables": ("messages", "threads", "users", "direct"),
    },
    {
        "service": "iMessage",
        "aliases": ("imessage", "sms.db", "ichat", "com.apple.messages", "apple messages"),
        "message_tables": ("message", "chat", "handle", "attachment", "chat_message_join"),
    },
    {
        "service": "Facebook Messenger",
        "aliases": ("facebook messenger", "messenger", "orca", "com.facebook.orca", "fb_messenger"),
        "message_tables": ("messages", "threads", "participants", "attachments"),
    },
    {
        "service": "Viber",
        "aliases": ("viber", "com.viber", "viber_messages"),
        "message_tables": ("messages", "conversations", "participants"),
    },
    {
        "service": "Skype",
        "aliases": ("skype", "main.db", "com.skype", "skypemessages"),
        "message_tables": ("messages", "conversations", "contacts", "chats"),
    },
    {
        "service": "Slack",
        "aliases": ("slack", "com.tinyspeck", "slack export", "slack_messages"),
        "message_tables": ("messages", "channels", "users", "attachments"),
    },
    {
        "service": "Microsoft Teams",
        "aliases": ("microsoft teams", "teams", "msteams", "com.microsoft.teams"),
        "message_tables": ("messages", "chats", "channels", "users"),
    },
    {
        "service": "Reddit",
        "aliases": ("reddit", "reddit chat", "com.reddit", "reddit_messages"),
        "message_tables": ("messages", "chats", "users"),
    },
    {
        "service": "X/Twitter",
        "aliases": ("twitter", "x.com", "x twitter", "com.twitter", "direct messages"),
        "message_tables": ("messages", "conversations", "participants"),
    },
    {
        "service": "TikTok",
        "aliases": ("tiktok", "musically", "com.zhiliaoapp.musically", "aweme"),
        "message_tables": ("messages", "conversations", "users"),
    },
    {
        "service": "Snapchat",
        "aliases": ("snapchat", "com.snapchat", "snap", "memories"),
        "message_tables": ("messages", "conversation", "friends"),
    },
    {
        "service": "Matrix/Element",
        "aliases": ("matrix", "element", "riot.im", "im.vector.app"),
        "message_tables": ("events", "rooms", "users", "messages"),
    },
    {
        "service": "Wire",
        "aliases": ("wire", "com.wire", "wire secure messenger"),
        "message_tables": ("messages", "conversations", "users"),
    },
    {
        "service": "Threema",
        "aliases": ("threema", "ch.threema", "threema.db"),
        "message_tables": ("messages", "contacts", "groups"),
    },
    {
        "service": "Session",
        "aliases": ("session", "getsession", "network.loki.messenger"),
        "message_tables": ("messages", "threads", "attachments"),
    },
    {
        "service": "Wickr",
        "aliases": ("wickr", "wickr me", "wickr pro", "com.mywickr"),
        "message_tables": ("messages", "conversations", "users"),
    },
)


CHAT_APP_GAP_IDS = {
    "KakaoTalk": "#31",
    "WhatsApp": "#32",
    "Telegram": "#33",
    "Signal": "#34",
    "WeChat": "#35",
    "LINE": "#35",
    "Discord": "#35",
    "Instagram": "#35",
    "iMessage": "#35",
    "Facebook Messenger": "#35",
    "Viber": "#35",
    "Skype": "#35",
    "Slack": "#35",
    "Microsoft Teams": "#35",
    "Reddit": "#35",
    "X/Twitter": "#35",
    "TikTok": "#35",
    "Snapchat": "#35",
    "Matrix/Element": "#35",
    "Wire": "#35",
    "Threema": "#35",
    "Session": "#35",
    "Wickr": "#35",
}


KAKAOTALK_REPORT_GRADE_VALIDATION_PLAN_VERSION = "kakaotalk-report-grade-validation-plan-v1"


KAKAOTALK_REPORT_GRADE_BLOCKERS = [
    "trusted-kakaotalk-export-native-db-diff-required",
    "post-bigbang-known-answer-corpus-required",
    "schema-version-parser-map-required",
    "encrypted-store-key-authority-boundary-required",
    "deleted-read-state-known-answer-required",
    "attachment-byte-media-validation-required",
    "independent-kakaotalk-review-required",
]


QC_PREP_CHAT_APP_GOALS = {
    37: "Formalize PC KakaoTalk legacy and post-patch schema/version matrix with fixtures and Windows packaging notes.",
}


QC_PREP_CHAT_APP_CONTRACTS = {
    37: {
        "item_number": 37,
        "goal": QC_PREP_CHAT_APP_GOALS[37],
        "implemented_outputs": [
            "KakaoTalk export row normalization and database inventory",
            "legacy/post-BigBang compatibility assessment and strategy profile",
            "message review profile with hashes, attachment metadata, source citation, and viewer controls",
        ],
        "commercial_blockers": [
            "post-BigBang known-answer corpus",
            "trusted KakaoTalk export/native DB diff",
            "schema-version parser map",
            "attachment bytes and deleted-record validation",
        ],
    },
}


TIMESTAMP_KEYS = (
    "timestamp",
    "time",
    "date",
    "datetime",
    "created",
    "createdtime",
    "createddate",
    "sent",
    "senttime",
    "received",
    "receivedtime",
    "starttime",
)


EXTENDED_MESSENGER_REVIEW_SERVICES = {"WeChat", "LINE", "Discord", "Instagram"}


IOS_KEYCHAIN_TABLE_CLASSES = {
    "genp": "generic-password",
    "inet": "internet-password",
    "cert": "certificate",
    "keys": "cryptographic-key",
    "identity": "identity",
    "tversion": "metadata",
}


IOS_KEYCHAIN_SENSITIVE_COLUMN_TOKENS = (
    "data",
    "v_data",
    "value",
    "password",
    "secret",
    "token",
    "key",
    "cert",
    "priv",
    "acct",
    "account",
    "agrp",
    "service",
    "svce",
    "sha1",
)
