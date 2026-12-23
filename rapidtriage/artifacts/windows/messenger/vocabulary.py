"""Field names that messenger apps use for messages, files and contacts."""

from __future__ import annotations

# --- field vocabularies (JSON objects, V8 runs, SQLite columns) -----------------------

TEXT_KEYS = ("content", "text", "body", "body_xml", "message", "messagebody", "msg", "caption", "plaintext")
TIME_KEYS = (
    "composetime", "originalarrivaltime", "clientarrivaltime", "createdtime", "created_at", "createdat", "timestamp",
    "ts", "t", "time", "sent_at", "sendtime", "send_time", "date", "msgtime", "msg_time", "datetime",
)
SENDER_KEYS = (
    "imdisplayname", "author", "from_dispname", "fromdisplayname", "sendername", "sender_name", "sender", "from",
    "creator", "user", "username", "user_name", "notifyname", "global_name", "speaker",
)
RECIPIENT_KEYS = ("to", "recipient", "dialog_partner", "partner_handle", "receiver", "peer", "target_numbers")
CONVERSATION_KEYS = (
    "conversationid", "conversation_id", "convo_id", "channel_id", "channel", "chatid", "chat_id", "chatname",
    "threadid", "thread_id", "thread_ts", "roomid", "room_id", "sessionid", "session_id", "remote_jid", "id_remote",
)
CONVERSATION_TITLE_KEYS = ("topic", "chattitle", "threadtopic", "conversation_name", "displayname_conversation", "channel_name")
MESSAGE_ID_KEYS = ("id", "clientmessageid", "client_msg_id", "messageid", "message_id", "msg_id", "msgid", "server_id")
EDIT_KEYS = ("edittime", "edited_timestamp", "edited_at", "lasteditedtime", "edited")
DELETE_KEYS = ("deletetime", "deleted", "isdeleted", "is_deleted", "deletedtime")
OUTGOING_FLAG_KEYS = ("isfromme", "is_from_me", "fromme", "from_me", "issentbyme", "issentbycurrentuser", "outgoing", "is_sent")
MESSAGE_TYPE_KEYS = ("messagetype", "message_type", "msgtype", "type", "subtype")
FILE_LIST_KEYS = ("files", "attachments", "file", "attachment", "amsreferences", "media")
FILE_NAME_KEYS = ("filename", "file_name", "name", "title", "original_name", "fullname_file")
FILE_SIZE_KEYS = ("size", "filesize", "file_size", "bytes", "bytestransferred")
FILE_URL_KEYS = ("url_private", "url", "objecturl", "proxy_url", "shareurl", "permalink", "downloadurl", "fileurl")
FILE_PATH_KEYS = ("filepath", "file_path", "localpath", "local_path", "savepath")
FILE_MIME_KEYS = ("mimetype", "mime_type", "content_type", "filetype", "file_type")
CONTACT_NAME_KEYS = (
    "displayname", "display_name", "real_name", "fullname", "full_name", "global_name", "username", "nickname", "name", "pushname",
)
CONTACT_ID_KEYS = ("mri", "skypename", "userprincipalname", "email", "jid", "user_id", "userid", "id")
CONTACT_STRONG_KEYS = frozenset(
    {"mri", "skypename", "userprincipalname", "email", "real_name", "global_name", "discriminator", "jid", "phone", "phone_mobile", "pushname", "ismycontact"}
)
EMAIL_KEYS = ("email", "emails", "userprincipalname", "mail")
PHONE_KEYS = ("phone", "phone_mobile", "phonenumber", "phone_number", "msisdn")
_KNOWN_KEYS = frozenset(
    {
        *TEXT_KEYS, *TIME_KEYS, *SENDER_KEYS, *RECIPIENT_KEYS, *CONVERSATION_KEYS, *CONVERSATION_TITLE_KEYS,
        *MESSAGE_ID_KEYS, *EDIT_KEYS, *DELETE_KEYS, *OUTGOING_FLAG_KEYS, *MESSAGE_TYPE_KEYS, *FILE_NAME_KEYS,
        *FILE_SIZE_KEYS, *FILE_URL_KEYS, *FILE_PATH_KEYS, *FILE_MIME_KEYS, *CONTACT_NAME_KEYS, *CONTACT_ID_KEYS,
        *EMAIL_KEYS, *PHONE_KEYS, "discriminator", "status", "ismycontact",
    }
)
# V8 needles: case-preserving spellings as the apps write them (the vocabulary above is lowercase).
V8_KEY_SPELLINGS = (
    "content", "text", "body", "message", "caption", "messagetype", "messageType", "imdisplayname", "composetime",
    "originalarrivaltime", "clientArrivalTime", "createdTime", "conversationId", "conversationid", "clientmessageid",
    "clientMessageId", "id", "ts", "t", "timestamp", "user", "username", "author", "from", "to", "creator",
    "channel", "channel_id", "displayName", "real_name", "global_name", "mri", "email", "userPrincipalName",
    "notifyName", "type", "isFromMe", "fromMe", "isSentByMe", "deletetime", "edittime", "files", "properties",
    "fileName", "filename", "name", "size", "fileSize", "url_private", "objectUrl", "url", "mimetype", "fileType",
    "title", "jid", "skypename", "threadId", "chatId", "subject", "topic", "pushname", "isMyContact",
)
