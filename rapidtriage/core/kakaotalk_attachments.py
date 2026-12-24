"""What the attachment JSON of a KakaoTalk message holds: a file, or only references of the text.

KakaoTalk keeps the links and mentions of a text message and the target of a reply in the same
JSON column as its files (https://github.com/storycraft/node-kakao, ``src/chat/attachment``:
``Attachment``, ``MentionStruct``, ``ReplyAttachment``). Only what is left without those keys is a
file, a contact, a place and so on. Unknown keys stay, so an unknown attachment is never hidden.
"""

from __future__ import annotations

from collections.abc import Mapping

REPLY_KEYS = ("src_logId", "src_userId", "src_type", "src_message", "src_linkId")
REFERENCE_KEYS = frozenset({"urls", "mentions", "shout", "attach_only", "attach_type", "src_mentions", *REPLY_KEYS})
_EMPTY: tuple[object, ...] = (None, "", [], {})


def file_part(attachment: Mapping[str, object]) -> dict[str, object]:
    """``attachment`` without its text references; empty when nothing else is in it."""
    kept = {key: value for key, value in attachment.items() if key not in REFERENCE_KEYS}
    return kept if any(value not in _EMPTY for value in kept.values()) else {}


def message_references(attachment: Mapping[str, object]) -> dict[str, object]:
    """Links, mentioned user ids and the replied-to message of the text; only the ones that are there."""
    references: dict[str, object] = {}
    urls = attachment.get("urls")
    if isinstance(urls, list) and urls:
        references["linked_urls"] = [str(url) for url in urls]
    mentions = attachment.get("mentions")
    if isinstance(mentions, list) and mentions:
        references["mentioned_user_ids"] = [
            str(mention.get("user_id")) for mention in mentions if isinstance(mention, Mapping) and mention.get("user_id") is not None
        ]
    if attachment.get("src_logId") not in _EMPTY:
        references["reply_to_message_id"] = str(attachment["src_logId"])
        references["reply_to"] = {key: attachment[key] for key in REPLY_KEYS if attachment.get(key) not in _EMPTY}
    return references
