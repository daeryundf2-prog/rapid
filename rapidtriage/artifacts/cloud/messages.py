"""Teams and collaboration message row normalization."""

from __future__ import annotations

import datetime as dt
from collections.abc import Mapping

from .._shared import normalize_key, optional_text, sha256_text
from .._written_time import DayMonthOrder
from ..email.values import strip_html
from .classification import service_from_path
from .row_checks import cloud_blockers, cloud_text_risk_flags, cloud_validation_checks
from .values import (
    cloud_columns,
    cloud_time_fields,
    first_value,
    flag_value,
    normalize_cloud_actor,
    preview_json,
    sequence_value,
)


def normalize_cloud_message_text(value: object) -> str:
    if isinstance(value, Mapping):
        content = first_value(value, ("content", "text", "plainText", "body"))
        if content:
            text = optional_text(content)
            return " ".join(strip_html(text).split()) if optional_text(value.get("contentType")).lower() == "html" else text
        return "" if "content" in value else preview_json(value)
    return optional_text(value)


def teams_attachment_review_profile(row: Mapping[str, object]) -> dict[str, object]:
    attachments = sequence_value(row, ("attachments", "files", "hostedContents", "hostedContent", "attachments@odata.bind"))
    names: list[str] = []
    ids: list[str] = []
    url_hashes: list[str] = []
    content_type_counts: dict[str, int] = {}
    for item in attachments:
        if isinstance(item, Mapping):
            name = optional_text(first_value(item, ("name", "fileName", "filename", "displayName", "title")))
            attachment_id = optional_text(first_value(item, ("id", "attachmentId", "contentId")))
            content_url = optional_text(first_value(item, ("contentUrl", "url", "webUrl", "downloadUrl")))
            content_type = optional_text(first_value(item, ("contentType", "mimeType", "mediaType")))
        else:
            name = optional_text(item)
            attachment_id = ""
            content_url = optional_text(item) if optional_text(item).lower().startswith(("http://", "https://")) else ""
            content_type = ""
        if name:
            names.append(name)
        if attachment_id:
            ids.append(attachment_id)
        if content_url:
            url_hashes.append(sha256_text(content_url))
        if content_type:
            content_type_counts[content_type] = content_type_counts.get(content_type, 0) + 1
    return {
        "profile_version": "teams-attachment-review-profile-v1",
        "attachment_count": len(attachments),
        "attachment_names": names[:20],
        "attachment_ids": ids[:20],
        "attachment_content_url_sha256": url_hashes[:20],
        "content_type_counts": content_type_counts,
        "attachment_source_fields": [
            key
            for key in ("attachments", "files", "hostedContents", "hostedContent", "attachments@odata.bind")
            if first_value(row, (key,))
        ],
        "metadata_collapsed_by_default": True,
        "commercial_blockers": [
            "teams-attachment-file-content-export-required",
            "sharepoint-onedrive-file-permission-diff-required",
        ],
    }


def teams_reaction_review_profile(row: Mapping[str, object]) -> dict[str, object]:
    reactions = sequence_value(row, ("reactions", "reactionSummary", "likes"))
    types: list[str] = []
    actors: list[str] = []
    for item in reactions:
        if isinstance(item, Mapping):
            reaction_type = optional_text(first_value(item, ("reactionType", "type", "emoji", "name")))
            actor = normalize_cloud_actor(first_value(item, ("user", "actor", "from", "createdBy")))
        else:
            reaction_type = optional_text(item)
            actor = ""
        if reaction_type:
            types.append(reaction_type)
        if actor:
            actors.append(actor)
    return {
        "profile_version": "teams-reaction-review-profile-v1",
        "reaction_count": len(reactions),
        "reaction_types": sorted(set(types))[:20],
        "reaction_actor_count": len(set(actors)),
        "reaction_actor_sha256": [sha256_text(actor) for actor in sorted(set(actors))[:20]],
        "reaction_source_fields": [
            key for key in ("reactions", "reactionSummary", "likes") if first_value(row, (key,))
        ],
        "metadata_collapsed_by_default": True,
        "commercial_blockers": [
            "teams-reaction-provider-diff-required",
            "teams-reaction-actor-attribution-validation-required",
        ],
    }


def teams_message_edited(row: Mapping[str, object], order: DayMonthOrder | None = None) -> bool:
    """Whether the text was edited: Graph sets ``lastModifiedDateTime`` on every message, also for a reaction."""
    if first_value(row, ("lastEditedDateTime", "editedDateTime")):
        return True
    if any(normalize_key(key) == "lastediteddatetime" for key in row):
        return False
    modified = cloud_time_fields(first_value(row, ("lastModifiedDateTime", "modifiedDateTime")), order)["timestamp"]
    created = cloud_time_fields(first_value(row, ("createdDateTime",)), order)["timestamp"]
    if not modified or modified == created:
        return False
    try:
        left, right = dt.datetime.fromisoformat(modified), dt.datetime.fromisoformat(created)
    except ValueError:
        return True
    return left != right


def teams_message_review_profile(row: Mapping[str, object], *, source_path: str, order: DayMonthOrder | None = None) -> dict[str, object]:
    last_modified = first_value(row, ("lastModifiedDateTime", "modifiedDateTime", "editedDateTime"))
    deleted_at = first_value(row, ("deletedDateTime", "deletedAt", "softDeletedDateTime"))
    deleted_flag = flag_value(deleted_at)
    return {
        "profile_version": "teams-message-review-profile-v1",
        "source_track": "m365-teams-export-row",
        "chat_id": optional_text(first_value(row, ("chatId", "chatid", "conversationId"))),
        "channel_id": optional_text(first_value(row, ("channelId", "channelid"))),
        "team_id": optional_text(first_value(row, ("teamId", "teamid"))),
        "message_id": optional_text(first_value(row, ("id", "messageId", "messageid"))),
        "reply_to_message_id": optional_text(
            first_value(row, ("replyToId", "replyToMessageId", "parentMessageId", "rootMessageId"))
        ),
        "importance": optional_text(first_value(row, ("importance", "priority"))),
        "edited_status": "edited-hint-present" if teams_message_edited(row, order) else "not-observed",
        "deleted_status": "deleted-hint-present" if deleted_at and deleted_flag is not False else "not-observed",
        "last_modified_at": cloud_time_fields(last_modified, order)["timestamp"],
        "deleted_at": cloud_time_fields(deleted_at if deleted_flag is None else None, order)["timestamp"],
        "source_path_hints": {
            "teams_path": "teams" in source_path.lower(),
            "purview_or_ediscovery_path": "purview" in source_path.lower() or "ediscovery" in source_path.lower(),
        },
        "metadata_collapsed_by_default": True,
        "commercial_blockers": [
            "teams-exchange-compliance-record-reconciliation-required",
            "teams-edited-deleted-state-provider-diff-required",
        ],
    }


COLLABORATION_MESSAGE_SERVICES = {
    "slack",
    "discord",
    "dropbox",
    "box",
    "zoom",
    "notion",
    "atlassian",
    "github",
}


def is_collaboration_saas_message_service(service: str) -> bool:
    return service in COLLABORATION_MESSAGE_SERVICES


def collaboration_message_review_profile(
    row: Mapping[str, object],
    *,
    service: str,
    source_path: str,
) -> dict[str, object]:
    attachments = sequence_value(row, ("attachments", "files", "file", "media", "sharedFiles"))
    reactions = sequence_value(row, ("reactions", "reactionSummary", "likes", "emoji_reactions"))
    attachment_names: list[str] = []
    attachment_url_hashes: list[str] = []
    attachment_ids: list[str] = []
    for item in attachments:
        if isinstance(item, Mapping):
            name = optional_text(first_value(item, ("name", "fileName", "filename", "title", "displayName")))
            attachment_id = optional_text(first_value(item, ("id", "fileId", "file_id", "url_private")))
            url = optional_text(first_value(item, ("url", "url_private", "permalink", "downloadUrl", "webUrl")))
        else:
            name = optional_text(item)
            attachment_id = ""
            url = optional_text(item) if optional_text(item).lower().startswith(("http://", "https://")) else ""
        if name:
            attachment_names.append(name)
        if attachment_id:
            attachment_ids.append(attachment_id)
        if url:
            attachment_url_hashes.append(sha256_text(url))

    reaction_types: list[str] = []
    reaction_actors: list[str] = []
    for item in reactions:
        if isinstance(item, Mapping):
            reaction_type = optional_text(first_value(item, ("name", "type", "emoji", "reactionType")))
            users = sequence_value(item, ("users", "user", "actors", "actor"))
            for user in users:
                actor = normalize_cloud_actor(user)
                if actor:
                    reaction_actors.append(actor)
        else:
            reaction_type = optional_text(item)
        if reaction_type:
            reaction_types.append(reaction_type)

    edited_value = first_value(row, ("edited", "editedAt", "edited_at", "lastEdited", "lastModified", "updated"))
    deleted_value = first_value(row, ("deleted", "deletedAt", "deleted_at", "is_deleted", "isDeleted"))
    thread_root_id = optional_text(
        first_value(row, ("thread_ts", "threadId", "thread_id", "rootMessageId", "parentMessageId", "conversationId"))
    )
    parent_id = optional_text(first_value(row, ("parent_id", "parentId", "replyToId", "reply_to", "replyToMessageId")))
    pivots = {
        "workspace_id": optional_text(first_value(row, ("workspaceId", "workspace_id", "teamId", "team_id", "enterprise_id"))),
        "channel_id": optional_text(first_value(row, ("channelId", "channel_id", "channel", "roomId", "room_id"))),
        "thread_root_id": thread_root_id,
        "message_id": optional_text(first_value(row, ("id", "messageId", "message_id", "client_msg_id", "ts", "event_ts"))),
        "attachment_count": str(len(attachments)) if attachments else "",
        "reaction_count": str(len(reactions)) if reactions else "",
    }
    expected_pivots = ["workspace_id", "channel_id", "thread_root_id", "message_id", "attachment_count", "reaction_count"]
    present_pivots = [key for key in expected_pivots if optional_text(pivots.get(key))]
    return {
        "profile_version": "collaboration-message-review-profile-v1",
        "source_track": "collaboration-saas-export-row",
        "service": service,
        "workspace_id": pivots["workspace_id"],
        "channel_id": pivots["channel_id"],
        "thread_root_id": thread_root_id,
        "parent_message_id": parent_id,
        "message_id": pivots["message_id"],
        "expected_primary_pivots": expected_pivots,
        "present_primary_pivots": present_pivots,
        "primary_pivot_present": bool(present_pivots),
        "review_display_mode": "collaboration-thread-row-with-metadata-collapsed",
        "edited_status": "edited-hint-present" if edited_value and flag_value(edited_value) is not False else "not-observed",
        "deleted_status": "deleted-hint-present" if deleted_value and flag_value(deleted_value) is not False else "not-observed",
        "attachment_count": len(attachments),
        "attachment_names": attachment_names[:20],
        "attachment_ids": attachment_ids[:20],
        "attachment_url_sha256": attachment_url_hashes[:20],
        "reaction_count": len(reactions),
        "reaction_types": sorted(set(reaction_types))[:20],
        "reaction_actor_count": len(set(reaction_actors)),
        "reaction_actor_sha256": [sha256_text(actor) for actor in sorted(set(reaction_actors))[:20]],
        "source_path_hints": {
            "slack_path": "slack" in source_path.lower(),
            "discord_path": "discord" in source_path.lower(),
            "collaboration_export_path": any(
                token in source_path.lower()
                for token in ("slack", "discord", "dropbox", "box", "zoom", "notion", "atlassian", "github")
            ),
        },
        "metadata_collapsed_by_default": True,
        "commercial_blockers": [
            "workspace-export-scope-validation-required",
            "thread-reaction-edit-delete-provider-diff-required",
            "file-sharing-version-state-provider-diff-required",
            "known-answer-collaboration-export-corpus-required",
        ],
    }


def normalize_cloud_message(row: Mapping[str, object], *, source_path: str, order: DayMonthOrder | None = None) -> dict[str, object]:
    source_row = row
    row = cloud_columns(row, "message")
    text = normalize_cloud_message_text(first_value(row, ("messageText", "messagetext", "body", "bodyContent", "content", "text")))
    service = service_from_path(source_path, default="microsoft-teams" if "teams" in source_path.lower() else "cloud-message")
    is_microsoft_teams = service == "microsoft-teams"
    is_collaboration_saas = is_collaboration_saas_message_service(service)
    attachment_profile = teams_attachment_review_profile(row)
    reaction_profile = teams_reaction_review_profile(row)
    message_profile = teams_message_review_profile(row, source_path=source_path, order=order)
    collaboration_profile = collaboration_message_review_profile(row, service=service, source_path=source_path)
    archive_fields = {
        key: row[key]
        for key in (
            "source_format",
            "archive_entry_name",
            "archive_entry_index",
            "archive_entry_crc32",
            "archive_entry_size",
            "archive_entry_modified_at",
            "archive_json_row_index",
            "archive_csv_row_index",
        )
        if key in row
    }
    validation_checks = cloud_validation_checks(row, required=("createdDateTime", "messageText", "body", "id"))
    validation_checks.update(
        {
            "teams_message_review_profile_emitted": is_microsoft_teams,
            "teams_reply_pivot_present": is_microsoft_teams and bool(message_profile.get("reply_to_message_id")),
            "teams_attachment_inventory_emitted": is_microsoft_teams and bool(attachment_profile.get("attachment_count")),
            "teams_reaction_inventory_emitted": is_microsoft_teams and bool(reaction_profile.get("reaction_count")),
            "collaboration_message_review_profile_emitted": is_collaboration_saas,
            "collaboration_thread_or_channel_pivot_present": is_collaboration_saas
            and bool(collaboration_profile.get("thread_root_id") or collaboration_profile.get("channel_id")),
            "collaboration_attachment_inventory_emitted": is_collaboration_saas
            and bool(collaboration_profile.get("attachment_count")),
            "collaboration_reaction_inventory_emitted": is_collaboration_saas
            and bool(collaboration_profile.get("reaction_count")),
        }
    )
    if archive_fields:
        validation_checks.update(
            {
                "archive_embedded_row": True,
                "archive_entry_name_present": bool(archive_fields.get("archive_entry_name")),
                "bounded_archive_entry_parse": True,
            }
        )
    teams_fields = (
        {
            "reply_to_message_id": optional_text(message_profile.get("reply_to_message_id")),
            "attachment_count": int(attachment_profile.get("attachment_count") or 0),
            "attachment_names": list(attachment_profile.get("attachment_names") or []),
            "attachment_content_url_sha256": list(attachment_profile.get("attachment_content_url_sha256") or []),
            "reaction_count": int(reaction_profile.get("reaction_count") or 0),
            "reaction_types": list(reaction_profile.get("reaction_types") or []),
            "teams_message_review_profile": message_profile,
            "teams_attachment_review_profile": attachment_profile,
            "teams_reaction_review_profile": reaction_profile,
        }
        if is_microsoft_teams
        else {}
    )
    collaboration_fields = (
        {
            "thread_root_id": optional_text(collaboration_profile.get("thread_root_id")),
            "reply_to_message_id": optional_text(collaboration_profile.get("parent_message_id")),
            "attachment_count": int(collaboration_profile.get("attachment_count") or 0),
            "attachment_names": list(collaboration_profile.get("attachment_names") or []),
            "attachment_content_url_sha256": list(collaboration_profile.get("attachment_url_sha256") or []),
            "reaction_count": int(collaboration_profile.get("reaction_count") or 0),
            "reaction_types": list(collaboration_profile.get("reaction_types") or []),
            "collaboration_message_review_profile": collaboration_profile,
        }
        if is_collaboration_saas
        else {}
    )
    return {
        "service": service,
        "event_type": "message",
        **cloud_time_fields(first_value(row, ("createdDateTime", "lastModifiedDateTime", "time", "timestamp", "date", "ts", "event_ts")), order),
        "team_id": optional_text(first_value(row, ("teamId", "teamid", "team_id"))),
        "channel_id": optional_text(first_value(row, ("channelId", "channelid", "channel_id", "channel", "roomId", "room_id"))),
        "chat_id": optional_text(first_value(row, ("chatId", "chatid", "conversationId"))),
        "message_id": optional_text(first_value(row, ("id", "messageId", "messageid", "message_id", "client_msg_id", "ts", "event_ts"))),
        "sender": normalize_cloud_actor(first_value(row, ("from", "sender", "user", "actor"))),
        "message_text_preview": text[:1000],
        "message_text_sha256": sha256_text(text) if text else "",
        **teams_fields,
        **collaboration_fields,
        "risk_flags": ["cloud-message"] + cloud_text_risk_flags("", text),
        "validation_checks": validation_checks,
        "commercial_grade_blockers": cloud_blockers("cloud-message"),
        **archive_fields,
        "raw": dict(source_row),
    }
