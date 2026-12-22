"""AI service export payload parsing into conversation rows."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from ..common import isoformat_from_timestamp
from .ai_storage import role_to_direction, useful_conversation_text
from .constants import MAX_AI_CONVERSATION_ROWS
from .urls import detect_ai_service
from .values import normalize_key, stable_browser_sha256


def parse_ai_export_payloads(text: str, *, suffix: str) -> list[Any]:
    if suffix == ".jsonl":
        payloads: list[Any] = []
        for line in text.splitlines()[:MAX_AI_CONVERSATION_ROWS]:
            line = line.strip()
            if not line:
                continue
            try:
                payloads.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return payloads
    try:
        return [json.loads(text)]
    except json.JSONDecodeError:
        return []


def extract_ai_export_rows(
    payload: Any,
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified_at: str | None,
    service_hint: str,
) -> list[dict[str, object]]:
    context = {
        "service_hint": service_hint or infer_ai_service_from_payload(payload) or "AI service",
        "conversation_id": "",
        "conversation_title": "",
        "timestamp": None,
        "export_schema_profile": infer_ai_export_schema_profile(payload, service_hint=service_hint),
    }
    rows: list[dict[str, object]] = []
    walk_ai_export_payload(
        payload,
        source=source,
        root=root,
        source_text=source_text,
        source_sha256=source_sha256,
        source_size=source_size,
        source_modified_at=source_modified_at,
        context=context,
        rows=rows,
        depth=0,
        json_pointer="",
    )
    return rows


def walk_ai_export_payload(
    value: Any,
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified_at: str | None,
    context: Mapping[str, object],
    rows: list[dict[str, object]],
    depth: int,
    json_pointer: str,
) -> None:
    if len(rows) >= MAX_AI_CONVERSATION_ROWS or depth > 14:
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            if len(rows) >= MAX_AI_CONVERSATION_ROWS:
                break
            walk_ai_export_payload(
                item,
                source=source,
                root=root,
                source_text=source_text,
                source_sha256=source_sha256,
                source_size=source_size,
                source_modified_at=source_modified_at,
                context=context,
                rows=rows,
                depth=depth + 1,
                json_pointer=join_json_pointer(json_pointer, str(index)),
            )
        return
    if not isinstance(value, Mapping):
        return

    next_context = ai_export_context_for(value, context)
    pair_rows = ai_export_prompt_answer_rows(
        value,
        source=source,
        root=root,
        source_text=source_text,
        source_sha256=source_sha256,
        source_size=source_size,
        source_modified_at=source_modified_at,
        context=next_context,
        source_json_pointer=json_pointer,
    )
    rows.extend(pair_rows[: max(0, MAX_AI_CONVERSATION_ROWS - len(rows))])
    if len(rows) >= MAX_AI_CONVERSATION_ROWS:
        return

    message = value.get("message")
    if isinstance(message, Mapping):
        maybe_row = ai_export_message_row(
            message,
            source=source,
            root=root,
            source_text=source_text,
            source_sha256=source_sha256,
            source_size=source_size,
            source_modified_at=source_modified_at,
            context=ai_export_context_for(message, next_context),
            source_json_pointer=join_json_pointer(json_pointer, "message"),
        )
        if maybe_row:
            rows.append(maybe_row)

    maybe_row = ai_export_message_row(
        value,
        source=source,
        root=root,
        source_text=source_text,
        source_sha256=source_sha256,
        source_size=source_size,
        source_modified_at=source_modified_at,
        context=next_context,
        source_json_pointer=json_pointer,
    )
    if maybe_row and len(rows) < MAX_AI_CONVERSATION_ROWS:
        rows.append(maybe_row)

    selected_child_keys = ("mapping", "messages", "chat_messages", "turns", "items", "conversations", "conversation")
    for key in selected_child_keys:
        child = value.get(key)
        if isinstance(child, Mapping):
            iterable: Iterable[tuple[str, Any]] = ((str(child_key), child_value) for child_key, child_value in child.items())
        elif isinstance(child, list):
            iterable = ((str(child_index), child_value) for child_index, child_value in enumerate(child))
        else:
            continue
        for child_token, item in iterable:
            if len(rows) >= MAX_AI_CONVERSATION_ROWS:
                return
            child_pointer = join_json_pointer(json_pointer, key)
            child_pointer = join_json_pointer(child_pointer, child_token)
            walk_ai_export_payload(
                item,
                source=source,
                root=root,
                source_text=source_text,
                source_sha256=source_sha256,
                source_size=source_size,
                source_modified_at=source_modified_at,
                context=next_context,
                rows=rows,
                depth=depth + 1,
                json_pointer=child_pointer,
            )
    for key, child in value.items():
        if key in selected_child_keys or not isinstance(child, (Mapping, list)):
            continue
        if len(rows) >= MAX_AI_CONVERSATION_ROWS:
            return
        walk_ai_export_payload(
            child,
            source=source,
            root=root,
            source_text=source_text,
            source_sha256=source_sha256,
            source_size=source_size,
            source_modified_at=source_modified_at,
            context=next_context,
            rows=rows,
            depth=depth + 1,
            json_pointer=join_json_pointer(json_pointer, key),
        )


def ai_export_context_for(value: Mapping[str, object], context: Mapping[str, object]) -> dict[str, object]:
    updated = dict(context)
    # WHY: export schemas reuse id/uuid for individual messages and mapping
    # nodes. Only a conversation container can supply a generic thread ID.
    keys = ("conversation_id", "conversationId", "thread_id", "threadId", "chat_id", "chatId")
    if any(key in value for key in ("mapping", "messages", "chat_messages", "turns", "items")):
        keys += ("id", "uuid")
    for key in keys:
        if value.get(key) not in (None, ""):
            updated["conversation_id"] = str(value[key])
            break
    for key in ("title", "name", "conversation_title", "conversationTitle", "thread_title", "threadTitle"):
        if value.get(key):
            text = normalize_ai_export_text(value[key])
            if text:
                updated["conversation_title"] = text[:240]
                break
    timestamp = ai_export_timestamp(value)
    if timestamp:
        updated["timestamp"] = timestamp
    service = infer_ai_service_from_payload(value)
    if service:
        updated["service_hint"] = service
    return updated


def join_json_pointer(base: str, token: str) -> str:
    escaped = token.replace("~", "~0").replace("/", "~1")
    return f"{base}/{escaped}" if base else f"/{escaped}"


def infer_ai_export_schema_profile(payload: Any, *, service_hint: str = "") -> dict[str, object]:
    service = service_hint or infer_ai_service_from_payload(payload) or "AI service"
    shape = "unknown-json"
    recognized = False
    if isinstance(payload, list):
        shape = "top-level-list"
        recognized = True
    elif isinstance(payload, Mapping):
        keys = {str(key) for key in payload.keys()}
        lowered_keys = {key.lower() for key in keys}
        if "mapping" in lowered_keys:
            shape = "chatgpt-mapping-tree"
            service = service or "ChatGPT"
            recognized = True
        elif {"chat_messages", "messages", "turns", "items"} & lowered_keys:
            shape = "message-list-conversation"
            recognized = True
        elif {"conversations", "conversation", "threads"} & lowered_keys:
            shape = "conversation-container"
            recognized = True
        elif {"prompt", "question", "query", "input"} & lowered_keys and {"answer", "response", "completion", "output"} & lowered_keys:
            shape = "prompt-answer-row"
            recognized = True
    schema_id = f"{normalize_key(service) or 'ai'}:{shape}"
    return {
        "profile_version": "ai-service-export-schema-profile-v1",
        "schema_id": schema_id,
        "service": service or "AI service",
        "shape": shape,
        "recognized_shape": recognized,
        "schema_version_known": False,
        "schema_version_source": "",
        "validation_status": "recognized-shape-validation-required" if recognized else "generic-json-validation-required",
    }


def ai_export_prompt_answer_rows(
    value: Mapping[str, object],
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified_at: str | None,
    context: Mapping[str, object],
    source_json_pointer: str,
) -> list[dict[str, object]]:
    question, question_key = first_ai_export_text_with_key(value, ("prompt", "question", "query", "user_prompt", "input"))
    answer, answer_key = first_ai_export_text_with_key(value, ("answer", "response", "completion", "assistant_response", "output"))
    rows: list[dict[str, object]] = []
    for role, direction, text, text_key in (
        ("user", "question", question, question_key),
        ("assistant", "answer", answer, answer_key),
    ):
        if not useful_conversation_text(text):
            continue
        rows.append(
            build_ai_export_row(
                source=source,
                root=root,
                source_text=source_text,
                source_sha256=source_sha256,
                source_size=source_size,
                source_modified_at=source_modified_at,
                context=context,
                role=role,
                direction=direction,
                text=text,
                confidence=0.9,
                source_json_pointer=join_json_pointer(source_json_pointer, text_key) if text_key else source_json_pointer,
            )
        )
    return rows


def ai_export_message_row(
    value: Mapping[str, object],
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified_at: str | None,
    context: Mapping[str, object],
    source_json_pointer: str,
) -> dict[str, object] | None:
    role = normalize_ai_export_role(value)
    if not role:
        return None
    text, text_key = first_ai_export_text_with_key(value, ("content", "text", "message", "body", "parts"))
    if not useful_conversation_text(text):
        return None
    return build_ai_export_row(
        source=source,
        root=root,
        source_text=source_text,
        source_sha256=source_sha256,
        source_size=source_size,
        source_modified_at=source_modified_at,
        context=context,
        role=role,
        direction=role_to_direction(role),
        text=text,
        confidence=0.92 if role in {"user", "assistant"} else 0.7,
        source_json_pointer=join_json_pointer(source_json_pointer, text_key) if text_key else source_json_pointer,
    )


def build_ai_export_row(
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified_at: str | None,
    context: Mapping[str, object],
    role: str,
    direction: str,
    text: str,
    confidence: float,
    source_json_pointer: str,
) -> dict[str, object]:
    try:
        source_relative_path = str(source.resolve().relative_to(root.resolve()))
    except ValueError:
        source_relative_path = source.name
    offset = source_text.find(text[:120]) if text else -1
    export_schema_profile = context.get("export_schema_profile")
    if not isinstance(export_schema_profile, Mapping):
        export_schema_profile = infer_ai_export_schema_profile({}, service_hint=str(context.get("service_hint") or ""))
    text_sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest() if text else ""
    row_citation_material = {
        "ai_service": str(context.get("service_hint") or "AI service"),
        "direction": direction,
        "source_sha256": source_sha256,
        "source_json_pointer": source_json_pointer,
        "source_offset": offset if offset >= 0 else None,
        "text_sha256": text_sha256,
        "conversation_id": str(context.get("conversation_id") or ""),
    }
    return {
        "ai_service": str(context.get("service_hint") or "AI service"),
        "direction": direction,
        "role": role,
        "text": text[:1500],
        "text_sha256": text_sha256,
        "confidence": confidence,
        "storage_area": "service-export",
        "source_storage_kind": "service-export-json",
        "source_relative_path": source_relative_path,
        "source_size": source_size,
        "source_modified_at": source_modified_at,
        "source_offset": offset if offset >= 0 else None,
        "source_json_pointer": source_json_pointer,
        "source_locator_type": "json-pointer+text-offset" if source_json_pointer and offset >= 0 else "json-pointer" if source_json_pointer else "text-offset",
        "service_detection_source": "service-export-json",
        "source_path": str(source.resolve()),
        "source_sha256": source_sha256,
        "conversation_id": str(context.get("conversation_id") or ""),
        "conversation_id_hash": hashlib.sha256(str(context.get("conversation_id") or "").encode("utf-8")).hexdigest()
        if context.get("conversation_id")
        else "",
        "conversation_title": str(context.get("conversation_title") or ""),
        "timestamp": context.get("timestamp"),
        "export_schema": "service-export-json",
        "export_schema_profile": dict(export_schema_profile),
        "export_schema_id": str(export_schema_profile.get("schema_id") or ""),
        "row_citation_hash": stable_browser_sha256(row_citation_material),
        "evidence_note": "Recovered from a service export JSON/JSONL file; verify provider schema/version and account scope before reporting completeness.",
    }


def normalize_ai_export_role(value: Mapping[str, object]) -> str:
    role_value: object = value.get("role") or value.get("sender") or value.get("from") or value.get("actor")
    author = value.get("author")
    if isinstance(author, Mapping):
        role_value = author.get("role") or author.get("name") or role_value
    elif author:
        role_value = author
    role = str(role_value or "").strip().lower()
    if role in {"user", "human", "requester", "customer"}:
        return "user"
    if role in {"assistant", "model", "bot", "agent", "ai", "claude", "chatgpt", "gemini", "perplexity"}:
        return "assistant"
    if role == "system":
        return "system"
    return ""


def first_ai_export_text_with_key(value: Mapping[str, object], keys: Sequence[str]) -> tuple[str, str]:
    for key in keys:
        if key not in value:
            continue
        text = normalize_ai_export_text(value[key])
        if useful_conversation_text(text):
            return text, key
    return "", ""


def normalize_ai_export_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return re.sub(r"\s+", " ", value).strip()[:1500]
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, list):
        parts = [normalize_ai_export_text(item) for item in value]
        return re.sub(r"\s+", " ", " ".join(part for part in parts if part)).strip()[:1500]
    if isinstance(value, Mapping):
        if isinstance(value.get("parts"), list):
            return normalize_ai_export_text(value["parts"])
        for key in ("text", "content", "value", "message", "body"):
            if key in value:
                text = normalize_ai_export_text(value[key])
                if text:
                    return text
    return ""


def ai_export_timestamp(value: Mapping[str, object]) -> str | None:
    for key in (
        "create_time",
        "update_time",
        "created_at",
        "updated_at",
        "createTime",
        "updateTime",
        "createdAt",
        "updatedAt",
        "timestamp",
        "time",
        "created",
    ):
        raw = value.get(key)
        if raw in (None, ""):
            continue
        if isinstance(raw, (int, float)):
            return isoformat_from_timestamp(raw)
        text = str(raw).strip()
        if re.fullmatch(r"\d+(?:\.\d+)?", text):
            return isoformat_from_timestamp(float(text))
        return text[:80]
    return None


def infer_ai_service_from_payload(value: Any) -> str:
    if not isinstance(value, Mapping):
        return ""
    for key in ("service", "provider", "source", "product", "model", "model_slug"):
        service = detect_ai_service(str(value.get(key) or ""), "")
        if service:
            return service
    title = str(value.get("title") or value.get("name") or "")
    return detect_ai_service(title, "")
