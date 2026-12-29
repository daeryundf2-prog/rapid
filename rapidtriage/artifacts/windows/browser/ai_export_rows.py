"""AI service export payload parsing into conversation rows."""

from __future__ import annotations

import hashlib
import io
import itertools
import re
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from ....core.evidence_json import evidence_json
from ....core.files.recorded_times import FileTime
from ..._json_prefix import CUT_MARK, json_until_break
from ..._shared import JSON_READ_ERRORS, normalize_key, stable_json_sha256
from ..common import isoformat_from_timestamp
from .ai_storage import role_to_direction
from .constants import MAX_AI_CONVERSATION_ROWS
from .urls import detect_ai_service

MESSAGE_TEXT_KEYS = ("content", "text", "message", "body", "parts")
CONVERSATION_CHILD_KEYS = ("mapping", "messages", "chat_messages", "turns", "items", "conversations", "conversation")


def parse_ai_export_payloads(text: str, *, suffix: str, problems: list[str] | None = None) -> list[Any]:
    """JSON documents of an export; a damaged one gives what stands before the break (see ``CUT_MARK``).

    The reason goes to ``problems``, also for a document that is JSON but nested too deeply for the reader."""
    problems = [] if problems is None else problems
    if suffix == ".jsonl" or _is_json_lines(text):
        payloads: list[Any] = []
        for number, line in enumerate(itertools.islice(io.StringIO(text, newline=""), MAX_AI_CONVERSATION_ROWS), 1):
            line = line.strip()
            if line:
                payloads += _readable_document(line, f"{number}번째 줄", problems)
        return payloads
    return _readable_document(text, "파일", problems)


def _is_json_lines(text: str) -> bool:
    """Whether a ``.json`` file holds a document on each line: its first line is one and the whole file is none."""
    first, _, rest = text.lstrip().partition("\n")
    if not rest.strip():
        return False
    try:
        return isinstance(evidence_json(first), Mapping)
    except JSON_READ_ERRORS:
        return False


def _readable_document(text: str, where: str, problems: list[str]) -> list[Any]:
    errors: list[str] = []
    payload = json_until_break(text, errors)
    problems += (f"{where}, {error}" for error in errors)
    return [] if errors and payload is None else [payload]


def extract_ai_export_rows(
    payload: Any,
    *,
    source: Path,
    root: Path,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified: FileTime,
    service_hint: str,
    document_index: int = 0,
) -> list[dict[str, object]]:
    context = {
        "service_hint": service_hint or infer_ai_service_from_payload(payload) or "AI service",
        "conversation_id": "",
        "document_index": document_index,
        "conversation_title": "",
        "timestamp": None,
        "export_schema_profile": infer_ai_export_schema_profile(payload, service_hint=service_hint),
    }
    try:
        source_relative_path = str(source.resolve().relative_to(root.resolve()))
    except ValueError:
        source_relative_path = source.name
    source_fields = {
        "source_path": str(source.resolve()),
        "source_relative_path": source_relative_path,
        "source_text": source_text,
        "source_sha256": source_sha256,
        "source_size": source_size,
        "source_modified": source_modified,
    }
    rows: list[dict[str, object]] = []
    walk_ai_export_payload(payload, source_fields=source_fields, context=context, rows=rows, depth=0, json_pointer="")
    return rows


def walk_ai_export_payload(
    value: Any,
    *,
    source_fields: Mapping[str, Any],
    context: Mapping[str, object],
    rows: list[dict[str, object]],
    depth: int,
    json_pointer: str,
) -> None:
    """Append the conversation rows of ``value`` and its children, depth first, up to the row cap."""
    if len(rows) >= MAX_AI_CONVERSATION_ROWS or depth > 14:
        return
    if isinstance(value, list):
        children: Iterator[tuple[str, Any]] = (
            (join_json_pointer(json_pointer, str(index)), item) for index, item in enumerate(value)
        )
    elif isinstance(value, Mapping):
        context = ai_export_context_for(value, context, json_pointer)
        if CUT_MARK not in value:
            node_rows = ai_export_node_rows(value, source_fields=source_fields, context=context, json_pointer=json_pointer)
            if not node_rows and any(key in value for key in MESSAGE_TEXT_KEYS) and normalize_ai_export_role(value) in {"user", "assistant"}:
                for previous in reversed(rows):
                    if previous.get("conversation_id") == context.get("conversation_id") and previous.get("container_pointer") == context.get("container_pointer"):
                        previous["gap_after"] = True
                        break
            rows.extend(node_rows[: MAX_AI_CONVERSATION_ROWS - len(rows)])
        children = ai_export_children(value, json_pointer)
    else:
        return
    for child_pointer, child in children:
        if len(rows) >= MAX_AI_CONVERSATION_ROWS:
            return
        walk_ai_export_payload(
            child,
            source_fields=source_fields,
            context=context,
            rows=rows,
            depth=depth + 1,
            json_pointer=child_pointer,
        )


def ai_export_node_rows(
    value: Mapping[str, object],
    *,
    source_fields: Mapping[str, Any],
    context: Mapping[str, object],
    json_pointer: str,
) -> list[dict[str, object]]:
    """Rows of one JSON object: its prompt/answer pair, its ``message`` child, then itself as a message."""
    rows = ai_export_prompt_answer_rows(
        value, source_fields=source_fields, context=context, source_json_pointer=json_pointer
    )
    message = value.get("message")
    messages = [(value, context, json_pointer)]
    if isinstance(message, Mapping):
        messages.insert(0, (message, ai_export_context_for(message, context), join_json_pointer(json_pointer, "message")))
    for node, node_context, pointer in messages:
        row = ai_export_message_row(node, source_fields=source_fields, context=node_context, source_json_pointer=pointer)
        if row:
            author = node.get("author")
            name = author.get("name") if isinstance(author, Mapping) else author
            if name or node.get("name"):
                row["author_name"] = str(name or node.get("name"))
            node_id = value.get("id") or node.get("id")
            if "/mapping/" in json_pointer:
                node_id = node_id or json_pointer.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~")
            if node_id is not None:
                row["node_id"] = str(node_id)
            parent = value.get("parent", node.get("parent"))
            if parent not in (None, ""):
                row["parent_id"] = str(parent)
            rows.append(row)
    return rows


def ai_export_children(value: Mapping[str, object], json_pointer: str) -> Iterator[tuple[str, Any]]:
    """``(json pointer, child)`` pairs: the members of conversation containers first, then other nested values."""
    for key in CONVERSATION_CHILD_KEYS:
        child = value.get(key)
        if isinstance(child, Mapping):
            members = child.items()
        elif isinstance(child, list):
            members = enumerate(child)
        else:
            continue
        for token, item in members:
            yield join_json_pointer(join_json_pointer(json_pointer, key), str(token)), item
    for key, child in value.items():
        if key == "message" and isinstance(child, Mapping) and normalize_ai_export_role(child):
            continue
        if key not in CONVERSATION_CHILD_KEYS and isinstance(child, (Mapping, list)):
            yield join_json_pointer(json_pointer, key), child


def ai_export_context_for(value: Mapping[str, object], context: Mapping[str, object], pointer: str = "") -> dict[str, object]:
    updated = dict(context)
    # WHY: export schemas reuse id/uuid for individual messages and mapping
    # nodes. Only a conversation container can supply a generic thread ID.
    keys = ("conversation_id", "conversationId", "thread_id", "threadId", "chat_id", "chatId")
    container = any(key in value for key in ("mapping", "messages", "chat_messages", "turns", "items"))
    if container:
        updated["container_pointer"] = pointer
        keys += ("id", "uuid")
    for key in keys:
        if value.get(key) not in (None, ""):
            updated["conversation_id"] = str(value[key])
            break
    titles = ("conversation_title", "conversationTitle", "thread_title", "threadTitle")
    for key in (("title", "name", *titles) if container else titles):
        if value.get(key):
            text = normalize_ai_export_text(value[key])
            if text:
                updated["conversation_title"] = text[:240]
                break
    updated["timestamp"] = ai_export_timestamp(value)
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
    if isinstance(payload, list):
        shape = "top-level-list"
    elif isinstance(payload, Mapping):
        lowered_keys = {str(key).lower() for key in payload}
        if "mapping" in lowered_keys:
            shape = "chatgpt-mapping-tree"
        elif {"chat_messages", "messages", "turns", "items"} & lowered_keys:
            shape = "message-list-conversation"
        elif {"conversations", "conversation", "threads"} & lowered_keys:
            shape = "conversation-container"
        elif {"prompt", "question", "query", "input"} & lowered_keys and {"answer", "response", "completion", "output"} & lowered_keys:
            shape = "prompt-answer-row"
    recognized = shape != "unknown-json"
    schema_id = f"{normalize_key(service) or 'ai'}:{shape}"
    return {
        "profile_version": "ai-service-export-schema-profile-v1",
        "schema_id": schema_id,
        "service": service,
        "shape": shape,
        "recognized_shape": recognized,
        "schema_version_known": False,
        "schema_version_source": "",
        "validation_status": "recognized-shape-validation-required" if recognized else "generic-json-validation-required",
    }


def ai_export_prompt_answer_rows(
    value: Mapping[str, object],
    *,
    source_fields: Mapping[str, Any],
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
        if not text:
            continue
        rows.append(
            build_ai_export_row(
                **source_fields,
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
    source_fields: Mapping[str, Any],
    context: Mapping[str, object],
    source_json_pointer: str,
) -> dict[str, object] | None:
    role = normalize_ai_export_role(value)
    if not role:
        return None
    text, text_key = first_ai_export_text_with_key(value, MESSAGE_TEXT_KEYS)
    if not text:
        return None
    return build_ai_export_row(
        **source_fields,
        context=context,
        role=role,
        direction=role_to_direction(role),
        text=text,
        confidence=0.92 if role in {"user", "assistant"} else 0.7,
        source_json_pointer=join_json_pointer(source_json_pointer, text_key) if text_key else source_json_pointer,
    )


def build_ai_export_row(
    *,
    source_path: str,
    source_relative_path: str,
    source_text: str,
    source_sha256: str,
    source_size: int,
    source_modified: FileTime,
    context: Mapping[str, object],
    role: str,
    direction: str,
    text: str,
    confidence: float,
    source_json_pointer: str,
) -> dict[str, object]:
    found = source_text.find(text) if text else -1
    offset = found if found >= 0 and source_text.find(text, found + 1) < 0 else None
    service = str(context.get("service_hint") or "AI service")
    conversation_id = str(context.get("conversation_id") or "")
    export_schema_profile = context.get("export_schema_profile")
    if not isinstance(export_schema_profile, Mapping):
        export_schema_profile = infer_ai_export_schema_profile({}, service_hint=str(context.get("service_hint") or ""))
    text_sha256 = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest() if text else ""
    row_citation_material = {
        "ai_service": service,
        "direction": direction,
        "source_sha256": source_sha256,
        "source_json_pointer": source_json_pointer,
        "source_offset": offset,
        **({"document_index": context["document_index"]} if context.get("document_index") else {}),
        "text_sha256": text_sha256,
        "conversation_id": conversation_id,
    }
    return {
        "ai_service": service,
        "direction": direction,
        "role": role,
        "text": text,
        "text_length": len(text),
        "text_preview": text[:1500],
        "preview_truncated": len(text) > 1500,
        "text_sha256": text_sha256,
        "confidence": confidence,
        "storage_area": "service-export",
        "source_storage_kind": "service-export-json",
        "source_relative_path": source_relative_path,
        "source_size": source_size,
        **source_modified.fields("source_modified_at"),
        "source_offset": offset,
        "source_json_pointer": source_json_pointer,
        "source_locator_type": "json-pointer+text-offset" if source_json_pointer and offset is not None else "json-pointer" if source_json_pointer else "text-offset",
        "service_detection_source": "service-export-json",
        "source_path": source_path,
        "source_sha256": source_sha256,
        "conversation_id": conversation_id,
        "container_pointer": context.get("container_pointer"),
        "document_index": context.get("document_index", 0),
        "conversation_id_hash": hashlib.sha256(conversation_id.encode("utf-8", "surrogatepass")).hexdigest() if conversation_id else "",
        "conversation_title": str(context.get("conversation_title") or ""),
        "timestamp": context.get("timestamp"),
        "export_schema": "service-export-json",
        "export_schema_profile": dict(export_schema_profile),
        "export_schema_id": str(export_schema_profile.get("schema_id") or ""),
        "row_citation_hash": stable_json_sha256(row_citation_material),
        "evidence_note": "Recovered from a service export JSON/JSONL file; verify provider schema/version and account scope before reporting completeness.",
    }


def normalize_ai_export_role(value: Mapping[str, object]) -> str:
    role_value: object = value.get("role") or value.get("sender") or value.get("from") or value.get("actor")
    author = value.get("author")
    if isinstance(author, Mapping):
        role_value = value.get("role") or author.get("role") or role_value or author.get("name")
    elif author and not role_value:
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
        if text:
            return text, key
    return "", ""


def normalize_ai_export_text(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return re.sub(r"\s+", " ", value).strip()
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, list):
        parts = [normalize_ai_export_text(item) for item in value]
        return re.sub(r"\s+", " ", " ".join(part for part in parts if part)).strip()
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
        text = str(raw).strip()
        if not re.fullmatch(r"\d+(?:\.\d+)?", text):
            return text[:80]
        # WHY: Python exports write a timestamp in epoch seconds, JavaScript ones in Date.now() milliseconds.
        number = float(text)
        timestamp = isoformat_from_timestamp(number / 1000 if number > 1e11 else number)
        if timestamp:
            return timestamp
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
