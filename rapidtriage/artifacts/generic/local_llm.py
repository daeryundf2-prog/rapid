"""Local model files, configurations and prompt candidates."""

from __future__ import annotations

import contextlib
import json
import re
import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path

from ...core.models import ArtifactRecord
from ...core.sqlite_snapshot import (
    DatabaseCopy,
    TolerantConnection,
    open_sqlite_snapshot,
)
from .._shared import (
    hashed_source_or_refusal,
    normalize_key,
    read_prefix,
    sha256_text,
    sqlite_table_names,
)
from .._walk import evidence_relative_path, sorted_evidence_files
from .constants import (
    DESKTOP_AI_TABLE_LIMIT,
    EMAIL_RE,
    LARGE_FILE_HASH_DEFER_BYTES,
    LOCAL_LLM_CONFIG_SUFFIXES,
    LOCAL_LLM_MAGIC_REQUIRED_SUFFIXES,
    LOCAL_LLM_MODEL_SUFFIXES,
    LOCAL_LLM_PATH_TERMS,
    LOCAL_LLM_PROMPT_ROW_LIMIT,
    LOCAL_LLM_PROMPT_SCAN_BYTES,
    LOCAL_LLM_TEXT_PROMPT_TERMS,
    PARSER_VERSION,
    PROVIDER_NAME,
    URL_RE,
)
from .values import (
    damaged_table_record,
    database_citation,
    first_matching_column,
    first_regex_match,
    is_core_data_table,
    limit_record,
    normalize_sqlite_time,
    optional_text,
    redact_note_preview,
    safe_source_hashes,
    safe_stat,
    sqlite_rows_query,
    sqlite_table_columns,
)

LOCAL_LLM_TEXT_SUFFIXES = frozenset({".json", ".jsonl", ".yaml", ".yml", ".toml", ".log", ".txt"})


def collect_local_llm_inventory(root: Path) -> Iterable[ArtifactRecord]:
    for path in sorted_evidence_files(root):
        product = infer_local_llm_product(evidence_relative_path(path, root))
        suffix = path.suffix.lower()
        if not product and suffix not in LOCAL_LLM_MODEL_SUFFIXES:
            continue
        model_magic = local_llm_model_magic(path) if suffix in LOCAL_LLM_MODEL_SUFFIXES else ""
        if suffix in LOCAL_LLM_MAGIC_REQUIRED_SUFFIXES and not model_magic:
            continue
        if not product and suffix in LOCAL_LLM_MODEL_SUFFIXES:
            product = "Local LLM model file"
        if suffix not in LOCAL_LLM_MODEL_SUFFIXES and suffix not in LOCAL_LLM_CONFIG_SUFFIXES:
            continue
        stat_result = safe_stat(path)
        text: bytes | None = None
        text_size = 0
        if suffix in LOCAL_LLM_TEXT_SUFFIXES and int(stat_result.get("size", 0) or 0) <= LARGE_FILE_HASH_DEFER_BYTES:
            source = hashed_source_or_refusal(PROVIDER_NAME, path, retain=LOCAL_LLM_PROMPT_SCAN_BYTES)
            if isinstance(source, ArtifactRecord):
                yield source
                continue
            text, text_size, source_hashes = source.read(), source.size, source.hashes
        else:
            source_hashes = safe_source_hashes(path)
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="local-llm-artifact",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "local-llm-inventory",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                "source_hashes": source_hashes,
                "product_hint": product,
                "artifact_role": local_llm_role(path),
                "model_name_hint": local_llm_model_name_hint(path),
                "model_format_magic": model_magic,
                "source_size": stat_result.get("size", 0),
                "source_file_mtime": stat_result.get("modified_at", ""),
                "coverage_status": "local-llm-file-inventory",
                "validation_required": True,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "application-version-and-schema-not-verified",
                    "prompt-history-db-parser-not-complete",
                    "model-download-provenance-not-validated",
                ],
                "risk_flags": local_llm_risk_flags(path),
            },
        )
        yield from collect_local_llm_prompt_candidates(
            path=path, product=product, source_hashes=source_hashes, data=text, size=text_size
        )


def collect_local_llm_prompt_candidates(
    *,
    path: Path,
    product: str,
    source_hashes: Mapping[str, str],
    data: bytes | None = None,
    size: int = 0,
) -> Iterable[ArtifactRecord]:
    """``data`` is the start of a text file read together with ``source_hashes``, ``size`` its whole size."""
    suffix = path.suffix.lower()
    if suffix in LOCAL_LLM_MODEL_SUFFIXES:
        return
    if suffix in {".sqlite", ".db"}:
        yield from collect_local_llm_sqlite_prompt_candidates(path=path, product=product)
        return
    if suffix not in LOCAL_LLM_TEXT_SUFFIXES:
        return
    if data is None:
        data = read_prefix(path, LOCAL_LLM_PROMPT_SCAN_BYTES)
        size = int(safe_stat(path).get("size", 0) or 0)
    if not data:
        return
    # WHY: ``surrogateescape`` keeps one character per undecodable byte, so a fragment's byte offset stays exact.
    text = data.decode("utf-8", errors="surrogateescape")
    fragments = local_llm_jsonl_prompt_fragments(text) if suffix == ".jsonl" else local_llm_text_prompt_fragments(text)
    if fragments and (size > len(data) or len(fragments) >= LOCAL_LLM_PROMPT_ROW_LIMIT):
        yield limit_record(
            path,
            "프롬프트 후보를",
            {"source_hashes": dict(source_hashes)},
            rows_read=min(len(fragments), LOCAL_LLM_PROMPT_ROW_LIMIT),
            limit_kind="local-llm-prompts",
            source_size=size,
            scanned_byte_limit=LOCAL_LLM_PROMPT_SCAN_BYTES,
            row_limit=LOCAL_LLM_PROMPT_ROW_LIMIT,
        )
    emitted = 0
    for offset, fragment in fragments:
        if emitted >= LOCAL_LLM_PROMPT_ROW_LIMIT:
            break
        emitted += 1
        direction = local_llm_prompt_direction(fragment)
        yield ArtifactRecord(
            provider=PROVIDER_NAME,
            artifact_type="local-llm-prompt-candidate",
            path=str(path.resolve()),
            supported=True,
            details={
                "parser": "local-llm-inventory",
                "parser_version": PARSER_VERSION,
                "source_path": str(path.resolve()),
                "source_hashes": dict(source_hashes),
                "product_hint": product,
                "source_index": emitted - 1,
                "source_offset": offset,
                "source_kind": "bounded-text-fragment",
                "direction": direction,
                "content_preview": redact_note_preview(fragment),
                "content_sha256": sha256_text(fragment),
                "content_length": len(fragment),
                "local_llm_review_profile": local_llm_review_profile(
                    product=product,
                    direction=direction,
                    content=fragment,
                    source_kind="bounded-text-fragment",
                ),
                "coverage_status": "local-llm-prompt-fragment-candidate",
                "validation_required": True,
                "commercial_grade_ready": False,
                "commercial_grade_blockers": [
                    "local-llm-app-schema-version-not-validated",
                    "prompt-history-format-not-confirmed",
                    "conversation-thread-pairing-not-complete",
                ],
                "risk_flags": local_llm_prompt_risk_flags(direction, fragment),
            },
        )


def collect_local_llm_sqlite_prompt_candidates(
    *,
    path: Path,
    product: str,
) -> Iterable[ArtifactRecord]:
    database_copy = DatabaseCopy()
    # Evidence SQLite is only ever read from a private snapshot copy
    # (immutable working copy), never opened in place.
    snapshot_stack = contextlib.ExitStack()
    try:
        connection = snapshot_stack.enter_context(open_sqlite_snapshot(path.resolve(), database_copy=database_copy))
        connection.row_factory = sqlite3.Row
    except sqlite3.Error:
        snapshot_stack.close()
        return
    citation = database_citation(path, database_copy)
    emitted = 0
    with snapshot_stack:
        tolerant = TolerantConnection(connection)
        table_names = sqlite_table_names(tolerant)
        rows_dropped = len(table_names) > DESKTOP_AI_TABLE_LIMIT
        for table_name in table_names[:DESKTOP_AI_TABLE_LIMIT]:
            columns = sqlite_table_columns(tolerant, table_name)
            content_column = first_matching_column(
                columns,
                ("prompt", "content", "text", "message", "input", "output", "response", "completion"),
            )
            if not content_column:
                continue
            role_column = first_matching_column(columns, ("role", "sender", "speaker", "type"))
            created_column = first_matching_column(
                columns,
                ("createdat", "created_at", "created", "timestamp", "time", "date", "updatedat", "updated_at"),
            )
            sql = sqlite_rows_query(table_name, (content_column, role_column, created_column))
            rows = tolerant.execute(sql, (LOCAL_LLM_PROMPT_ROW_LIMIT - emitted + 1,)).fetchall()
            for exc in tolerant.errors:
                yield damaged_table_record(path, table_name, exc, citation)
            tolerant.errors.clear()
            for row in rows:
                content = optional_text(row[content_column])
                if not content.strip():
                    continue
                if emitted >= LOCAL_LLM_PROMPT_ROW_LIMIT:
                    rows_dropped = True
                    break
                role_hint = optional_text(row[role_column]) if role_column else ""
                direction = local_llm_prompt_direction(role_hint or content_column)
                emitted += 1
                yield ArtifactRecord(
                    provider=PROVIDER_NAME,
                    artifact_type="local-llm-prompt-candidate",
                    path=str(path.resolve()),
                    supported=True,
                    details={
                        "parser": "local-llm-inventory",
                        "parser_version": PARSER_VERSION,
                        "source_path": str(path.resolve()),
                        **citation,
                        "product_hint": product,
                        "source_table": table_name,
                        "source_index": emitted - 1,
                        "rowid": row["__rapid_rowid__"],
                        "source_kind": "sqlite-row",
                        "role_hint": role_hint,
                        "direction": direction,
                        "created_at": normalize_sqlite_time(row[created_column], core_data=is_core_data_table(columns))
                        if created_column
                        else "",
                        "content_preview": redact_note_preview(content),
                        "content_sha256": sha256_text(content),
                        "content_length": len(content),
                        "local_llm_review_profile": local_llm_review_profile(
                            product=product,
                            direction=direction,
                            content=content,
                            source_kind="sqlite-row",
                        ),
                        "coverage_status": "local-llm-sqlite-prompt-row-candidate",
                        "validation_required": True,
                        "commercial_grade_ready": False,
                        "commercial_grade_blockers": [
                            "local-llm-app-schema-version-not-validated",
                            "service-or-app-export-diff-required",
                            "conversation-thread-pairing-not-complete",
                        ],
                        "risk_flags": local_llm_prompt_risk_flags(direction, content),
                    },
                )
    if rows_dropped:
        yield limit_record(
            path,
            "프롬프트 행을",
            citation,
            rows_read=emitted,
            limit_kind="local-llm-messages",
            row_limit=LOCAL_LLM_PROMPT_ROW_LIMIT,
            table_limit=DESKTOP_AI_TABLE_LIMIT,
            table_count=len(table_names),
        )


def local_llm_model_magic(path: Path) -> str:
    """Content signature of a local model file: GGUF/GGML magic or a safetensors JSON header."""
    head = read_prefix(path, 64)
    if head.startswith(b"GGUF"):
        return "gguf"
    if head[:4] in (b"ggml", b"ggmf", b"ggjt", b"lmgg", b"fmgg", b"tjgg"):
        return "ggml"
    if len(head) >= 10:
        header_length = int.from_bytes(head[:8], "little")
        if 2 <= header_length <= 100 * 1024 * 1024 and head[8:9] == b"{" and head[9:10] in (b'"', b" ", b"\n", b"}"):
            return "safetensors"
    return ""


def infer_local_llm_product(path: Path) -> str:
    lowered = str(path).lower().replace("\\", "/").replace("_", " ")
    for term, product in LOCAL_LLM_PATH_TERMS.items():
        if term in lowered:
            return product
    return ""


def local_llm_role(path: Path) -> str:
    suffix = path.suffix.lower()
    if suffix in LOCAL_LLM_MODEL_SUFFIXES:
        return "model-file"
    if suffix in {".sqlite", ".db"}:
        return "application-database"
    if suffix == ".log":
        return "application-log"
    return "configuration-or-metadata"


def local_llm_model_name_hint(path: Path) -> str:
    if path.suffix.lower() in LOCAL_LLM_MODEL_SUFFIXES:
        return path.stem
    parent = path.parent.name
    return parent if parent.lower() not in {"models", "blobs", "manifests"} else path.stem


def local_llm_risk_flags(path: Path) -> list[str]:
    flags = ["local-ai-artifact"]
    if path.suffix.lower() in LOCAL_LLM_MODEL_SUFFIXES:
        flags.append("local-model-file")
    lowered = str(path).lower()
    if any(term in lowered for term in ("history", "prompt", "chat", "conversation")):
        flags.append("possible-prompt-history")
    return flags


def source_bytes(text: str) -> bytes:
    """The file bytes of ``text`` decoded with ``surrogateescape``."""
    return text.encode("utf-8", errors="surrogateescape")


def readable_text(text: str) -> str:
    return source_bytes(text).decode("utf-8", errors="replace")


def local_llm_text_prompt_fragments(text: str) -> list[tuple[int, str]]:
    """``(byte offset, text)`` of lines, else of passages in one long line, that look like prompts."""
    fragments: list[tuple[int, str]] = []
    offset = 0
    for line in text.splitlines(keepends=True):
        cleaned = " ".join(readable_text(line).split()).strip()
        lowered = cleaned.lower()
        if 12 <= len(cleaned) <= 4000 and any(term in lowered for term in LOCAL_LLM_TEXT_PROMPT_TERMS):
            fragments.append((offset, cleaned[:2000]))
        offset += len(source_bytes(line))
    if fragments:
        return fragments[:LOCAL_LLM_PROMPT_ROW_LIMIT]
    offset = position = 0
    for match in re.finditer(r"(?is)(prompt|response|completion|conversation|chat)[\"'\s:=]{1,12}.{20,800}", text):
        offset += len(source_bytes(text[position : match.start()]))
        position = match.start()
        fragments.append((offset, " ".join(readable_text(match.group(0)).split())[:2000]))
        if len(fragments) >= LOCAL_LLM_PROMPT_ROW_LIMIT:
            break
    return fragments


def local_llm_jsonl_prompt_fragments(text: str) -> list[tuple[int, str]]:
    """One chat message per JSON line, as Jan's ``threads/<id>/messages.jsonl``.

    A line with ``role`` and ``content`` becomes ``"<role>: <text>"`` at the byte
    offset where the line starts, so direction reads as for plain-text logs. A
    file without such lines falls back to the plain-text scan. Only CR and LF end a
    line: JSON strings may hold U+2028, U+2029 and U+0085 unescaped (RFC 8259 7).
    """
    fragments: list[tuple[int, str]] = []
    offset = position = 0
    for line in re.finditer(r"[^\r\n]+", text):
        offset += len(source_bytes(text[position : line.start()]))
        position = line.start()
        message = jsonl_role_message(readable_text(line.group()))
        if message:
            fragments.append((offset, message[:2000]))
            if len(fragments) >= LOCAL_LLM_PROMPT_ROW_LIMIT:
                break
    return fragments or local_llm_text_prompt_fragments(text)


def jsonl_role_message(line: str) -> str:
    try:
        item = json.loads(line)
    except ValueError:
        return ""
    if not isinstance(item, dict):
        return ""
    role = item.get("role")
    content = item.get("content")
    if not isinstance(role, str) or not role.strip() or content is None:
        return ""
    # Jan ThreadMessage content: [{"type": "text", "text": {"value": "..."}}];
    # OpenAI-style lines use a plain string or [{"type": "text", "text": "..."}].
    texts = []
    for part in content if isinstance(content, list) else [content]:
        value = part.get("text") if isinstance(part, dict) else part
        if isinstance(value, dict):
            value = value.get("value")
        if isinstance(value, str) and value.strip():
            texts.append(" ".join(value.split()))
    if not texts:
        return ""
    return f"{role.strip()}: {' '.join(texts)}"


SPEAKER_LABEL_RE = re.compile(r"(user|human|assistant|system|tool|function|developer):")


def local_llm_prompt_direction(value: str) -> str:
    """Writer named by a role or column name, or by the first ``role:`` label of a text line; a later label is
    part of what that writer said."""
    label = SPEAKER_LABEL_RE.search(value.lower())
    speaker = label.group(1) if label else normalize_key(value)
    if speaker in {"user", "human", "prompt", "input"}:
        return "user-prompt-candidate"
    if speaker in {"assistant", "model", "bot", "response", "completion", "output"}:
        return "assistant-response-candidate"
    if speaker == "system":
        return "system-message-candidate"
    return "local-llm-message-candidate"


def local_llm_review_profile(*, product: str, direction: str, content: str, source_kind: str) -> dict[str, object]:
    return {
        "profile_version": "local-llm-review-profile-v1",
        "product_hint": product,
        "source_kind": source_kind,
        "direction": direction,
        "content_length": len(content),
        "url_candidates": [match.group(0) for match in URL_RE.finditer(content)][:10],
        "email_candidates": [match.group(0) for match in EMAIL_RE.finditer(content)][:10],
        "sensitive_term_hits": [
            term
            for term in ("password", "passwd", "otp", "secret", "token", "api key", "apikey", "seed", "credential")
            if term in content.lower()
        ],
        "values_are_candidates": True,
        "source_viewer_hint": "Open the local LLM log/database source before using this prompt candidate in a report.",
        "not_proof_of": [
            "complete-conversation-thread",
            "message-delivery",
            "model-output-authenticity",
        ],
        "report_blockers": [
            "local-llm-version-fixture-required",
            "prompt-history-schema-diff-required",
            "thread-pairing-validation-required",
        ],
    }


def local_llm_prompt_risk_flags(direction: str, content: str) -> list[str]:
    flags = ["local-llm-prompt-candidate", "local-ai-artifact"]
    lowered = content.lower()
    if direction == "user-prompt-candidate":
        flags.append("local-llm-user-prompt-candidate")
    elif direction == "assistant-response-candidate":
        flags.append("local-llm-assistant-response-candidate")
    if first_regex_match(content, URL_RE):
        flags.append("local-llm-url-candidate")
    if first_regex_match(content, EMAIL_RE):
        flags.append("local-llm-email-candidate")
    if any(term in lowered for term in ("password", "passwd", "otp", "secret", "token", "api key", "apikey", "seed")):
        flags.append("possible-sensitive-local-llm-content")
    return flags
