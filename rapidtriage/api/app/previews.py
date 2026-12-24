from __future__ import annotations

import io
import json
import plistlib
from collections.abc import Iterator
from datetime import datetime, timezone
from itertools import chain, islice
from pathlib import Path
from xml.etree import ElementTree as ET
from xml.parsers.expat import ExpatError

from ...artifacts.windows.system_extras import WITHHELD_TEXT, is_secret_store_path
from ...core.audit import write_text_atomic
from ...core.doc_text import decode_text_bytes
from ...core.docs import redact_document_text
from ...core.safe_xml import UnsafeXmlError, safe_xml_fromstring
from .constants import (
    JSON_PREVIEW_ITEM_LIMIT,
    STRUCTURED_PREVIEW_MAX_BYTES,
    XML_PREVIEW_NODE_LIMIT,
)
from .viewer_core import (
    structured_viewer_metadata,
)


def write_json_file(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(path, json.dumps(payload, ensure_ascii=False, indent=2) + "\n")


def _plist_children(value: dict | list, *, keys_first: bool) -> Iterator[object]:
    if isinstance(value, list):
        return iter(value)
    return chain.from_iterable(value.items()) if keys_first else chain(value.values(), value)


def _plist_scalars(root: object, *, keys_first: bool, once: bool) -> Iterator[str]:
    """Every string and integer scalar (and dictionary key) of a decoded property list in walk order.

    ``keys_first`` reads each dictionary key before its value (the displayed ``key: value`` order),
    otherwise a dictionary's values are read together, then its keys. ``once`` visits each object once."""
    # WHY: a binary property list decodes a repeated object reference to the same Python object, so checking each
    # object once bounds the evidence text by the file's own object table instead of its reference fan-out.
    seen: set[int] = set()
    pending: list[Iterator[object]] = [iter((root,))]
    while pending:
        try:
            value = next(pending[-1])
        except StopIteration:
            pending.pop()
            continue
        if not isinstance(value, (dict, list, str, int)) or (once and id(value) in seen):
            continue
        seen.add(id(value))
        if isinstance(value, (dict, list)):
            pending.append(_plist_children(value, keys_first=keys_first))
        elif isinstance(value, str):
            yield value.strip()
        else:
            try:
                yield str(value)
            except ValueError:
                continue


def _walk_plist_scalars(root: object) -> tuple[list[str], str | None]:
    """``(scalars in display order, why the walk stopped)``: bounded in values and text, cycles skipped."""
    # WHY: Path labels can split a secret spanning multiple scalars in the property list evidence.
    pending: list[tuple[int | None, Iterator[object]]] = [(None, iter((root,)))]
    active: set[int] = set()
    scalars: list[str] = []
    chars = 0
    remaining = STRUCTURED_PREVIEW_MAX_BYTES
    stopped: str | None = None
    while pending:
        owner, children = pending[-1]
        try:
            value = next(children)
        except StopIteration:
            pending.pop()
            if owner is not None:
                active.remove(owner)
            continue
        remaining -= 1
        if remaining < 0:
            stopped = f"Property list preview expands beyond {STRUCTURED_PREVIEW_MAX_BYTES} values."
            break
        if isinstance(value, (dict, list)):
            identity = id(value)
            if identity in active:
                stopped = stopped or "Property list preview stopped at a cyclic reference."
                continue
            active.add(identity)
            # WHY: recheck shared evidence scalars in each context, without revisiting cycles; each dictionary
            # key is read before its value, the order the evidence is displayed in (``key: value``).
            pending.append((identity, _plist_children(value, keys_first=True)))
        elif isinstance(value, (str, int)):
            try:
                scalar = str(value).strip()
            except ValueError as exc:
                stopped = f"Property list value cannot be formatted: {exc}"
                break
            chars += len(scalar) + 1
            if chars > STRUCTURED_PREVIEW_MAX_BYTES:
                stopped = f"Property list preview text expands beyond {STRUCTURED_PREVIEW_MAX_BYTES} bytes."
                break
            scalars.append(scalar)
    return scalars, stopped


def _plist_lines(source_path: Path, root: object) -> tuple[list[str], bool, bool]:
    """``(lines, truncated, redacted)``: one ``path: value`` line per node, strings masked."""
    redacted = False
    truncated = False
    lines: list[str] = []

    def text(value: str, cap: int) -> str:
        nonlocal truncated, redacted
        safe = redact_document_text(source_path, value)
        redacted = redacted or safe != value
        if len(safe) > cap:
            truncated = True
            safe = safe[:cap] + "…"
        return json.dumps(safe, ensure_ascii=False)

    def visit(value: object, path: str, depth: int) -> None:
        nonlocal truncated
        if len(lines) >= JSON_PREVIEW_ITEM_LIMIT:
            truncated = True
            return
        if isinstance(value, dict):
            lines.append(f"{path}: 사전 (키 {len(value)}개)")
            if depth < 4:
                for key, item in islice(value.items(), JSON_PREVIEW_ITEM_LIMIT):
                    label = text(key, 80) if isinstance(key, str) else f"<{type(key).__name__} key>"
                    visit(item, f"{path}[{label}]", depth + 1)
            truncated = truncated or len(value) > JSON_PREVIEW_ITEM_LIMIT or (depth >= 4 and bool(value))
        elif isinstance(value, list):
            lines.append(f"{path}: 배열 (항목 {len(value)}개)")
            if depth < 4:
                for index, item in enumerate(value[:JSON_PREVIEW_ITEM_LIMIT]):
                    visit(item, f"{path}[{index}]", depth + 1)
            truncated = truncated or len(value) > JSON_PREVIEW_ITEM_LIMIT or (depth >= 4 and bool(value))
        elif isinstance(value, bytes):
            lines.append(f"{path}: 이진 데이터 ({len(value)}바이트)")
        elif isinstance(value, datetime):
            # WHY: A naive plistlib timestamp represents UTC, not local time.
            moment = value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
            lines.append(f"{path}: 날짜 {moment.isoformat().replace('+00:00', 'Z')} (UTC)")
        elif isinstance(value, plistlib.UID):
            lines.append(f"{path}: UID {value.data}")
        else:
            lines.append(f"{path}: {text(value, 256) if isinstance(value, str) else repr(value)}")

    visit(root, "$", 0)
    return lines, truncated, redacted


def build_plist_preview(source_path: Path) -> dict[str, object]:
    """Bounded key paths and typed values, never a rendered executable document."""
    if is_secret_store_path(source_path):
        return {"preview_type": "text", "text": WITHHELD_TEXT, "redacted": True}
    try:
        with source_path.open("rb") as handle:
            raw = handle.read(STRUCTURED_PREVIEW_MAX_BYTES + 1)
        if len(raw) > STRUCTURED_PREVIEW_MAX_BYTES:
            return {
                "preview_type": "binary",
                "message": f"Property list preview exceeds {STRUCTURED_PREVIEW_MAX_BYTES} bytes.",
            }
        if not raw.startswith(b"bplist"):
            original = decode_text_bytes(raw)
            if redact_document_text(source_path, original) != original:
                return {"preview_type": "text", "text": WITHHELD_TEXT, "redacted": True}
        root = plistlib.loads(raw)
    except (OSError, ValueError, LookupError, AttributeError, TypeError, OverflowError, RecursionError, ExpatError) as exc:
        # WHY: plistlib quotes decoded evidence (a dangling key, an unparsable integer or real) in its error text,
        # after comments and character references were resolved, so only the exception type is disclosed.
        return {"preview_type": "binary", "message": f"Property list parse failed ({type(exc).__name__})."}

    scalars, stopped = _walk_plist_scalars(root)
    # WHY: a secret split across a key and its value, or across two values of one dictionary, is adjacent in
    # only one of the two reading orders of the property list evidence, so both are checked.
    if stopped is not None:
        # WHY: shared containers repeat scalars far beyond the file's bytes, so after a guard trips each scalar object is checked once, in walk order, and the hex fallback is withheld if any holds a secret.
        checks = [" ".join(_plist_scalars(root, keys_first=keys_first, once=True)) for keys_first in (True, False)]
    else:
        checks = [" ".join(scalars), " ".join(_plist_scalars(root, keys_first=False, once=False))]
    if any(redact_document_text(source_path, check) != check for check in checks):
        return {"preview_type": "text", "text": WITHHELD_TEXT, "redacted": True}
    if stopped is not None:
        return {"preview_type": "binary", "message": stopped}

    try:
        lines, truncated, redacted = _plist_lines(source_path, root)
    except ValueError as exc:
        return {"preview_type": "binary", "message": f"Property list value cannot be formatted: {exc}"}
    body = "\n".join(lines)
    return {
        "preview_type": "text",
        "text": body[:20000],
        "redacted": redacted,
        "truncated": truncated or len(body) > 20000,
        "viewer_metadata": structured_viewer_metadata("plist", "bounded-plist-parse", "available"),
    }


def build_json_preview(source_path: Path, suffix: str) -> dict[str, object]:
    if source_path.stat().st_size > STRUCTURED_PREVIEW_MAX_BYTES:
        return {
            "preview_type": "binary",
            "message": f"JSON preview is capped at {STRUCTURED_PREVIEW_MAX_BYTES} bytes. Use source search or open source.",
            "viewer_metadata": structured_viewer_metadata("json", "bounded-json-parse", "capped"),
            "json": {"error": "file-too-large"},
        }
    try:
        text = read_preview_text(source_path)
    except OSError as exc:
        return {
            "preview_type": "text",
            "message": f"JSON parse failed, showing text fallback: {exc}",
            "text": "",
            "truncated": False,
            "redacted": False,
            "viewer_metadata": structured_viewer_metadata("json", "parse-fallback-text", "parse-failed"),
        }
    return build_json_preview_from_text(
        text,
        suffix,
        path=source_path,
        strategy="bounded-json-parse",
        message="JSON structured preview is available.",
    )


def build_json_preview_from_text(
    text: str,
    suffix: str,
    *,
    path: Path,
    strategy: str = "bounded-zip-entry-json-parse",
    message: str = "JSON structured preview is available from a ZIP entry.",
) -> dict[str, object]:
    """JSON/JSONL text of the file at ``path`` as a structured preview, its secrets masked
    (:func:`~rapidtriage.core.docs.redact_document_text`): in the text before parsing, and again in
    every parsed string, where ``\\u`` escapes and ``\\n`` in a PEM block are decoded."""
    masked = redact_document_text(path, text)
    redacted = masked != text
    withhold_line_numbers = suffix != ".json" and redacted
    summary_truncated = False
    line_info: dict[str, object] = {}
    try:
        if suffix == ".json":
            parsed = json.loads(masked)
            data = redact_json_value(path, parsed)
            redacted = redacted or data != parsed
            preview = summarize_json_value(data)
            formatted = json.dumps(data, ensure_ascii=False, indent=2)
            item_count = json_item_count(data)
            summary_truncated = item_count > JSON_PREVIEW_ITEM_LIMIT
        else:
            rows = []
            errors = []
            displayed = []
            records = []
            lines = masked.removesuffix("\n").split("\n", JSON_PREVIEW_ITEM_LIMIT)
            for line_number, line in enumerate(lines, start=1):
                if line_number > JSON_PREVIEW_ITEM_LIMIT:
                    summary_truncated = True
                    break
                displayed.append(line)
                if not line.strip():
                    continue
                try:
                    parsed = json.loads(line)
                except json.JSONDecodeError as exc:
                    errors.append({"line": line_number, "error": str(exc)})
                    continue
                value = redact_json_value(path, parsed)
                if value != parsed:
                    redacted = True
                    displayed[-1] = json.dumps(value, ensure_ascii=True)
                rows.append({"line": line_number, "value": summarize_json_value(value)})
                keys = list(value)[:6] if isinstance(value, dict) else []
                records.append({"line": line_number, "keys": [key[:80] for key in keys]})
            preview = {"type": "jsonl", "rows": rows, "errors": errors[:5], "error_count": len(errors)}
            line_info = {
                "records": records,
                "invalid_count": len(errors),
                "invalid_lines": [error["line"] for error in errors[:5]],
            }
            formatted = "\n".join(displayed)
            item_count = len(rows)
    except json.JSONDecodeError as exc:
        return {
            "preview_type": "text",
            "message": f"JSON parse failed, showing text fallback: {exc}",
            "text": masked[:20000],
            "truncated": len(masked) > 20000,
            "redacted": redacted,
            "viewer_metadata": structured_viewer_metadata("json", "parse-fallback-text", "parse-failed"),
        }
    if withhold_line_numbers:
        # WHY: Masking can collapse lines, so JSONL preview numbers no longer identify
        # source records or parse errors. Keep the redacted values without those numbers.
        preview = {
            "type": "jsonl",
            "rows": [{"value": row["value"]} for row in rows],
            "errors": [{"error": error["error"]} for error in errors[:5]],
            "error_count": len(errors),
        }
        line_info = {"invalid_count": len(errors)}
        strategy = "redacted-jsonl-text"
        redacted = True
    return {
        "preview_type": "json",
        "message": message,
        "text": formatted[:20000],
        "truncated": len(formatted) > 20000 or (suffix != ".json" and summary_truncated),
        "redacted": redacted,
        "viewer_metadata": structured_viewer_metadata("json", strategy, "available"),
        "json": {
            "summary": preview,
            "item_count": item_count,
            "item_limit": JSON_PREVIEW_ITEM_LIMIT,
            "truncated": summary_truncated,
            "line_info": line_info,
        },
    }


def redact_json_value(path: Path, value: object) -> object:
    """Parsed JSON with every string, keys included, masked by redact_document_text."""
    if isinstance(value, str):
        return redact_document_text(path, value)
    if isinstance(value, list):
        return [redact_json_value(path, item) for item in value]
    if isinstance(value, dict):
        return {redact_document_text(path, key): redact_json_value(path, item) for key, item in value.items()}
    return value


def summarize_json_value(value: object, *, depth: int = 0) -> object:
    if depth >= 3:
        if isinstance(value, dict):
            return {"type": "object", "keys": len(value)}
        if isinstance(value, list):
            return {"type": "array", "items": len(value)}
        return value
    if isinstance(value, dict):
        return {
            "type": "object",
            "keys": list(value.keys())[:JSON_PREVIEW_ITEM_LIMIT],
            "sample": {str(key): summarize_json_value(item, depth=depth + 1) for key, item in list(value.items())[:10]},
        }
    if isinstance(value, list):
        return {
            "type": "array",
            "items": len(value),
            "sample": [summarize_json_value(item, depth=depth + 1) for item in value[:10]],
        }
    return value


def json_item_count(value: object) -> int:
    if isinstance(value, dict):
        return len(value)
    if isinstance(value, list):
        return len(value)
    return 1


def build_xml_preview(source_path: Path) -> dict[str, object]:
    if source_path.stat().st_size > STRUCTURED_PREVIEW_MAX_BYTES:
        return {
            "preview_type": "binary",
            "message": f"XML preview is capped at {STRUCTURED_PREVIEW_MAX_BYTES} bytes. Use source search or open source.",
            "viewer_metadata": structured_viewer_metadata("xml", "bounded-xml-parse", "capped"),
            "xml": {"error": "file-too-large"},
        }
    try:
        text = read_preview_text(source_path)
    except OSError as exc:
        return {
            "preview_type": "text",
            "message": f"XML parse failed, showing text fallback: {exc}",
            "text": "",
            "truncated": False,
            "redacted": False,
            "viewer_metadata": structured_viewer_metadata("xml", "parse-fallback-text", "parse-failed"),
        }
    # Secrets are masked in the text before parsing, then in each parsed text and attribute value,
    # where character references are decoded.
    masked = redact_document_text(source_path, text)
    try:
        # WHY: a str is parsed as decoded; re-encoded bytes would be read again as the charset the XML declares.
        root = safe_xml_fromstring(masked)
    except (ET.ParseError, UnsafeXmlError) as exc:
        return {
            "preview_type": "text",
            "message": f"XML parse failed, showing text fallback: {exc}",
            "text": masked[:20000],
            "truncated": len(masked) > 20000,
            "redacted": masked != text,
            "viewer_metadata": structured_viewer_metadata("xml", "parse-fallback-text", "parse-failed"),
        }
    tree_redacted = redact_xml_tree(source_path, root)
    nodes = summarize_xml_nodes(root)
    return {
        "preview_type": "xml",
        "message": "XML structured preview is available.",
        "text": masked[:20000],
        "truncated": len(masked) > 20000,
        "redacted": masked != text or tree_redacted,
        "viewer_metadata": structured_viewer_metadata("xml", "bounded-xml-parse", "available"),
        "xml": {
            "root_tag": local_xml_name(root.tag),
            "root_attributes": dict(root.attrib),
            "nodes": nodes,
            "node_limit": XML_PREVIEW_NODE_LIMIT,
            # WHY: at most 20 children of a node are listed, so an evidence XML tree under the node cap can be cut too.
            "truncated": sum(1 for _ in root.iter()) > len(nodes),
        },
    }


def redact_xml_tree(path: Path, root: ET.Element) -> bool:
    """Mask every text, tail and attribute value under ``root`` in place; True when one changed."""
    changed = False
    for element in root.iter():
        for field in ("text", "tail"):
            value = getattr(element, field)
            if value:
                masked = redact_document_text(path, value)
                if masked != value:
                    setattr(element, field, masked)
                    changed = True
        for name, value in element.attrib.items():
            masked = redact_document_text(path, value)
            if masked != value:
                element.set(name, masked)
                changed = True
    return changed


def summarize_xml_nodes(root: ET.Element) -> list[dict[str, object]]:
    nodes: list[dict[str, object]] = []
    stack: list[tuple[ET.Element, str, int]] = [(root, "/" + local_xml_name(root.tag), 0)]
    while stack and len(nodes) < XML_PREVIEW_NODE_LIMIT:
        node, path, depth = stack.pop()
        text = " ".join((node.text or "").split())
        nodes.append(
            {
                "path": path,
                "tag": local_xml_name(node.tag),
                "depth": depth,
                "attributes": dict(list(node.attrib.items())[:10]),
                "text": text[:240],
                "child_count": len(list(node)),
            }
        )
        children = list(node)
        for index, child in reversed(list(enumerate(children[:20], start=1))):
            stack.append((child, f"{path}/{local_xml_name(child.tag)}[{index}]", depth + 1))
    return nodes


def local_xml_name(value: str) -> str:
    return value.rsplit("}", 1)[-1] if "}" in value else value


def read_preview_text(source_path: Path) -> str:
    """A small text file decoded by its BOM, UTF-8 or CP949 (``decode_text_bytes``), line ends as ``\\n``."""
    return io.StringIO(decode_text_bytes(source_path.read_bytes()), newline=None).read()
