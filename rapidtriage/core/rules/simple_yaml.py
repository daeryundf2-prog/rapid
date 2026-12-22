"""The small YAML subset rule files use."""

from __future__ import annotations

import json

from .model import RuleConfigError


def parse_simple_yaml(text: str) -> object:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    lines = tokenize_yaml(text)
    if not lines:
        return {}
    value, index = parse_yaml_block(lines, 0, lines[0][0])
    if index != len(lines):
        raise RuleConfigError("unexpected trailing YAML content")
    return value


def tokenize_yaml(text: str) -> list[tuple[int, str]]:
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        stripped = strip_yaml_comment(raw_line)
        if not stripped.strip():
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        tokens.append((indent, stripped.strip()))
    return tokens


def strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    for index, char in enumerate(line):
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif char == "#" and not in_single and not in_double:
            if index == 0 or line[index - 1].isspace():
                return line[:index]
    return line


def parse_yaml_block(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[object, int]:
    if index >= len(lines):
        return {}, index
    _, content = lines[index]
    if content.startswith("- "):
        return parse_yaml_list(lines, index, indent)
    return parse_yaml_mapping(lines, index, indent)


def parse_yaml_list(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[list[object], int]:
    items: list[object] = []
    while index < len(lines):
        line_indent, content = lines[index]
        if line_indent < indent:
            break
        if line_indent != indent:
            raise RuleConfigError("invalid YAML indentation in list")
        if not content.startswith("- "):
            break
        rest = content[2:].strip()
        index += 1
        if not rest:
            child, index = parse_yaml_block(lines, index, indent + 2)
            items.append(child)
            continue
        if looks_like_mapping_pair(rest):
            key, value_text = split_mapping_pair(rest)
            item: dict[str, object] = {}
            if value_text:
                item[key] = parse_yaml_scalar(value_text)
            else:
                child, index = parse_yaml_block(lines, index, indent + 4)
                item[key] = child
            extra, index = parse_yaml_mapping(lines, index, indent + 2)
            item.update(extra)
            items.append(item)
            continue
        items.append(parse_yaml_scalar(rest))
    return items, index


def parse_yaml_mapping(lines: list[tuple[int, str]], index: int, indent: int) -> tuple[dict[str, object], int]:
    mapping: dict[str, object] = {}
    while index < len(lines):
        line_indent, content = lines[index]
        if line_indent < indent:
            break
        if line_indent != indent:
            break
        if content.startswith("- "):
            break
        key, value_text = split_mapping_pair(content)
        index += 1
        if value_text:
            mapping[key] = parse_yaml_scalar(value_text)
            continue
        child, index = parse_yaml_block(lines, index, indent + 2)
        mapping[key] = child
    return mapping, index


def looks_like_mapping_pair(value: str) -> bool:
    separator_index = find_mapping_separator(value)
    if separator_index is None:
        return False
    key = value[:separator_index].strip()
    return bool(key)


def split_mapping_pair(value: str) -> tuple[str, str]:
    separator_index = find_mapping_separator(value)
    if separator_index is None:
        raise RuleConfigError(f"invalid YAML mapping entry: {value!r}")
    key = value[:separator_index]
    remainder = value[separator_index + 1 :]
    return key.strip(), remainder.strip()


def find_mapping_separator(value: str) -> int | None:
    for index, char in enumerate(value):
        if char != ":":
            continue
        next_index = index + 1
        if next_index >= len(value) or value[next_index].isspace():
            return index
    return None


def parse_yaml_scalar(value: str) -> object:
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [parse_yaml_scalar(item.strip()) for item in inner.split(",") if item.strip()]
    if value.startswith("{") and value.endswith("}"):
        try:
            return json.loads(value)
        except json.JSONDecodeError as exc:
            raise RuleConfigError(f"invalid inline YAML object: {value!r}") from exc
    if (value.startswith('"') and value.endswith('"')) or (value.startswith("'") and value.endswith("'")):
        return value[1:-1]
    lowered = value.lower()
    if lowered in {"true", "false"}:
        return lowered == "true"
    if lowered in {"null", "none", "~"}:
        return None
    try:
        return int(value)
    except ValueError:
        pass
    try:
        return float(value)
    except ValueError:
        pass
    return value
