"""Rule file loading, format detection and normalization."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from ..approved_inputs import FileIdentity, input_record, open_approved
from .model import Rule, RuleConfigError, RuleSet
from .simple_yaml import parse_simple_yaml
from .values import (
    normalize_extensions,
    normalize_hashes,
    normalize_optional_text,
    normalize_text_list,
)
from .yara_lite import YARA_RULE_RE, parse_yara_lite_rules

YARA_RULE_EXTS = {".yar", ".yara"}


def load_rule_set(path: Path | str, *, expected: FileIdentity | None = None) -> RuleSet:
    if expected is None:
        rule_path = Path(path).expanduser().resolve()
        return parse_rule_set(rule_path, rule_path.read_text(encoding="utf-8"))
    rule_path = Path(path)
    with open_approved(rule_path, expected) as stream:
        data = stream.read()
    record = input_record(rule_path, "rules", expected, hashlib.sha256(data).hexdigest())
    return parse_rule_set(rule_path, data.decode("utf-8"), source_record=record)


def parse_rule_set(rule_path: Path, text: str, *, source_record: dict[str, object] | None = None) -> RuleSet:
    format_name = detect_rule_format(rule_path, text)
    if format_name == "yara-lite":
        rules = parse_yara_lite_rules(text, rule_path)
        if not rules:
            raise RuleConfigError(f"YARA rule file did not contain supported string IOC rules: {rule_path}")
        return RuleSet(path=str(rule_path), format=format_name, rules=tuple(rules), source_record=source_record)
    if format_name == "json":
        data = json.loads(text)
    else:
        data = parse_simple_yaml(text)
    raw_rules = normalize_rule_root(data)
    rules = tuple(normalize_rule(index, raw_rule) for index, raw_rule in enumerate(raw_rules, start=1))
    if not rules:
        raise RuleConfigError(f"rule file must contain at least one rule: {rule_path}")
    return RuleSet(path=str(rule_path), format=format_name, rules=rules, source_record=source_record)


def detect_rule_format(path: Path, text: str) -> str:
    suffix = path.suffix.lower()
    stripped = text.lstrip()
    if suffix in YARA_RULE_EXTS:
        return "yara-lite"
    if suffix == ".json":
        return "json"
    if suffix in {".yaml", ".yml"}:
        if stripped.startswith("{") or stripped.startswith("["):
            return "json"
        return "yaml"
    if stripped.startswith("{") or stripped.startswith("["):
        return "json"
    if YARA_RULE_RE.search(stripped):
        return "yara-lite"
    return "yaml"


def normalize_rule_root(data: object) -> list[Mapping[str, object]]:
    if isinstance(data, dict):
        rules = data.get("rules", [])
    else:
        rules = data
    if not isinstance(rules, list):
        raise RuleConfigError("rule file must contain a top-level list or a 'rules' list")
    normalized: list[Mapping[str, object]] = []
    for index, item in enumerate(rules, start=1):
        if not isinstance(item, dict):
            raise RuleConfigError(f"rule #{index} must be an object")
        normalized.append(item)
    return normalized


def normalize_rule(index: int, raw_rule: Mapping[str, object]) -> Rule:
    raw_conditions = raw_rule.get("conditions")
    merged: dict[str, object] = dict(raw_conditions) if isinstance(raw_conditions, dict) else {}
    merged.update(raw_rule)

    rule_id = str(merged.get("id") or merged.get("name") or f"rule-{index}").strip()
    if not rule_id:
        raise RuleConfigError(f"rule #{index} must define a non-empty id")

    date_config = merged.get("date") if isinstance(merged.get("date"), dict) else {}
    return Rule(
        id=rule_id,
        description=str(merged.get("description") or merged.get("title") or rule_id),
        ext=tuple(normalize_extensions(merged.get("ext") or merged.get("extensions"))),
        path_terms=tuple(normalize_text_list(merged.get("path") or merged.get("path_contains"))),
        artifact_types=tuple(normalize_text_list(merged.get("artifact") or merged.get("artifact_type") or merged.get("artifacts"))),
        keywords=tuple(normalize_text_list(merged.get("keyword") or merged.get("keywords"))),
        hashes=tuple(normalize_hashes(merged.get("hash") or merged.get("hashes") or merged.get("sha256"))),
        domains=tuple(normalize_text_list(merged.get("domain") or merged.get("domains"))),
        urls=tuple(normalize_text_list(merged.get("url") or merged.get("urls"))),
        date_after=normalize_optional_text(merged.get("date_after") or date_config.get("after")),
        date_before=normalize_optional_text(merged.get("date_before") or date_config.get("before")),
        date_on=normalize_optional_text(merged.get("date_on") or date_config.get("on")),
    )
