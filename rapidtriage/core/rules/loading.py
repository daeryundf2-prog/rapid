"""Rule file loading, format detection and normalization."""

from __future__ import annotations

import hashlib
import itertools
import json
from collections.abc import Iterable, Mapping
from pathlib import Path

from ..approved_inputs import FileIdentity, input_record, open_approved
from .model import Rule, RuleConfigError, RuleSet
from .simple_yaml import parse_simple_yaml
from .summaries import MAX_NAMED_SKIPPED_RULES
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
        rules, skipped = parse_yara_lite_rules(text, rule_path)
        if not rules:
            reasons = "; ".join(f"{item.rule}: {item.reason}" for item in skipped[:MAX_NAMED_SKIPPED_RULES])
            raise RuleConfigError(
                f"YARA rule file did not contain supported string IOC rules: {rule_path}" + (f" ({reasons})" if reasons else "")
            )
        return RuleSet(
            path=str(rule_path), format=format_name, rules=tuple(rules), source_record=source_record, skipped_rules=tuple(skipped)
        )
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


# WHY: these keys only describe a rule in the file format; any other key would be a condition nobody checks.
_DESCRIPTIVE_KEYS = frozenset(
    {"id", "name", "title", "description", "severity", "tags", "author", "reference", "references", "source", "note", "notes", "version"}
)
_TERM_KEYS = {
    "ext": ("ext", "extensions"),
    "path_terms": ("path", "path_contains"),
    "artifact_types": ("artifact", "artifact_type", "artifacts"),
    "keywords": ("keyword", "keywords"),
    "hashes": ("hash", "hashes", "sha256"),
    "domains": ("domain", "domains"),
    "urls": ("url", "urls"),
}
_DATE_KEYS = ("after", "before", "on")
_CONDITION_KEYS = frozenset(itertools.chain(*_TERM_KEYS.values(), ("date",), (f"date_{key}" for key in _DATE_KEYS)))


def normalize_rule_root(data: object) -> list[Mapping[str, object]]:
    if isinstance(data, dict):
        _refuse_unknown_keys("rule file", data, _DESCRIPTIVE_KEYS | {"rules"})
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
    where = f"rule #{index}"
    conditions = raw_rule.get("conditions")
    if conditions is None:
        conditions = {}
    if not isinstance(conditions, dict):
        raise RuleConfigError(f"{where}: 'conditions' must be an object")
    own = {key: value for key, value in raw_rule.items() if key != "conditions"}
    if own.keys() & conditions.keys():
        raise RuleConfigError(f"{where}: {_names(own.keys() & conditions.keys())} is set both in the rule and in 'conditions'")
    merged: dict[str, object] = {**conditions, **own}
    _refuse_unknown_keys(where, merged, _DESCRIPTIVE_KEYS | _CONDITION_KEYS)
    for key in ("id", "name", "title", "description"):
        if isinstance(merged.get(key), (dict, list)):
            raise RuleConfigError(f"{where}: {key!r} must be a text")

    rule_id = str(merged.get("id") or merged.get("name") or f"rule-{index}").strip()
    if not rule_id:
        raise RuleConfigError(f"rule #{index} must define a non-empty id")

    date_config = merged.get("date")
    if date_config is None:
        date_config = {}
    if not isinstance(date_config, dict):
        raise RuleConfigError(f"{where}: 'date' must be an object with {_names(_DATE_KEYS)}")
    _refuse_unknown_keys(f"{where}, 'date'", date_config, frozenset(_DATE_KEYS))
    terms = {field: _term_value(where, merged, keys) for field, keys in _TERM_KEYS.items()}
    rule = Rule(
        id=rule_id,
        description=str(merged.get("description") or merged.get("title") or rule_id),
        ext=tuple(normalize_extensions(terms["ext"])),
        path_terms=tuple(normalize_text_list(terms["path_terms"])),
        artifact_types=tuple(normalize_text_list(terms["artifact_types"])),
        keywords=tuple(normalize_text_list(terms["keywords"])),
        hashes=tuple(normalize_hashes(terms["hashes"])),
        domains=tuple(normalize_text_list(terms["domains"])),
        urls=tuple(normalize_text_list(terms["urls"])),
        date_after=normalize_optional_text(merged.get("date_after") or date_config.get("after")),
        date_before=normalize_optional_text(merged.get("date_before") or date_config.get("before")),
        date_on=normalize_optional_text(merged.get("date_on") or date_config.get("on")),
    )
    if not any(getattr(rule, field) for field in (*_TERM_KEYS, "date_after", "date_before", "date_on")):
        raise RuleConfigError(f"{where} ({rule_id}) has no condition, so it would match every record")
    return rule


def _term_value(where: str, merged: Mapping[str, object], keys: tuple[str, ...]) -> object:
    """The value of the one key in use of ``keys``: a value or a flat list of values."""
    used = [key for key in keys if merged.get(key) is not None]
    if len(used) > 1:
        raise RuleConfigError(f"{where}: {_names(used)} mean the same; use one of them")
    if not used:
        return None
    value = merged[used[0]]
    if any(item is None or isinstance(item, (dict, list)) for item in (value if isinstance(value, list) else [value])):
        raise RuleConfigError(f"{where}: {used[0]!r} must be a value or a list of values")
    return value


def _refuse_unknown_keys(where: str, data: Mapping[str, object], known: frozenset[str]) -> None:
    unknown = data.keys() - known
    if unknown:
        raise RuleConfigError(f"{where}: unknown key {_names(unknown)}; known keys are {_names(known)}")


def _names(keys: Iterable[object]) -> str:
    return ", ".join(sorted(repr(key) for key in keys))
