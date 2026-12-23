"""YAML rule files, read with PyYAML and the scalar types rule terms need."""

from __future__ import annotations

import functools
import json
import re
from typing import TYPE_CHECKING, ClassVar

from .model import RuleConfigError

if TYPE_CHECKING:
    import yaml


@functools.lru_cache(maxsize=1)
def _rule_loader() -> type:
    """A safe loader with YAML 1.2 words for null and booleans, and numbers only where the text stays the same.

    PyYAML resolves YAML 1.1, where ``yes``, ``1_000``, ``012`` and dates change their value. Rule terms are
    text, so a number written in another way than it prints (``007``, ``1.50``, ``0x1F``) stays text.
    """
    # WHY: importing yaml here keeps the CLI usable without it when no YAML format is read.
    import yaml

    from ..yaml_fast import SAFE_LOADER

    class RuleLoader(SAFE_LOADER):
        yaml_implicit_resolvers: ClassVar[dict[str, list[tuple[str, re.Pattern[str]]]]] = {}

        def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[object, object]:
            mapping = super().construct_mapping(node, deep=deep)
            if len(mapping) != len(node.value):
                raise yaml.constructor.ConstructorError(None, None, "a key is used twice", node.start_mark)
            return mapping

    def number(convert: type) -> object:
        def construct(loader: yaml.SafeLoader, node: yaml.ScalarNode) -> object:
            try:
                value = convert(node.value)
            except ValueError:
                return node.value
            return value if str(value) == node.value else node.value

        return construct

    for name, pattern, first in (
        ("null", r"^(?:~|null|Null|NULL|)$", ["~", "n", "N", ""]),
        ("bool", r"^(?:true|True|TRUE|false|False|FALSE)$", list("tTfF")),
        ("int", r"^-?[0-9]+$", list("-0123456789")),
        ("float", r"^-?[0-9]+\.[0-9]+$", list("-0123456789")),
    ):
        RuleLoader.add_implicit_resolver(f"tag:yaml.org,2002:{name}", re.compile(pattern), first)
    RuleLoader.add_constructor("tag:yaml.org,2002:int", number(int))
    RuleLoader.add_constructor("tag:yaml.org,2002:float", number(float))
    return RuleLoader


def _yaml_advice(exc: yaml.MarkedYAMLError) -> str:
    """How to write the two usual rule terms that YAML does not allow: ``*.exe`` and ``"C:\\Users"``."""
    where = f"{exc.context} {exc.problem}"
    if "alias" in where:
        return "a value that starts with '*' needs single quotes, for example '*.exe'"
    if "escape" in where or "hexdecimal" in where:
        return r"a backslash in double quotes starts an escape; write the value in single quotes, for example 'C:\Users'"
    return "write a value with special characters in single quotes"


def parse_simple_yaml(text: str) -> object:
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    except RecursionError:
        raise RuleConfigError("the rule file is nested too deeply") from None

    import yaml

    try:
        value = yaml.load(text, Loader=_rule_loader())
    except yaml.MarkedYAMLError as exc:
        line = f" in line {exc.problem_mark.line + 1}" if exc.problem_mark else ""
        raise RuleConfigError(f"invalid YAML{line}: {exc.problem}; {_yaml_advice(exc)}") from exc
    except yaml.YAMLError as exc:
        raise RuleConfigError(f"invalid YAML: {exc}") from exc
    except RecursionError:
        raise RuleConfigError("the rule file is nested too deeply") from None
    return {} if value is None else value
