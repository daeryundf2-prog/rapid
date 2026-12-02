"""Read exact string comparisons in rule source without executing the rules.

Track straight-line local assignments, literal collections, RowView accessors and
simple string conversions. An arbitrary function's result, a substring test and
a new evidence label do not describe the value a collector must emit.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, replace
from pathlib import Path

from rapidtriage.core.triage_rules.catalog import RuleSpec, load_catalog


@dataclass(frozen=True)
class Operand:
    keys: tuple[str, ...] = ()
    literals: tuple[str, ...] = ()
    transforms: tuple[str, ...] = ()
    collection: bool = False
    types: tuple[str, ...] = ()
    empty_text: bool = False


@dataclass(frozen=True)
class Comparison:
    keys: tuple[str, ...]
    value: str
    module: str
    line: int
    transforms: tuple[str, ...]
    types: tuple[str, ...] = ()
    empty_text: bool = False

    def normalize(self, emitted: str) -> str:
        for method in self.transforms:
            if method == "event_id":
                emitted = emitted.partition(".")[0]
            else:
                emitted = getattr(emitted, method)()
        return emitted


UNKNOWN = Operand()
TEXT_METHODS = {"strip", "lower", "upper", "casefold"}
# No-argument RowView accessors in base.py read these normalized fields.
ROW_METHODS = {
    "channel": Operand(("channel", "Channel", "channel_family"), transforms=("strip", "lower"), empty_text=True),
    "provider": Operand(("provider_name", "ProviderName", "provider"), transforms=("strip", "lower"), empty_text=True),
    "event_id": Operand(("event_id", "eventId", "EventID"), transforms=("strip", "event_id"), empty_text=True),
}


class RuleVisitor(ast.NodeVisitor):
    def __init__(self, module: str, specs: dict[str, RuleSpec]):
        self.module = module
        self.specs = specs
        self.params = {}
        self.types: tuple[str, ...] = ()
        self.names: dict[str, Operand] = {}
        self.found: list[Comparison] = []

    def visit_ClassDef(self, node: ast.ClassDef):
        outer_params, outer_names, outer_types = self.params, self.names, self.types
        self.params, self.names, self.types = {}, self.names.copy(), ()
        for stmt in node.body:
            if isinstance(stmt, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == "selector" for t in stmt.targets
            ):
                self.types = self.operand(stmt.value).types
        for item in node.decorator_list:
            if (
                isinstance(item, ast.Call)
                and isinstance(item.func, ast.Name)
                and item.func.id == "register"
                and item.args
            ):
                rule_id = self.operand(item.args[0]).literals
                if len(rule_id) == 1 and rule_id[0] in self.specs:
                    self.params = self.specs[rule_id[0]].params
        for statement in node.body:
            self.visit(statement)
        self.params, self.names, self.types = outer_params, outer_names, outer_types

    def visit_FunctionDef(self, node: ast.FunctionDef):
        outer = self.names
        self.names = outer.copy()
        for arg in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs):
            self.names.pop(arg.arg, None)
        for statement in node.body:
            self.visit(statement)
        self.names = outer

    def visit_Assign(self, node: ast.Assign):
        self.visit(node.value)
        value = self.operand(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.names[target.id] = value

    def visit_AnnAssign(self, node: ast.AnnAssign):
        if node.value is not None:
            self.visit(node.value)
            if isinstance(node.target, ast.Name):
                self.names[node.target.id] = self.operand(node.value)

    def visit_If(self, node: ast.If):
        self.visit(node.test)
        before = self.names.copy()
        for statement in node.body:
            self.visit(statement)
        then, self.names = self.names, before
        for statement in node.orelse:
            self.visit(statement)
        # Outside the branch a binding is reliable only if both paths agree.
        self.names = {key: value for key, value in then.items() if self.names.get(key) == value}

    def operand(self, node: ast.expr) -> Operand:
        if isinstance(node, ast.Name):
            return self.names.get(node.id, UNKNOWN)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return Operand(literals=(node.value,))
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return Operand(
                literals=tuple(v for item in node.elts for v in self.operand(item).literals), collection=True
            )
        if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and len(node.values) == 2:
            if isinstance(node.values[1], ast.Constant) and node.values[1].value == "":
                return replace(self.operand(node.values[0]), empty_text=True)
        if isinstance(node, (ast.SetComp, ast.ListComp)) and len(node.generators) == 1:
            gen = node.generators[0]
            item = node.elt
            if (
                isinstance(item, ast.Call)
                and isinstance(item.func, ast.Name)
                and item.func.id == "str"
                and len(item.args) == 1
            ):
                item = item.args[0]
            if (
                isinstance(item, ast.Name)
                and isinstance(gen.target, ast.Name)
                and item.id == gen.target.id
                and not gen.ifs
            ):
                return replace(self.operand(gen.iter), collection=True)
        if isinstance(node, ast.Call):
            return self.call_operand(node)
        return UNKNOWN

    def call_operand(self, node: ast.Call) -> Operand:
        func = node.func
        if isinstance(func, ast.Name) and func.id == "select":
            # Prefix/suffix selectors also accept types outside the explicit set.
            if not any(arg.arg in {"prefixes", "suffixes", None} for arg in node.keywords):
                for arg in node.keywords:
                    if arg.arg == "types":
                        return Operand(types=tuple(sorted(self.operand(arg.value).literals)))
        if isinstance(func, ast.Name) and len(node.args) == 1:
            arg = self.operand(node.args[0])
            if func.id == "str":
                return replace(arg, collection=False)
            if func.id in {"as_list", "list", "tuple", "set", "frozenset"}:
                return replace(arg, collection=True)
        if not isinstance(func, ast.Attribute):
            return UNKNOWN
        owner = func.value
        if isinstance(owner, ast.Name) and owner.id == "row":
            if func.attr in {"text", "get", "ev_text", "ev", "raw"}:
                keys = tuple(
                    arg.value for arg in node.args if isinstance(arg, ast.Constant) and isinstance(arg.value, str)
                )
                if len(keys) == len(node.args):
                    text_reader = func.attr in {"text", "ev_text"}
                    return Operand(keys, transforms=("strip",) if text_reader else (), empty_text=text_reader)
            if not node.args:
                return ROW_METHODS.get(func.attr, UNKNOWN)
        if func.attr in TEXT_METHODS and not node.args and not node.keywords:
            inner = self.operand(owner)
            return replace(
                inner,
                transforms=(*inner.transforms, func.attr),
                literals=tuple(getattr(value, func.attr)() for value in inner.literals),
            )
        if isinstance(owner, ast.Name) and owner.id == "self" and func.attr == "param" and node.args:
            key = node.args[0]
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                value = self.params.get(key.value)
                if isinstance(value, str):
                    return Operand(literals=(value,))
                if isinstance(value, list):
                    return Operand(literals=tuple(item for item in value if isinstance(item, str)), collection=True)
                if value is None and len(node.args) > 1:
                    return self.operand(node.args[1])
        return UNKNOWN

    def record(self, read: Operand, choices: Operand, line: int):
        if read.keys:
            for value in choices.literals:
                self.found.append(
                    Comparison(read.keys, value, self.module, line, read.transforms, self.types, read.empty_text)
                )

    def visit_Compare(self, node: ast.Compare):
        left = self.operand(node.left)
        for op, comparator in zip(node.ops, node.comparators):
            right = self.operand(comparator)
            membership = isinstance(op, (ast.In, ast.NotIn)) and right.collection
            if isinstance(op, (ast.Eq, ast.NotEq)) or membership:
                self.record(left, right, node.lineno)
                self.record(right, left, node.lineno)
            left = right
        self.generic_visit(node)


def compared_values(rules_dir: Path) -> list[Comparison]:
    catalog = rules_dir / "catalog"
    specs = dict(load_catalog(catalog).specs) if catalog.is_dir() else {}
    found = []
    for path in sorted(rules_dir.rglob("*.py")):
        visitor = RuleVisitor(path.relative_to(rules_dir).as_posix(), specs)
        visitor.visit(ast.parse(path.read_text(encoding="utf-8"), filename=str(path)))
        found.extend(visitor.found)
    return found
