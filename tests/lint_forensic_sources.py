"""Static checks for path provenance, collector clocks and receipt engine attribution."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import subprocess
import symtable
import sys
from collections import defaultdict
from dataclasses import dataclass
from functools import cache
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HASHERS = {
    "compute_hashes",
    "compute_hashes_cached",
    "compute_hashes_fresh",
    "compute_file_sha256",
    "compute_sha256",
    "file_hashes",
    "file_sha256",
    "sha256_file",
    "hash_file",
    "read_hashed_bytes",
}
READERS = {"open", "open_content", "read_bytes", "read_text", "read_prefix"}
ENGINE_FIELDS = {
    "engine",
    "engine_used",
    "actual_engine",
    "executed",
    "executed_engine",
    "executed_this_run",
}
CONFIG = {
    "cfg",
    "opts",
    "args",
    "config",
    "configuration",
    "settings",
    "options",
    "requested",
    "selected",
    "environ",
}
SELECTORS = {"requested_engine", "selected_engine", "configured_engine", "getenv"}
SELECTION_FIELDS = {
    "requested",
    "selected",
    "active",
    "engine_requested",
    "selected_engine",
    "requested_engine",
}
SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)


def expression_digest(expression):
    return hashlib.sha256(expression.encode("utf-8")).hexdigest()[:20]


@dataclass(frozen=True)
class Finding:
    rule: str
    path: str
    scope: str
    expression: str
    line: int

    @property
    def site(self) -> str:
        return "|".join((self.rule, self.path, self.scope, expression_digest(self.expression)))


def name(node):
    if isinstance(node, ast.Name):
        return node.id
    return node.attr if isinstance(node, ast.Attribute) else ""


def literal(node):
    return node.value if isinstance(node, ast.Constant) else None


def configured(node, variables):
    for part in ast.walk(node):
        symbol = name(part)
        if (
            symbol in CONFIG
            or symbol in SELECTORS
            or symbol in variables
            or symbol.endswith(("_options", "_config", "_requested"))
        ):
            return True
        if isinstance(part, ast.Subscript) and literal(part.slice) in SELECTION_FIELDS:
            return True
        if isinstance(part, ast.Call) and name(part.func) == "get" and part.args:
            if literal(part.args[0]) in SELECTION_FIELDS:
                return True
    return False


def engine_expression(value, definitions):
    expression = ast.unparse(value)
    names = {part.id for part in ast.walk(value) if isinstance(part, ast.Name)}
    for symbol in sorted(names & definitions.keys()):
        expression += f" | {symbol}@{definitions[symbol]}"
    return expression


def writes(node):
    if isinstance(node, ast.Dict):
        yield from ((literal(key), value) for key, value in zip(node.keys, node.values))
    elif isinstance(node, ast.Call):
        callee = name(node.func)
        if callee == "setdefault" and len(node.args) == 2:
            yield literal(node.args[0]), node.args[1]
        if callee in {"dict", "update"} or any(
            token in callee.lower()
            for token in ("audit", "receipt", "record", "metadata")
        ):
            yield from ((kw.arg, kw.value) for kw in node.keywords)
    elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for target in targets:
            if isinstance(target, ast.Subscript):
                yield literal(target.slice), node.value
            elif isinstance(target, ast.Attribute):
                yield target.attr, node.value


def source_arg(call, parameter=None):
    if name(call.func) in {"read_bytes", "read_text", "open"} and isinstance(
        call.func, ast.Attribute
    ):
        if name(call.func.value) not in {"io", "builtins"}:
            return call.func.value
    if call.args:
        return call.args[0]
    names = {parameter} if parameter else {"path", "source", "file"}
    return next((kw.value for kw in call.keywords if kw.arg in names), None)


def is_reader(symbol):
    return symbol in READERS or symbol.startswith(
        ("parse_", "load_", "iter_csv_", "iter_json_")
    )


def scope_findings(
    path, nodes, scope_name, collector, hash_wrappers, prefix_readers, engine
):
    hashes = defaultdict(dict)
    reads = defaultdict(dict)
    aliases = {}
    input_values = {}
    variables = set()
    definitions = {}
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if engine and any(isinstance(target, ast.Name) for target in targets):
                tainted = configured(node.value, variables)
                origin = expression_digest(engine_expression(node.value, definitions))
            for target in targets:
                if isinstance(target, ast.Name):
                    if engine:
                        definitions[target.id] = origin
                        variables.discard(target.id)
                        if tainted:
                            variables.add(target.id)
                    if collector:
                        aliases.pop(target.id, None)
                        input_values.pop(target.id, None)
                        if isinstance(node.value, (ast.Name, ast.Attribute)):
                            aliases[target.id] = aliases.get(
                                ast.unparse(node.value), ast.unparse(node.value)
                            )
                        if isinstance(node.value, ast.Call) and is_reader(
                            name(node.value.func)
                        ):
                            input_values[target.id] = node.value
        if engine:
            for key, value in writes(node):
                if isinstance(key, str) and (
                    key in ENGINE_FIELDS or re.fullmatch(r"native_.+_engine", key)
                ):
                    if configured(value, variables):
                        yield Finding(
                            "engine-source",
                            path,
                            scope_name,
                            f"{key}={engine_expression(value, definitions)}",
                            node.lineno,
                        )
        if not collector:
            continue
        if isinstance(node, ast.With):
            for item in node.items:
                if isinstance(item.optional_vars, ast.Name) and isinstance(
                    item.context_expr, ast.Call
                ):
                    if is_reader(name(item.context_expr.func)):
                        input_values[item.optional_vars.id] = item.context_expr
        if not isinstance(node, ast.Call):
            continue
        symbol = name(node.func)
        if symbol in {"localtime", "mktime"} or (
            symbol == "astimezone"
            and all(
                isinstance(arg, ast.Constant) and arg.value is None
                for arg in (*node.args, *(kw.value for kw in node.keywords))
            )
        ):
            yield Finding(
                "local-clock", path, scope_name, ast.unparse(node), node.lineno
            )
        if symbol in {"sha256", "sha1", "md5", "file_digest", "update"} and node.args:
            value = node.args[0]
            if (
                isinstance(value, ast.Call)
                and isinstance(value.func, ast.Attribute)
                and value.func.attr == "read"
            ):
                value = value.func.value
            read = (
                input_values.get(name(value)) if isinstance(value, ast.Name) else value
            )
            if isinstance(read, ast.Call) and name(read.func) in READERS:
                path_arg = source_arg(read)
                if path_arg is not None:
                    key = ast.unparse(path_arg)
                    hashes[aliases.get(key, key)][read] = node
        prefix_parameter = (
            prefix_readers.get(symbol) if isinstance(node.func, ast.Name) else None
        )
        if symbol in HASHERS or symbol in hash_wrappers:
            if (
                any(kw.arg == "source_hashes" for kw in node.keywords)
                and symbol in hash_wrappers
            ):
                continue
            sites = hashes
        elif is_reader(symbol) or prefix_parameter:
            sites = reads
        else:
            continue
        arg = source_arg(node, prefix_parameter)
        if arg is not None:
            key = ast.unparse(arg)
            sites[aliases.get(key, key)][node] = node
    for key in sorted(hashes.keys() & reads.keys()):
        for origin, hash_site in hashes[key].items():
            for read_site in reads[key]:
                if read_site is origin:
                    continue
                expression = f"{ast.unparse(hash_site)} + {ast.unparse(read_site)}"
                yield Finding(
                    "split-open", path, scope_name, expression, read_site.lineno
                )


MAY_HASH = re.compile(
    r"\b(?:"
    + "|".join(
        HASHERS
        | {"sha256", "md5", "sha1", "file_digest", "mktime", "localtime", "astimezone"}
    )
    + r")\s*\("
)
MAY_WRITE_ENGINE = re.compile(
    r"\b(?:" + "|".join(sorted(ENGINE_FIELDS)) + r"|native_\w+_engine)\b"
)


def visible_prefix_readers(path, source, parameters, imported):
    if not parameters and not imported:
        return {}
    module = symtable.symtable(source, path, "exec")
    readers = {}

    def visit(table, enclosing, globals_):
        local = {}
        for symbol in table.get_symbols():
            key = symbol.get_name()
            if table is not module and symbol.is_global():
                parameter = globals_.get(key)
            elif symbol.is_free() or symbol.is_nonlocal():
                parameter = enclosing.get(key)
            elif table is module and symbol.is_imported():
                parameter = imported.get(key)
            else:
                declarations = symbol.get_namespaces()
                parameter = (
                    parameters.get((key, declarations[0].get_lineno()))
                    if len(declarations) == 1
                    else None
                )
            if parameter:
                local[key] = parameter
        scope_key = None if table is module else (table.get_name(), table.get_lineno())
        readers[scope_key] = local
        for child in table.get_children():
            visit(
                child,
                enclosing if table.get_type() == "class" else local,
                local if table is module else globals_,
            )

    visit(module, {}, {})
    return readers


def helper_role(scope, nodes):
    """Whether a function hashes its first argument, and that argument's name if it reads a prefix of it."""
    first = scope.args.args[0].arg
    calls = [n for n in nodes if isinstance(n, ast.Call)]
    hashes = any(
        name(n.func) in HASHERS and name(source_arg(n)) == first for n in calls
    )
    reads_prefix = any(
        isinstance(n.func, ast.Name)
        and n.func.id == "read_prefix"
        and isinstance(arg := source_arg(n), ast.Name)
        and arg.id == first
        for n in calls
    )
    return hashes, first if reads_prefix else None


@cache
def module_helpers(path):
    """Top-level helpers of one module: hash wrappers, and prefix readers with their path parameter."""
    wrappers, prefix_readers = set(), {}
    for scope in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)) and scope.args.args:
            nodes = [n for statement in scope.body for n in own_nodes(statement)]
            hashes, parameter = helper_role(scope, nodes)
            if hashes:
                wrappers.add(scope.name)
            if parameter:
                prefix_readers[scope.name] = parameter
    return wrappers, prefix_readers


def own_nodes(statement):
    if not isinstance(statement, SCOPES):
        yield statement
        for child in ast.iter_child_nodes(statement):
            yield from own_nodes(child)


def imported_helpers(file, source):
    """Helpers a module takes from the other modules of the same split collector package."""
    wrappers, prefix_readers = set(), {}
    for node in ast.parse(source).body:
        if not isinstance(node, ast.ImportFrom) or node.level != 1 or not node.module:
            continue
        sibling = file.parent / f"{node.module}.py"
        if not sibling.is_file():
            continue
        hashing, prefixes = module_helpers(sibling)
        for item in node.names:
            local = item.asname or item.name
            if item.name in hashing:
                wrappers.add(local)
            if item.name in prefixes:
                prefix_readers[local] = prefixes[item.name]
    return wrappers, prefix_readers


def analyze(path, source, collector, imported=(frozenset(), {})):
    imported_wrappers, imported_prefix_readers = imported
    collector = bool(collector and (MAY_HASH.search(source) or imported_wrappers))
    engine = bool(MAY_WRITE_ENGINE.search(source))
    if not collector and not engine:
        return
    lines = source.splitlines()
    scopes = [(ast.parse(source), "<module>")]
    nodes_by_scope = []
    wrappers = set(imported_wrappers)
    prefix_readers = {}
    for scope, symbol in scopes:
        nodes = []
        stack = list(reversed(scope.body))
        while stack:
            node = stack.pop()
            if isinstance(node, SCOPES):
                scopes.append(
                    (
                        node,
                        node.name if symbol == "<module>" else f"{symbol}.{node.name}",
                    )
                )
            else:
                nodes.append(node)
                stack.extend(reversed(list(ast.iter_child_nodes(node))))
        if not nodes:
            continue
        start = getattr(scope, "lineno", 1)
        end = getattr(scope, "end_lineno", len(lines))
        segment = (
            "\n".join(lines[start - 1 : end])
            if not isinstance(scope, ast.Module)
            else source
        )
        check_engine = engine and MAY_WRITE_ENGINE.search(segment)
        if collector or check_engine:
            nodes_by_scope.append((scope, symbol, nodes, bool(check_engine)))
        if (
            collector
            and isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef))
            and scope.args.args
        ):
            hashes, parameter = helper_role(scope, nodes)
            if hashes:
                wrappers.add(scope.name)
            if parameter:
                prefix_readers[scope.name, scope.lineno] = parameter
    readers = visible_prefix_readers(
        path, source, prefix_readers, imported_prefix_readers
    )
    for scope, symbol, nodes, check_engine in nodes_by_scope:
        scope_key = (scope.name, scope.lineno) if isinstance(scope, SCOPES) else None
        yield from scope_findings(
            path,
            nodes,
            symbol,
            collector,
            wrappers,
            readers.get(scope_key, {}),
            check_engine,
        )


@cache
def source_scopes(path):
    source = path.read_text(encoding="utf-8")
    scopes = [
        (n.lineno, n.end_lineno, n.name)
        for n in ast.walk(ast.parse(source))
        if isinstance(n, SCOPES)
    ]
    return source.splitlines(keepends=True), scopes


def collector_clock_findings(directory):
    command = [
        sys.executable,
        "-m",
        "ruff",
        "check",
        "--isolated",
        "--no-cache",
        "--ignore-noqa",
        "--select",
        "DTZ",
        "--output-format",
        "json",
        str(directory),
    ]
    result = subprocess.run(command, capture_output=True, encoding="utf-8")
    if result.returncode not in (0, 1) or not result.stdout.strip():
        raise RuntimeError(result.stderr)
    for item in json.loads(result.stdout):
        file = Path(item["filename"])
        lines, scopes = source_scopes(file)
        start, end = item["location"], item["end_location"]
        fragment = lines[start["row"] - 1 : end["row"]]
        fragment[-1] = fragment[-1][: end["column"] - 1]
        fragment[0] = fragment[0][start["column"] - 1 :]
        expression = "".join(fragment)
        enclosing = [item for item in scopes if item[0] <= start["row"] <= item[1]]
        scope = ".".join(symbol for _, _, symbol in sorted(enclosing)) or "<module>"
        yield Finding(
            item["code"],
            file.relative_to(ROOT).as_posix(),
            scope,
            expression,
            start["row"],
        )


def repository_findings():
    package = ROOT / "rapidtriage"
    # WHY: every other folder below artifacts/ is one collector split into modules, so a hash and a
    # second read of the same evidence can sit in two files.
    collections = {package / "artifacts" / sub for sub in ("", "windows", "mobile")}
    for file in sorted(package.rglob("*.py")):
        source = file.read_text(encoding="utf-8")
        collector = file.is_relative_to(package / "artifacts")
        if collector or MAY_WRITE_ENGINE.search(source):
            split = collector and file.parent not in collections
            yield from analyze(
                file.relative_to(ROOT).as_posix(),
                source,
                collector,
                imported_helpers(file, source) if split else (frozenset(), {}),
            )
    yield from collector_clock_findings(package / "artifacts")
